//! Windows PE/COFF parsing.
//!
//! Every offset, RVA and size is bounds-checked against the input, so a
//! truncated or hostile file returns a [`PeError`] instead of panicking.

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::cmp::Ordering;
use std::fmt;

/// Largest number of sections accepted.
pub const MAX_SECTIONS: usize = 1024;
/// Largest number of data directories kept (the PE format defines 16).
pub const MAX_DATA_DIRECTORIES: usize = 16;
/// Largest number of import descriptors per import directory.
pub const MAX_IMPORT_DESCRIPTORS: usize = 4096;
/// Largest number of thunks per imported DLL.
pub const MAX_THUNKS: usize = 65536;
/// Largest number of exports kept.
pub const MAX_EXPORTS: usize = 65536;
/// Largest number of resource entries visited.
pub const MAX_RESOURCES: usize = 65536;
/// Largest number of debug directory entries.
pub const MAX_DEBUG_ENTRIES: usize = 1024;
/// Longest name read from a string table, in bytes.
pub const MAX_NAME: usize = 512;
/// Longest resource string accepted, in UTF-16 units.
pub const MAX_RESOURCE_NAME: usize = 1024;
/// Resource type of version information.
pub const RT_VERSION: u32 = 16;
/// Largest number of Rich header entries kept.
pub const MAX_RICH_ENTRIES: usize = 4096;
/// Largest number of TLS callbacks kept.
pub const MAX_TLS_CALLBACKS: usize = 1024;
/// Largest number of certificate table entries kept.
pub const MAX_CERTIFICATES: usize = 64;
/// Largest number of X.509 certificates summarised from one signature.
pub const MAX_X509_CERTIFICATES: usize = 32;
/// Largest number of signer infos summarised from one signature.
pub const MAX_SIGNER_INFOS: usize = 32;
/// Largest number of .NET metadata streams accepted.
pub const MAX_DOTNET_STREAMS: usize = 32;
/// Largest number of rows accepted in one .NET metadata table.
pub const MAX_DOTNET_ROWS: usize = 1 << 20;
/// Largest number of .NET types summarised.
pub const MAX_DOTNET_TYPES: usize = 1 << 16;
/// Largest number of assembly references summarised.
pub const MAX_DOTNET_REFERENCES: usize = 4096;
/// Largest number of manifest resources summarised.
pub const MAX_DOTNET_RESOURCES: usize = 4096;
/// Largest number of methods or fields summarised per .NET type.
pub const MAX_DOTNET_MEMBERS: usize = 4096;
/// Longest .NET metadata name kept, in bytes.
pub const MAX_DOTNET_NAME: usize = 1024;
/// Largest .NET signature blob parsed, in bytes.
pub const MAX_DOTNET_BLOB: usize = 1 << 16;
/// Largest number of parameters summarised from one method signature.
pub const MAX_DOTNET_PARAMS: usize = 64;
/// Deepest nesting followed in a .NET type signature.
const MAX_DOTNET_SIGNATURE_DEPTH: usize = 16;

/// Largest RSA modulus accepted from a signer certificate, in bytes.
const MAX_RSA_BYTES: usize = 512;
/// Longest digest accepted from a signature, in bytes.
const MAX_DIGEST_BYTES: usize = 64;
/// Largest SPC indirect data content kept for verification, in bytes.
const MAX_SPC_CONTENT: usize = 1 << 20;
/// Largest number of version information nodes visited.
pub const MAX_VERSION_NODES: usize = 4096;
/// Entropy at or above which a section is hinted as packed or encrypted.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.0;

/// The Rich header start marker, before XOR with the key.
const DANS_MAGIC: u32 = 0x536E_6144;
/// The Rich header end marker.
const RICH_MAGIC: u32 = 0x6863_6952;

/// Errors returned for malformed or truncated PE files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeError {
    /// The input ended before a field could be read.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// The file does not start with `MZ`.
    BadDosSignature,
    /// `e_lfanew` or the DOS stub is invalid.
    BadDosHeader(&'static str),
    /// The PE signature is not `PE\0\0`.
    BadPeSignature,
    /// The optional header magic is neither PE32 (`0x10B`) nor PE32+ (`0x20B`).
    UnsupportedOptionalHeaderMagic(u16),
    /// The section table does not fit in the file.
    SectionTableBeyondFile,
    /// A section's raw data lies beyond the end of the file.
    SectionBeyondFile(usize),
    /// A count exceeds the parser's limit.
    TooManyEntries { context: &'static str, limit: usize },
    /// An RVA does not map into the file.
    InvalidRva { context: &'static str, rva: u32 },
    /// A directory or table is malformed.
    BadTable {
        context: &'static str,
        reason: &'static str,
    },
    /// A DOS, NE, LE/LX, W3 or COFF header is malformed.
    BadExecutableHeader {
        format: &'static str,
        reason: &'static str,
    },
    /// A packer was detected and this build has no unpacker for it.
    UnsupportedPacker(PackerKind),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context}: need {needed} bytes, {available} available"
            ),
            PeError::BadDosSignature => write!(f, "not a PE file: missing MZ signature"),
            PeError::BadDosHeader(reason) => write!(f, "bad DOS header: {reason}"),
            PeError::BadPeSignature => write!(f, "bad PE signature, expected PE\\0\\0"),
            PeError::UnsupportedOptionalHeaderMagic(magic) => {
                write!(f, "unsupported optional header magic {magic:#X}")
            }
            PeError::SectionTableBeyondFile => {
                write!(f, "the section table lies beyond the end of the file")
            }
            PeError::SectionBeyondFile(index) => {
                write!(f, "section {index} has raw data beyond the end of the file")
            }
            PeError::TooManyEntries { context, limit } => {
                write!(f, "too many {context} (limit {limit})")
            }
            PeError::InvalidRva { context, rva } => {
                write!(f, "{context}: RVA {rva:#X} does not map into the file")
            }
            PeError::BadTable { context, reason } => write!(f, "bad {context}: {reason}"),
            PeError::BadExecutableHeader { format, reason } => {
                write!(f, "bad {format} header: {reason}")
            }
            PeError::UnsupportedPacker(kind) => {
                write!(f, "no unpacker for {} packed executables", kind.name())
            }
        }
    }
}

impl std::error::Error for PeError {}

fn le_u16(data: &[u8], offset: usize) -> u16 {
    match data.get(offset..offset.saturating_add(2)) {
        Some(bytes) => u16::from_le_bytes([bytes[0], bytes[1]]),
        None => 0,
    }
}

fn le_u32(data: &[u8], offset: usize) -> u32 {
    match data.get(offset..offset.saturating_add(4)) {
        Some(bytes) => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        None => 0,
    }
}

fn le_u64(data: &[u8], offset: usize) -> u64 {
    match data.get(offset..offset.saturating_add(8)) {
        Some(bytes) => u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        None => 0,
    }
}

fn checked_slice(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    data.get(offset..offset.checked_add(len)?)
}

/// The shortest NUL-terminated string at the start of `data`, as Windows-1252
/// text, capped at `max` bytes.
fn cstring(data: &[u8], max: usize) -> String {
    let limit = data.len().min(max);
    let end = data[..limit]
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(limit);
    crate::encoding::TextEncoding::Windows1252
        .decode(&data[..end])
        .trim_end()
        .to_string()
}

/// Shannon entropy in bits per byte.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// A cursor over a byte slice that reports truncation instead of panicking.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize, context: &'static str) -> Result<&'a [u8], PeError> {
        let available = self.remaining();
        if len > available {
            return Err(PeError::Truncated {
                context,
                needed: len,
                available,
            });
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.bytes[start..self.pos])
    }

    fn u8(&mut self, context: &'static str) -> Result<u8, PeError> {
        Ok(self.take(1, context)?[0])
    }

    fn u16(&mut self, context: &'static str) -> Result<u16, PeError> {
        let bytes = self.take(2, context)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self, context: &'static str) -> Result<u32, PeError> {
        let bytes = self.take(4, context)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self, context: &'static str) -> Result<u64, PeError> {
        let bytes = self.take(8, context)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

/// The machine-independent name of a COFF machine type.
pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        CoffHeader::MACHINE_I386 => "x86",
        CoffHeader::MACHINE_AMD64 => "x64",
        CoffHeader::MACHINE_ARM => "ARM",
        CoffHeader::MACHINE_ARMNT => "ARM Thumb-2",
        CoffHeader::MACHINE_ARM64 => "ARM64",
        CoffHeader::MACHINE_IA64 => "IA-64",
        CoffHeader::MACHINE_RISCV32 => "RISC-V 32",
        CoffHeader::MACHINE_RISCV64 => "RISC-V 64",
        CoffHeader::MACHINE_RISCV128 => "RISC-V 128",
        CoffHeader::MACHINE_LOONGARCH32 => "LoongArch 32",
        CoffHeader::MACHINE_LOONGARCH64 => "LoongArch 64",
        CoffHeader::MACHINE_POWERPC => "PowerPC",
        CoffHeader::MACHINE_POWERPCFP => "PowerPC FP",
        CoffHeader::MACHINE_MIPS16 => "MIPS16",
        CoffHeader::MACHINE_MIPSFPU => "MIPS FPU",
        CoffHeader::MACHINE_MIPSFPU16 => "MIPS FPU16",
        CoffHeader::MACHINE_R4000 => "MIPS R4000",
        CoffHeader::MACHINE_SH3 => "SH-3",
        CoffHeader::MACHINE_SH3DSP => "SH-3 DSP",
        CoffHeader::MACHINE_SH4 => "SH-4",
        CoffHeader::MACHINE_SH5 => "SH-5",
        CoffHeader::MACHINE_THUMB => "Thumb",
        CoffHeader::MACHINE_WCEMIPSV2 => "MIPS WCE v2",
        CoffHeader::MACHINE_EBC => "EFI byte code",
        CoffHeader::MACHINE_AM33 => "AM33",
        CoffHeader::MACHINE_M32R => "M32R",
        _ => "unknown",
    }
}

fn subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        OptionalHeader::SUBSYSTEM_NATIVE => "native",
        OptionalHeader::SUBSYSTEM_WINDOWS_GUI => "Windows GUI",
        OptionalHeader::SUBSYSTEM_WINDOWS_CUI => "Windows console",
        OptionalHeader::SUBSYSTEM_OS2_CUI => "OS/2 console",
        OptionalHeader::SUBSYSTEM_POSIX_CUI => "POSIX console",
        OptionalHeader::SUBSYSTEM_NATIVE_WINDOWS => "native Windows",
        OptionalHeader::SUBSYSTEM_WINDOWS_CE_GUI => "Windows CE GUI",
        OptionalHeader::SUBSYSTEM_EFI_APPLICATION => "EFI application",
        OptionalHeader::SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER => "EFI boot service driver",
        OptionalHeader::SUBSYSTEM_EFI_RUNTIME_DRIVER => "EFI runtime driver",
        OptionalHeader::SUBSYSTEM_EFI_ROM => "EFI ROM",
        OptionalHeader::SUBSYSTEM_XBOX => "Xbox",
        OptionalHeader::SUBSYSTEM_WINDOWS_BOOT_APPLICATION => "Windows boot application",
        _ => "unknown",
    }
}

/// The 20-byte COFF file header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoffHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    /// Seconds since the Unix epoch, as stored.
    pub timestamp: u32,
    pub symbol_table_pointer: u32,
    pub number_of_symbols: u32,
    pub optional_header_size: u16,
    pub characteristics: u16,
}

impl CoffHeader {
    pub const MACHINE_UNKNOWN: u16 = 0x0000;
    pub const MACHINE_AM33: u16 = 0x01D3;
    pub const MACHINE_AMD64: u16 = 0x8664;
    pub const MACHINE_ARM: u16 = 0x01C0;
    pub const MACHINE_ARM64: u16 = 0xAA64;
    pub const MACHINE_ARMNT: u16 = 0x01C4;
    pub const MACHINE_EBC: u16 = 0x0EBC;
    pub const MACHINE_I386: u16 = 0x014C;
    pub const MACHINE_IA64: u16 = 0x0200;
    pub const MACHINE_LOONGARCH32: u16 = 0x6232;
    pub const MACHINE_LOONGARCH64: u16 = 0x6264;
    pub const MACHINE_M32R: u16 = 0x9041;
    pub const MACHINE_MIPS16: u16 = 0x0266;
    pub const MACHINE_MIPSFPU: u16 = 0x0366;
    pub const MACHINE_MIPSFPU16: u16 = 0x0466;
    pub const MACHINE_POWERPC: u16 = 0x01F0;
    pub const MACHINE_POWERPCFP: u16 = 0x01F1;
    pub const MACHINE_R4000: u16 = 0x0166;
    pub const MACHINE_RISCV32: u16 = 0x5032;
    pub const MACHINE_RISCV64: u16 = 0x5064;
    pub const MACHINE_RISCV128: u16 = 0x5128;
    pub const MACHINE_SH3: u16 = 0x01A2;
    pub const MACHINE_SH3DSP: u16 = 0x01A3;
    pub const MACHINE_SH4: u16 = 0x01A6;
    pub const MACHINE_SH5: u16 = 0x01A8;
    pub const MACHINE_THUMB: u16 = 0x01C2;
    pub const MACHINE_WCEMIPSV2: u16 = 0x0169;

    pub const FILE_RELOCS_STRIPPED: u16 = 0x0001;
    pub const FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
    pub const FILE_LINE_NUMS_STRIPPED: u16 = 0x0004;
    pub const FILE_LOCAL_SYMS_STRIPPED: u16 = 0x0008;
    pub const FILE_AGGRESSIVE_WS_TRIM: u16 = 0x0010;
    pub const FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
    pub const FILE_BYTES_REVERSED_LO: u16 = 0x0080;
    pub const FILE_32BIT_MACHINE: u16 = 0x0100;
    pub const FILE_DEBUG_STRIPPED: u16 = 0x0200;
    pub const FILE_REMOVABLE_RUN_FROM_SWAP: u16 = 0x0400;
    pub const FILE_NET_RUN_FROM_SWAP: u16 = 0x0800;
    pub const FILE_SYSTEM: u16 = 0x1000;
    pub const FILE_DLL: u16 = 0x2000;
    pub const FILE_UP_SYSTEM_ONLY: u16 = 0x4000;
    pub const FILE_BYTES_REVERSED_HI: u16 = 0x8000;

    /// Parse the COFF header at `offset`.
    pub fn parse(bytes: &[u8], offset: usize) -> Result<Self, PeError> {
        let data = checked_slice(bytes, offset, 20).ok_or(PeError::Truncated {
            context: "COFF header",
            needed: 20,
            available: bytes.len().saturating_sub(offset),
        })?;
        Ok(Self {
            machine: le_u16(data, 0),
            number_of_sections: le_u16(data, 2),
            timestamp: le_u32(data, 4),
            symbol_table_pointer: le_u32(data, 8),
            number_of_symbols: le_u32(data, 12),
            optional_header_size: le_u16(data, 16),
            characteristics: le_u16(data, 18),
        })
    }

    pub fn machine_name(&self) -> &'static str {
        machine_name(self.machine)
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & Self::FILE_EXECUTABLE_IMAGE != 0
    }

    pub fn is_dll(&self) -> bool {
        self.characteristics & Self::FILE_DLL != 0
    }

    pub fn is_32bit_machine(&self) -> bool {
        self.characteristics & Self::FILE_32BIT_MACHINE != 0
    }
}

/// One entry of the optional header's data directory array. The index
/// constants on [`DataDirectory`] name the standard entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataDirectory {
    /// An RVA, except for the security directory, which holds a file offset.
    pub virtual_address: u32,
    pub size: u32,
}

impl DataDirectory {
    pub const EXPORT: usize = 0;
    pub const IMPORT: usize = 1;
    pub const RESOURCE: usize = 2;
    pub const EXCEPTION: usize = 3;
    pub const SECURITY: usize = 4;
    pub const BASE_RELOCATION: usize = 5;
    pub const DEBUG: usize = 6;
    pub const ARCHITECTURE: usize = 7;
    pub const GLOBAL_PTR: usize = 8;
    pub const TLS: usize = 9;
    pub const LOAD_CONFIG: usize = 10;
    pub const BOUND_IMPORT: usize = 11;
    pub const IAT: usize = 12;
    pub const DELAY_IMPORT: usize = 13;
    pub const CLR_RUNTIME: usize = 14;
    pub const RESERVED: usize = 15;
}

/// The optional header, common to PE32 and PE32+ images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionalHeader {
    /// [`Self::MAGIC_PE32`] or [`Self::MAGIC_PE32_PLUS`].
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    /// Entry point RVA.
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    /// PE32 only; PE32+ has no `BaseOfData`.
    pub base_of_data: Option<u32>,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_operating_system_version: u16,
    pub minor_operating_system_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub loader_flags: u32,
    /// The count declared in the header; [`Pe::data_directories`] holds the
    /// entries that actually fit.
    pub number_of_rva_and_sizes: u32,
}

impl OptionalHeader {
    pub const MAGIC_PE32: u16 = 0x10B;
    pub const MAGIC_PE32_PLUS: u16 = 0x20B;

    pub const SUBSYSTEM_UNKNOWN: u16 = 0;
    pub const SUBSYSTEM_NATIVE: u16 = 1;
    pub const SUBSYSTEM_WINDOWS_GUI: u16 = 2;
    pub const SUBSYSTEM_WINDOWS_CUI: u16 = 3;
    pub const SUBSYSTEM_OS2_CUI: u16 = 5;
    pub const SUBSYSTEM_POSIX_CUI: u16 = 7;
    pub const SUBSYSTEM_NATIVE_WINDOWS: u16 = 8;
    pub const SUBSYSTEM_WINDOWS_CE_GUI: u16 = 9;
    pub const SUBSYSTEM_EFI_APPLICATION: u16 = 10;
    pub const SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: u16 = 11;
    pub const SUBSYSTEM_EFI_RUNTIME_DRIVER: u16 = 12;
    pub const SUBSYSTEM_EFI_ROM: u16 = 13;
    pub const SUBSYSTEM_XBOX: u16 = 14;
    pub const SUBSYSTEM_WINDOWS_BOOT_APPLICATION: u16 = 16;

    pub const DLL_HIGH_ENTROPY_VA: u16 = 0x0020;
    pub const DLL_DYNAMIC_BASE: u16 = 0x0040;
    pub const DLL_FORCE_INTEGRITY: u16 = 0x0080;
    pub const DLL_NX_COMPAT: u16 = 0x0100;
    pub const DLL_NO_ISOLATION: u16 = 0x0200;
    pub const DLL_NO_SEH: u16 = 0x0400;
    pub const DLL_NO_BIND: u16 = 0x0800;
    pub const DLL_APPCONTAINER: u16 = 0x1000;
    pub const DLL_WDM_DRIVER: u16 = 0x2000;
    pub const DLL_GUARD_CF: u16 = 0x4000;
    pub const DLL_TERMINAL_SERVER_AWARE: u16 = 0x8000;

    /// Parse the optional header from its own bytes (exactly
    /// `SizeOfOptionalHeader` long) and collect the data directories.
    fn parse(data: &[u8]) -> Result<(Self, Vec<DataDirectory>), PeError> {
        let mut reader = Reader::new(data);
        let magic = reader.u16("optional header magic")?;
        let plus = match magic {
            Self::MAGIC_PE32 => false,
            Self::MAGIC_PE32_PLUS => true,
            other => return Err(PeError::UnsupportedOptionalHeaderMagic(other)),
        };
        let major_linker_version = reader.u8("linker version")?;
        let minor_linker_version = reader.u8("linker version")?;
        let size_of_code = reader.u32("size of code")?;
        let size_of_initialized_data = reader.u32("size of initialized data")?;
        let size_of_uninitialized_data = reader.u32("size of uninitialized data")?;
        let address_of_entry_point = reader.u32("entry point")?;
        let base_of_code = reader.u32("base of code")?;
        let base_of_data = if plus {
            None
        } else {
            Some(reader.u32("base of data")?)
        };
        let image_base = if plus {
            reader.u64("image base")?
        } else {
            u64::from(reader.u32("image base")?)
        };
        let section_alignment = reader.u32("section alignment")?;
        let file_alignment = reader.u32("file alignment")?;
        let major_operating_system_version = reader.u16("OS version")?;
        let minor_operating_system_version = reader.u16("OS version")?;
        let major_image_version = reader.u16("image version")?;
        let minor_image_version = reader.u16("image version")?;
        let major_subsystem_version = reader.u16("subsystem version")?;
        let minor_subsystem_version = reader.u16("subsystem version")?;
        let win32_version_value = reader.u32("Win32 version")?;
        let size_of_image = reader.u32("size of image")?;
        let size_of_headers = reader.u32("size of headers")?;
        let checksum = reader.u32("checksum")?;
        let subsystem = reader.u16("subsystem")?;
        let dll_characteristics = reader.u16("DLL characteristics")?;
        let size_of_stack_reserve = if plus {
            reader.u64("stack reserve")?
        } else {
            u64::from(reader.u32("stack reserve")?)
        };
        let size_of_stack_commit = if plus {
            reader.u64("stack commit")?
        } else {
            u64::from(reader.u32("stack commit")?)
        };
        let size_of_heap_reserve = if plus {
            reader.u64("heap reserve")?
        } else {
            u64::from(reader.u32("heap reserve")?)
        };
        let size_of_heap_commit = if plus {
            reader.u64("heap commit")?
        } else {
            u64::from(reader.u32("heap commit")?)
        };
        let loader_flags = reader.u32("loader flags")?;
        let number_of_rva_and_sizes = reader.u32("number of RVA and sizes")?;
        let count = (number_of_rva_and_sizes as usize)
            .min(MAX_DATA_DIRECTORIES)
            .min(reader.remaining() / 8);
        let mut data_directories = Vec::with_capacity(count);
        for _ in 0..count {
            let virtual_address = reader.u32("data directory")?;
            let size = reader.u32("data directory")?;
            data_directories.push(DataDirectory {
                virtual_address,
                size,
            });
        }
        Ok((
            Self {
                magic,
                major_linker_version,
                minor_linker_version,
                size_of_code,
                size_of_initialized_data,
                size_of_uninitialized_data,
                address_of_entry_point,
                base_of_code,
                base_of_data,
                image_base,
                section_alignment,
                file_alignment,
                major_operating_system_version,
                minor_operating_system_version,
                major_image_version,
                minor_image_version,
                major_subsystem_version,
                minor_subsystem_version,
                win32_version_value,
                size_of_image,
                size_of_headers,
                checksum,
                subsystem,
                dll_characteristics,
                size_of_stack_reserve,
                size_of_stack_commit,
                size_of_heap_reserve,
                size_of_heap_commit,
                loader_flags,
                number_of_rva_and_sizes,
            },
            data_directories,
        ))
    }

    pub fn is_pe32_plus(&self) -> bool {
        self.magic == Self::MAGIC_PE32_PLUS
    }

    /// Whether the image opts into address space layout randomisation.
    pub fn has_aslr(&self) -> bool {
        self.dll_characteristics & Self::DLL_DYNAMIC_BASE != 0
    }

    /// Whether the image opts into data execution prevention.
    pub fn has_dep(&self) -> bool {
        self.dll_characteristics & Self::DLL_NX_COMPAT != 0
    }

    /// Whether the image was built with control flow guard.
    pub fn has_cfg(&self) -> bool {
        self.dll_characteristics & Self::DLL_GUARD_CF != 0
    }

    /// Whether the image opts into high-entropy 64-bit ASLR.
    pub fn has_high_entropy_va(&self) -> bool {
        self.dll_characteristics & Self::DLL_HIGH_ENTROPY_VA != 0
    }

    pub fn subsystem_name(&self) -> &'static str {
        subsystem_name(self.subsystem)
    }
}

/// One entry of the section table.
#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: u32,
    /// Shannon entropy of the raw section data, in bits per byte.
    pub entropy: f64,
}

impl Section {
    pub const SCN_TYPE_NO_PAD: u32 = 0x0000_0008;
    pub const SCN_CNT_CODE: u32 = 0x0000_0020;
    pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
    pub const SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
    pub const SCN_LNK_OTHER: u32 = 0x0000_0100;
    pub const SCN_LNK_INFO: u32 = 0x0000_0200;
    pub const SCN_LNK_REMOVE: u32 = 0x0000_0800;
    pub const SCN_LNK_COMDAT: u32 = 0x0000_1000;
    pub const SCN_GPREL: u32 = 0x0000_8000;
    pub const SCN_MEM_PURGEABLE: u32 = 0x0002_0000;
    pub const SCN_MEM_16BIT: u32 = 0x0002_0000;
    pub const SCN_MEM_LOCKED: u32 = 0x0004_0000;
    pub const SCN_MEM_PRELOAD: u32 = 0x0008_0000;
    pub const SCN_ALIGN_MASK: u32 = 0x00F0_0000;
    pub const SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;
    pub const SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
    pub const SCN_MEM_NOT_CACHED: u32 = 0x0400_0000;
    pub const SCN_MEM_NOT_PAGED: u32 = 0x0800_0000;
    pub const SCN_MEM_SHARED: u32 = 0x1000_0000;
    pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    pub const SCN_MEM_READ: u32 = 0x4000_0000;
    pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

    fn parse(bytes: &[u8], offset: usize, index: usize) -> Result<Self, PeError> {
        let data = checked_slice(bytes, offset, 40).ok_or(PeError::Truncated {
            context: "section header",
            needed: 40,
            available: bytes.len().saturating_sub(offset),
        })?;
        let name_bytes = &data[..8];
        let name_end = name_bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
        let size_of_raw_data = le_u32(data, 16);
        let pointer_to_raw_data = le_u32(data, 20);
        let entropy = if size_of_raw_data == 0 {
            0.0
        } else {
            let start = pointer_to_raw_data as usize;
            let end = start
                .checked_add(size_of_raw_data as usize)
                .ok_or(PeError::SectionBeyondFile(index))?;
            let raw = bytes
                .get(start..end)
                .ok_or(PeError::SectionBeyondFile(index))?;
            entropy(raw)
        };
        Ok(Self {
            name,
            virtual_size: le_u32(data, 8),
            virtual_address: le_u32(data, 12),
            size_of_raw_data,
            pointer_to_raw_data,
            pointer_to_relocations: le_u32(data, 24),
            pointer_to_linenumbers: le_u32(data, 28),
            number_of_relocations: le_u16(data, 32),
            number_of_linenumbers: le_u16(data, 34),
            characteristics: le_u32(data, 36),
            entropy,
        })
    }

    pub fn is_code(&self) -> bool {
        self.characteristics & (Self::SCN_CNT_CODE | Self::SCN_MEM_EXECUTE) != 0
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & Self::SCN_MEM_EXECUTE != 0
    }

    pub fn is_writable(&self) -> bool {
        self.characteristics & Self::SCN_MEM_WRITE != 0
    }

    /// Whether `rva` falls in this section's virtual address range. The span
    /// is the larger of the virtual and raw sizes, as the loader sees it.
    pub fn contains_rva(&self, rva: u32) -> bool {
        let span = u64::from(self.virtual_size.max(self.size_of_raw_data));
        let start = u64::from(self.virtual_address);
        let address = u64::from(rva);
        address >= start && address - start < span
    }

    /// The file offset one past the raw section data.
    pub fn raw_end(&self) -> Option<usize> {
        (self.pointer_to_raw_data as usize).checked_add(self.size_of_raw_data as usize)
    }
}

/// One imported function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportedFunction {
    /// The function name, `None` for imports by ordinal.
    pub name: Option<String>,
    /// The ordinal, `None` for imports by name.
    pub ordinal: Option<u16>,
    /// The hint preceding the name, `None` for imports by ordinal.
    pub hint: Option<u16>,
    /// The RVA of the original-first-thunk entry that describes the import.
    pub thunk_rva: u32,
    /// The RVA of the matching import address table slot.
    pub iat_rva: u32,
}

/// One import (or delay import) descriptor, with the functions it imports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportedDll {
    pub name: String,
    pub original_first_thunk: u32,
    pub timestamp: u32,
    pub forwarder_chain: u32,
    pub first_thunk: u32,
    pub functions: Vec<ImportedFunction>,
}

/// One exported function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Export {
    /// The export name, `None` when the function is exported by ordinal only.
    pub name: Option<String>,
    /// The ordinal, already offset by the export base.
    pub ordinal: u32,
    /// The function RVA, or the RVA of the forwarder string.
    pub rva: u32,
    /// `DLL.Function` when the export forwards to another DLL.
    pub forwarded_to: Option<String>,
}

/// The identifier of a resource directory entry: an integer ID or a string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceName {
    Id(u32),
    Name(String),
}

/// One leaf of the resource directory tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceEntry {
    pub type_id: ResourceName,
    pub name_id: ResourceName,
    pub language_id: ResourceName,
    pub data_rva: u32,
    pub size: u32,
    pub code_page: u32,
    /// The file offset of the resource data, when the RVA maps into the file.
    pub offset: Option<usize>,
}

/// The `VS_FIXEDFILEINFO` fields of a version resource.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub file_version_ms: u32,
    pub file_version_ls: u32,
    pub product_version_ms: u32,
    pub product_version_ls: u32,
    pub file_flags_mask: u32,
    pub file_flags: u32,
    pub file_os: u32,
    pub file_type: u32,
    pub file_subtype: u32,
}

impl VersionInfo {
    /// `major.minor.build.revision` of the file version.
    pub fn file_version(&self) -> String {
        version_string(self.file_version_ms, self.file_version_ls)
    }

    /// `major.minor.build.revision` of the product version.
    pub fn product_version(&self) -> String {
        version_string(self.product_version_ms, self.product_version_ls)
    }
}

fn version_string(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
}

/// The strings and translations of a `VS_VERSIONINFO` resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionDetails {
    /// The `VS_FIXEDFILEINFO` values.
    pub fixed: Option<VersionInfo>,
    /// `StringFileInfo` entries, e.g. `("CompanyName", "Genexis")`.
    pub strings: Vec<(String, String)>,
    /// `VarFileInfo` translation entries: language and code page.
    pub translations: Vec<(u16, u16)>,
}

impl VersionDetails {
    /// The value of one `StringFileInfo` key, compared case-insensitively.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.strings
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_str())
    }
}

/// One entry of the Rich header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RichEntry {
    /// The product id in the high 16 bits and the tool build in the low ones.
    pub comp_id: u32,
    /// How many objects of that tool build went into the link.
    pub count: u32,
}

impl RichEntry {
    pub fn product_id(&self) -> u16 {
        (self.comp_id >> 16) as u16
    }

    pub fn build_number(&self) -> u16 {
        self.comp_id as u16
    }
}

/// The undocumented Rich header Microsoft's linker writes into the DOS stub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RichHeader {
    /// File offset of the `DanS` marker.
    pub offset: usize,
    /// The stored XOR key.
    pub key: u32,
    /// The key recomputed from the DOS header and the entries.
    pub computed_key: u32,
    pub entries: Vec<RichEntry>,
}

impl RichHeader {
    /// Whether the stored key matches the recomputed checksum. Linkers before
    /// Visual C++ 6 are known to store a key that is off by a constant.
    pub fn checksum_valid(&self) -> bool {
        self.key == self.computed_key
    }
}

/// The CodeView debug record: PDB path, age and GUID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeView {
    /// `RSDS` (`0x53445352`) or `NB10` (`0x3031424E`).
    pub signature: u32,
    /// The 16 GUID bytes as stored (little-endian for the first three
    /// fields), all zero for `NB10`.
    pub guid: [u8; 16],
    pub age: u32,
    /// The `NB10` timestamp, `None` for `RSDS`.
    pub timestamp: Option<u32>,
    pub pdb_path: String,
}

impl CodeView {
    pub const RSDS: u32 = 0x5344_5352;
    pub const NB10: u32 = 0x3031_424E;

    /// The GUID in the usual `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` form.
    pub fn guid_string(&self) -> Option<String> {
        if self.guid == [0; 16] {
            return None;
        }
        let data1 = u32::from_le_bytes([self.guid[0], self.guid[1], self.guid[2], self.guid[3]]);
        let data2 = u16::from_le_bytes([self.guid[4], self.guid[5]]);
        let data3 = u16::from_le_bytes([self.guid[6], self.guid[7]]);
        Some(format!(
            "{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            self.guid[8],
            self.guid[9],
            self.guid[10],
            self.guid[11],
            self.guid[12],
            self.guid[13],
            self.guid[14],
            self.guid[15],
        ))
    }
}

/// One debug directory entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebugEntry {
    pub characteristics: u32,
    pub timestamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub debug_type: u32,
    pub size_of_data: u32,
    pub address_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    /// The parsed CodeView record, for code view entries.
    pub codeview: Option<CodeView>,
}

impl DebugEntry {
    pub const TYPE_UNKNOWN: u32 = 0;
    pub const TYPE_COFF: u32 = 1;
    pub const TYPE_CODEVIEW: u32 = 2;
    pub const TYPE_FPO: u32 = 3;
    pub const TYPE_MISC: u32 = 4;
    pub const TYPE_EXCEPTION: u32 = 5;
    pub const TYPE_FIXUP: u32 = 6;
    pub const TYPE_OMAP_TO_SRC: u32 = 7;
    pub const TYPE_OMAP_FROM_SRC: u32 = 8;
    pub const TYPE_BORLAND: u32 = 9;
    pub const TYPE_RESERVED10: u32 = 10;
    pub const TYPE_CLSID: u32 = 11;
    pub const TYPE_VC_FEATURE: u32 = 12;
    pub const TYPE_POGO: u32 = 13;
    pub const TYPE_ILTCG: u32 = 14;
    pub const TYPE_MPX: u32 = 15;
    pub const TYPE_REPRO: u32 = 16;
}

/// The TLS directory of an image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsInfo {
    /// Virtual addresses, as stored.
    pub start_address_of_raw_data: u64,
    pub end_address_of_raw_data: u64,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
    /// Callback function RVAs, in call order.
    pub callbacks: Vec<u32>,
}

/// The .NET/CLR header (`IMAGE_COR20_HEADER`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClrHeader {
    pub cb: u32,
    pub major_runtime_version: u16,
    pub minor_runtime_version: u16,
    pub metadata: DataDirectory,
    pub flags: u32,
    /// A metadata token when there is no native entry point, an RVA otherwise.
    pub entry_point: u32,
    pub resources: DataDirectory,
    pub strong_name_signature: DataDirectory,
    pub code_manager_table: DataDirectory,
    pub vtable_fixups: DataDirectory,
    pub export_address_table_jumps: DataDirectory,
    pub managed_native_header: DataDirectory,
}

impl ClrHeader {
    pub const FLAG_IL_ONLY: u32 = 0x0000_0001;
    pub const FLAG_32BIT_REQUIRED: u32 = 0x0000_0002;
    pub const FLAG_ILLIBRARY: u32 = 0x0000_0004;
    pub const FLAG_STRONG_NAME_SIGNED: u32 = 0x0000_0008;
    pub const FLAG_NATIVE_ENTRY_POINT: u32 = 0x0000_0010;
    pub const FLAG_TRACK_DEBUG_DATA: u32 = 0x0001_0000;
    pub const FLAG_32BIT_PREFERRED: u32 = 0x0002_0000;

    pub fn is_il_only(&self) -> bool {
        self.flags & Self::FLAG_IL_ONLY != 0
    }

    pub fn is_32bit_required(&self) -> bool {
        self.flags & Self::FLAG_32BIT_REQUIRED != 0
    }

    pub fn is_32bit_preferred(&self) -> bool {
        self.flags & Self::FLAG_32BIT_PREFERRED != 0
    }

    pub fn is_strong_name_signed(&self) -> bool {
        self.flags & Self::FLAG_STRONG_NAME_SIGNED != 0
    }

    pub fn has_native_entry_point(&self) -> bool {
        self.flags & Self::FLAG_NATIVE_ENTRY_POINT != 0
    }

    /// Names of the set header flags, in bit order.
    pub fn flag_names(&self) -> Vec<&'static str> {
        const FLAGS: &[(u32, &str)] = &[
            (ClrHeader::FLAG_IL_ONLY, "IL_ONLY"),
            (ClrHeader::FLAG_32BIT_REQUIRED, "32BIT_REQUIRED"),
            (ClrHeader::FLAG_ILLIBRARY, "ILLIBRARY"),
            (ClrHeader::FLAG_STRONG_NAME_SIGNED, "STRONG_NAME_SIGNED"),
            (ClrHeader::FLAG_NATIVE_ENTRY_POINT, "NATIVE_ENTRY_POINT"),
            (ClrHeader::FLAG_TRACK_DEBUG_DATA, "TRACK_DEBUG_DATA"),
            (ClrHeader::FLAG_32BIT_PREFERRED, "32BIT_PREFERRED"),
        ];
        FLAGS
            .iter()
            .filter(|(flag, _)| self.flags & flag != 0)
            .map(|(_, name)| *name)
            .collect()
    }
}

/// Errors returned for malformed .NET metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DotnetError {
    /// The image carries no CLR metadata directory.
    NotManaged,
    /// The metadata root does not start with `BSJB`.
    BadSignature,
    /// A structure runs past the end of the metadata.
    Truncated { context: &'static str },
    /// A stream, table or row count exceeds the parser's limit.
    TooManyEntries { context: &'static str, limit: usize },
    /// A heap index points outside its heap.
    InvalidHeapIndex { heap: &'static str },
    /// A table row or coded index is malformed.
    BadTable {
        table: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for DotnetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DotnetError::NotManaged => write!(f, "not a managed image: no CLR metadata"),
            DotnetError::BadSignature => write!(f, "bad metadata signature, expected BSJB"),
            DotnetError::Truncated { context } => write!(f, "truncated {context}"),
            DotnetError::TooManyEntries { context, limit } => {
                write!(f, "too many {context} (limit {limit})")
            }
            DotnetError::InvalidHeapIndex { heap } => {
                write!(f, "an index points outside the {heap} heap")
            }
            DotnetError::BadTable { table, reason } => write!(f, "bad {table}: {reason}"),
        }
    }
}

/// One stream header of the .NET metadata root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetStream {
    /// The stream name, such as `#~` or `#Strings`.
    pub name: String,
    /// Offset from the metadata root.
    pub offset: u32,
    pub size: u32,
}

/// The assembly manifest of a .NET module.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetAssembly {
    pub name: String,
    /// `major.minor.build.revision`.
    pub version: String,
    pub culture: String,
    pub flags: u32,
}

/// One assembly referenced by the manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetAssemblyRef {
    pub name: String,
    /// `major.minor.build.revision`.
    pub version: String,
    pub culture: String,
    pub flags: u32,
    /// The public key or token from the AssemblyRef row, when present.
    pub public_key_token: Option<Vec<u8>>,
}

/// One method of a .NET type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetMethod {
    pub name: String,
    /// The return type and parameter types, such as
    /// `System.String (System.Int32, System.Boolean)`.
    pub signature: String,
}

/// One field of a .NET type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetField {
    pub name: String,
    /// The field type from its signature blob, such as `System.Int32`.
    pub signature: String,
}

/// One type defined in the .NET module.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetType {
    pub namespace: String,
    pub name: String,
    pub methods: Vec<DotnetMethod>,
    pub fields: Vec<DotnetField>,
    /// The base type, such as `System.Object`, when the row names one.
    pub base_type: Option<String>,
}

/// One manifest resource of the .NET module.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetResource {
    pub name: String,
    /// Offset from the CLR resources directory for embedded resources.
    pub offset: u32,
    pub flags: u32,
    /// Whether the resource is embedded in this image.
    pub embedded: bool,
    /// The file or assembly holding an external resource.
    pub implementation: Option<String>,
}

/// The .NET metadata of a managed PE image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetMetadata {
    /// The metadata version string, such as `v4.0.30319`.
    pub version: String,
    /// The stream headers of the metadata root.
    pub streams: Vec<DotnetStream>,
    /// The assembly manifest, when the module is an assembly.
    pub assembly: Option<DotnetAssembly>,
    /// The referenced assemblies.
    pub references: Vec<DotnetAssemblyRef>,
    /// The types defined in the module.
    pub types: Vec<DotnetType>,
    /// The manifest resources.
    pub resources: Vec<DotnetResource>,
}

/// One `WIN_CERTIFICATE` entry of the attribute certificate table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinCertificate {
    pub length: u32,
    pub revision: u16,
    pub certificate_type: u16,
    /// File offset of the entry.
    pub offset: usize,
}

impl WinCertificate {
    pub const REVISION_1_0: u16 = 0x0100;
    pub const REVISION_2_0: u16 = 0x0200;
    pub const TYPE_X509: u16 = 0x0001;
    pub const TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
    pub const TYPE_TS_STACK_SIGNED: u16 = 0x0003;

    pub fn revision_name(&self) -> &'static str {
        match self.revision {
            Self::REVISION_1_0 => "1.0",
            Self::REVISION_2_0 => "2.0",
            _ => "unknown",
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self.certificate_type {
            Self::TYPE_X509 => "X.509",
            Self::TYPE_PKCS_SIGNED_DATA => "PKCS#7 SignedData",
            Self::TYPE_TS_STACK_SIGNED => "PKCS#7 timestamp",
            _ => "unknown",
        }
    }
}

/// One X.509 certificate summarised from an Authenticode signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct X509Certificate {
    pub subject: String,
    pub issuer: String,
    /// The serial number bytes, as stored (big-endian).
    pub serial: Vec<u8>,
}

/// The signer of an Authenticode signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignerInfo {
    /// The issuer name from an issuer-and-serial identifier.
    pub issuer: Option<String>,
    pub serial: Option<Vec<u8>>,
    /// The subject key identifier, when the signer used one instead.
    pub subject_key_identifier: Option<Vec<u8>>,
    pub digest_algorithm: Option<String>,
    pub signature_algorithm: Option<String>,
}

/// The PKCS#7 SignedData of an Authenticode signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedData {
    /// The encapsulated content type, by name where it is known.
    pub encapsulated_content_type: Option<String>,
    pub digest_algorithms: Vec<String>,
    pub certificates: Vec<X509Certificate>,
    pub signers: Vec<SignerInfo>,
    /// The digest algorithm over the image, from the SPC indirect data.
    pub image_digest_algorithm: Option<String>,
    /// The image digest bytes, as stored.
    pub image_digest: Option<Vec<u8>>,
}

impl SignedData {
    /// The first certificate, usually the signer's leaf.
    pub fn certificate(&self) -> Option<&X509Certificate> {
        self.certificates.first()
    }

    pub fn signer(&self) -> Option<&SignerInfo> {
        self.signers.first()
    }

    /// The image digest as lowercase hex.
    pub fn digest_hex(&self) -> Option<String> {
        self.image_digest.as_ref().map(|digest| hex_string(digest))
    }
}

/// The Authenticode signature table of an image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authenticode {
    pub certificates: Vec<WinCertificate>,
    pub signed_data: Option<SignedData>,
}

impl Authenticode {
    /// Whether a PKCS#7 signature was found.
    pub fn is_signed(&self) -> bool {
        self.signed_data.is_some()
    }

    pub fn signer(&self) -> Option<&SignerInfo> {
        self.signed_data.as_ref().and_then(SignedData::signer)
    }

    pub fn digest_hex(&self) -> Option<String> {
        self.signed_data.as_ref().and_then(SignedData::digest_hex)
    }
}

/// The outcome of verifying an Authenticode signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthenticodeVerification {
    /// Whether a PKCS#7 SignedData signature was found.
    pub signed: bool,
    /// The digest algorithm named by the SPC indirect data, such as
    /// `"SHA-256"`, when the signature names a known one.
    pub digest_algorithm: Option<String>,
    /// Whether the PE image digest equals the digest in the signature.
    pub digest_matches: bool,
    /// Whether the RSA signature over the signed attributes verifies with
    /// the public key of the signer certificate.
    pub signature_valid: bool,
    /// Number of `WIN_CERTIFICATE` entries in the certificate table.
    pub certificate_count: usize,
    /// The certificate of the signer, when one could be matched.
    pub signer: Option<X509Certificate>,
    /// Number of PKCS#7 signature entries after the first: nested
    /// signatures, usually a timestamp.
    pub nested_count: usize,
}

/// The outcome of [`Pe::verify_authenticode`].
///
/// Precedence, highest first: a missing PKCS#7 entry is
/// [`NoSignature`](Self::NoSignature); an entry that does not parse, a
/// missing SPC digest, or an image digest that cannot be computed is
/// [`Malformed`](Self::Malformed); an image digest algorithm outside
/// MD5/SHA-1/SHA-256/SHA-384/SHA-512 is
/// [`UnsupportedAlgorithm`](Self::UnsupportedAlgorithm); then
/// [`DigestMismatch`](Self::DigestMismatch); then the signature outcome
/// ([`SignatureInvalid`](Self::SignatureInvalid) or
/// [`UnsupportedAlgorithm`](Self::UnsupportedAlgorithm) for a signer
/// this build cannot check, such as ECDSA or RSA-PSS).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthenticodeOutcome {
    /// The image digest matches the signed digest and the signer
    /// signature verifies.
    Valid,
    /// No PKCS#7 SignedData entry is present.
    #[default]
    NoSignature,
    /// The recomputed image digest differs from the signed digest.
    DigestMismatch,
    /// The signer signature, or its messageDigest binding, does not
    /// verify.
    SignatureInvalid,
    /// The signature names an algorithm this build cannot check.
    UnsupportedAlgorithm,
    /// A signature entry is present but hostile or broken.
    Malformed,
}

impl AuthenticodeOutcome {
    pub fn name(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::NoSignature => "no signature",
            Self::DigestMismatch => "digest mismatch",
            Self::SignatureInvalid => "signature invalid",
            Self::UnsupportedAlgorithm => "unsupported algorithm",
            Self::Malformed => "malformed signature",
        }
    }
}

/// The result of [`Pe::verify_authenticode`]: the typed outcome plus the
/// detailed breakdown also returned by [`Pe::authenticode_verification`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthenticodeReport {
    pub outcome: AuthenticodeOutcome,
    pub verification: AuthenticodeVerification,
}

impl AuthenticodeReport {
    pub fn is_valid(&self) -> bool {
        self.outcome == AuthenticodeOutcome::Valid
    }
}

/// The kind of a [`PackerHint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackerHintKind {
    HighEntropySection,
    WritableExecutableSection,
    PackerSectionName,
    EntryPointOutsideSections,
    Overlay,
    NoImports,
    DotNet,
}

impl PackerHintKind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::HighEntropySection => "high-entropy section",
            Self::WritableExecutableSection => "writable executable section",
            Self::PackerSectionName => "packer section name",
            Self::EntryPointOutsideSections => "entry point outside sections",
            Self::Overlay => "overlay",
            Self::NoImports => "no imports",
            Self::DotNet => ".NET image",
        }
    }
}

/// One heuristic hint that an image is packed or protected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackerHint {
    pub kind: PackerHintKind,
    /// The section the hint is about, when it concerns one.
    pub section: Option<String>,
}

impl PackerHint {
    pub fn name(&self) -> &'static str {
        self.kind.name()
    }
}

/// A packer or protector family recognized from an executable's headers,
/// stub and section layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PackerKind {
    /// UPX.
    Upx,
    /// ASPack.
    Aspack,
    /// PKLITE (DOS and 32-bit Windows variants).
    Pklite,
    /// LZEXE.
    Lzexe,
    /// Microsoft EXE compress / EXEPACK.
    MicrosoftExeCompress,
    /// LHA self-extracting archive stub.
    LhaSfx,
    /// MPRESS.
    Mpress,
    /// Themida / WinLicense.
    Themida,
    /// VMProtect.
    Vmprotect,
    /// Petite.
    Petite,
}

impl PackerKind {
    /// Short human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Upx => "UPX",
            Self::Aspack => "ASPack",
            Self::Pklite => "PKLITE",
            Self::Lzexe => "LZEXE",
            Self::MicrosoftExeCompress => "Microsoft EXE compress",
            Self::LhaSfx => "LHA SFX",
            Self::Mpress => "MPRESS",
            Self::Themida => "Themida",
            Self::Vmprotect => "VMProtect",
            Self::Petite => "Petite",
        }
    }

    fn from_section_name(name: &str) -> Option<Self> {
        let name = name.to_ascii_lowercase();
        let kind = match name.as_str() {
            "upx0" | "upx1" | "upx2" | ".upx" => Self::Upx,
            ".aspack" | ".adata" => Self::Aspack,
            ".mpress1" | ".mpress2" | "mpress1" | "mpress2" => Self::Mpress,
            ".themida" => Self::Themida,
            ".vmp0" | ".vmp1" | ".vmp2" => Self::Vmprotect,
            ".petite" => Self::Petite,
            _ => return None,
        };
        Some(kind)
    }
}

/// How strongly the evidence identifies a [`PackerKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackerConfidence {
    /// A short or generic marker that a packer may share.
    Low,
    /// A distinctive marker, alone or with weak corroboration.
    Medium,
    /// A packer-specific signature, section name or version string.
    High,
}

/// The best packer match for an executable, with the evidence behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackerDetection {
    pub kind: PackerKind,
    pub confidence: PackerConfidence,
    /// What matched, as a short human-readable description.
    pub evidence: String,
}

impl PackerDetection {
    pub fn name(&self) -> &'static str {
        self.kind.name()
    }
}

/// A parsed PE image.
pub struct Pe<'a> {
    bytes: &'a [u8],
    dos_stub: &'a [u8],
    coff: CoffHeader,
    optional: OptionalHeader,
    data_directories: Vec<DataDirectory>,
    sections: Vec<Section>,
    imports: Vec<ImportedDll>,
    delay_imports: Vec<ImportedDll>,
    export_name: Option<String>,
    exports: Vec<Export>,
    resources: Vec<ResourceEntry>,
    version_info: Option<VersionInfo>,
    version_details: Option<VersionDetails>,
    rich_header: Option<RichHeader>,
    tls: Option<TlsInfo>,
    clr: Option<ClrHeader>,
    authenticode: Option<Authenticode>,
    packer_hints: Vec<PackerHint>,
    packer: Option<PackerDetection>,
    debug_entries: Vec<DebugEntry>,
    overlay: Option<&'a [u8]>,
    certificate: Option<&'a [u8]>,
    checksum_offset: usize,
}

impl fmt::Debug for Pe<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pe")
            .field("machine", &self.coff.machine)
            .field("timestamp", &self.coff.timestamp)
            .field("optional", &self.optional)
            .field("sections", &self.sections)
            .field("imports", &self.imports)
            .field("delay_imports", &self.delay_imports)
            .field("exports", &self.exports)
            .field("resources", &self.resources)
            .field("debug_entries", &self.debug_entries)
            .field("rich_header", &self.rich_header)
            .field("tls", &self.tls)
            .field("clr", &self.clr)
            .field("authenticode", &self.authenticode)
            .field("packer_hints", &self.packer_hints)
            .field("packer", &self.packer)
            .field("overlay_len", &self.overlay.map(|overlay| overlay.len()))
            .field("certificate_len", &self.certificate.map(|cert| cert.len()))
            .finish()
    }
}

impl<'a> Pe<'a> {
    /// Parse a PE image. The DOS stub, overlay and certificate slices borrow
    /// from `bytes`.
    pub fn parse(bytes: &'a [u8]) -> Result<Pe<'a>, PeError> {
        if !bytes.starts_with(b"MZ") {
            return Err(PeError::BadDosSignature);
        }
        let e_lfanew = read_u32_at(bytes, 0x3C).ok_or(PeError::Truncated {
            context: "DOS header",
            needed: 0x40,
            available: bytes.len(),
        })? as usize;
        if e_lfanew < 0x40 {
            return Err(PeError::BadDosHeader("e_lfanew points into the DOS header"));
        }
        let dos_stub = bytes.get(0x40..e_lfanew).unwrap_or(&[]);
        let signature =
            bytes
                .get(e_lfanew..e_lfanew.saturating_add(4))
                .ok_or(PeError::Truncated {
                    context: "PE signature",
                    needed: 4,
                    available: bytes.len().saturating_sub(e_lfanew),
                })?;
        if signature != b"PE\0\0" {
            return Err(PeError::BadPeSignature);
        }
        let coff_offset = e_lfanew
            .checked_add(4)
            .ok_or(PeError::BadDosHeader("e_lfanew overflow"))?;
        let coff = CoffHeader::parse(bytes, coff_offset)?;
        let optional_offset = coff_offset
            .checked_add(20)
            .ok_or(PeError::SectionTableBeyondFile)?;
        let optional_size = coff.optional_header_size as usize;
        let optional_data =
            checked_slice(bytes, optional_offset, optional_size).ok_or(PeError::Truncated {
                context: "optional header",
                needed: optional_size,
                available: bytes.len().saturating_sub(optional_offset),
            })?;
        let (optional, data_directories) = OptionalHeader::parse(optional_data)?;
        let checksum_offset = optional_offset
            .checked_add(64)
            .ok_or(PeError::SectionTableBeyondFile)?;
        let section_offset = optional_offset
            .checked_add(optional_size)
            .ok_or(PeError::SectionTableBeyondFile)?;

        let section_count = coff.number_of_sections as usize;
        if section_count > MAX_SECTIONS {
            return Err(PeError::TooManyEntries {
                context: "sections",
                limit: MAX_SECTIONS,
            });
        }
        let table_size = section_count
            .checked_mul(40)
            .ok_or(PeError::SectionTableBeyondFile)?;
        let table_end = section_offset
            .checked_add(table_size)
            .ok_or(PeError::SectionTableBeyondFile)?;
        if table_end > bytes.len() {
            return Err(PeError::SectionTableBeyondFile);
        }
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            sections.push(Section::parse(bytes, section_offset + index * 40, index)?);
        }

        let mut pe = Pe {
            bytes,
            dos_stub,
            coff,
            optional,
            data_directories,
            sections,
            imports: Vec::new(),
            delay_imports: Vec::new(),
            export_name: None,
            exports: Vec::new(),
            resources: Vec::new(),
            version_info: None,
            version_details: None,
            rich_header: None,
            tls: None,
            clr: None,
            authenticode: None,
            packer_hints: Vec::new(),
            packer: None,
            debug_entries: Vec::new(),
            overlay: None,
            certificate: None,
            checksum_offset,
        };
        pe.parse_imports()?;
        pe.parse_delay_imports()?;
        pe.parse_exports()?;
        pe.parse_resources()?;
        pe.parse_debug()?;
        pe.parse_rich_header(e_lfanew);
        pe.parse_tls()?;
        pe.parse_clr()?;
        pe.compute_overlay();
        pe.compute_certificate();
        pe.parse_authenticode();
        pe.compute_packer_hints();
        pe.packer = detect_packer(pe.bytes, pe.dos_stub, &pe.sections);
        Ok(pe)
    }

    pub fn machine(&self) -> u16 {
        self.coff.machine
    }

    pub fn machine_name(&self) -> &'static str {
        self.coff.machine_name()
    }

    pub fn is_64bit(&self) -> bool {
        self.optional.is_pe32_plus()
    }

    pub fn is_dll(&self) -> bool {
        self.coff.is_dll()
    }

    pub fn is_executable(&self) -> bool {
        self.coff.is_executable()
    }

    /// The COFF timestamp, in seconds since the Unix epoch.
    pub fn timestamp(&self) -> u32 {
        self.coff.timestamp
    }

    pub fn subsystem(&self) -> u16 {
        self.optional.subsystem
    }

    pub fn subsystem_name(&self) -> &'static str {
        self.optional.subsystem_name()
    }

    /// The entry point RVA.
    pub fn entry_point(&self) -> u32 {
        self.optional.address_of_entry_point
    }

    /// The file offset of the entry point, when it maps into the file.
    pub fn entry_point_offset(&self) -> Option<usize> {
        self.rva_to_offset(self.entry_point())
    }

    pub fn image_base(&self) -> u64 {
        self.optional.image_base
    }

    pub fn coff_header(&self) -> &CoffHeader {
        &self.coff
    }

    pub fn optional_header(&self) -> &OptionalHeader {
        &self.optional
    }

    /// The bytes between the DOS header and the PE header.
    pub fn dos_stub(&self) -> &'a [u8] {
        self.dos_stub
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    pub fn imports(&self) -> &[ImportedDll] {
        &self.imports
    }

    pub fn delay_imports(&self) -> &[ImportedDll] {
        &self.delay_imports
    }

    pub fn exports(&self) -> &[Export] {
        &self.exports
    }

    /// The DLL name from the export directory, when it has one.
    pub fn export_name(&self) -> Option<&str> {
        self.export_name.as_deref()
    }

    pub fn resources(&self) -> &[ResourceEntry] {
        &self.resources
    }

    /// The version resource summary, when the image has one.
    pub fn version_info(&self) -> Option<VersionInfo> {
        self.version_info
    }

    /// The strings and translations of the version resource, when it is a
    /// well-formed `VS_VERSIONINFO`.
    pub fn version_details(&self) -> Option<&VersionDetails> {
        self.version_details.as_ref()
    }

    /// The Rich header from the DOS stub, when present.
    pub fn rich_header(&self) -> Option<&RichHeader> {
        self.rich_header.as_ref()
    }

    /// The TLS directory, when present.
    pub fn tls(&self) -> Option<&TlsInfo> {
        self.tls.as_ref()
    }

    /// The TLS callback RVAs, empty without a TLS directory.
    pub fn tls_callbacks(&self) -> &[u32] {
        self.tls
            .as_ref()
            .map_or(&[][..], |tls| tls.callbacks.as_slice())
    }

    /// The .NET/CLR header, when the image is managed.
    pub fn clr_header(&self) -> Option<&ClrHeader> {
        self.clr.as_ref()
    }

    /// Whether the image carries a .NET/CLR header.
    pub fn is_dotnet(&self) -> bool {
        self.clr.is_some()
    }

    /// The .NET metadata of a managed image, when it parses.
    pub fn dotnet_metadata(&self) -> Option<DotnetMetadata> {
        self.try_dotnet_metadata().ok()
    }

    /// The .NET metadata of a managed image, with the parse error kept.
    ///
    /// Every stream offset, table row and heap index is bounds-checked, and
    /// the table, row, string and blob sizes are capped, so hostile metadata
    /// yields a [`DotnetError`] instead of a panic.
    pub fn try_dotnet_metadata(&self) -> Result<DotnetMetadata, DotnetError> {
        let clr = self.clr.as_ref().ok_or(DotnetError::NotManaged)?;
        if clr.metadata.size == 0 {
            return Err(DotnetError::NotManaged);
        }
        let offset =
            self.rva_to_offset(clr.metadata.virtual_address)
                .ok_or(DotnetError::Truncated {
                    context: "CLR metadata directory",
                })?;
        let data = checked_slice(self.bytes, offset, clr.metadata.size as usize).ok_or(
            DotnetError::Truncated {
                context: "CLR metadata",
            },
        )?;
        parse_dotnet_metadata(data)
    }

    /// The Authenticode certificate table summary, when a security directory
    /// is present.
    pub fn authenticode(&self) -> Option<&Authenticode> {
        self.authenticode.as_ref()
    }

    /// Whether the certificate table holds a PKCS#7 signature.
    pub fn is_authenticode_signed(&self) -> bool {
        self.authenticode
            .as_ref()
            .is_some_and(Authenticode::is_signed)
    }

    /// Verify the Authenticode signature of the image.
    ///
    /// The image digest is recomputed with the algorithm the signature names
    /// and compared with the signed digest, and the RSA signature over the
    /// signed attributes is checked with the signer certificate's public key.
    /// A malformed or hostile signature leaves the fields `false` or `None`;
    /// it never fails the parse.
    pub fn authenticode_verification(&self) -> AuthenticodeVerification {
        self.verify_authenticode().verification
    }

    /// Verify the Authenticode signature of the image, with a typed
    /// outcome: see [`AuthenticodeOutcome`] for the variants and their
    /// precedence. Like [`Self::authenticode_verification`], this never
    /// fails the parse on a hostile signature.
    ///
    /// Only the cryptographic checks are made: the image digest against
    /// the SPC indirect data, the messageDigest attribute against the
    /// encapsulated SPC content, and the RSA PKCS#1 v1.5 signature over
    /// the signed attributes (or the content) with the signer
    /// certificate's key. Certificate chain trust and expiry are not
    /// checked.
    pub fn verify_authenticode(&self) -> AuthenticodeReport {
        let mut verification = AuthenticodeVerification::default();
        let report = |verification: AuthenticodeVerification, outcome: AuthenticodeOutcome| {
            AuthenticodeReport {
                outcome,
                verification,
            }
        };
        let Some(authenticode) = self.authenticode.as_ref() else {
            return report(verification, AuthenticodeOutcome::NoSignature);
        };
        verification.certificate_count = authenticode.certificates.len();
        let signatures: Vec<&WinCertificate> = authenticode
            .certificates
            .iter()
            .filter(|entry| {
                matches!(
                    entry.certificate_type,
                    WinCertificate::TYPE_PKCS_SIGNED_DATA | WinCertificate::TYPE_TS_STACK_SIGNED
                )
            })
            .collect();
        verification.nested_count = signatures.len().saturating_sub(1);
        let Some(primary) = signatures.first() else {
            return report(verification, AuthenticodeOutcome::NoSignature);
        };
        let blob = (primary.length as usize)
            .checked_sub(8)
            .and_then(|length| checked_slice(self.bytes, primary.offset.checked_add(8)?, length));
        let Some(details) = blob.and_then(parse_authenticode_signature) else {
            return report(verification, AuthenticodeOutcome::Malformed);
        };
        verification.signed = true;
        verification.digest_algorithm = details
            .image_digest_algorithm_oid
            .as_deref()
            .map(|oid| oid_name(oid).map_or_else(|| oid.to_string(), |name| name.to_string()));
        verification.signer = details
            .signer_certificate()
            .map(|certificate| certificate.summary.clone());
        let signature_check = details.signature_check();
        verification.signature_valid = signature_check == SignatureCheck::Valid;

        let Some(algorithm_oid) = details.image_digest_algorithm_oid.as_deref() else {
            return report(verification, AuthenticodeOutcome::Malformed);
        };
        let Some(algorithm) = ImageDigest::from_oid(algorithm_oid) else {
            return report(verification, AuthenticodeOutcome::UnsupportedAlgorithm);
        };
        let (Some(signed_digest), Some(computed)) = (
            details.image_digest.as_deref(),
            self.authenticode_image_digest(algorithm),
        ) else {
            return report(verification, AuthenticodeOutcome::Malformed);
        };
        verification.digest_matches = computed == signed_digest;
        let outcome = if !verification.digest_matches {
            AuthenticodeOutcome::DigestMismatch
        } else {
            match signature_check {
                SignatureCheck::Valid => AuthenticodeOutcome::Valid,
                SignatureCheck::Invalid => AuthenticodeOutcome::SignatureInvalid,
                SignatureCheck::Unsupported => AuthenticodeOutcome::UnsupportedAlgorithm,
            }
        };
        report(verification, outcome)
    }

    /// The Authenticode digest of the image, by the steps of the
    /// Microsoft Authenticode PE specification: hash the headers up to
    /// `SizeOfHeaders` skipping the CheckSum field and the Certificate
    /// Table directory entry, then every section with raw data in
    /// ascending `PointerToRawData` order, then the extra data at file
    /// offset `SUM_OF_BYTES_HASHED` (`SizeOfHeaders` plus the raw sizes
    /// hashed) of length file size minus the certificate table size
    /// minus that sum, then zero padding of the file without its
    /// certificate table to a multiple of 8 bytes. The certificate
    /// table itself is never hashed; a table not at the end of the
    /// file is handled by the same length formula, as in the spec.
    fn authenticode_image_digest(&self, algorithm: ImageDigest) -> Option<Vec<u8>> {
        let directory = self.data_directory(DataDirectory::SECURITY)?;
        if directory.size == 0 {
            return None;
        }
        let certificate_size = u64::from(directory.size);
        let certificate_end = (directory.virtual_address as u64).checked_add(certificate_size)?;
        if certificate_end > self.bytes.len() as u64 {
            return None;
        }
        let checksum_end = self.checksum_offset.checked_add(4)?;
        let entry_start =
            self.checksum_offset
                .checked_add(if self.is_64bit() { 80 } else { 64 })?;
        let entry_end = entry_start.checked_add(8)?;
        let header_end = self.optional.size_of_headers as usize;
        if checksum_end > self.bytes.len()
            || entry_end > self.bytes.len()
            || header_end > self.bytes.len()
            || entry_end > header_end
        {
            return None;
        }
        let excluded = [
            (self.checksum_offset, checksum_end),
            (entry_start, entry_end),
        ];

        let mut hasher = ImageHasher::new(algorithm);
        hash_range(&mut hasher, self.bytes, 0, header_end, &excluded);

        let mut sections: Vec<&Section> = self
            .sections
            .iter()
            .filter(|section| section.size_of_raw_data != 0)
            .collect();
        sections.sort_by_key(|section| section.pointer_to_raw_data);
        let mut sum_of_bytes_hashed = header_end as u64;
        for section in sections {
            let start = section.pointer_to_raw_data as usize;
            let end = start.checked_add(section.size_of_raw_data as usize)?;
            if end > self.bytes.len() {
                return None;
            }
            hasher.update(&self.bytes[start..end]);
            sum_of_bytes_hashed =
                sum_of_bytes_hashed.checked_add(u64::from(section.size_of_raw_data))?;
        }
        let file_size = self.bytes.len() as u64;
        if file_size > sum_of_bytes_hashed {
            let extra_size = file_size
                .saturating_sub(certificate_size)
                .saturating_sub(sum_of_bytes_hashed);
            let start = sum_of_bytes_hashed as usize;
            hasher.update(&self.bytes[start..start + extra_size as usize]);
        }
        let stripped_size = file_size.saturating_sub(certificate_size);
        let padding = (8 - stripped_size % 8) % 8;
        if padding != 0 {
            hasher.update(&[0u8; 7][..padding as usize]);
        }
        Some(hasher.finish())
    }

    /// Heuristic hints that the image is packed or protected.
    pub fn packer_hints(&self) -> &[PackerHint] {
        &self.packer_hints
    }

    /// The best packer match, when the DOS stub or the sections identify one.
    pub fn packer(&self) -> Option<&PackerDetection> {
        self.packer.as_ref()
    }

    /// The kind of the best packer match.
    pub fn packer_kind(&self) -> Option<PackerKind> {
        self.packer.as_ref().map(|packer| packer.kind)
    }

    /// The unpacked image, when an unpacker exists for the detected packer.
    ///
    /// No unpacker is implemented in this build: an image with a detected
    /// packer returns [`PeError::UnsupportedPacker`], and an image without
    /// one returns its own bytes unchanged.
    pub fn unpack(&self) -> Result<Vec<u8>, PeError> {
        match self.packer() {
            Some(packer) => Err(PeError::UnsupportedPacker(packer.kind)),
            None => Ok(self.bytes.to_vec()),
        }
    }

    /// Whether a hint marks the image as likely packed: a high-entropy or
    /// packer-named section.
    pub fn is_probably_packed(&self) -> bool {
        self.packer_hints.iter().any(|hint| {
            matches!(
                hint.kind,
                PackerHintKind::HighEntropySection | PackerHintKind::PackerSectionName
            )
        })
    }

    pub fn debug_entries(&self) -> &[DebugEntry] {
        &self.debug_entries
    }

    /// Bytes after the last section's raw data.
    pub fn overlay(&self) -> Option<&'a [u8]> {
        self.overlay
    }

    /// The certificate table, addressed through the security directory.
    pub fn certificate(&self) -> Option<&'a [u8]> {
        self.certificate
    }

    pub fn data_directories(&self) -> &[DataDirectory] {
        &self.data_directories
    }

    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        self.data_directories.get(index).copied()
    }

    /// The stored optional-header checksum.
    pub fn checksum(&self) -> u32 {
        self.optional.checksum
    }

    /// The checksum recomputed over the whole file.
    pub fn computed_checksum(&self) -> u32 {
        pe_checksum(self.bytes, self.checksum_offset)
    }

    /// Whether the stored checksum is set and matches the recomputed one.
    pub fn verify_checksum(&self) -> bool {
        self.optional.checksum != 0 && self.optional.checksum == self.computed_checksum()
    }

    /// The section holding `rva`, if any.
    pub fn section_for_rva(&self, rva: u32) -> Option<&Section> {
        self.sections
            .iter()
            .find(|section| section.contains_rva(rva))
    }

    /// Map an RVA to a file offset. RVAs inside the headers map one to one;
    /// others go through the section table and must hit raw section data.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        let rva = rva as usize;
        if rva < self.optional.size_of_headers as usize && rva < self.bytes.len() {
            return Some(rva);
        }
        let section = self.section_for_rva(rva as u32)?;
        let delta = rva as u32 - section.virtual_address;
        if delta >= section.size_of_raw_data {
            return None;
        }
        let offset = (section.pointer_to_raw_data as usize).checked_add(delta as usize)?;
        (offset < self.bytes.len()).then_some(offset)
    }

    fn slice_at(
        &self,
        offset: usize,
        len: usize,
        context: &'static str,
    ) -> Result<&'a [u8], PeError> {
        checked_slice(self.bytes, offset, len).ok_or(PeError::Truncated {
            context,
            needed: len,
            available: self.bytes.len().saturating_sub(offset),
        })
    }

    fn rva_offset(&self, rva: u32, context: &'static str) -> Result<usize, PeError> {
        self.rva_to_offset(rva)
            .ok_or(PeError::InvalidRva { context, rva })
    }

    fn string_at(&self, offset: usize, context: &'static str) -> Result<String, PeError> {
        let rest = self.bytes.get(offset..).ok_or(PeError::Truncated {
            context,
            needed: 1,
            available: 0,
        })?;
        Ok(cstring(rest, MAX_NAME))
    }

    fn rva_string(&self, rva: u32, context: &'static str) -> Result<String, PeError> {
        let offset = self.rva_offset(rva, context)?;
        self.string_at(offset, context)
    }

    fn thunk_size(&self) -> usize {
        if self.is_64bit() { 8 } else { 4 }
    }

    fn parse_imports(&mut self) -> Result<(), PeError> {
        let directory = match self.data_directory(DataDirectory::IMPORT) {
            Some(directory) if directory.size != 0 => directory,
            _ => return Ok(()),
        };
        let mut offset = self.rva_offset(directory.virtual_address, "import directory")?;
        let mut dlls = Vec::new();
        loop {
            if dlls.len() >= MAX_IMPORT_DESCRIPTORS {
                return Err(PeError::TooManyEntries {
                    context: "import descriptors",
                    limit: MAX_IMPORT_DESCRIPTORS,
                });
            }
            let descriptor = self.slice_at(offset, 20, "import descriptor")?;
            let original_first_thunk = le_u32(descriptor, 0);
            let timestamp = le_u32(descriptor, 4);
            let forwarder_chain = le_u32(descriptor, 8);
            let name_rva = le_u32(descriptor, 12);
            let first_thunk = le_u32(descriptor, 16);
            if original_first_thunk == 0
                && timestamp == 0
                && forwarder_chain == 0
                && name_rva == 0
                && first_thunk == 0
            {
                break;
            }
            if name_rva == 0 {
                return Err(PeError::BadTable {
                    context: "import descriptor",
                    reason: "missing DLL name",
                });
            }
            let name = self.rva_string(name_rva, "import DLL name")?;
            let functions =
                self.parse_thunks(original_first_thunk, first_thunk, "import thunks")?;
            dlls.push(ImportedDll {
                name,
                original_first_thunk,
                timestamp,
                forwarder_chain,
                first_thunk,
                functions,
            });
            offset = offset.checked_add(20).ok_or(PeError::BadTable {
                context: "import descriptor",
                reason: "offset overflow",
            })?;
        }
        self.imports = dlls;
        Ok(())
    }

    fn parse_delay_imports(&mut self) -> Result<(), PeError> {
        let directory = match self.data_directory(DataDirectory::DELAY_IMPORT) {
            Some(directory) if directory.size != 0 => directory,
            _ => return Ok(()),
        };
        let mut offset = self.rva_offset(directory.virtual_address, "delay import directory")?;
        let mut dlls = Vec::new();
        loop {
            if dlls.len() >= MAX_IMPORT_DESCRIPTORS {
                return Err(PeError::TooManyEntries {
                    context: "delay import descriptors",
                    limit: MAX_IMPORT_DESCRIPTORS,
                });
            }
            let descriptor = self.slice_at(offset, 32, "delay import descriptor")?;
            let attributes = le_u32(descriptor, 0);
            let name_field = le_u32(descriptor, 4);
            let iat_field = le_u32(descriptor, 16);
            let int_field = le_u32(descriptor, 20);
            let timestamp = le_u32(descriptor, 28);
            if attributes == 0
                && name_field == 0
                && iat_field == 0
                && int_field == 0
                && timestamp == 0
            {
                break;
            }
            let rva_based = attributes & 1 != 0;
            if name_field == 0 {
                return Err(PeError::BadTable {
                    context: "delay import descriptor",
                    reason: "missing DLL name",
                });
            }
            let name_rva = self.delay_rva(name_field, rva_based)?;
            let iat_rva = self.delay_rva(iat_field, rva_based)?;
            let int_rva = self.delay_rva(int_field, rva_based)?;
            let name = self.rva_string(name_rva, "delay import DLL name")?;
            let functions = self.parse_thunks(int_rva, iat_rva, "delay import thunks")?;
            dlls.push(ImportedDll {
                name,
                original_first_thunk: int_rva,
                timestamp,
                forwarder_chain: 0,
                first_thunk: iat_rva,
                functions,
            });
            offset = offset.checked_add(32).ok_or(PeError::BadTable {
                context: "delay import descriptor",
                reason: "offset overflow",
            })?;
        }
        self.delay_imports = dlls;
        Ok(())
    }

    fn delay_rva(&self, value: u32, rva_based: bool) -> Result<u32, PeError> {
        if rva_based {
            Ok(value)
        } else {
            value
                .checked_sub(self.optional.image_base as u32)
                .ok_or(PeError::BadTable {
                    context: "delay import",
                    reason: "address below the image base",
                })
        }
    }

    fn parse_thunks(
        &self,
        name_table: u32,
        address_table: u32,
        context: &'static str,
    ) -> Result<Vec<ImportedFunction>, PeError> {
        let table_rva = if name_table != 0 {
            name_table
        } else {
            address_table
        };
        if table_rva == 0 {
            return Ok(Vec::new());
        }
        let mut offset = self.rva_offset(table_rva, context)?;
        let size = self.thunk_size();
        let ordinal_flag: u64 = if self.is_64bit() { 1 << 63 } else { 1 << 31 };
        let address_mask: u64 = if self.is_64bit() {
            0x7FFF_FFFF_FFFF_FFFF
        } else {
            0x7FFF_FFFF
        };
        let mut functions = Vec::new();
        loop {
            if functions.len() >= MAX_THUNKS {
                return Err(PeError::TooManyEntries {
                    context: "thunks",
                    limit: MAX_THUNKS,
                });
            }
            let entry = self.slice_at(offset, size, context)?;
            let value = if size == 8 {
                le_u64(entry, 0)
            } else {
                u64::from(le_u32(entry, 0))
            };
            if value == 0 {
                break;
            }
            let (hint, name, ordinal) = if value & ordinal_flag != 0 {
                (None, None, Some((value & 0xFFFF) as u16))
            } else {
                let address = value & address_mask;
                if address > u64::from(u32::MAX) {
                    return Err(PeError::BadTable {
                        context,
                        reason: "import address beyond 32 bits",
                    });
                }
                let hint_name_rva = address as u32;
                let hint_offset = self.rva_offset(hint_name_rva, context)?;
                let hint_bytes = self.slice_at(hint_offset, 2, context)?;
                let hint = le_u16(hint_bytes, 0);
                let name = self.string_at(
                    hint_offset.checked_add(2).ok_or(PeError::BadTable {
                        context,
                        reason: "hint/name offset overflow",
                    })?,
                    context,
                )?;
                (Some(hint), Some(name), None)
            };
            let index = functions.len() as u64;
            let entry_delta = index * size as u64;
            functions.push(ImportedFunction {
                name,
                ordinal,
                hint,
                thunk_rva: table_rva
                    .checked_add(u32::try_from(entry_delta).unwrap_or(u32::MAX))
                    .unwrap_or(0),
                iat_rva: if address_table == 0 {
                    0
                } else {
                    address_table
                        .checked_add(u32::try_from(entry_delta).unwrap_or(u32::MAX))
                        .unwrap_or(0)
                },
            });
            offset += size;
        }
        Ok(functions)
    }

    fn parse_exports(&mut self) -> Result<(), PeError> {
        let directory = match self.data_directory(DataDirectory::EXPORT) {
            Some(directory) if directory.size != 0 => directory,
            _ => return Ok(()),
        };
        let offset = self.rva_offset(directory.virtual_address, "export directory")?;
        let header = self.slice_at(offset, 40, "export directory")?;
        let name_rva = le_u32(header, 12);
        let base = le_u32(header, 16);
        let number_of_functions = le_u32(header, 20);
        let number_of_names = le_u32(header, 24);
        let address_of_functions = le_u32(header, 28);
        let address_of_names = le_u32(header, 32);
        let address_of_name_ordinals = le_u32(header, 36);
        if number_of_functions as usize > MAX_EXPORTS {
            return Err(PeError::TooManyEntries {
                context: "exports",
                limit: MAX_EXPORTS,
            });
        }
        if number_of_names as usize > MAX_EXPORTS {
            return Err(PeError::TooManyEntries {
                context: "export names",
                limit: MAX_EXPORTS,
            });
        }
        let function_count = number_of_functions as usize;
        let name_count = number_of_names as usize;
        let functions_table = if function_count > 0 {
            let offset = self.rva_offset(address_of_functions, "export address table")?;
            Some(self.slice_at(offset, function_count * 4, "export address table")?)
        } else {
            None
        };
        let names_table = if name_count > 0 {
            let offset = self.rva_offset(address_of_names, "export name table")?;
            Some(self.slice_at(offset, name_count * 4, "export name table")?)
        } else {
            None
        };
        let ordinals_table = if name_count > 0 {
            let offset = self.rva_offset(address_of_name_ordinals, "export ordinal table")?;
            Some(self.slice_at(offset, name_count * 2, "export ordinal table")?)
        } else {
            None
        };

        let mut names: Vec<Option<String>> = vec![None; function_count];
        if let (Some(names_table), Some(ordinals_table)) = (names_table, ordinals_table) {
            for index in 0..name_count {
                let name_rva = le_u32(names_table, index * 4);
                let ordinal_index = le_u16(ordinals_table, index * 2) as usize;
                let name = self.rva_string(name_rva, "export name")?;
                if let Some(slot) = names.get_mut(ordinal_index)
                    && slot.is_none()
                {
                    *slot = Some(name);
                }
            }
        }

        let range_end = directory.virtual_address.saturating_add(directory.size);
        let mut exports = Vec::with_capacity(function_count);
        for (index, name) in names.iter_mut().enumerate() {
            let rva = match functions_table {
                Some(table) => le_u32(table, index * 4),
                None => 0,
            };
            let forwarded_to = if rva != 0 && rva >= directory.virtual_address && rva < range_end {
                Some(self.rva_string(rva, "forwarded export")?)
            } else {
                None
            };
            exports.push(Export {
                name: name.take(),
                ordinal: base.wrapping_add(index as u32),
                rva,
                forwarded_to,
            });
        }
        self.export_name = if name_rva != 0 {
            Some(self.rva_string(name_rva, "export DLL name")?)
        } else {
            None
        };
        self.exports = exports;
        Ok(())
    }

    fn parse_resources(&mut self) -> Result<(), PeError> {
        let directory = match self.data_directory(DataDirectory::RESOURCE) {
            Some(directory) if directory.size != 0 => directory,
            _ => return Ok(()),
        };
        let base = self.rva_offset(directory.virtual_address, "resource directory")?;
        let mut entries = Vec::new();
        let mut budget = MAX_RESOURCES;
        let mut path = [None, None, None];
        self.walk_resource_dir(base, 0, 0, &mut path, &mut entries, &mut budget)?;
        self.version_info = find_version_info(self.bytes, &entries);
        self.version_details = find_version_details(self.bytes, &entries);
        self.resources = entries;
        Ok(())
    }

    fn walk_resource_dir(
        &self,
        base: usize,
        offset: usize,
        depth: usize,
        path: &mut [Option<ResourceName>; 3],
        entries: &mut Vec<ResourceEntry>,
        budget: &mut usize,
    ) -> Result<(), PeError> {
        if depth >= path.len() {
            return Ok(());
        }
        let directory_offset = base.saturating_add(offset);
        let header = self.slice_at(directory_offset, 16, "resource directory")?;
        let count = usize::from(le_u16(header, 12)) + usize::from(le_u16(header, 14));
        if count > *budget {
            return Err(PeError::TooManyEntries {
                context: "resource entries",
                limit: MAX_RESOURCES,
            });
        }
        let entries_data = self.slice_at(
            directory_offset.saturating_add(16),
            count.saturating_mul(8),
            "resource directory entries",
        )?;
        for index in 0..count {
            *budget -= 1;
            let entry = &entries_data[index * 8..index * 8 + 8];
            let name_field = le_u32(entry, 0);
            let data_field = le_u32(entry, 4);
            let identifier = if name_field & 0x8000_0000 != 0 {
                ResourceName::Name(self.resource_string(base, (name_field & 0x7FFF_FFFF) as usize)?)
            } else {
                ResourceName::Id(name_field)
            };
            path[depth] = Some(identifier);
            if data_field & 0x8000_0000 != 0 {
                let subdirectory = (data_field & 0x7FFF_FFFF) as usize;
                if depth + 1 < path.len() {
                    self.walk_resource_dir(base, subdirectory, depth + 1, path, entries, budget)?;
                }
            } else if depth == path.len() - 1 {
                let data_offset = base.saturating_add(data_field as usize);
                let data = self.slice_at(data_offset, 16, "resource data entry")?;
                let data_rva = le_u32(data, 0);
                entries.push(ResourceEntry {
                    type_id: path[0].clone().unwrap_or(ResourceName::Id(0)),
                    name_id: path[1].clone().unwrap_or(ResourceName::Id(0)),
                    language_id: path[2].clone().unwrap_or(ResourceName::Id(0)),
                    data_rva,
                    size: le_u32(data, 4),
                    code_page: le_u32(data, 8),
                    offset: self.rva_to_offset(data_rva),
                });
            }
        }
        Ok(())
    }

    fn resource_string(&self, base: usize, offset: usize) -> Result<String, PeError> {
        let length_offset = base.saturating_add(offset);
        let length = read_u16_at(self.bytes, length_offset).ok_or(PeError::BadTable {
            context: "resource name",
            reason: "length beyond the end of the file",
        })? as usize;
        if length > MAX_RESOURCE_NAME {
            return Err(PeError::TooManyEntries {
                context: "resource name units",
                limit: MAX_RESOURCE_NAME,
            });
        }
        let data = checked_slice(
            self.bytes,
            length_offset.saturating_add(2),
            length.saturating_mul(2),
        )
        .ok_or(PeError::BadTable {
            context: "resource name",
            reason: "string beyond the end of the file",
        })?;
        let units = data
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        Ok(std::char::decode_utf16(units)
            .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect())
    }

    fn parse_debug(&mut self) -> Result<(), PeError> {
        let directory = match self.data_directory(DataDirectory::DEBUG) {
            Some(directory) if directory.size != 0 => directory,
            _ => return Ok(()),
        };
        let offset = self.rva_offset(directory.virtual_address, "debug directory")?;
        let count = ((directory.size / 28) as usize).min(MAX_DEBUG_ENTRIES);
        for index in 0..count {
            let entry = self.slice_at(offset + index * 28, 28, "debug entry")?;
            let debug_type = le_u32(entry, 12);
            let size_of_data = le_u32(entry, 16);
            let address_of_raw_data = le_u32(entry, 20);
            let pointer_to_raw_data = le_u32(entry, 24);
            let codeview = if debug_type == DebugEntry::TYPE_CODEVIEW && size_of_data > 0 {
                checked_slice(
                    self.bytes,
                    pointer_to_raw_data as usize,
                    size_of_data as usize,
                )
                .and_then(parse_codeview)
            } else {
                None
            };
            self.debug_entries.push(DebugEntry {
                characteristics: le_u32(entry, 0),
                timestamp: le_u32(entry, 4),
                major_version: le_u16(entry, 8),
                minor_version: le_u16(entry, 10),
                debug_type,
                size_of_data,
                address_of_raw_data,
                pointer_to_raw_data,
                codeview,
            });
        }
        Ok(())
    }

    fn parse_rich_header(&mut self, pe_offset: usize) {
        self.rich_header = find_rich_header(self.bytes, pe_offset);
    }

    fn parse_tls(&mut self) -> Result<(), PeError> {
        let directory = match self.data_directory(DataDirectory::TLS) {
            Some(directory) if directory.size != 0 => directory,
            _ => return Ok(()),
        };
        let offset = self.rva_offset(directory.virtual_address, "TLS directory")?;
        let is_64 = self.is_64bit();
        let header_size = if is_64 { 40 } else { 24 };
        let data = self.slice_at(offset, header_size, "TLS directory")?;
        let (start, end, index, callbacks, zero_fill, characteristics) = if is_64 {
            (
                le_u64(data, 0),
                le_u64(data, 8),
                le_u64(data, 16),
                le_u64(data, 24),
                le_u32(data, 32),
                le_u32(data, 36),
            )
        } else {
            (
                u64::from(le_u32(data, 0)),
                u64::from(le_u32(data, 4)),
                u64::from(le_u32(data, 8)),
                u64::from(le_u32(data, 12)),
                le_u32(data, 16),
                le_u32(data, 20),
            )
        };

        let mut callback_rvas = Vec::new();
        if callbacks != 0 {
            let callbacks_rva = self.va_to_rva(callbacks, "TLS callbacks")?;
            let pointer_size = if is_64 { 8 } else { 4 };
            let mut callback_offset = self.rva_offset(callbacks_rva, "TLS callback table")?;
            loop {
                if callback_rvas.len() >= MAX_TLS_CALLBACKS {
                    return Err(PeError::TooManyEntries {
                        context: "TLS callbacks",
                        limit: MAX_TLS_CALLBACKS,
                    });
                }
                let entry = self.slice_at(callback_offset, pointer_size, "TLS callback")?;
                let address = if is_64 {
                    le_u64(entry, 0)
                } else {
                    u64::from(le_u32(entry, 0))
                };
                if address == 0 {
                    break;
                }
                callback_rvas.push(self.va_to_rva(address, "TLS callback")?);
                callback_offset =
                    callback_offset
                        .checked_add(pointer_size)
                        .ok_or(PeError::BadTable {
                            context: "TLS callback table",
                            reason: "offset overflow",
                        })?;
            }
        }

        self.tls = Some(TlsInfo {
            start_address_of_raw_data: start,
            end_address_of_raw_data: end,
            address_of_index: index,
            address_of_callbacks: callbacks,
            size_of_zero_fill: zero_fill,
            characteristics,
            callbacks: callback_rvas,
        });
        Ok(())
    }

    /// Convert a virtual address to an RVA, rejecting addresses below the
    /// image base.
    fn va_to_rva(&self, address: u64, context: &'static str) -> Result<u32, PeError> {
        address
            .checked_sub(self.optional.image_base)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(PeError::BadTable {
                context,
                reason: "address below the image base",
            })
    }

    fn parse_clr(&mut self) -> Result<(), PeError> {
        let directory = match self.data_directory(DataDirectory::CLR_RUNTIME) {
            Some(directory) if directory.size != 0 => directory,
            _ => return Ok(()),
        };
        let offset = self.rva_offset(directory.virtual_address, "CLR runtime header")?;
        let data = self.slice_at(offset, 72, "CLR runtime header")?;
        let cb = le_u32(data, 0);
        if cb < 72 {
            return Err(PeError::BadTable {
                context: "CLR runtime header",
                reason: "cb is smaller than the header",
            });
        }
        let pair = |offset: usize| DataDirectory {
            virtual_address: le_u32(data, offset),
            size: le_u32(data, offset + 4),
        };
        self.clr = Some(ClrHeader {
            cb,
            major_runtime_version: le_u16(data, 4),
            minor_runtime_version: le_u16(data, 6),
            metadata: pair(8),
            flags: le_u32(data, 16),
            entry_point: le_u32(data, 20),
            resources: pair(24),
            strong_name_signature: pair(32),
            code_manager_table: pair(40),
            vtable_fixups: pair(48),
            export_address_table_jumps: pair(56),
            managed_native_header: pair(64),
        });
        Ok(())
    }

    fn parse_authenticode(&mut self) {
        let directory = match self.data_directory(DataDirectory::SECURITY) {
            Some(directory) if directory.size != 0 => directory,
            _ => return,
        };
        let start = directory.virtual_address as usize;
        let size = directory.size as usize;
        let table = match checked_slice(self.bytes, start, size) {
            Some(table) => table,
            None => return,
        };
        let mut authenticode = Authenticode::default();
        let mut offset = 0usize;
        while offset.saturating_add(8) <= table.len() {
            if authenticode.certificates.len() >= MAX_CERTIFICATES {
                break;
            }
            let length = le_u32(table, offset) as usize;
            if length < 8
                || offset
                    .checked_add(length)
                    .is_none_or(|end| end > table.len())
            {
                break;
            }
            let revision = le_u16(table, offset + 4);
            let certificate_type = le_u16(table, offset + 6);
            authenticode.certificates.push(WinCertificate {
                length: length as u32,
                revision,
                certificate_type,
                offset: start + offset,
            });
            if certificate_type == WinCertificate::TYPE_PKCS_SIGNED_DATA
                && authenticode.signed_data.is_none()
            {
                authenticode.signed_data =
                    parse_pkcs7_signed_data(&table[offset + 8..offset + length]);
            }
            let padded = length.checked_add(7).map_or(length, |value| value & !7);
            offset = offset.saturating_add(padded);
        }
        self.authenticode = Some(authenticode);
    }

    fn compute_packer_hints(&mut self) {
        let mut hints = Vec::new();
        for section in &self.sections {
            if section.size_of_raw_data == 0 {
                continue;
            }
            if section.entropy >= HIGH_ENTROPY_THRESHOLD {
                hints.push(PackerHint {
                    kind: PackerHintKind::HighEntropySection,
                    section: Some(section.name.clone()),
                });
            }
            if section.is_writable() && section.is_executable() {
                hints.push(PackerHint {
                    kind: PackerHintKind::WritableExecutableSection,
                    section: Some(section.name.clone()),
                });
            }
            if is_packer_section_name(&section.name) {
                hints.push(PackerHint {
                    kind: PackerHintKind::PackerSectionName,
                    section: Some(section.name.clone()),
                });
            }
        }
        if self.entry_point() != 0 && self.section_for_rva(self.entry_point()).is_none() {
            hints.push(PackerHint {
                kind: PackerHintKind::EntryPointOutsideSections,
                section: None,
            });
        }
        if self.overlay.is_some() {
            hints.push(PackerHint {
                kind: PackerHintKind::Overlay,
                section: None,
            });
        }
        if self.imports.is_empty() {
            hints.push(PackerHint {
                kind: PackerHintKind::NoImports,
                section: None,
            });
        }
        if self.clr.is_some() {
            hints.push(PackerHint {
                kind: PackerHintKind::DotNet,
                section: None,
            });
        }
        self.packer_hints = hints;
    }

    fn compute_overlay(&mut self) {
        let mut end = self.optional.size_of_headers as usize;
        for section in &self.sections {
            if let Some(section_end) = section.raw_end() {
                end = end.max(section_end);
            }
        }
        let end = end.min(self.bytes.len());
        self.overlay = if end < self.bytes.len() {
            Some(&self.bytes[end..])
        } else {
            None
        };
    }

    fn compute_certificate(&mut self) {
        self.certificate = self
            .data_directory(DataDirectory::SECURITY)
            .filter(|directory| directory.size != 0)
            .and_then(|directory| {
                checked_slice(
                    self.bytes,
                    directory.virtual_address as usize,
                    directory.size as usize,
                )
            });
    }
}

fn parse_codeview(data: &[u8]) -> Option<CodeView> {
    let signature = read_u32_at(data, 0)?;
    match signature {
        CodeView::RSDS => {
            let guid: [u8; 16] = data.get(4..20)?.try_into().ok()?;
            Some(CodeView {
                signature,
                guid,
                age: read_u32_at(data, 20)?,
                timestamp: None,
                pdb_path: cstring(data.get(24..)?, MAX_NAME),
            })
        }
        CodeView::NB10 => Some(CodeView {
            signature,
            guid: [0; 16],
            age: read_u32_at(data, 12)?,
            timestamp: Some(read_u32_at(data, 8)?),
            pdb_path: cstring(data.get(16..)?, MAX_NAME),
        }),
        _ => None,
    }
}

fn find_version_info(bytes: &[u8], entries: &[ResourceEntry]) -> Option<VersionInfo> {
    let entry = entries
        .iter()
        .find(|entry| entry.type_id == ResourceName::Id(RT_VERSION))?;
    let data = checked_slice(bytes, entry.offset?, entry.size as usize)?;
    let signature = 0xFEEF04BDu32.to_le_bytes();
    let start = data
        .windows(signature.len())
        .position(|window| window == signature)?;
    let fixed = data.get(start..start.checked_add(52)?)?;
    Some(VersionInfo {
        file_version_ms: le_u32(fixed, 8),
        file_version_ls: le_u32(fixed, 12),
        product_version_ms: le_u32(fixed, 16),
        product_version_ls: le_u32(fixed, 20),
        file_flags_mask: le_u32(fixed, 24),
        file_flags: le_u32(fixed, 28),
        file_os: le_u32(fixed, 32),
        file_type: le_u32(fixed, 36),
        file_subtype: le_u32(fixed, 40),
    })
}

/// The PE checksum: the sum of all 16-bit words, carries folded, plus the file
/// length, with the checksum field itself counted as zero.
fn pe_checksum(data: &[u8], checksum_offset: usize) -> u32 {
    let checksum_end = checksum_offset.saturating_add(4);
    let zeroed = |index: usize| index >= checksum_offset && index < checksum_end;
    let mut sum: u64 = 0;
    let mut index = 0;
    while index + 1 < data.len() {
        let low = if zeroed(index) { 0 } else { data[index] };
        let high = if zeroed(index + 1) {
            0
        } else {
            data[index + 1]
        };
        sum += u64::from(u16::from_le_bytes([low, high]));
        sum = (sum & 0xFFFF) + (sum >> 16);
        index += 2;
    }
    if index < data.len() {
        sum += u64::from(if zeroed(index) { 0 } else { data[index] });
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    (sum as u32 & 0xFFFF).wrapping_add(data.len() as u32)
}

fn read_u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Align `value` up to a multiple of four, or `None` on overflow.
fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|value| value & !3)
}

/// Locate and decode the Rich header between the DOS header and the PE
/// signature, recomputing its checksum.
fn find_rich_header(bytes: &[u8], pe_offset: usize) -> Option<RichHeader> {
    if pe_offset < 0x48 {
        return None;
    }
    let region = bytes.get(..pe_offset)?;

    // The "Rich" marker and the key before the PE signature.
    let mut rich_offset = None;
    for offset in (0x40..=pe_offset - 8).rev() {
        if le_u32(region, offset) == RICH_MAGIC {
            rich_offset = Some(offset);
            break;
        }
    }
    let rich_offset = rich_offset?;
    let key = le_u32(region, rich_offset + 4);

    // The start marker and three padding dwords are XORed with the key.
    let mut dans_offset = None;
    for offset in (0x40..=rich_offset.checked_sub(16)?).rev() {
        if le_u32(region, offset) == DANS_MAGIC ^ key {
            dans_offset = Some(offset);
            break;
        }
    }
    let dans_offset = dans_offset?;
    if (0..3).any(|index| le_u32(region, dans_offset + 4 + index * 4) != key) {
        return None;
    }
    let entries_start = dans_offset.checked_add(16)?;
    let entry_count = rich_offset.checked_sub(entries_start)? / 8;

    // The key is a checksum of the DOS header (without e_lfanew) and entries.
    let mut computed_key = dans_offset as u32;
    for (index, &byte) in region.iter().enumerate().take(dans_offset) {
        if (0x3C..=0x3F).contains(&index) {
            continue;
        }
        computed_key = computed_key.wrapping_add(u32::from(byte).rotate_left((index % 32) as u32));
    }
    let mut entries = Vec::with_capacity(entry_count.min(MAX_RICH_ENTRIES));
    for index in 0..entry_count {
        let offset = entries_start + index * 8;
        let comp_id = le_u32(region, offset) ^ key;
        let count = le_u32(region, offset + 4) ^ key;
        computed_key = computed_key.wrapping_add(comp_id.rotate_left(count % 32));
        if entries.len() < MAX_RICH_ENTRIES && (comp_id != 0 || count != 0) {
            entries.push(RichEntry { comp_id, count });
        }
    }
    Some(RichHeader {
        offset: dans_offset,
        key,
        computed_key,
        entries,
    })
}

/// Section names used by common packers and protectors, compared
/// case-insensitively.
fn is_packer_section_name(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "upx0", "upx1", "upx2", ".upx", ".aspack", ".adata", ".mpress1", ".mpress2", "mpress1",
        "mpress2", ".nsp0", ".nsp1", ".nsp2", ".themida", ".vmp0", ".vmp1", ".vmp2", ".enigma1",
        ".enigma2", ".petite", ".pec", ".perplex", ".packed", ".pack", ".boom", ".telock", ".svkp",
        ".shrink1", ".shrink2", ".shrink3", ".winlice", ".yp", ".y0da",
    ];
    NAMES
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

/// One node of a VS_VERSIONINFO tree.
struct VersionNode<'a> {
    key: String,
    /// 1 for text values, 0 for binary ones.
    value_type: u16,
    value: &'a [u8],
    children: Vec<VersionNode<'a>>,
}

impl<'a> VersionNode<'a> {
    fn parse(data: &'a [u8], offset: usize, depth: usize, budget: &mut usize) -> Option<Self> {
        if depth > 3 || *budget == 0 {
            return None;
        }
        *budget -= 1;

        let length = usize::from(read_u16_at(data, offset)?);
        let value_length = usize::from(read_u16_at(data, offset.checked_add(2)?)?);
        let value_type = read_u16_at(data, offset.checked_add(4)?)?;
        if length < 6 {
            return None;
        }
        let end = offset.checked_add(length)?;
        if end > data.len() {
            return None;
        }
        let (key, key_end) = read_utf16z(data, offset.checked_add(6)?, end)?;

        let value_start = align4(key_end)?;
        let value_size = if value_type == 1 {
            value_length.checked_mul(2)?
        } else {
            value_length
        };
        let value_end = value_start.checked_add(value_size)?;
        if value_end > end {
            return None;
        }
        let value = &data[value_start..value_end];

        let mut children = Vec::new();
        let mut child_offset = align4(value_end)?;
        while child_offset
            .checked_add(6)
            .is_some_and(|header_end| header_end <= end)
        {
            let child_length = usize::from(read_u16_at(data, child_offset)?);
            if child_length == 0 {
                break;
            }
            let child = VersionNode::parse(data, child_offset, depth + 1, budget)?;
            children.push(child);
            child_offset = child_offset.checked_add(child_length)?;
        }
        Some(Self {
            key,
            value_type,
            value,
            children,
        })
    }
}

/// Read a NUL-terminated UTF-16LE string that must end before `end`.
fn read_utf16z(data: &[u8], offset: usize, end: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut position = offset;
    loop {
        if position.checked_add(2)? > end {
            return None;
        }
        let unit = read_u16_at(data, position)?;
        position += 2;
        if unit == 0 {
            break;
        }
        if units.len() >= MAX_RESOURCE_NAME {
            return None;
        }
        units.push(unit);
    }
    Some((String::from_utf16_lossy(&units), position))
}

/// Parse a VS_VERSIONINFO resource into its fixed info, strings and
/// translations. Malformed data yields `None`.
fn find_version_details(bytes: &[u8], entries: &[ResourceEntry]) -> Option<VersionDetails> {
    let entry = entries
        .iter()
        .find(|entry| entry.type_id == ResourceName::Id(RT_VERSION))?;
    let data = checked_slice(bytes, entry.offset?, entry.size as usize)?;
    let mut budget = MAX_VERSION_NODES;
    let root = VersionNode::parse(data, 0, 0, &mut budget)?;
    if root.key != "VS_VERSION_INFO" {
        return None;
    }

    let mut details = VersionDetails::default();
    if root.value.len() >= 52 && le_u32(root.value, 0) == 0xFEEF_04BD {
        details.fixed = Some(VersionInfo {
            file_version_ms: le_u32(root.value, 8),
            file_version_ls: le_u32(root.value, 12),
            product_version_ms: le_u32(root.value, 16),
            product_version_ls: le_u32(root.value, 20),
            file_flags_mask: le_u32(root.value, 24),
            file_flags: le_u32(root.value, 28),
            file_os: le_u32(root.value, 32),
            file_type: le_u32(root.value, 36),
            file_subtype: le_u32(root.value, 40),
        });
    }
    for child in &root.children {
        match child.key.as_str() {
            "StringFileInfo" => {
                for table in &child.children {
                    for string in &table.children {
                        details
                            .strings
                            .push((string.key.clone(), version_text(string)));
                    }
                }
            }
            "VarFileInfo" => {
                for var in &child.children {
                    if var.key != "Translation" {
                        continue;
                    }
                    for pair in var.value.chunks_exact(4) {
                        details
                            .translations
                            .push((le_u16(pair, 0), le_u16(pair, 2)));
                    }
                }
            }
            _ => {}
        }
    }
    Some(details)
}

fn version_text(node: &VersionNode<'_>) -> String {
    if node.value_type != 1 {
        return String::new();
    }
    let units = node
        .value
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    let text: String = std::char::decode_utf16(units)
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    text.trim_end_matches('\0').to_string()
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One DER element: its tag and value bytes.
#[derive(Clone, Copy)]
struct DerElement<'a> {
    tag: u8,
    value: &'a [u8],
}

impl<'a> DerElement<'a> {
    /// The elements that fill this element's value.
    fn children(&self) -> DerIter<'a> {
        DerIter {
            data: self.value,
            pos: 0,
        }
    }
}

/// Iterates the DER elements that fill a slice.
struct DerIter<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for DerIter<'a> {
    type Item = DerElement<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (element, next) = der_element(self.data, self.pos)?;
        self.pos = next;
        Some(element)
    }
}

/// Read one DER element at `offset`, with its end offset.
fn der_element(data: &[u8], offset: usize) -> Option<(DerElement<'_>, usize)> {
    let tag = *data.get(offset)?;
    let first = *data.get(offset.checked_add(1)?)? as usize;
    let (length, length_bytes) = if first & 0x80 == 0 {
        (first, 1)
    } else {
        let count = first & 0x7F;
        if count == 0 || count > 4 {
            return None;
        }
        let mut length = 0usize;
        for index in 0..count {
            length = length
                .checked_mul(256)?
                .checked_add(*data.get(offset + 2 + index)? as usize)?;
        }
        (length, 1 + count)
    };
    let start = offset.checked_add(1)?.checked_add(length_bytes)?;
    let end = start.checked_add(length)?;
    let value = data.get(start..end)?;
    Some((DerElement { tag, value }, end))
}

fn der_child<'a>(element: &DerElement<'a>, index: usize) -> Option<DerElement<'a>> {
    element.children().nth(index)
}

/// Decode an OBJECT IDENTIFIER value into dotted form.
fn der_oid(value: &[u8]) -> Option<String> {
    let (&first, rest) = value.split_first()?;
    let first_component = (first / 40).min(2);
    let mut parts = vec![
        u64::from(first_component),
        u64::from(first - first_component * 40),
    ];
    let mut current: u64 = 0;
    let mut pending = false;
    for &byte in rest {
        current = current
            .checked_mul(128)?
            .checked_add(u64::from(byte & 0x7F))?;
        pending = byte & 0x80 != 0;
        if !pending {
            if parts.len() >= 64 {
                return None;
            }
            parts.push(current);
            current = 0;
        }
    }
    if pending {
        return None;
    }
    Some(
        parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// The friendly name of a well-known OID.
fn oid_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.7.2" => "signedData",
        "1.3.6.1.4.1.311.2.1.4" => "SPC_INDIRECT_DATA",
        "1.3.6.1.4.1.311.2.1.15" => "SPC_PE_IMAGE_DATA",
        "1.2.840.113549.1.9.3" => "SPC_CONTENT_TYPE",
        "1.2.840.113549.1.9.4" => "messageDigest",
        "1.3.14.3.2.26" => "SHA-1",
        "2.16.840.1.101.3.4.2.1" => "SHA-256",
        "2.16.840.1.101.3.4.2.2" => "SHA-384",
        "2.16.840.1.101.3.4.2.3" => "SHA-512",
        "2.16.840.1.101.3.4.2.4" => "SHA-224",
        "1.2.840.113549.2.5" => "MD5",
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.113549.1.1.5" => "sha1WithRSA",
        "1.2.840.113549.1.1.11" => "sha256WithRSA",
        "1.2.840.113549.1.1.12" => "sha384WithRSA",
        "1.2.840.113549.1.1.13" => "sha512WithRSA",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "1.2.840.113549.1.9.1" => "emailAddress",
        _ => return None,
    })
}

/// The algorithm name of an AlgorithmIdentifier's contents.
fn algorithm_name(value: &[u8]) -> Option<String> {
    let oid_element = DerIter {
        data: value,
        pos: 0,
    }
    .next()?;
    let oid = der_oid(oid_element.value)?;
    Some(match oid_name(&oid) {
        Some(name) => name.to_string(),
        None => oid,
    })
}

/// Decode a DER string value, falling back to hex for unknown types.
fn der_string(element: &DerElement<'_>) -> String {
    match element.tag {
        // BMPString is UTF-16 big-endian.
        0x1E => std::char::decode_utf16(
            element
                .value
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]])),
        )
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect(),
        0x0C | 0x13 | 0x14 | 0x16 | 0x1A => String::from_utf8_lossy(element.value).into_owned(),
        _ => hex_string(element.value),
    }
}

/// Format an X.509 Name as `CN=..., O=...`.
fn der_name(value: &[u8]) -> String {
    let mut parts = Vec::new();
    for rdn in (DerIter {
        data: value,
        pos: 0,
    }) {
        for attribute in rdn.children() {
            if parts.len() >= 16 {
                return parts.join(", ");
            }
            let (Some(kind), Some(attribute_value)) =
                (der_child(&attribute, 0), der_child(&attribute, 1))
            else {
                continue;
            };
            let Some(oid) = der_oid(kind.value) else {
                continue;
            };
            let label = oid_name(&oid).unwrap_or(oid.as_str());
            parts.push(format!("{label}={}", der_string(&attribute_value)));
        }
    }
    parts.join(", ")
}

/// An X.509 certificate with the summary and the fields verification needs.
struct X509Details {
    summary: X509Certificate,
    /// The issuer Name value bytes, to match a SignerInfo identifier.
    issuer: Vec<u8>,
    serial: Vec<u8>,
    subject_key_identifier: Option<Vec<u8>>,
    rsa_key: Option<RsaPublicKey>,
    /// The OID of the subject public key algorithm, when it parses.
    key_algorithm_oid: Option<String>,
}

/// Parse an X.509 certificate's summary, identifier, key identifier and RSA
/// public key.
fn parse_x509_details(element: &DerElement<'_>) -> Option<X509Details> {
    if element.tag != 0x30 {
        return None;
    }
    let tbs = der_child(element, 0)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let first = der_child(&tbs, 0)?;
    let index = if first.tag == 0xA0 { 1 } else { 0 };
    let serial = der_child(&tbs, index)?;
    if serial.tag != 0x02 {
        return None;
    }
    let issuer = der_child(&tbs, index + 2)?;
    let subject = der_child(&tbs, index + 4)?;
    let spki = der_child(&tbs, index + 5);
    let rsa_key = spki.and_then(|spki| parse_rsa_public_key(&spki));
    let key_algorithm_oid = spki
        .and_then(|spki| der_child(&spki, 0))
        .and_then(|algorithm| algorithm_oid(algorithm.value));
    Some(X509Details {
        summary: X509Certificate {
            subject: der_name(subject.value),
            issuer: der_name(issuer.value),
            serial: serial.value.iter().copied().take(64).collect(),
        },
        issuer: issuer.value.to_vec(),
        serial: serial.value.iter().copied().take(64).collect(),
        subject_key_identifier: parse_subject_key_identifier(&tbs, index + 6),
        rsa_key,
        key_algorithm_oid,
    })
}

/// Summarise an X.509 certificate from its DER element.
fn parse_x509(element: &DerElement<'_>) -> Option<X509Certificate> {
    parse_x509_details(element).map(|details| details.summary)
}

/// Summarise one SignerInfo.
fn parse_signer_info(element: &DerElement<'_>) -> Option<SignerInfo> {
    if element.tag != 0x30 {
        return None;
    }
    let mut signer = SignerInfo::default();
    match der_child(element, 1) {
        Some(sid) if sid.tag == 0x30 => {
            if let Some(issuer) = der_child(&sid, 0) {
                signer.issuer = Some(der_name(issuer.value));
            }
            if let Some(serial) = der_child(&sid, 1) {
                signer.serial = Some(serial.value.iter().copied().take(64).collect());
            }
        }
        Some(sid) if sid.tag == 0x80 => {
            signer.subject_key_identifier = Some(sid.value.iter().copied().take(64).collect());
        }
        _ => {}
    }
    if let Some(digest) = der_child(element, 2) {
        signer.digest_algorithm = algorithm_name(digest.value);
    }
    let mut index = 3;
    let mut next = der_child(element, index)?;
    if next.tag == 0xA0 {
        index += 1;
        next = der_child(element, index)?;
    }
    signer.signature_algorithm = algorithm_name(next.value);
    Some(signer)
}

/// Summarise a PKCS#7 SignedData blob as used by Authenticode.
fn parse_pkcs7_signed_data(blob: &[u8]) -> Option<SignedData> {
    let (content_info, _) = der_element(blob, 0)?;
    if content_info.tag != 0x30 {
        return None;
    }
    let content_type = der_child(&content_info, 0)?;
    if der_oid(content_type.value).as_deref() != Some("1.2.840.113549.1.7.2") {
        return None;
    }
    let explicit = der_child(&content_info, 1)?;
    if explicit.tag != 0xA0 {
        return None;
    }
    let signed_data = der_child(&explicit, 0)?;
    if signed_data.tag != 0x30 {
        return None;
    }

    let mut summary = SignedData::default();
    if let Some(set) = der_child(&signed_data, 1) {
        for algorithm in set.children().take(16) {
            if let Some(name) = algorithm_name(algorithm.value) {
                summary.digest_algorithms.push(name);
            }
        }
    }

    // The encapsulated content: SPC_INDIRECT_DATA for Authenticode.
    if let Some(encapsulated) = der_child(&signed_data, 2)
        && let Some(oid_element) = der_child(&encapsulated, 0)
        && let Some(oid) = der_oid(oid_element.value)
    {
        summary.encapsulated_content_type = Some(match oid_name(&oid) {
            Some(name) => name.to_string(),
            None => oid.clone(),
        });
        if oid == "1.3.6.1.4.1.311.2.1.4"
            && let Some(explicit) = der_child(&encapsulated, 1)
            && let Some(spc) = der_child(&explicit, 0)
            && let Some(digest_info) = der_child(&spc, 1)
        {
            if let Some(algorithm) = der_child(&digest_info, 0) {
                summary.image_digest_algorithm = algorithm_name(algorithm.value);
            }
            if let Some(digest) = der_child(&digest_info, 1) {
                summary.image_digest = Some(digest.value.iter().copied().take(64).collect());
            }
        }
    }

    // Certificates come in a [0] element, signer infos in the final SET.
    for child in signed_data.children().skip(3) {
        match child.tag {
            0xA0 => {
                for certificate in child.children() {
                    if summary.certificates.len() >= MAX_X509_CERTIFICATES {
                        break;
                    }
                    if let Some(certificate) = parse_x509(&certificate) {
                        summary.certificates.push(certificate);
                    }
                }
            }
            0x31 => {
                for signer in child.children() {
                    if summary.signers.len() >= MAX_SIGNER_INFOS {
                        break;
                    }
                    if let Some(signer) = parse_signer_info(&signer) {
                        summary.signers.push(signer);
                    }
                }
            }
            _ => {}
        }
    }
    Some(summary)
}

// ---------------------------------------------------------------------------
// Authenticode verification
// ---------------------------------------------------------------------------

/// The digest algorithms an Authenticode signature can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ImageDigest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl ImageDigest {
    fn from_oid(oid: &str) -> Option<Self> {
        Some(match oid {
            "1.2.840.113549.2.5" => Self::Md5,
            "1.3.14.3.2.26" => Self::Sha1,
            "2.16.840.1.101.3.4.2.1" => Self::Sha256,
            "2.16.840.1.101.3.4.2.2" => Self::Sha384,
            "2.16.840.1.101.3.4.2.3" => Self::Sha512,
            _ => return None,
        })
    }
}

/// An incremental hasher for one [`ImageDigest`].
enum ImageHasher {
    Md5(Md5),
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl ImageHasher {
    fn new(algorithm: ImageDigest) -> Self {
        match algorithm {
            ImageDigest::Md5 => Self::Md5(Md5::new()),
            ImageDigest::Sha1 => Self::Sha1(Sha1::new()),
            ImageDigest::Sha256 => Self::Sha256(Sha256::new()),
            ImageDigest::Sha384 => Self::Sha384(Sha384::new()),
            ImageDigest::Sha512 => Self::Sha512(Sha512::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Md5(hasher) => hasher.update(data),
            Self::Sha1(hasher) => hasher.update(data),
            Self::Sha256(hasher) => hasher.update(data),
            Self::Sha384(hasher) => hasher.update(data),
            Self::Sha512(hasher) => hasher.update(data),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Md5(hasher) => hasher.finalize().to_vec(),
            Self::Sha1(hasher) => hasher.finalize().to_vec(),
            Self::Sha256(hasher) => hasher.finalize().to_vec(),
            Self::Sha384(hasher) => hasher.finalize().to_vec(),
            Self::Sha512(hasher) => hasher.finalize().to_vec(),
        }
    }
}

fn hash_bytes(algorithm: ImageDigest, data: &[u8]) -> Vec<u8> {
    let mut hasher = ImageHasher::new(algorithm);
    hasher.update(data);
    hasher.finish()
}

/// Feed `bytes[start..end]` to `hasher`, skipping the excluded ranges.
/// `excluded` must be sorted by start offset.
fn hash_range(
    hasher: &mut ImageHasher,
    bytes: &[u8],
    start: usize,
    end: usize,
    excluded: &[(usize, usize)],
) {
    let mut position = start.min(bytes.len());
    let end = end.min(bytes.len());
    for &(excluded_start, excluded_end) in excluded {
        if excluded_end <= position {
            continue;
        }
        if excluded_start >= end {
            break;
        }
        if excluded_start > position {
            hasher.update(&bytes[position..excluded_start.min(end)]);
        }
        position = position.max(excluded_end);
        if position >= end {
            return;
        }
    }
    if position < end {
        hasher.update(&bytes[position..end]);
    }
}

/// One X.509 certificate of a signature, with its verification fields.
struct CertificateDetails {
    summary: X509Certificate,
    issuer: Vec<u8>,
    serial: Vec<u8>,
    subject_key_identifier: Option<Vec<u8>>,
    rsa_key: Option<RsaPublicKey>,
    /// The OID of the subject public key algorithm, when it parses.
    key_algorithm_oid: Option<String>,
}

/// One SignerInfo of a signature, with its verification fields.
#[derive(Default)]
struct SignerDetails {
    issuer: Option<Vec<u8>>,
    serial: Option<Vec<u8>>,
    subject_key_identifier: Option<Vec<u8>>,
    digest_algorithm_oid: Option<String>,
    /// The OID of the digest encryption algorithm, when it parses.
    signature_algorithm_oid: Option<String>,
    /// The authenticated attributes re-tagged as a SET, the form the
    /// signature hashes.
    signed_attributes: Option<Vec<u8>>,
    message_digest: Option<Vec<u8>>,
    encrypted_digest: Option<Vec<u8>>,
}

/// The outcome of checking one SignerInfo signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignatureCheck {
    Valid,
    Invalid,
    /// The signer uses an algorithm with no primitive in tree (ECDSA,
    /// RSA-PSS, an unknown digest, ...).
    Unsupported,
}

/// The parsed pieces of one PKCS#7 Authenticode signature.
#[derive(Default)]
struct SignatureDetails {
    image_digest_algorithm_oid: Option<String>,
    image_digest: Option<Vec<u8>>,
    /// The DER encoding of the encapsulated SpcIndirectDataContent.
    content: Option<Vec<u8>>,
    certificates: Vec<CertificateDetails>,
    signers: Vec<SignerDetails>,
}

impl SignatureDetails {
    /// The certificate matching the first SignerInfo, or the first
    /// certificate when nothing matches.
    fn signer_certificate(&self) -> Option<&CertificateDetails> {
        let signer = self.signers.first()?;
        if let (Some(issuer), Some(serial)) = (&signer.issuer, &signer.serial)
            && let Some(certificate) = self
                .certificates
                .iter()
                .find(|certificate| &certificate.issuer == issuer && &certificate.serial == serial)
        {
            return Some(certificate);
        }
        if let Some(identifier) = &signer.subject_key_identifier
            && let Some(certificate) = self
                .certificates
                .iter()
                .find(|certificate| certificate.subject_key_identifier.as_ref() == Some(identifier))
        {
            return Some(certificate);
        }
        self.certificates.first()
    }

    /// Check the signature of the first SignerInfo: the RSA PKCS#1 v1.5
    /// signature over its signed attributes, whose messageDigest must
    /// be the digest of the encapsulated content, or over the content
    /// itself when there are no signed attributes.
    fn signature_check(&self) -> SignatureCheck {
        let Some(signer) = self.signers.first() else {
            return SignatureCheck::Invalid;
        };
        if let Some(oid) = signer.signature_algorithm_oid.as_deref()
            && !matches!(
                oid,
                "1.2.840.113549.1.1.1"
                    | "1.2.840.113549.1.1.4"
                    | "1.2.840.113549.1.1.5"
                    | "1.2.840.113549.1.1.11"
                    | "1.2.840.113549.1.1.12"
                    | "1.2.840.113549.1.1.13"
            )
        {
            // RSA-PSS, ECDSA, DSA and friends: no primitive in tree.
            return SignatureCheck::Unsupported;
        }
        let Some(certificate) = self.signer_certificate() else {
            return SignatureCheck::Invalid;
        };
        let Some(key) = certificate.rsa_key.as_ref() else {
            return if certificate.key_algorithm_oid.is_some() {
                SignatureCheck::Unsupported
            } else {
                SignatureCheck::Invalid
            };
        };
        let Some(signature) = signer.encrypted_digest.as_deref() else {
            return SignatureCheck::Invalid;
        };
        let Some(oid) = signer.digest_algorithm_oid.as_deref() else {
            return SignatureCheck::Invalid;
        };
        let Some(algorithm) = ImageDigest::from_oid(oid) else {
            return SignatureCheck::Unsupported;
        };
        let verified = match &signer.signed_attributes {
            Some(attributes) => {
                let Some(message_digest) = signer.message_digest.as_deref() else {
                    return SignatureCheck::Invalid;
                };
                let Some(content) = self.content.as_deref() else {
                    return SignatureCheck::Invalid;
                };
                if hash_bytes(algorithm, content).as_slice() != message_digest {
                    return SignatureCheck::Invalid;
                }
                let attributes_digest = hash_bytes(algorithm, attributes);
                rsa_pkcs1_verify(key, signature, oid, &attributes_digest)
            }
            None => {
                let Some(content) = self.content.as_deref() else {
                    return SignatureCheck::Invalid;
                };
                let content_digest = hash_bytes(algorithm, content);
                rsa_pkcs1_verify(key, signature, oid, &content_digest)
            }
        };
        if verified {
            SignatureCheck::Valid
        } else {
            SignatureCheck::Invalid
        }
    }
}

/// Parse the parts of a PKCS#7 SignedData blob that Authenticode
/// verification needs. Every offset and length is checked by the DER walker.
fn parse_authenticode_signature(blob: &[u8]) -> Option<SignatureDetails> {
    let (content_info, _) = der_element(blob, 0)?;
    if content_info.tag != 0x30 {
        return None;
    }
    let content_type = der_child(&content_info, 0)?;
    if der_oid(content_type.value).as_deref() != Some("1.2.840.113549.1.7.2") {
        return None;
    }
    let explicit = der_child(&content_info, 1)?;
    if explicit.tag != 0xA0 {
        return None;
    }
    let signed_data = der_child(&explicit, 0)?;
    if signed_data.tag != 0x30 {
        return None;
    }

    let mut details = SignatureDetails::default();
    if let Some(encapsulated) = der_child(&signed_data, 2)
        && let Some(oid_element) = der_child(&encapsulated, 0)
        && der_oid(oid_element.value).as_deref() == Some("1.3.6.1.4.1.311.2.1.4")
        && let Some(explicit) = der_child(&encapsulated, 1)
        && let Some(spc) = der_child(&explicit, 0)
    {
        if spc.value.len() <= MAX_SPC_CONTENT {
            details.content = Some(der_encode(spc.tag, spc.value));
        }
        if let Some(digest_info) = der_child(&spc, 1) {
            if let Some(algorithm) = der_child(&digest_info, 0) {
                details.image_digest_algorithm_oid = algorithm_oid(algorithm.value);
            }
            if let Some(digest) = der_child(&digest_info, 1)
                && digest.tag == 0x04
                && digest.value.len() <= MAX_DIGEST_BYTES
            {
                details.image_digest = Some(digest.value.to_vec());
            }
        }
    }

    for child in signed_data.children().skip(3) {
        match child.tag {
            0xA0 => {
                for certificate in child.children() {
                    if details.certificates.len() >= MAX_X509_CERTIFICATES {
                        break;
                    }
                    if let Some(parsed) = parse_certificate_details(&certificate) {
                        details.certificates.push(parsed);
                    }
                }
            }
            0x31 => {
                for signer in child.children() {
                    if details.signers.len() >= MAX_SIGNER_INFOS {
                        break;
                    }
                    if let Some(signer) = parse_signer_details(&signer) {
                        details.signers.push(signer);
                    }
                }
            }
            _ => {}
        }
    }
    Some(details)
}

fn parse_certificate_details(element: &DerElement<'_>) -> Option<CertificateDetails> {
    let details = parse_x509_details(element)?;
    Some(CertificateDetails {
        summary: details.summary,
        issuer: details.issuer,
        serial: details.serial,
        subject_key_identifier: details.subject_key_identifier,
        rsa_key: details.rsa_key,
        key_algorithm_oid: details.key_algorithm_oid,
    })
}

/// Parse the first SignerInfo's identifier, digest algorithm, signed
/// attributes and encrypted digest.
fn parse_signer_details(element: &DerElement<'_>) -> Option<SignerDetails> {
    if element.tag != 0x30 {
        return None;
    }
    let mut details = SignerDetails::default();
    match der_child(element, 1) {
        Some(identifier) if identifier.tag == 0x30 => {
            if let Some(issuer) = der_child(&identifier, 0) {
                details.issuer = Some(issuer.value.to_vec());
            }
            if let Some(serial) = der_child(&identifier, 1) {
                details.serial = Some(serial.value.iter().copied().take(64).collect());
            }
        }
        Some(identifier) if identifier.tag == 0x80 => {
            details.subject_key_identifier =
                Some(identifier.value.iter().copied().take(64).collect());
        }
        _ => {}
    }
    if let Some(digest) = der_child(element, 2) {
        details.digest_algorithm_oid = algorithm_oid(digest.value);
    }
    let mut index = 3;
    let mut next = der_child(element, index)?;
    if next.tag == 0xA0 {
        details.signed_attributes = Some(der_encode(0x31, next.value));
        for attribute in next.children() {
            let Some(kind) = der_child(&attribute, 0) else {
                continue;
            };
            if der_oid(kind.value).as_deref() != Some("1.2.840.113549.1.9.4") {
                continue;
            }
            let Some(values) = der_child(&attribute, 1) else {
                continue;
            };
            if let Some(value) = values.children().next()
                && value.tag == 0x04
                && value.value.len() <= MAX_DIGEST_BYTES
            {
                details.message_digest = Some(value.value.to_vec());
            }
            break;
        }
        index += 1;
        next = der_child(element, index)?;
    }
    if next.tag != 0x30 {
        return None;
    }
    details.signature_algorithm_oid = algorithm_oid(next.value);
    if let Some(encrypted) = der_child(element, index + 1)
        && encrypted.tag == 0x04
        && encrypted.value.len() <= MAX_RSA_BYTES
    {
        details.encrypted_digest = Some(encrypted.value.to_vec());
    }
    Some(details)
}

/// The subjectKeyIdentifier extension of a TBSCertificate, when present.
fn parse_subject_key_identifier(tbs: &DerElement<'_>, start: usize) -> Option<Vec<u8>> {
    let extensions = tbs.children().skip(start).find(|child| child.tag == 0xA3)?;
    let sequence = der_child(&extensions, 0)?;
    for extension in sequence.children() {
        let Some(oid) = der_child(&extension, 0) else {
            continue;
        };
        if der_oid(oid.value).as_deref() != Some("2.5.29.14") {
            continue;
        }
        let mut value = der_child(&extension, 1)?;
        if value.tag == 0x01 {
            value = der_child(&extension, 2)?;
        }
        if value.tag != 0x04 {
            return None;
        }
        let (identifier, _) = der_element(value.value, 0)?;
        if identifier.tag != 0x04 {
            return None;
        }
        return Some(identifier.value.iter().copied().take(64).collect());
    }
    None
}

/// The RSA public key of a SubjectPublicKeyInfo, when it holds one.
fn parse_rsa_public_key(spki: &DerElement<'_>) -> Option<RsaPublicKey> {
    if spki.tag != 0x30 {
        return None;
    }
    let algorithm = der_child(spki, 0)?;
    if algorithm_oid(algorithm.value).as_deref() != Some("1.2.840.113549.1.1.1") {
        return None;
    }
    let bit_string = der_child(spki, 1)?;
    if bit_string.tag != 0x03 || bit_string.value.first() != Some(&0) {
        return None;
    }
    let (key, _) = der_element(bit_string.value, 1)?;
    if key.tag != 0x30 {
        return None;
    }
    let modulus = der_child(&key, 0)?;
    let exponent = der_child(&key, 1)?;
    if modulus.tag != 0x02 || exponent.tag != 0x02 {
        return None;
    }
    let modulus = positive_integer(modulus.value)?;
    let exponent = positive_integer(exponent.value)?;
    if modulus.len() > MAX_RSA_BYTES {
        return None;
    }
    let modulus = limbs_from_be_bytes(modulus);
    let exponent = limbs_from_be_bytes(exponent);
    let modulus_bits = bit_length(&modulus);
    if modulus_bits < 512 || modulus.first().is_none_or(|limb| limb & 1 == 0) {
        return None;
    }
    if exponent.is_empty()
        || exponent[0] & 1 == 0
        || (exponent.len() == 1 && exponent[0] == 1)
        || exponent.len() > modulus.len()
        || bit_length(&exponent) > modulus_bits
        || compare_limbs(&exponent, &modulus) != Ordering::Less
    {
        return None;
    }
    Some(RsaPublicKey {
        modulus,
        exponent,
        modulus_len: modulus_bits.div_ceil(8),
    })
}

/// Strip the DER INTEGER sign padding, rejecting a negative value.
fn positive_integer(value: &[u8]) -> Option<&[u8]> {
    if value.first()? & 0x80 != 0 {
        return None;
    }
    let start = value.iter().position(|byte| *byte != 0)?;
    Some(&value[start..])
}

/// An RSA public key from a signer certificate.
struct RsaPublicKey {
    /// Little-endian 64-bit limbs of the modulus.
    modulus: Vec<u64>,
    /// Little-endian 64-bit limbs of the public exponent.
    exponent: Vec<u64>,
    /// The modulus length in bytes.
    modulus_len: usize,
}

/// Verify an RSA PKCS#1 v1.5 signature over `digest`, made with `oid`.
fn rsa_pkcs1_verify(key: &RsaPublicKey, signature: &[u8], oid: &str, digest: &[u8]) -> bool {
    if signature.len() != key.modulus_len {
        return false;
    }
    let value = limbs_from_be_bytes(signature);
    if compare_limbs(&value, &key.modulus) != Ordering::Less {
        return false;
    }
    let Some(montgomery) = Montgomery::new(key.modulus.clone()) else {
        return false;
    };
    let message = montgomery.pow(&value, &key.exponent);
    let encoded = limbs_to_be_bytes(&message, key.modulus_len);
    if encoded.len() != key.modulus_len || encoded.first() != Some(&0) || encoded.get(1) != Some(&1)
    {
        return false;
    }
    let mut index = 2;
    while encoded.get(index) == Some(&0xFF) {
        index += 1;
    }
    if index < 10 || encoded.get(index) != Some(&0) {
        return false;
    }
    let Some((digest_info, end)) = der_element(&encoded, index + 1) else {
        return false;
    };
    if end != encoded.len() || digest_info.tag != 0x30 {
        return false;
    }
    let Some(algorithm) = der_child(&digest_info, 0) else {
        return false;
    };
    if algorithm_oid(algorithm.value).as_deref() != Some(oid) {
        return false;
    }
    let Some(signed) = der_child(&digest_info, 1) else {
        return false;
    };
    signed.tag == 0x04 && signed.value == digest
}

/// Montgomery arithmetic modulo an odd modulus, over little-endian 64-bit
/// limbs: `mul` computes `a * b * R^-1 mod n` for `R = 2^(64 * limbs)`.
struct Montgomery {
    modulus: Vec<u64>,
    /// `-n^-1 mod 2^64`.
    inverse: u64,
}

impl Montgomery {
    fn new(modulus: Vec<u64>) -> Option<Self> {
        let lowest = *modulus.first()?;
        if lowest & 1 == 0 || modulus.len() > MAX_RSA_BYTES / 8 {
            return None;
        }
        let mut inverse = 1u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(lowest.wrapping_mul(inverse)));
        }
        Some(Self {
            modulus,
            inverse: inverse.wrapping_neg(),
        })
    }

    fn length(&self) -> usize {
        self.modulus.len()
    }

    /// `R^2 mod n`, by doubling one bit at a time.
    fn r2(&self) -> Vec<u64> {
        let mut value = vec![0u64; self.length()];
        value[0] = 1;
        for _ in 0..128 * self.length() {
            let mut doubled = value.clone();
            add_limbs(&mut doubled, &value);
            if compare_limbs(&doubled, &self.modulus) != Ordering::Less {
                sub_limbs(&mut doubled, &self.modulus);
                normalize_limbs(&mut doubled);
            }
            value = doubled;
        }
        value
    }

    /// Coarsely integrated operand scanning (CIOS) Montgomery product.
    fn mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let modulus = &self.modulus;
        let length = modulus.len();
        let mut accumulator = vec![0u64; length + 2];
        for index in 0..length {
            let factor = b.get(index).copied().unwrap_or(0);
            let mut carry = 0u128;
            for (position, word) in accumulator[..length].iter_mut().enumerate() {
                let limb = a.get(position).copied().unwrap_or(0);
                let sum = *word as u128 + (limb as u128) * (factor as u128) + carry;
                *word = sum as u64;
                carry = sum >> 64;
            }
            let sum = accumulator[length] as u128 + carry;
            accumulator[length] = sum as u64;
            accumulator[length + 1] = (sum >> 64) as u64;

            let multiplier = accumulator[0].wrapping_mul(self.inverse);
            let sum = accumulator[0] as u128 + (multiplier as u128) * (modulus[0] as u128);
            let mut carry = sum >> 64;
            for position in 1..length {
                let sum = accumulator[position] as u128
                    + (multiplier as u128) * (modulus[position] as u128)
                    + carry;
                accumulator[position - 1] = sum as u64;
                carry = sum >> 64;
            }
            let sum = accumulator[length] as u128 + carry;
            accumulator[length - 1] = sum as u64;
            accumulator[length] = accumulator[length + 1] + (sum >> 64) as u64;
        }
        let mut result = accumulator[..=length].to_vec();
        if compare_limbs(&result, modulus) != Ordering::Less {
            sub_limbs(&mut result, modulus);
            normalize_limbs(&mut result);
        }
        result.truncate(length);
        result
    }

    /// `base^exponent mod n`; `base` must be below the modulus.
    fn pow(&self, base: &[u64], exponent: &[u64]) -> Vec<u64> {
        let length = self.length();
        let r2 = self.r2();
        let mut one = vec![0u64; length];
        one[0] = 1;
        let base = self.mul(&pad_limbs(base, length), &r2);
        let mut accumulator = self.mul(&one, &r2);
        for bit in (0..bit_length(exponent)).rev() {
            accumulator = self.mul(&accumulator, &accumulator);
            if bit_set(exponent, bit) {
                accumulator = self.mul(&accumulator, &base);
            }
        }
        self.mul(&accumulator, &one)
    }
}

/// `left += right`, growing `left` by a limb on carry.
fn add_limbs(left: &mut Vec<u64>, right: &[u64]) {
    let length = left.len().max(right.len());
    left.resize(length, 0);
    let mut carry = 0u64;
    for index in 0..length {
        let rhs = right.get(index).copied().unwrap_or(0);
        let (sum, first) = left[index].overflowing_add(rhs);
        let (sum, second) = sum.overflowing_add(carry);
        left[index] = sum;
        carry = u64::from(first) + u64::from(second);
    }
    if carry != 0 {
        left.push(carry);
    }
}

/// `left -= right`; the caller has checked that `left >= right`.
fn sub_limbs(left: &mut [u64], right: &[u64]) {
    let mut borrow = 0u64;
    for (index, limb) in left.iter_mut().enumerate() {
        let rhs = right.get(index).copied().unwrap_or(0);
        let (difference, first) = limb.overflowing_sub(rhs);
        let (difference, second) = difference.overflowing_sub(borrow);
        *limb = difference;
        borrow = u64::from(first) + u64::from(second);
    }
    debug_assert_eq!(borrow, 0);
}

/// Drop high zero limbs.
fn normalize_limbs(limbs: &mut Vec<u64>) {
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
}

/// Compare two limb slices by value.
fn compare_limbs(left: &[u64], right: &[u64]) -> Ordering {
    let left_length = left
        .iter()
        .rposition(|limb| *limb != 0)
        .map_or(0, |index| index + 1);
    let right_length = right
        .iter()
        .rposition(|limb| *limb != 0)
        .map_or(0, |index| index + 1);
    match left_length.cmp(&right_length) {
        Ordering::Equal => left[..left_length]
            .iter()
            .rev()
            .cmp(right[..right_length].iter().rev()),
        other => other,
    }
}

/// The bit length of a limb slice.
fn bit_length(limbs: &[u64]) -> usize {
    match limbs.iter().rposition(|limb| *limb != 0) {
        Some(index) => index * 64 + (64 - limbs[index].leading_zeros() as usize),
        None => 0,
    }
}

/// Whether bit `index` is set.
fn bit_set(limbs: &[u64], index: usize) -> bool {
    limbs
        .get(index / 64)
        .is_some_and(|limb| (limb >> (index % 64)) & 1 != 0)
}

/// Big-endian bytes to little-endian 64-bit limbs without high zero limbs.
fn limbs_from_be_bytes(bytes: &[u8]) -> Vec<u64> {
    let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
    for chunk in bytes.rchunks(8) {
        let mut value = 0u64;
        for byte in chunk {
            value = (value << 8) | u64::from(*byte);
        }
        limbs.push(value);
    }
    normalize_limbs(&mut limbs);
    limbs
}

/// Big-endian bytes of `length` bytes, left-padded with zeros.
fn limbs_to_be_bytes(limbs: &[u64], length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(limbs.len() * 8);
    for limb in limbs.iter().rev() {
        bytes.extend_from_slice(&limb.to_be_bytes());
    }
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let bytes = &bytes[first..];
    if bytes.len() > length {
        return bytes.to_vec();
    }
    let mut padded = vec![0u8; length - bytes.len()];
    padded.extend_from_slice(bytes);
    padded
}

/// `limbs` as exactly `length` limbs.
fn pad_limbs(limbs: &[u64], length: usize) -> Vec<u64> {
    let mut padded = vec![0u64; length];
    let copy = limbs.len().min(length);
    padded[..copy].copy_from_slice(&limbs[..copy]);
    padded
}

/// Re-encode an element's tag and value as canonical DER.
fn der_encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(value.len() + 6);
    encoded.push(tag);
    let length = value.len();
    if length < 0x80 {
        encoded.push(length as u8);
    } else {
        let bytes = (length as u64).to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        encoded.push(0x80 | (bytes.len() - first) as u8);
        encoded.extend_from_slice(&bytes[first..]);
    }
    encoded.extend_from_slice(value);
    encoded
}

/// The dotted OID of an AlgorithmIdentifier's contents.
fn algorithm_oid(value: &[u8]) -> Option<String> {
    let oid_element = DerIter {
        data: value,
        pos: 0,
    }
    .next()?;
    if oid_element.tag != 0x06 {
        return None;
    }
    der_oid(oid_element.value)
}

// ---------------------------------------------------------------------------
// .NET metadata
// ---------------------------------------------------------------------------

/// A coded index of the metadata tables (ECMA-335 II.24.2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodedIndex {
    TypeDefOrRef,
    HasConstant,
    HasCustomAttribute,
    HasFieldMarshal,
    HasDeclSecurity,
    MemberRefParent,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    CustomAttributeType,
    ResolutionScope,
    TypeOrMethodDef,
}

impl CodedIndex {
    /// The tables the tags select, in tag order, for the indexes without
    /// reserved tags.
    fn tables(self) -> &'static [u8] {
        match self {
            Self::TypeDefOrRef => &[2, 1, 27],
            Self::HasConstant => &[4, 8, 23],
            Self::HasCustomAttribute => &[
                6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43,
            ],
            Self::HasFieldMarshal => &[4, 8],
            Self::HasDeclSecurity => &[2, 6, 32],
            Self::MemberRefParent => &[2, 1, 26, 6, 27],
            Self::HasSemantics => &[20, 23],
            Self::MethodDefOrRef => &[6, 10],
            Self::MemberForwarded => &[4, 6],
            Self::Implementation => &[38, 35, 39],
            Self::CustomAttributeType => &[6, 10],
            Self::ResolutionScope => &[0, 26, 35, 1],
            Self::TypeOrMethodDef => &[2, 6],
        }
    }

    /// The number of tag bits.
    fn tag_bits(self) -> u32 {
        match self {
            Self::HasCustomAttribute => 5,
            Self::MemberRefParent | Self::CustomAttributeType => 3,
            Self::TypeDefOrRef
            | Self::HasConstant
            | Self::HasDeclSecurity
            | Self::Implementation
            | Self::ResolutionScope => 2,
            Self::HasFieldMarshal
            | Self::HasSemantics
            | Self::MethodDefOrRef
            | Self::MemberForwarded
            | Self::TypeOrMethodDef => 1,
        }
    }

    /// The table selected by `tag`, or `None` for a reserved tag.
    fn table(self, tag: usize) -> Option<u8> {
        match self {
            Self::CustomAttributeType => match tag {
                2 => Some(6),
                3 => Some(10),
                _ => None,
            },
            _ => self.tables().get(tag).copied(),
        }
    }
}

/// One column of a metadata table row (ECMA-335 II.22).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Column {
    U8,
    U16,
    U32,
    Str,
    Guid,
    Blob,
    Table(u8),
    Coded(CodedIndex),
}

/// The columns of one metadata table row, in stream order.
fn table_schema(table: u8) -> Option<&'static [Column]> {
    use Column::*;
    Some(match table {
        0x00 => &[U16, Str, Guid, Guid, Guid],
        0x01 => &[Coded(CodedIndex::ResolutionScope), Str, Str],
        0x02 => &[
            U32,
            Str,
            Str,
            Coded(CodedIndex::TypeDefOrRef),
            Table(4),
            Table(6),
        ],
        0x03 => &[Table(4)],
        0x04 => &[U16, Str, Blob],
        0x05 => &[Table(6)],
        0x06 => &[U32, U16, U16, Str, Blob, Table(8)],
        0x07 => &[Table(8)],
        0x08 => &[U16, U16, Str],
        0x09 => &[Table(2), Coded(CodedIndex::TypeDefOrRef)],
        0x0A => &[Coded(CodedIndex::MemberRefParent), Str, Blob],
        0x0B => &[U8, U8, Coded(CodedIndex::HasConstant), Blob],
        0x0C => &[
            Coded(CodedIndex::HasCustomAttribute),
            Coded(CodedIndex::CustomAttributeType),
            Blob,
        ],
        0x0D => &[Coded(CodedIndex::HasFieldMarshal), Blob],
        0x0E => &[U16, Coded(CodedIndex::HasDeclSecurity), Blob],
        0x0F => &[U16, U32, Table(2)],
        0x10 => &[U32, Table(4)],
        0x11 => &[Blob],
        0x12 => &[Table(2), Table(20)],
        0x13 => &[Table(20)],
        0x14 => &[U16, Str, Coded(CodedIndex::TypeDefOrRef)],
        0x15 => &[Table(2), Table(23)],
        0x16 => &[Table(23)],
        0x17 => &[U16, Str, Blob],
        0x18 => &[U16, Table(6), Coded(CodedIndex::HasSemantics)],
        0x19 => &[
            Table(2),
            Coded(CodedIndex::MethodDefOrRef),
            Coded(CodedIndex::MethodDefOrRef),
        ],
        0x1A => &[Str],
        0x1B => &[Blob],
        0x1C => &[U16, Coded(CodedIndex::MemberForwarded), Str, Table(26)],
        0x1D => &[U32, Table(4)],
        0x1E => &[U32, U32],
        0x1F => &[U32],
        0x20 => &[U32, U16, U16, U16, U16, U32, Blob, Str, Str],
        0x21 => &[U32],
        0x22 => &[U32, U32, U32],
        0x23 => &[U16, U16, U16, U16, U32, Blob, Str, Str, Blob],
        0x24 => &[U32, Table(35)],
        0x25 => &[U32, U32, U32, Table(35)],
        0x26 => &[U32, Str, Blob],
        0x27 => &[U32, U32, Str, Str, Coded(CodedIndex::Implementation)],
        0x28 => &[U32, U32, Str, Coded(CodedIndex::Implementation)],
        0x29 => &[Table(2), Table(2)],
        0x2A => &[U16, U16, Coded(CodedIndex::TypeOrMethodDef), Str],
        0x2B => &[Coded(CodedIndex::MethodDefOrRef), Blob],
        0x2C => &[Table(42), Coded(CodedIndex::TypeDefOrRef)],
        _ => return None,
    })
}

/// The tables stream header: row counts, heap index sizes and row offsets.
struct TableLayout {
    rows: [u32; 64],
    string_index: usize,
    guid_index: usize,
    blob_index: usize,
    /// Offset of each table's rows from the start of the tables stream.
    offsets: [usize; 64],
}

impl TableLayout {
    /// The size of a simple table index.
    fn table_index(&self, table: u8) -> usize {
        if self.rows.get(table as usize).copied().unwrap_or(0) < 0x1_0000 {
            2
        } else {
            4
        }
    }

    /// The size of a coded index.
    fn coded_index(&self, coded: CodedIndex) -> usize {
        let max = coded
            .tables()
            .iter()
            .map(|table| self.rows.get(*table as usize).copied().unwrap_or(0))
            .max()
            .unwrap_or(0);
        if max < (1 << (16 - coded.tag_bits())) {
            2
        } else {
            4
        }
    }

    /// The size of one column.
    fn column_size(&self, column: Column) -> usize {
        match column {
            Column::U8 => 1,
            Column::U16 => 2,
            Column::U32 => 4,
            Column::Str => self.string_index,
            Column::Guid => self.guid_index,
            Column::Blob => self.blob_index,
            Column::Table(table) => self.table_index(table),
            Column::Coded(coded) => self.coded_index(coded),
        }
    }

    /// The size of one row of `table`.
    fn row_size(&self, table: u8) -> Option<usize> {
        table_schema(table)?
            .iter()
            .try_fold(0usize, |size, column| {
                size.checked_add(self.column_size(*column))
            })
    }
}

/// Read `count` bytes at `position`, advancing it.
fn take<'a>(data: &'a [u8], position: &mut usize, count: usize) -> Result<&'a [u8], DotnetError> {
    let end = position.checked_add(count).ok_or(DotnetError::Truncated {
        context: "metadata tables",
    })?;
    let slice = data.get(*position..end).ok_or(DotnetError::Truncated {
        context: "metadata tables",
    })?;
    *position = end;
    Ok(slice)
}

fn take_u8(data: &[u8], position: &mut usize) -> Result<u8, DotnetError> {
    Ok(take(data, position, 1)?[0])
}

fn take_u32(data: &[u8], position: &mut usize) -> Result<u32, DotnetError> {
    let bytes = take(data, position, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn take_u64(data: &[u8], position: &mut usize) -> Result<u64, DotnetError> {
    let bytes = take(data, position, 8)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// Parse the `#~` or `#-` tables stream header and lay out its rows.
fn parse_table_layout(data: &[u8], uncompressed: bool) -> Result<TableLayout, DotnetError> {
    let mut position = 0usize;
    let _reserved = take_u32(data, &mut position)?;
    let _major = take_u8(data, &mut position)?;
    let _minor = take_u8(data, &mut position)?;
    let heap_sizes = take_u8(data, &mut position)?;
    let _reserved2 = take_u8(data, &mut position)?;
    let valid = take_u64(data, &mut position)?;
    let _sorted = take_u64(data, &mut position)?;
    if uncompressed {
        let _extra = take_u32(data, &mut position)?;
    }
    let mut layout = TableLayout {
        rows: [0; 64],
        string_index: if heap_sizes & 0x01 != 0 { 4 } else { 2 },
        guid_index: if heap_sizes & 0x02 != 0 { 4 } else { 2 },
        blob_index: if heap_sizes & 0x04 != 0 { 4 } else { 2 },
        offsets: [0; 64],
    };
    for table in 0..64 {
        if valid & (1u64 << table) == 0 {
            continue;
        }
        let rows = take_u32(data, &mut position)?;
        if rows as usize > MAX_DOTNET_ROWS {
            return Err(DotnetError::TooManyEntries {
                context: "metadata table rows",
                limit: MAX_DOTNET_ROWS,
            });
        }
        layout.rows[table] = rows;
    }
    for table in 0..64u8 {
        let rows = layout.rows[table as usize] as usize;
        if rows == 0 {
            continue;
        }
        let row_size = layout.row_size(table).ok_or(DotnetError::BadTable {
            table: "metadata tables",
            reason: "unknown table",
        })?;
        layout.offsets[table as usize] = position;
        position = rows
            .checked_mul(row_size)
            .and_then(|size| position.checked_add(size))
            .ok_or(DotnetError::Truncated {
                context: "metadata tables",
            })?;
    }
    if position > data.len() {
        return Err(DotnetError::Truncated {
            context: "metadata tables",
        });
    }
    Ok(layout)
}

/// The tables stream with its heaps.
struct Tables<'a> {
    data: &'a [u8],
    layout: TableLayout,
    strings: &'a [u8],
    blobs: &'a [u8],
}

impl<'a> Tables<'a> {
    fn rows(&self, table: u8) -> u32 {
        self.layout.rows.get(table as usize).copied().unwrap_or(0)
    }

    /// A reader for row `index` (1-based) of `table`.
    fn row(&self, table: u8, index: u32) -> Result<RowReader<'_>, DotnetError> {
        if index == 0 || index > self.rows(table) {
            return Err(DotnetError::BadTable {
                table: "metadata row",
                reason: "row out of range",
            });
        }
        let row_size = self.layout.row_size(table).ok_or(DotnetError::BadTable {
            table: "metadata tables",
            reason: "unknown table",
        })?;
        let start = self
            .layout
            .offsets
            .get(table as usize)
            .copied()
            .unwrap_or(0)
            + (index as usize - 1) * row_size;
        let end = start.checked_add(row_size).ok_or(DotnetError::Truncated {
            context: "metadata row",
        })?;
        if end > self.data.len() {
            return Err(DotnetError::Truncated {
                context: "metadata row",
            });
        }
        Ok(RowReader {
            data: self.data,
            position: start,
            end,
            layout: &self.layout,
            strings: self.strings,
            blobs: self.blobs,
        })
    }
}

/// Reads the fields of one metadata table row.
struct RowReader<'a> {
    data: &'a [u8],
    position: usize,
    end: usize,
    layout: &'a TableLayout,
    strings: &'a [u8],
    blobs: &'a [u8],
}

impl<'a> RowReader<'a> {
    fn bytes(&mut self, count: usize) -> Result<&'a [u8], DotnetError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(DotnetError::Truncated {
                context: "metadata row",
            })?;
        if end > self.end {
            return Err(DotnetError::Truncated {
                context: "metadata row",
            });
        }
        let bytes = self
            .data
            .get(self.position..end)
            .ok_or(DotnetError::Truncated {
                context: "metadata row",
            })?;
        self.position = end;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16, DotnetError> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, DotnetError> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// An index of `size` bytes.
    fn index(&mut self, size: usize) -> Result<u32, DotnetError> {
        match size {
            2 => self.u16().map(u32::from),
            4 => self.u32(),
            _ => Err(DotnetError::BadTable {
                table: "metadata row",
                reason: "bad index size",
            }),
        }
    }

    /// A simple table index.
    fn table_index(&mut self, table: u8) -> Result<u32, DotnetError> {
        self.index(self.layout.table_index(table))
    }

    /// A coded index, as its table and 1-based row.
    fn coded_index(&mut self, coded: CodedIndex) -> Result<Option<(u8, u32)>, DotnetError> {
        let value = self.index(self.layout.coded_index(coded))?;
        let tag = (value & ((1 << coded.tag_bits()) - 1)) as usize;
        let row = value >> coded.tag_bits();
        if row == 0 {
            return Ok(None);
        }
        let table = coded.table(tag).ok_or(DotnetError::BadTable {
            table: "coded index",
            reason: "reserved tag",
        })?;
        if row > self.layout.rows.get(table as usize).copied().unwrap_or(0) {
            return Err(DotnetError::BadTable {
                table: "coded index",
                reason: "row out of range",
            });
        }
        Ok(Some((table, row)))
    }

    /// A #Strings heap string.
    fn string(&mut self) -> Result<String, DotnetError> {
        let index = self.index(self.layout.string_index)? as usize;
        heap_string(self.strings, index)
    }

    /// A #Blob heap value.
    fn blob(&mut self) -> Result<&'a [u8], DotnetError> {
        let index = self.index(self.layout.blob_index)? as usize;
        heap_blob(self.blobs, index)
    }
}

/// Read a null-terminated string from the #Strings heap.
fn heap_string(heap: &[u8], index: usize) -> Result<String, DotnetError> {
    if index == 0 {
        return Ok(String::new());
    }
    let rest = heap
        .get(index..)
        .ok_or(DotnetError::InvalidHeapIndex { heap: "#Strings" })?;
    let end = rest
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(rest.len());
    let text = &rest[..end.min(MAX_DOTNET_NAME)];
    Ok(String::from_utf8_lossy(text).into_owned())
}

/// Read a length-prefixed value from the #Blob heap.
fn heap_blob(heap: &[u8], index: usize) -> Result<&[u8], DotnetError> {
    if index == 0 {
        return Ok(&[]);
    }
    let rest = heap
        .get(index..)
        .ok_or(DotnetError::InvalidHeapIndex { heap: "#Blob" })?;
    let (length, prefix) = compressed_uint(rest).ok_or(DotnetError::BadTable {
        table: "#Blob",
        reason: "bad compressed length",
    })?;
    let start = index.checked_add(prefix).ok_or(DotnetError::BadTable {
        table: "#Blob",
        reason: "length overflow",
    })?;
    let end = start
        .checked_add(length as usize)
        .ok_or(DotnetError::BadTable {
            table: "#Blob",
            reason: "length overflow",
        })?;
    let data = heap
        .get(start..end)
        .ok_or(DotnetError::InvalidHeapIndex { heap: "#Blob" })?;
    Ok(&data[..data.len().min(MAX_DOTNET_BLOB)])
}

/// Decode an ECMA-335 compressed unsigned integer: the value and the number
/// of bytes it used.
fn compressed_uint(data: &[u8]) -> Option<(u32, usize)> {
    let first = *data.first()?;
    if first & 0x80 == 0 {
        Some((u32::from(first), 1))
    } else if first & 0xC0 == 0x80 {
        Some((u32::from(first & 0x3F) << 8 | u32::from(*data.get(1)?), 2))
    } else if first & 0xE0 == 0xC0 {
        Some((
            u32::from(first & 0x1F) << 24
                | u32::from(*data.get(1)?) << 16
                | u32::from(*data.get(2)?) << 8
                | u32::from(*data.get(3)?),
            4,
        ))
    } else {
        None
    }
}

/// One TypeRef row, as string heap indexes.
#[derive(Clone, Copy, Default)]
struct TypeNameRow {
    name: u32,
    namespace: u32,
}

/// One TypeDef row, as the fields the summary needs.
#[derive(Clone, Copy, Default)]
struct TypeDefRow {
    name: u32,
    namespace: u32,
    extends: Option<(u8, u32)>,
    field_list: u32,
    method_list: u32,
}

/// One Field row.
#[derive(Clone, Copy, Default)]
struct FieldRow<'a> {
    name: u32,
    signature: &'a [u8],
}

/// One MethodDef row.
#[derive(Clone, Copy, Default)]
struct MethodRow<'a> {
    name: u32,
    signature: &'a [u8],
}

/// One Assembly row.
#[derive(Clone, Copy, Default)]
struct AssemblyRow {
    major: u16,
    minor: u16,
    build: u16,
    revision: u16,
    flags: u32,
    name: u32,
    culture: u32,
}

/// One AssemblyRef row.
#[derive(Clone, Copy, Default)]
struct AssemblyRefRow<'a> {
    major: u16,
    minor: u16,
    build: u16,
    revision: u16,
    flags: u32,
    public_key_token: &'a [u8],
    name: u32,
    culture: u32,
}

/// One ManifestResource row.
#[derive(Clone, Copy, Default)]
struct ResourceRow {
    offset: u32,
    flags: u32,
    name: u32,
    implementation: Option<(u8, u32)>,
}

/// The decoded metadata table rows the summary is built from.
#[derive(Default)]
struct RawTables<'a> {
    strings: &'a [u8],
    type_refs: Vec<TypeNameRow>,
    type_defs: Vec<TypeDefRow>,
    fields: Vec<FieldRow<'a>>,
    methods: Vec<MethodRow<'a>>,
    type_specs: Vec<&'a [u8]>,
    assemblies: Vec<AssemblyRow>,
    assembly_refs: Vec<AssemblyRefRow<'a>>,
    files: Vec<u32>,
    resources: Vec<ResourceRow>,
}

impl RawTables<'_> {
    /// The full name of `table` row `row`, or an empty string when it does
    /// not resolve.
    fn type_name(&self, table: u8, row: u32, depth: usize) -> String {
        if row == 0 {
            return String::new();
        }
        let index = row as usize - 1;
        let (namespace, name) = match table {
            0x02 => self
                .type_defs
                .get(index)
                .map(|row| (row.namespace, row.name)),
            0x01 => self
                .type_refs
                .get(index)
                .map(|row| (row.namespace, row.name)),
            0x1B => return self.type_spec_name(index, depth),
            _ => None,
        }
        .unwrap_or((0, 0));
        let namespace = heap_string(self.strings, namespace as usize).unwrap_or_default();
        let name = heap_string(self.strings, name as usize).unwrap_or_default();
        if namespace.is_empty() {
            name
        } else {
            format!("{namespace}.{name}")
        }
    }

    /// The type encoded by the TypeSpec blob at `index`.
    fn type_spec_name(&self, index: usize, depth: usize) -> String {
        if depth >= MAX_DOTNET_SIGNATURE_DEPTH {
            return "...".to_string();
        }
        let Some(blob) = self.type_specs.get(index) else {
            return String::new();
        };
        let mut reader = SignatureReader::new(blob);
        reader.depth = depth;
        reader
            .type_name(self)
            .unwrap_or_else(|| "<invalid>".to_string())
    }

    /// The type selected by a TypeDefOrRefOrSpecEncoded token.
    fn type_def_or_ref(&self, token: u32, depth: usize) -> String {
        match token & 3 {
            0 => self.type_name(0x02, token >> 2, depth),
            1 => self.type_name(0x01, token >> 2, depth),
            2 => self.type_name(0x1B, token >> 2, depth),
            _ => "<invalid>".to_string(),
        }
    }
}

/// Decode the table rows the summary needs. Every listed table is read in
/// full, so its indexes are validated; the rest were bounded by the layout.
fn decode_tables<'a>(tables: &'a Tables<'a>) -> Result<RawTables<'a>, DotnetError> {
    let mut raw = RawTables {
        strings: tables.strings,
        ..RawTables::default()
    };
    for table in 0..64u8 {
        let rows = tables.rows(table);
        if rows == 0 {
            continue;
        }
        match table {
            0x00 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _generation = row.u16()?;
                    let _name = row.string()?;
                    for _ in 0..3 {
                        row.index(tables.layout.guid_index)?;
                    }
                }
            }
            0x01 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _scope = row.coded_index(CodedIndex::ResolutionScope)?;
                    let name = row.index(tables.layout.string_index)?;
                    let namespace = row.index(tables.layout.string_index)?;
                    raw.type_refs.push(TypeNameRow { name, namespace });
                }
            }
            0x02 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _flags = row.u32()?;
                    let name = row.index(tables.layout.string_index)?;
                    let namespace = row.index(tables.layout.string_index)?;
                    let extends = row.coded_index(CodedIndex::TypeDefOrRef)?;
                    let field_list = row.table_index(4)?;
                    let method_list = row.table_index(6)?;
                    raw.type_defs.push(TypeDefRow {
                        name,
                        namespace,
                        extends,
                        field_list,
                        method_list,
                    });
                }
            }
            0x04 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _flags = row.u16()?;
                    let name = row.index(tables.layout.string_index)?;
                    let signature = row.blob()?;
                    raw.fields.push(FieldRow { name, signature });
                }
            }
            0x06 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _rva = row.u32()?;
                    let _impl_flags = row.u16()?;
                    let _flags = row.u16()?;
                    let name = row.index(tables.layout.string_index)?;
                    let signature = row.blob()?;
                    let _param_list = row.table_index(8)?;
                    raw.methods.push(MethodRow { name, signature });
                }
            }
            0x08 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _flags = row.u16()?;
                    let _sequence = row.u16()?;
                    let _name = row.string()?;
                }
            }
            0x09 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _class = row.table_index(2)?;
                    let _interface = row.coded_index(CodedIndex::TypeDefOrRef)?;
                }
            }
            0x0A => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _class = row.coded_index(CodedIndex::MemberRefParent)?;
                    let _name = row.string()?;
                    let _signature = row.blob()?;
                }
            }
            0x0C => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _parent = row.coded_index(CodedIndex::HasCustomAttribute)?;
                    let _kind = row.coded_index(CodedIndex::CustomAttributeType)?;
                    let _value = row.blob()?;
                }
            }
            0x1B => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    raw.type_specs.push(row.blob()?);
                }
            }
            0x20 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _hash_algorithm = row.u32()?;
                    let major = row.u16()?;
                    let minor = row.u16()?;
                    let build = row.u16()?;
                    let revision = row.u16()?;
                    let flags = row.u32()?;
                    let _public_key = row.blob()?;
                    let name = row.index(tables.layout.string_index)?;
                    let culture = row.index(tables.layout.string_index)?;
                    raw.assemblies.push(AssemblyRow {
                        major,
                        minor,
                        build,
                        revision,
                        flags,
                        name,
                        culture,
                    });
                }
            }
            0x23 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let major = row.u16()?;
                    let minor = row.u16()?;
                    let build = row.u16()?;
                    let revision = row.u16()?;
                    let flags = row.u32()?;
                    let public_key_token = row.blob()?;
                    let name = row.index(tables.layout.string_index)?;
                    let culture = row.index(tables.layout.string_index)?;
                    let _hash_value = row.blob()?;
                    raw.assembly_refs.push(AssemblyRefRow {
                        major,
                        minor,
                        build,
                        revision,
                        flags,
                        public_key_token,
                        name,
                        culture,
                    });
                }
            }
            0x26 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _flags = row.u32()?;
                    let name = row.index(tables.layout.string_index)?;
                    let _hash_value = row.blob()?;
                    raw.files.push(name);
                }
            }
            0x28 => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let offset = row.u32()?;
                    let flags = row.u32()?;
                    let name = row.index(tables.layout.string_index)?;
                    let implementation = row.coded_index(CodedIndex::Implementation)?;
                    raw.resources.push(ResourceRow {
                        offset,
                        flags,
                        name,
                        implementation,
                    });
                }
            }
            0x2A => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _number = row.u16()?;
                    let _flags = row.u16()?;
                    let _owner = row.coded_index(CodedIndex::TypeOrMethodDef)?;
                    let _name = row.string()?;
                }
            }
            0x2B => {
                for index in 1..=rows {
                    let mut row = tables.row(table, index)?;
                    let _method = row.coded_index(CodedIndex::MethodDefOrRef)?;
                    let _instantiation = row.blob()?;
                }
            }
            _ => {}
        }
    }
    Ok(raw)
}

/// A signature blob reader (ECMA-335 II.23.2).
struct SignatureReader<'a> {
    data: &'a [u8],
    position: usize,
    depth: usize,
}

impl<'a> SignatureReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            position: 0,
            depth: 0,
        }
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.position)?;
        self.position += 1;
        Some(byte)
    }

    fn compressed(&mut self) -> Option<u32> {
        let (value, used) = compressed_uint(self.data.get(self.position..)?)?;
        self.position += used;
        Some(value)
    }

    /// A method signature summary: return type and parameter types.
    fn method_signature(&mut self, raw: &RawTables<'_>) -> Option<String> {
        let convention = self.byte()?;
        if convention & 0x0F == 0x06 {
            return self.type_name(raw);
        }
        if convention & 0x10 != 0 {
            let _generic_parameters = self.compressed()?;
        }
        let parameter_count = self.compressed()?.min(MAX_DOTNET_PARAMS as u32) as usize;
        let return_type = self.type_name(raw)?;
        let mut parameters = Vec::with_capacity(parameter_count);
        for _ in 0..parameter_count {
            parameters.push(self.type_name(raw)?);
        }
        Some(format!("{return_type} ({})", parameters.join(", ")))
    }

    fn type_name(&mut self, raw: &RawTables<'_>) -> Option<String> {
        if self.depth >= MAX_DOTNET_SIGNATURE_DEPTH {
            return Some("...".to_string());
        }
        self.depth += 1;
        let name = self.type_name_inner(raw);
        self.depth -= 1;
        name
    }

    fn type_name_inner(&mut self, raw: &RawTables<'_>) -> Option<String> {
        let code = self.byte()?;
        Some(match code {
            0x01 => "void".to_string(),
            0x02 => "System.Boolean".to_string(),
            0x03 => "System.Char".to_string(),
            0x04 => "System.SByte".to_string(),
            0x05 => "System.Byte".to_string(),
            0x06 => "System.Int16".to_string(),
            0x07 => "System.UInt16".to_string(),
            0x08 => "System.Int32".to_string(),
            0x09 => "System.UInt32".to_string(),
            0x0A => "System.Int64".to_string(),
            0x0B => "System.UInt64".to_string(),
            0x0C => "System.Single".to_string(),
            0x0D => "System.Double".to_string(),
            0x0E => "System.String".to_string(),
            0x0F => format!("{}*", self.type_name(raw)?),
            0x10 => format!("ref {}", self.type_name(raw)?),
            0x11 | 0x12 => {
                let token = self.compressed()?;
                raw.type_def_or_ref(token, self.depth)
            }
            0x13 => format!("!{}", self.compressed()?),
            0x14 => {
                let element = self.type_name(raw)?;
                let rank = self.compressed()?.max(1) as usize;
                let sizes = self.compressed()?.min(64);
                for _ in 0..sizes {
                    self.compressed()?;
                }
                let bounds = self.compressed()?.min(64);
                for _ in 0..bounds {
                    self.compressed()?;
                }
                format!("{element}[{}]", ",".repeat(rank - 1))
            }
            0x15 => {
                let base = self.type_name(raw)?;
                let count = self.compressed()?.min(MAX_DOTNET_PARAMS as u32) as usize;
                let mut arguments = Vec::with_capacity(count);
                for _ in 0..count {
                    arguments.push(self.type_name(raw)?);
                }
                format!("{base}<{}>", arguments.join(", "))
            }
            0x16 => "System.TypedReference".to_string(),
            0x18 => "System.IntPtr".to_string(),
            0x19 => "System.UIntPtr".to_string(),
            0x1B => {
                let signature = self.method_signature(raw).unwrap_or_default();
                format!("fnptr {signature}")
            }
            0x1C => "System.Object".to_string(),
            0x1D => format!("{}[]", self.type_name(raw)?),
            0x1E => format!("!!{}", self.compressed()?),
            0x1F | 0x20 | 0x45 => {
                let _token = self.compressed()?;
                self.type_name(raw)?
            }
            _ => format!("<0x{code:02X}>"),
        })
    }
}

/// The type of a field signature.
fn summarize_field_signature(signature: &[u8], raw: &RawTables<'_>) -> String {
    let mut reader = SignatureReader::new(signature);
    let Some(convention) = reader.byte() else {
        return "<invalid>".to_string();
    };
    if convention & 0x0F != 0x06 {
        return "<invalid>".to_string();
    }
    reader
        .type_name(raw)
        .unwrap_or_else(|| "<invalid>".to_string())
}

/// The return type and parameter types of a method signature.
fn summarize_method_signature(signature: &[u8], raw: &RawTables<'_>) -> String {
    let mut reader = SignatureReader::new(signature);
    reader
        .method_signature(raw)
        .unwrap_or_else(|| "<invalid>".to_string())
}

fn assembly_version_string(major: u16, minor: u16, build: u16, revision: u16) -> String {
    format!("{major}.{minor}.{build}.{revision}")
}

/// Build the public summary from the decoded rows.
fn summarize(raw: &RawTables<'_>, metadata: &mut DotnetMetadata) -> Result<(), DotnetError> {
    let strings = raw.strings;
    if let Some(assembly) = raw.assemblies.first() {
        metadata.assembly = Some(DotnetAssembly {
            name: heap_string(strings, assembly.name as usize)?,
            version: assembly_version_string(
                assembly.major,
                assembly.minor,
                assembly.build,
                assembly.revision,
            ),
            culture: heap_string(strings, assembly.culture as usize)?,
            flags: assembly.flags,
        });
    }
    for reference in raw.assembly_refs.iter().take(MAX_DOTNET_REFERENCES) {
        metadata.references.push(DotnetAssemblyRef {
            name: heap_string(strings, reference.name as usize)?,
            version: assembly_version_string(
                reference.major,
                reference.minor,
                reference.build,
                reference.revision,
            ),
            culture: heap_string(strings, reference.culture as usize)?,
            flags: reference.flags,
            public_key_token: (!reference.public_key_token.is_empty())
                .then(|| reference.public_key_token.to_vec()),
        });
    }
    for (index, type_def) in raw.type_defs.iter().enumerate().take(MAX_DOTNET_TYPES) {
        let mut dotnet_type = DotnetType {
            namespace: heap_string(strings, type_def.namespace as usize)?,
            name: heap_string(strings, type_def.name as usize)?,
            base_type: type_def
                .extends
                .map(|(table, row)| raw.type_name(table, row, 0))
                .filter(|name| !name.is_empty()),
            ..DotnetType::default()
        };
        let field_start = type_def.field_list.max(1) as usize;
        let field_end = raw
            .type_defs
            .get(index + 1)
            .map_or(raw.fields.len() + 1, |next| next.field_list as usize)
            .max(field_start)
            .min(raw.fields.len() + 1);
        for field_index in field_start..field_end.min(field_start + MAX_DOTNET_MEMBERS) {
            let Some(field) = raw.fields.get(field_index - 1) else {
                continue;
            };
            dotnet_type.fields.push(DotnetField {
                name: heap_string(strings, field.name as usize)?,
                signature: summarize_field_signature(field.signature, raw),
            });
        }
        let method_start = type_def.method_list.max(1) as usize;
        let method_end = raw
            .type_defs
            .get(index + 1)
            .map_or(raw.methods.len() + 1, |next| next.method_list as usize)
            .max(method_start)
            .min(raw.methods.len() + 1);
        for method_index in method_start..method_end.min(method_start + MAX_DOTNET_MEMBERS) {
            let Some(method) = raw.methods.get(method_index - 1) else {
                continue;
            };
            dotnet_type.methods.push(DotnetMethod {
                name: heap_string(strings, method.name as usize)?,
                signature: summarize_method_signature(method.signature, raw),
            });
        }
        metadata.types.push(dotnet_type);
    }
    for resource in raw.resources.iter().take(MAX_DOTNET_RESOURCES) {
        let implementation = match resource.implementation {
            None => None,
            Some((0x26, row)) => row
                .checked_sub(1)
                .and_then(|index| raw.files.get(index as usize))
                .map(|name| heap_string(strings, *name as usize))
                .transpose()?,
            Some((0x23, row)) => row
                .checked_sub(1)
                .and_then(|index| raw.assembly_refs.get(index as usize))
                .map(|reference| heap_string(strings, reference.name as usize))
                .transpose()?,
            Some((table, row)) => Some(format!("table {table} row {row}")),
        };
        metadata.resources.push(DotnetResource {
            name: heap_string(strings, resource.name as usize)?,
            offset: resource.offset,
            flags: resource.flags,
            embedded: resource.implementation.is_none(),
            implementation,
        });
    }
    Ok(())
}

/// Parse the metadata root: version string and stream headers.
fn parse_metadata_root(data: &[u8]) -> Result<(String, Vec<DotnetStream>), DotnetError> {
    if read_u32_at(data, 0) != Some(0x424A_5342) {
        return Err(DotnetError::BadSignature);
    }
    let length = read_u32_at(data, 12).ok_or(DotnetError::Truncated {
        context: "metadata root",
    })? as usize;
    if length > MAX_DOTNET_NAME {
        return Err(DotnetError::TooManyEntries {
            context: "metadata version",
            limit: MAX_DOTNET_NAME,
        });
    }
    let version_bytes = data.get(16..16 + length).ok_or(DotnetError::Truncated {
        context: "metadata version",
    })?;
    let version_end = version_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(version_bytes.len());
    let version = String::from_utf8_lossy(&version_bytes[..version_end]).into_owned();
    let mut position = 16 + length;
    let stream_count = read_u16_at(data, position + 2).ok_or(DotnetError::Truncated {
        context: "metadata root",
    })? as usize;
    position += 4;
    if stream_count > MAX_DOTNET_STREAMS {
        return Err(DotnetError::TooManyEntries {
            context: "metadata streams",
            limit: MAX_DOTNET_STREAMS,
        });
    }
    let mut streams = Vec::with_capacity(stream_count);
    for _ in 0..stream_count {
        let offset = read_u32_at(data, position).ok_or(DotnetError::Truncated {
            context: "stream header",
        })?;
        let size = read_u32_at(data, position + 4).ok_or(DotnetError::Truncated {
            context: "stream header",
        })?;
        let name_start = position + 8;
        let name = data.get(name_start..).ok_or(DotnetError::Truncated {
            context: "stream name",
        })?;
        let name_end = name
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(DotnetError::Truncated {
                context: "stream name",
            })?;
        let name = String::from_utf8_lossy(&name[..name_end.min(MAX_DOTNET_NAME)]).into_owned();
        let padded = name_end
            .checked_add(1)
            .map(|length| (length + 3) & !3)
            .ok_or(DotnetError::Truncated {
                context: "stream name",
            })?;
        position = name_start
            .checked_add(padded)
            .ok_or(DotnetError::Truncated {
                context: "stream name",
            })?;
        let end = (offset as usize)
            .checked_add(size as usize)
            .ok_or(DotnetError::Truncated {
                context: "metadata stream",
            })?;
        if end > data.len() {
            return Err(DotnetError::Truncated {
                context: "metadata stream",
            });
        }
        streams.push(DotnetStream { name, offset, size });
    }
    Ok((version, streams))
}

/// The bytes of a named stream, when it is present.
fn metadata_stream<'a>(data: &'a [u8], streams: &[DotnetStream], name: &str) -> Option<&'a [u8]> {
    let stream = streams.iter().find(|stream| stream.name == name)?;
    checked_slice(data, stream.offset as usize, stream.size as usize)
}

/// Parse a metadata root and the table stream below it.
fn parse_dotnet_metadata(data: &[u8]) -> Result<DotnetMetadata, DotnetError> {
    let (version, streams) = parse_metadata_root(data)?;
    let mut metadata = DotnetMetadata {
        version,
        streams,
        ..DotnetMetadata::default()
    };
    let strings = metadata_stream(data, &metadata.streams, "#Strings").unwrap_or(&[]);
    let blobs = metadata_stream(data, &metadata.streams, "#Blob").unwrap_or(&[]);
    let table_stream = ["#~", "#-"].iter().find_map(|name| {
        metadata_stream(data, &metadata.streams, name).map(|stream| (*name == "#-", stream))
    });
    let Some((uncompressed, tables_data)) = table_stream else {
        return Ok(metadata);
    };
    let layout = parse_table_layout(tables_data, uncompressed)?;
    let tables = Tables {
        data: tables_data,
        layout,
        strings,
        blobs,
    };
    let raw = decode_tables(&tables)?;
    summarize(&raw, &mut metadata)?;
    Ok(metadata)
}

// ---------------------------------------------------------------------------
// Packer detection
// ---------------------------------------------------------------------------

/// Case-insensitive ASCII substring search, used on DOS stubs.
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Identify the strongest packer marker in the DOS header, DOS stub and
/// section names.
fn detect_packer(file: &[u8], dos_stub: &[u8], sections: &[Section]) -> Option<PackerDetection> {
    let mut best: Option<PackerDetection> = None;
    let mut consider = |kind: PackerKind, confidence: PackerConfidence, evidence: String| {
        let candidate = PackerDetection {
            kind,
            confidence,
            evidence,
        };
        match &best {
            Some(current) if current.confidence >= confidence => {}
            _ => best = Some(candidate),
        }
    };

    // LZEXE stamps "LZ" plus a version into the DOS header's reserved words.
    if file
        .get(0x1C..0x20)
        .is_some_and(|words| words.starts_with(b"LZ"))
    {
        consider(
            PackerKind::Lzexe,
            PackerConfidence::Medium,
            "LZ marker in the DOS header reserved words".into(),
        );
    }

    const STUB_MARKERS: &[(&[u8], PackerKind, PackerConfidence)] = &[
        (b"PKLITE", PackerKind::Pklite, PackerConfidence::High),
        (b"UPX", PackerKind::Upx, PackerConfidence::High),
        (b"ASPack", PackerKind::Aspack, PackerConfidence::High),
        (b"LZEXE", PackerKind::Lzexe, PackerConfidence::High),
        (
            b"EXEPACK",
            PackerKind::MicrosoftExeCompress,
            PackerConfidence::High,
        ),
        (
            b"MSC",
            PackerKind::MicrosoftExeCompress,
            PackerConfidence::Medium,
        ),
        (b"-lh", PackerKind::LhaSfx, PackerConfidence::Medium),
    ];
    for &(marker, kind, confidence) in STUB_MARKERS {
        if contains_ignore_ascii_case(dos_stub, marker) {
            consider(
                kind,
                confidence,
                format!("{} string in the DOS stub", String::from_utf8_lossy(marker)),
            );
        }
    }

    for section in sections {
        if let Some(kind) = PackerKind::from_section_name(&section.name) {
            consider(
                kind,
                PackerConfidence::High,
                format!("section name {}", section.name),
            );
        }
    }

    best
}

// ---------------------------------------------------------------------------
// Executable containers
// ---------------------------------------------------------------------------

/// The container format of a DOS/Windows executable or object file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecutableKind {
    /// A plain DOS MZ executable, with no NE/LE/LX/PE header behind it.
    DosMz,
    /// A headerless DOS COM image, loaded at offset 0x100.
    DosCom,
    /// A 16-bit Windows or OS/2 New Executable.
    Ne,
    /// A linear executable, LE variant (mixed 16/32-bit, OS/2 and VxDs).
    Le,
    /// A linear executable, LX variant (32-bit, OS/2 and DOS extenders).
    Lx,
    /// A Windows PE/COFF image.
    Pe,
    /// A W3 (or W4) executable container, as used by Windows 3.x VxD files.
    W3,
    /// A COFF object file.
    Coff,
}

impl ExecutableKind {
    /// Short human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            Self::DosMz => "DOS MZ",
            Self::DosCom => "DOS COM",
            Self::Ne => "NE",
            Self::Le => "LE",
            Self::Lx => "LX",
            Self::Pe => "PE",
            Self::W3 => "W3",
            Self::Coff => "COFF",
        }
    }

    /// Whether this kind is a loadable executable rather than an object.
    pub fn is_executable(self) -> bool {
        !matches!(self, Self::Coff)
    }

    /// Whether this kind runs in 16-bit real mode.
    pub fn is_16_bit(self) -> bool {
        matches!(self, Self::DosMz | Self::DosCom | Self::Ne)
    }
}

impl fmt::Display for ExecutableKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Classify an executable or object image by its headers.
///
/// MZ files are discriminated by the signature at `e_lfanew` (PE, NE, LE, LX
/// or W3), with anything else reported as a plain [`ExecutableKind::DosMz`].
/// Files without an MZ header are checked for COFF objects and then for a
/// headerless DOS COM image, so `.exe`, `.dll`, `.sys`, `.drv`, `.ocx`,
/// `.cpl`, `.scr`, `.efi` and `.com` all classify by content.
pub fn detect_executable(bytes: &[u8]) -> Option<ExecutableKind> {
    if bytes.starts_with(b"MZ") || bytes.starts_with(b"ZM") {
        return Some(detect_mz(bytes));
    }
    if CoffObject::probe(bytes) {
        return Some(ExecutableKind::Coff);
    }
    if DosCom::probe(bytes) {
        return Some(ExecutableKind::DosCom);
    }
    None
}

fn detect_mz(bytes: &[u8]) -> ExecutableKind {
    let Some(offset) = read_u32_at(bytes, 0x3C).map(|value| value as usize) else {
        return ExecutableKind::DosMz;
    };
    let Some(signature) = bytes.get(offset..offset.saturating_add(2)) else {
        return ExecutableKind::DosMz;
    };
    match signature {
        b"PE" => {
            if bytes.get(offset..offset.saturating_add(4)) == Some(b"PE\0\0") {
                ExecutableKind::Pe
            } else {
                ExecutableKind::DosMz
            }
        }
        b"NE" => ExecutableKind::Ne,
        b"LE" => ExecutableKind::Le,
        b"LX" => ExecutableKind::Lx,
        b"W3" | b"W4" => ExecutableKind::W3,
        _ => ExecutableKind::DosMz,
    }
}

/// Validate the DOS header and return the offset of the extended header.
fn mz_header_offset(bytes: &[u8]) -> Result<usize, PeError> {
    if !(bytes.starts_with(b"MZ") || bytes.starts_with(b"ZM")) {
        return Err(PeError::BadDosSignature);
    }
    let offset = read_u32_at(bytes, 0x3C).ok_or(PeError::Truncated {
        context: "DOS header",
        needed: 0x40,
        available: bytes.len(),
    })? as usize;
    if offset < 0x40 {
        return Err(PeError::BadDosHeader("e_lfanew points into the DOS header"));
    }
    if offset > bytes.len() {
        return Err(PeError::BadDosHeader(
            "e_lfanew points beyond the end of the file",
        ));
    }
    Ok(offset)
}

/// Read a signature at the extended header and return its offset.
fn mz_extended_header(bytes: &[u8]) -> Result<(usize, [u8; 2]), PeError> {
    let offset = mz_header_offset(bytes)?;
    let signature = checked_slice(bytes, offset, 2).ok_or(PeError::Truncated {
        context: "extended header",
        needed: 2,
        available: bytes.len().saturating_sub(offset),
    })?;
    Ok((offset, [signature[0], signature[1]]))
}

/// Decode a Windows-1252 name from a length-prefixed table entry.
fn decode_name(bytes: &[u8]) -> String {
    crate::encoding::TextEncoding::Windows1252
        .decode(bytes)
        .trim_end()
        .to_string()
}

/// Read one length-prefixed string, returning it and the offset after it.
fn counted_string(data: &[u8], offset: usize) -> Option<(String, usize)> {
    let length = usize::from(*data.get(offset)? & 0x7F);
    let start = offset.checked_add(1)?;
    let end = start.checked_add(length)?;
    let bytes = data.get(start..end)?;
    Some((decode_name(bytes), end))
}

// ---------------------------------------------------------------------------
// DOS COM
// ---------------------------------------------------------------------------

/// Largest COM image: one 64 KiB segment.
pub const MAX_COM_SIZE: usize = 0x10000;

/// A headerless DOS COM image. The loader jumps to offset 0x100 of the
/// segment it loads the code into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DosCom<'a> {
    code: &'a [u8],
}

impl<'a> DosCom<'a> {
    /// Parse a COM image: at most 64 KiB, no MZ signature and a plausible
    /// 8086 instruction stream.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PeError> {
        if bytes.len() > MAX_COM_SIZE {
            return Err(PeError::BadExecutableHeader {
                format: "COM",
                reason: "larger than the 64 KiB segment",
            });
        }
        if bytes.starts_with(b"MZ") || bytes.starts_with(b"ZM") {
            return Err(PeError::BadExecutableHeader {
                format: "COM",
                reason: "starts with an MZ header",
            });
        }
        if has_known_container_magic(bytes) || !is_plausible_8086(bytes) {
            return Err(PeError::BadExecutableHeader {
                format: "COM",
                reason: "no plausible 8086 code",
            });
        }
        Ok(Self { code: bytes })
    }

    fn probe(bytes: &'a [u8]) -> bool {
        Self::parse(bytes).is_ok()
    }

    /// The image bytes, loaded at offset 0x100.
    pub fn code(&self) -> &'a [u8] {
        self.code
    }

    /// The entry point: the COM loader starts execution at CS:0x100.
    pub fn entry_point(&self) -> u32 {
        0x100
    }

    /// The architecture a disassembly would use.
    pub fn disassembly_arch(&self) -> crate::disasm::Arch {
        crate::disasm::Arch::I386
    }

    /// The code is 16-bit 8086, which the disassembler does not support (its
    /// i386 decoder is 32-bit).
    pub fn disassembly_supported(&self) -> bool {
        false
    }

    /// A one-line hint for a disassembly view: the bytes and entry point.
    pub fn disassembly_hint(&self) -> String {
        format!(
            "16-bit 8086 code, {} bytes at 0x100; 16-bit mode is not supported by the disassembler",
            self.code.len()
        )
    }
}

/// Leading magics of formats that must never be mistaken for a COM image.
fn has_known_container_magic(bytes: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"MZ",
        b"ZM",
        b"\x7fELF",
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"PK\x07\x08",
        b"\x1f\x8b",
        b"BZh",
        b"\xfd7zXZ",
        b"\x28\xb5\x2f\xfd",
        b"\x04\x22\x4d\x18",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a\x07",
        b"%PDF",
        b"\x89PNG",
        b"\xff\xd8\xff",
        b"GIF8",
        b"RIFF",
        b"II*\0",
        b"MM\0*",
        b"\xd0\xcf\x11\xe0",
        b"SQLite format 3\0",
        b"!<arch>",
        b"MSCF",
        b"\x1f\x9d",
        b"\x1f\x1e",
        b"\xca\xfe\xba\xbe",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\0asm",
        b"wOFF",
        b"OTTO",
        b"wOF2",
        b"OggS",
        b"fLaC",
    ];
    MAGICS.iter().any(|magic| bytes.starts_with(magic)) || bytes.get(257..262) == Some(b"ustar")
}

/// Whether a byte stream decodes as a plausible run of 8086 instructions.
///
/// The walk must decode at least two instructions and reach a transfer of
/// control (return, interrupt, jump or halt); mere decodability is too weak,
/// as ordinary text often decodes to a run of valid one-byte opcodes.
fn is_plausible_8086(code: &[u8]) -> bool {
    if code.is_empty() {
        return false;
    }
    let mut offset = 0usize;
    let mut instructions = 0usize;
    while offset < code.len() && instructions < 4096 {
        let Some(length) = x86_16_instruction_length(&code[offset..]) else {
            break;
        };
        if length == 0 || offset.saturating_add(length) > code.len() {
            break;
        }
        let opcode = code[offset];
        offset += length;
        instructions += 1;
        if instructions >= 2 && is_terminator_opcode(opcode) {
            return true;
        }
    }
    false
}

fn is_terminator_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        0xC2 | 0xC3 | 0xCA | 0xCB | 0xCD | 0xE9 | 0xEA | 0xEB | 0xF4
    )
}

/// The length of one 8086 instruction, or `None` for an opcode this walker
/// does not know.
fn x86_16_instruction_length(code: &[u8]) -> Option<usize> {
    let mut position = 0usize;
    while matches!(
        *code.get(position)?,
        0x26 | 0x2E | 0x36 | 0x3E | 0xF0 | 0xF2 | 0xF3
    ) {
        position += 1;
    }
    let opcode = *code.get(position)?;
    position += 1;

    // 16-bit ModR/M: a register operand has no displacement, memory operands
    // add disp8/disp16 (and [bp] style addressing adds nothing extra).
    fn modrm(code: &[u8], position: usize) -> Option<usize> {
        let byte = *code.get(position)?;
        let mut length = 1;
        if byte < 0xC0 {
            match byte >> 6 {
                0 => {
                    if byte & 7 == 6 {
                        length += 2;
                    }
                }
                1 => length += 1,
                2 => length += 2,
                _ => {}
            }
        }
        Some(length)
    }
    fn immediate(code: &[u8], position: usize, count: usize) -> Option<usize> {
        code.get(position..position.checked_add(count)?)
            .map(|_| count)
    }
    let with_modrm = |extra: usize| -> Option<usize> {
        let length = modrm(code, position)?;
        immediate(code, position + length, extra).map(|_| length + extra)
    };

    let length = match opcode {
        0x0F => 1,
        0x00..=0x3B => {
            if opcode & 7 <= 3 {
                modrm(code, position)?
            } else {
                immediate(code, position, 1)?
            }
        }
        0x3C..=0x3F => immediate(code, position, 1)?,
        0x40..=0x5F => 1,
        0x60..=0x6F => match opcode {
            0x62 | 0x63 => modrm(code, position)?,
            0x68 => immediate(code, position, 2)?,
            0x69 => with_modrm(2)?,
            0x6A => immediate(code, position, 1)?,
            _ => 1,
        },
        0x70..=0x7F => 1 + immediate(code, position, 1)?,
        0x80 => with_modrm(1)?,
        0x81 => with_modrm(2)?,
        0x82 | 0x83 => with_modrm(1)?,
        0x84..=0x8F => modrm(code, position)?,
        0x90..=0x99 => 1,
        0x9A => 2 + 2 + 1,
        0x9B..=0x9F => 1,
        0xA0..=0xA3 => 2 + 1,
        0xA4..=0xA7 => 1,
        0xA8 => 1 + 1,
        0xA9 => 2 + 1,
        0xAA..=0xAF => 1,
        0xB0..=0xB7 => 1 + 1,
        0xB8..=0xBF => 2 + 1,
        0xC0 | 0xC1 => with_modrm(1)?,
        0xC2 => 2 + 1,
        0xC3 => 1,
        0xC4 | 0xC5 => modrm(code, position)?,
        0xC6 => with_modrm(1)?,
        0xC7 => with_modrm(2)?,
        0xC8 => 2 + 1 + 1,
        0xC9 => 1,
        0xCA => 2 + 1,
        0xCB => 1,
        0xCC => 1,
        0xCD => 1 + 1,
        0xCE | 0xCF => 1,
        0xD0..=0xD3 => modrm(code, position)?,
        0xD4 | 0xD5 => 1 + 1,
        0xD6 | 0xD7 => 1,
        0xD8..=0xDF => modrm(code, position)?,
        0xE0..=0xE3 => 1 + 1,
        0xE4..=0xE7 => 1 + 1,
        0xE8 | 0xE9 => 2 + 1,
        0xEA => 2 + 2 + 1,
        0xEB => 1 + 1,
        0xEC..=0xEF => 1,
        0xF1 | 0xF4 | 0xF5 => 1,
        0xF6 | 0xF7 => {
            let modrm_byte = *code.get(position)?;
            let length = modrm(code, position)?;
            let extra = if modrm_byte >> 3 & 7 < 2 {
                if opcode == 0xF6 { 1 } else { 2 }
            } else {
                0
            };
            immediate(code, position + length, extra).map(|_| length + extra)?
        }
        0xF8..=0xFD => 1,
        0xFE | 0xFF => modrm(code, position)?,
        _ => return None,
    };
    Some(position + length)
}

// ---------------------------------------------------------------------------
// COFF objects
// ---------------------------------------------------------------------------

/// Largest number of COFF sections kept.
pub const MAX_COFF_SECTIONS: usize = 96;
/// Largest number of COFF symbols kept.
pub const MAX_COFF_SYMBOLS: usize = 65536;

/// One COFF section header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoffSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: u32,
}

impl CoffSection {
    pub fn is_code(&self) -> bool {
        self.characteristics & Section::SCN_CNT_CODE != 0
    }

    pub fn is_uninitialized(&self) -> bool {
        self.characteristics & Section::SCN_CNT_UNINITIALIZED_DATA != 0
    }

    /// The raw data, when it lies inside the file.
    pub fn raw_data<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        checked_slice(
            bytes,
            self.pointer_to_raw_data as usize,
            self.size_of_raw_data as usize,
        )
    }
}

/// One COFF symbol table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoffSymbol {
    pub name: String,
    pub value: u32,
    pub section_number: i16,
    pub symbol_type: u16,
    pub storage_class: u8,
    pub auxiliary_count: u8,
}

impl CoffSymbol {
    /// Whether the symbol names a function (complex type 2, function).
    pub fn is_function(&self) -> bool {
        self.symbol_type & 0x20 != 0
    }

    /// Whether the symbol is defined in a section.
    pub fn is_defined(&self) -> bool {
        self.section_number > 0
    }

    pub fn section_index(&self) -> Option<usize> {
        (self.section_number > 0).then(|| self.section_number as usize - 1)
    }
}

/// A parsed COFF object file: header, sections and the symbol table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoffObject {
    pub header: CoffHeader,
    pub sections: Vec<CoffSection>,
    pub symbols: Vec<CoffSymbol>,
    /// Size of the string table, in bytes.
    pub string_table_size: u32,
}

impl CoffObject {
    /// Read a COFF object. The section table and the symbol table must lie
    /// inside the file.
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        let header = CoffHeader::parse(bytes, 0)?;

        let section_count = usize::from(header.number_of_sections);
        if section_count > MAX_COFF_SECTIONS {
            return Err(PeError::TooManyEntries {
                context: "COFF sections",
                limit: MAX_COFF_SECTIONS,
            });
        }
        let section_offset = 20usize
            .checked_add(usize::from(header.optional_header_size))
            .ok_or(PeError::SectionTableBeyondFile)?;
        let table_size = section_count
            .checked_mul(40)
            .ok_or(PeError::SectionTableBeyondFile)?;
        let table = checked_slice(bytes, section_offset, table_size).ok_or(PeError::Truncated {
            context: "COFF section table",
            needed: table_size,
            available: bytes.len().saturating_sub(section_offset),
        })?;

        // The string table follows the symbol table; section names may point
        // into it.
        let symbol_table_offset = header.symbol_table_pointer as usize;
        let symbol_table_size = (header.number_of_symbols as usize).checked_mul(18).ok_or(
            PeError::BadExecutableHeader {
                format: "COFF",
                reason: "symbol table size overflow",
            },
        )?;
        let string_table_offset = symbol_table_offset.checked_add(symbol_table_size).ok_or(
            PeError::BadExecutableHeader {
                format: "COFF",
                reason: "string table offset overflow",
            },
        )?;
        let string_table_size = if header.symbol_table_pointer != 0 {
            read_u32_at(bytes, string_table_offset).unwrap_or(0)
        } else {
            0
        };
        let string_table = checked_slice(
            bytes,
            string_table_offset.saturating_add(4),
            (string_table_size as usize).saturating_sub(4),
        )
        .unwrap_or(&[]);

        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let entry = &table[index * 40..index * 40 + 40];
            let raw_name = &entry[..8];
            let name_end = raw_name
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(raw_name.len());
            let mut name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
            if let Some(offset) = name
                .strip_prefix('/')
                .and_then(|digits| digits.parse::<usize>().ok())
                && let Some(raw_offset) = offset.checked_sub(4)
                && let Some(resolved) = coff_string(string_table, raw_offset)
            {
                name = resolved;
            }
            sections.push(CoffSection {
                name,
                virtual_size: le_u32(entry, 8),
                virtual_address: le_u32(entry, 12),
                size_of_raw_data: le_u32(entry, 16),
                pointer_to_raw_data: le_u32(entry, 20),
                pointer_to_relocations: le_u32(entry, 24),
                pointer_to_linenumbers: le_u32(entry, 28),
                number_of_relocations: le_u16(entry, 32),
                number_of_linenumbers: le_u16(entry, 34),
                characteristics: le_u32(entry, 36),
            });
        }

        let mut symbols = Vec::new();
        let mut index = 0usize;
        while header.symbol_table_pointer != 0
            && index < header.number_of_symbols as usize
            && symbols.len() < MAX_COFF_SYMBOLS
        {
            let offset = symbol_table_offset.checked_add(index * 18).ok_or(
                PeError::BadExecutableHeader {
                    format: "COFF",
                    reason: "symbol offset overflow",
                },
            )?;
            let entry = checked_slice(bytes, offset, 18).ok_or(PeError::Truncated {
                context: "COFF symbol",
                needed: 18,
                available: bytes.len().saturating_sub(offset),
            })?;
            let name = coff_symbol_name(entry, string_table);
            let symbol = CoffSymbol {
                name,
                value: le_u32(entry, 8),
                section_number: i16::from_le_bytes([entry[12], entry[13]]),
                symbol_type: le_u16(entry, 14),
                storage_class: entry[16],
                auxiliary_count: entry[17],
            };
            index += 1 + usize::from(symbol.auxiliary_count);
            symbols.push(symbol);
        }

        Ok(Self {
            header,
            sections,
            symbols,
            string_table_size,
        })
    }

    /// Whether the bytes look like a COFF object (and not a PE image).
    pub fn probe(bytes: &[u8]) -> bool {
        let Some(machine) = read_u16_at(bytes, 0) else {
            return false;
        };
        if !is_known_coff_machine(machine) {
            return false;
        }
        let Some(section_count) = read_u16_at(bytes, 2) else {
            return false;
        };
        let Some(optional_size) = read_u16_at(bytes, 16) else {
            return false;
        };
        let count = usize::from(section_count);
        if count == 0 || count > MAX_COFF_SECTIONS || optional_size != 0 {
            return false;
        }
        20usize
            .checked_add(count * 40)
            .is_some_and(|end| end <= bytes.len())
    }

    pub fn section(&self, name: &str) -> Option<&CoffSection> {
        self.sections.iter().find(|section| section.name == name)
    }

    /// A one-line module summary.
    pub fn summary(&self) -> String {
        format!(
            "COFF object for {}: {} sections, {} symbols",
            self.header.machine_name(),
            self.sections.len(),
            self.symbols.len()
        )
    }
}

fn is_known_coff_machine(machine: u16) -> bool {
    matches!(
        machine,
        0x014C // i386
            | 0x8664 // amd64
            | 0x01C0 // ARM
            | 0x01C2 // Thumb
            | 0x01C4 // ARMv7
            | 0xAA64 // ARM64
            | 0x0166 // MIPS R4000
            | 0x0169 // MIPS WCE v2
            | 0x01A2 // SH3
            | 0x01A6 // SH4
            | 0x01A8 // SH5
            | 0x01F0 // PowerPC
            | 0x01F1 // PowerPC FP
            | 0x0200 // IA64
            | 0x5032 // RISC-V 32
            | 0x5064 // RISC-V 64
            | 0x5128 // RISC-V 128
            | 0x6232 // LoongArch 32
            | 0x6264 // LoongArch 64
    )
}

fn coff_string(table: &[u8], offset: usize) -> Option<String> {
    let rest = table.get(offset..)?;
    let end = rest
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

fn coff_symbol_name(entry: &[u8], string_table: &[u8]) -> String {
    if entry[..4] == [0, 0, 0, 0] {
        let offset = le_u32(entry, 4) as usize;
        if offset >= 4
            && let Some(name) = coff_string(string_table, offset - 4)
        {
            return name;
        }
        return format!("@{offset:#x}");
    }
    let end = entry[..8].iter().position(|&byte| byte == 0).unwrap_or(8);
    String::from_utf8_lossy(&entry[..end]).into_owned()
}

// ---------------------------------------------------------------------------
// NE (New Executable)
// ---------------------------------------------------------------------------

/// Largest number of NE segments kept.
pub const MAX_NE_SEGMENTS: usize = 1024;
/// Largest number of NE entry-table entries kept.
pub const MAX_NE_ENTRIES: usize = 4096;
/// Largest number of NE module references kept.
pub const MAX_NE_MODULES: usize = 1024;
/// Largest number of NE names kept per name table.
pub const MAX_NE_NAMES: usize = 4096;
/// Largest number of NE resources kept.
pub const MAX_NE_RESOURCES: usize = 4096;

/// The fixed part of a New Executable header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeHeader {
    pub linker_version: u8,
    pub linker_revision: u8,
    pub flags: u16,
    pub auto_data_segment: u16,
    pub heap_size: u16,
    pub stack_size: u16,
    pub entry_ip: u16,
    pub entry_cs: u16,
    pub entry_sp: u16,
    pub entry_ss: u16,
    pub segment_count: u16,
    pub module_references: u16,
    pub non_resident_name_size: u16,
    pub entry_table_offset: u16,
    pub entry_table_length: u16,
    pub segment_table_offset: u16,
    pub resource_table_offset: u16,
    pub resident_name_table_offset: u16,
    pub module_reference_table_offset: u16,
    pub imported_name_table_offset: u16,
    pub non_resident_name_table_offset: u32,
    pub movable_entry_count: u16,
    pub alignment_shift: u16,
    pub resource_count: u16,
    pub target_os: u8,
    pub expected_windows_version: u16,
}

impl NeHeader {
    pub const FLAG_SINGLE_DATA: u16 = 0x0001;
    pub const FLAG_MULTIPLE_DATA: u16 = 0x0002;
    pub const FLAG_PROTECTED_MODE: u16 = 0x0004;
    pub const FLAG_LIBRARY: u16 = 0x8000;

    /// Whether the module is a library (DLL) rather than a program.
    pub fn is_library(&self) -> bool {
        self.flags & Self::FLAG_LIBRARY != 0
    }

    /// Whether the module uses a single automatic data segment.
    pub fn has_single_data(&self) -> bool {
        self.flags & Self::FLAG_SINGLE_DATA != 0
    }

    /// Whether the module runs only in protected mode.
    pub fn is_protected_mode(&self) -> bool {
        self.flags & Self::FLAG_PROTECTED_MODE != 0
    }

    /// The target operating system name.
    pub fn target_os_name(&self) -> &'static str {
        match self.target_os {
            0 => "unknown",
            1 => "OS/2",
            2 => "Windows",
            3 => "European MS-DOS 4.x",
            4 => "Windows 386",
            5 => "BOSS",
            _ => "unknown",
        }
    }

    /// The entry point as `CS:IP`.
    pub fn entry_point(&self) -> u32 {
        (u32::from(self.entry_cs) << 16) | u32::from(self.entry_ip)
    }

    /// The expected Windows version as `major.minor`.
    pub fn expected_version(&self) -> String {
        format!(
            "{}.{}",
            self.expected_windows_version >> 8,
            self.expected_windows_version & 0xFF
        )
    }
}

/// One NE segment table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeSegment {
    /// The 1-based segment number.
    pub index: u16,
    /// Offset in file sectors (shifted by the NE alignment).
    pub sector_offset: u16,
    /// The declared length in bytes (64 KiB when the field is zero).
    pub length: u32,
    pub flags: u16,
    /// The minimum allocation in bytes (64 KiB when the field is zero).
    pub min_alloc: u32,
    /// File offset of the segment data, when the sector offset maps in.
    pub file_offset: Option<usize>,
    /// How many bytes of the segment are actually present in the file.
    pub available: usize,
}

impl NeSegment {
    pub const FLAG_DATA: u16 = 0x0001;
    pub const FLAG_ALLOCATED: u16 = 0x0002;
    pub const FLAG_LOADED: u16 = 0x0004;
    pub const FLAG_MOVABLE: u16 = 0x0010;
    pub const FLAG_SHAREABLE: u16 = 0x0020;
    pub const FLAG_PRELOAD: u16 = 0x0040;
    pub const FLAG_RELOCATIONS: u16 = 0x0100;
    pub const FLAG_EXECUTE_ONLY: u16 = 0x1000;

    pub fn is_data(&self) -> bool {
        self.flags & Self::FLAG_DATA != 0
    }

    pub fn is_code(&self) -> bool {
        !self.is_data()
    }

    pub fn is_movable(&self) -> bool {
        self.flags & Self::FLAG_MOVABLE != 0
    }

    pub fn is_shared(&self) -> bool {
        self.flags & Self::FLAG_SHAREABLE != 0
    }

    pub fn is_preloaded(&self) -> bool {
        self.flags & Self::FLAG_PRELOAD != 0
    }

    pub fn has_relocations(&self) -> bool {
        self.flags & Self::FLAG_RELOCATIONS != 0
    }
}

/// One entry of the NE entry table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeEntry {
    /// The 1-based ordinal, which is the entry's position in the table.
    pub ordinal: u16,
    /// The segment number, `0xFE` for a constant segment.
    pub segment: u8,
    pub offset: u16,
    pub flags: u8,
}

impl NeEntry {
    pub const FLAG_EXPORTED: u8 = 0x01;
    pub const FLAG_GLOBAL: u8 = 0x02;

    /// Whether the entry is exported by this module.
    pub fn is_exported(&self) -> bool {
        self.flags & Self::FLAG_EXPORTED != 0
    }

    /// Whether the entry is visible to other modules.
    pub fn is_global(&self) -> bool {
        self.flags & Self::FLAG_GLOBAL != 0
    }
}

/// One named export of an NE module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeExport {
    pub ordinal: u16,
    pub segment: u8,
    pub offset: u16,
    pub name: Option<String>,
}

/// One name of the resident or non-resident name table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeName {
    pub name: String,
    pub ordinal: u16,
    pub resident: bool,
}

/// A resource identifier, numeric or a named string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NeResourceName {
    Id(u16),
    Name(String),
}

impl NeResourceName {
    pub fn display(&self) -> String {
        match self {
            Self::Id(id) => id.to_string(),
            Self::Name(name) => name.clone(),
        }
    }

    pub fn id(&self) -> Option<u16> {
        match self {
            Self::Id(id) => Some(*id),
            Self::Name(_) => None,
        }
    }
}

/// One NE resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeResource {
    pub type_id: NeResourceName,
    pub name_id: NeResourceName,
    /// File offset of the resource data, when the shifted offset maps in.
    pub file_offset: Option<usize>,
    pub size: usize,
    pub flags: u16,
    pub id: u16,
}

/// A parsed New Executable: header, segments, entry table, names, module
/// references and resources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeImage {
    header: NeHeader,
    header_offset: usize,
    segments: Vec<NeSegment>,
    entries: Vec<NeEntry>,
    exports: Vec<NeExport>,
    resident_names: Vec<NeName>,
    non_resident_names: Vec<NeName>,
    module_references: Vec<String>,
    imported_names: Vec<String>,
    resources: Vec<NeResource>,
}

impl NeImage {
    /// Parse an NE image: the DOS header stub must point at an `NE`
    /// signature. Counts and table offsets are capped and bounds-checked.
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        let (header_offset, signature) = mz_extended_header(bytes)?;
        if &signature != b"NE" {
            return Err(PeError::BadExecutableHeader {
                format: "NE",
                reason: "missing NE signature",
            });
        }
        let data = checked_slice(bytes, header_offset, 64).ok_or(PeError::Truncated {
            context: "NE header",
            needed: 64,
            available: bytes.len().saturating_sub(header_offset),
        })?;
        let header = NeHeader {
            linker_version: data[2],
            linker_revision: data[3],
            flags: le_u16(data, 12),
            auto_data_segment: le_u16(data, 14),
            heap_size: le_u16(data, 16),
            stack_size: le_u16(data, 18),
            entry_ip: le_u16(data, 20),
            entry_cs: le_u16(data, 22),
            entry_sp: le_u16(data, 24),
            entry_ss: le_u16(data, 26),
            segment_count: le_u16(data, 28),
            module_references: le_u16(data, 30),
            non_resident_name_size: le_u16(data, 32),
            entry_table_offset: le_u16(data, 4),
            entry_table_length: le_u16(data, 6),
            segment_table_offset: le_u16(data, 34),
            resource_table_offset: le_u16(data, 36),
            resident_name_table_offset: le_u16(data, 38),
            module_reference_table_offset: le_u16(data, 40),
            imported_name_table_offset: le_u16(data, 42),
            non_resident_name_table_offset: le_u32(data, 44),
            movable_entry_count: le_u16(data, 48),
            alignment_shift: le_u16(data, 50),
            resource_count: le_u16(data, 52),
            target_os: data[54],
            expected_windows_version: le_u16(data, 62),
        };

        let alignment_shift = u32::from(header.alignment_shift.min(15));
        let alignment = 1usize << alignment_shift;
        let relative =
            |offset: u16| -> Option<usize> { header_offset.checked_add(usize::from(offset)) };

        // Segment table.
        let segment_count = usize::from(header.segment_count).min(MAX_NE_SEGMENTS);
        let segment_table = relative(header.segment_table_offset)
            .and_then(|offset| checked_slice(bytes, offset, segment_count.checked_mul(8)?))
            .ok_or(PeError::Truncated {
                context: "NE segment table",
                needed: segment_count.saturating_mul(8),
                available: bytes
                    .len()
                    .saturating_sub(relative(header.segment_table_offset).unwrap_or(bytes.len())),
            })?;
        let mut segments = Vec::with_capacity(segment_count);
        for index in 0..segment_count {
            let entry = &segment_table[index * 8..index * 8 + 8];
            let sector_offset = le_u16(entry, 0);
            let raw_length = le_u16(entry, 2);
            let length = if raw_length == 0 {
                0x1_0000
            } else {
                u32::from(raw_length)
            };
            let raw_min_alloc = le_u16(entry, 6);
            let min_alloc = if raw_min_alloc == 0 {
                0x1_0000
            } else {
                u32::from(raw_min_alloc)
            };
            let file_offset = (sector_offset != 0)
                .then(|| (sector_offset as usize).checked_mul(alignment))
                .flatten()
                .filter(|&offset| offset < bytes.len());
            let available =
                file_offset.map_or(0, |offset| (bytes.len() - offset).min(length as usize));
            segments.push(NeSegment {
                index: (index + 1) as u16,
                sector_offset,
                length,
                flags: le_u16(entry, 4),
                min_alloc,
                file_offset,
                available,
            });
        }

        // Entry table.
        let entry_table = relative(header.entry_table_offset)
            .and_then(|offset| {
                checked_slice(
                    bytes,
                    offset,
                    usize::from(header.entry_table_length).min(bytes.len().saturating_sub(offset)),
                )
            })
            .unwrap_or(&[]);
        let entries = parse_ne_entries(entry_table);

        // Resident and non-resident names.
        let resident_names = relative(header.resident_name_table_offset)
            .map(|offset| parse_ne_names(bytes, offset, true))
            .unwrap_or_default();
        let non_resident_names =
            parse_ne_names(bytes, header.non_resident_name_table_offset as usize, false);

        // Module references point into the imported names table.
        let imported_names = relative(header.imported_name_table_offset)
            .map(|offset| parse_counted_string_table(bytes, offset, MAX_NE_NAMES))
            .unwrap_or_default();
        let module_count = usize::from(header.module_references).min(MAX_NE_MODULES);
        let module_table = relative(header.module_reference_table_offset)
            .and_then(|offset| checked_slice(bytes, offset, module_count.checked_mul(2)?))
            .unwrap_or(&[]);
        let mut module_references = Vec::with_capacity(module_table.len() / 2);
        for index in 0..module_table.len() / 2 {
            let name_offset = usize::from(le_u16(module_table, index * 2));
            module_references.push(
                imported_names
                    .iter()
                    .find(|(offset, _)| *offset == name_offset)
                    .map(|(_, name)| name.clone())
                    .unwrap_or_else(|| format!("module at {name_offset:#x}")),
            );
        }

        // Exports: exported entry-table entries, named by ordinal.
        let mut names: Vec<Option<String>> = vec![None; entries.len()];
        for name in resident_names.iter().chain(non_resident_names.iter()) {
            if let Some(slot) = names.get_mut(usize::from(name.ordinal).wrapping_sub(1))
                && slot.is_none()
            {
                *slot = Some(name.name.clone());
            }
        }
        let mut exports = Vec::new();
        for entry in &entries {
            if entry.is_exported() {
                exports.push(NeExport {
                    ordinal: entry.ordinal,
                    segment: entry.segment,
                    offset: entry.offset,
                    name: names
                        .get(usize::from(entry.ordinal).wrapping_sub(1))
                        .cloned()
                        .flatten(),
                });
            }
        }

        // Resources.
        let resources = if header.resource_table_offset != 0 {
            relative(header.resource_table_offset)
                .map(|offset| parse_ne_resources(bytes, offset, MAX_NE_RESOURCES))
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        Ok(Self {
            header,
            header_offset,
            segments,
            entries,
            exports,
            resident_names,
            non_resident_names,
            module_references,
            imported_names: imported_names.into_iter().map(|(_, name)| name).collect(),
            resources,
        })
    }

    pub fn header(&self) -> &NeHeader {
        &self.header
    }

    /// The file offset of the NE header, after the DOS stub.
    pub fn header_offset(&self) -> usize {
        self.header_offset
    }

    pub fn segments(&self) -> &[NeSegment] {
        &self.segments
    }

    pub fn entries(&self) -> &[NeEntry] {
        &self.entries
    }

    pub fn exports(&self) -> &[NeExport] {
        &self.exports
    }

    pub fn resident_names(&self) -> &[NeName] {
        &self.resident_names
    }

    pub fn non_resident_names(&self) -> &[NeName] {
        &self.non_resident_names
    }

    /// Names of the modules this one imports from.
    pub fn module_references(&self) -> &[String] {
        &self.module_references
    }

    /// Every name in the imported names table.
    pub fn imported_names(&self) -> &[String] {
        &self.imported_names
    }

    pub fn resources(&self) -> &[NeResource] {
        &self.resources
    }

    /// The module name: the first resident name.
    pub fn module_name(&self) -> Option<&str> {
        self.resident_names.first().map(|name| name.name.as_str())
    }

    /// A one-line module summary.
    pub fn summary(&self) -> String {
        format!(
            "NE {} \"{}\" for {}: {} segments, {} imports, {} exports, {} resources, entry {:04X}:{:04X}",
            if self.header.is_library() {
                "library"
            } else {
                "module"
            },
            self.module_name().unwrap_or("<unnamed>"),
            self.header.target_os_name(),
            self.segments.len(),
            self.module_references.len(),
            self.exports.len(),
            self.resources.len(),
            self.header.entry_cs,
            self.header.entry_ip
        )
    }
}

fn parse_ne_entries(table: &[u8]) -> Vec<NeEntry> {
    let mut entries = Vec::new();
    let mut position = 0usize;
    while position < table.len() && entries.len() < MAX_NE_ENTRIES {
        let count = table[position];
        position += 1;
        if count == 0 {
            break;
        }
        let Some(&segment) = table.get(position) else {
            break;
        };
        position += 1;
        if segment == 0xFF {
            break;
        }
        for _ in 0..count {
            let Some(&flags) = table.get(position) else {
                return entries;
            };
            position += 1;
            let offset = if flags == 0 {
                let Some(&offset) = table.get(position) else {
                    return entries;
                };
                position += 1;
                u16::from(offset)
            } else {
                let Some(offset) = read_u16_at(table, position) else {
                    return entries;
                };
                position += 2;
                offset
            };
            entries.push(NeEntry {
                ordinal: (entries.len() + 1) as u16,
                segment,
                offset,
                flags,
            });
        }
    }
    entries
}

fn parse_ne_names(bytes: &[u8], offset: usize, resident: bool) -> Vec<NeName> {
    let mut names = Vec::new();
    let mut position = offset;
    while names.len() < MAX_NE_NAMES {
        let Some((name, next)) = counted_string(bytes, position) else {
            break;
        };
        let Some(ordinal) = read_u16_at(bytes, next) else {
            break;
        };
        if name.is_empty() {
            break;
        }
        names.push(NeName {
            name,
            ordinal,
            resident,
        });
        position = next + 2;
    }
    names
}

/// Counted strings as `(byte offset, text)`, terminated by a zero length.
fn parse_counted_string_table(bytes: &[u8], offset: usize, budget: usize) -> Vec<(usize, String)> {
    let mut strings = Vec::new();
    let mut position = offset;
    while strings.len() < budget {
        let Some((name, next)) = counted_string(bytes, position) else {
            break;
        };
        if name.is_empty() {
            break;
        }
        strings.push((position - offset, name));
        position = next;
    }
    strings
}

fn parse_ne_resources(bytes: &[u8], table_offset: usize, budget: usize) -> Vec<NeResource> {
    let mut resources = Vec::new();
    let Some(shift) = read_u16_at(bytes, table_offset) else {
        return resources;
    };
    let shift = u32::from(shift.min(24));
    let mut position = table_offset + 2;
    loop {
        if resources.len() >= budget {
            break;
        }
        let Some(type_entry) = checked_slice(bytes, position, 8) else {
            break;
        };
        let type_id = le_u16(type_entry, 0);
        let count = usize::from(le_u16(type_entry, 2));
        position += 8;
        if type_id == 0 {
            break;
        }
        let type_name = ne_resource_name(bytes, table_offset, type_id);
        for _ in 0..count {
            if resources.len() >= budget {
                return resources;
            }
            let Some(name_entry) = checked_slice(bytes, position, 12) else {
                return resources;
            };
            position += 12;
            let raw_offset = le_u16(name_entry, 0);
            let raw_length = le_u16(name_entry, 2);
            let flags = le_u16(name_entry, 4);
            let id = le_u16(name_entry, 6);
            let shifted_offset = (raw_offset as usize).saturating_mul(1usize << shift);
            let size = (raw_length as usize).saturating_mul(1usize << shift);
            resources.push(NeResource {
                type_id: type_name.clone(),
                name_id: ne_resource_name(bytes, table_offset, id),
                file_offset: (raw_offset != 0 && shifted_offset < bytes.len())
                    .then_some(shifted_offset),
                size,
                flags,
                id,
            });
        }
    }
    resources
}

fn ne_resource_name(bytes: &[u8], table_offset: usize, value: u16) -> NeResourceName {
    if value & 0x8000 != 0 {
        return NeResourceName::Id(value & 0x7FFF);
    }
    table_offset
        .checked_add(usize::from(value))
        .and_then(|offset| counted_string(bytes, offset))
        .map(|(name, _)| NeResourceName::Name(name))
        .unwrap_or(NeResourceName::Id(value))
}

// ---------------------------------------------------------------------------
// LE/LX (Linear Executable)
// ---------------------------------------------------------------------------

/// Largest number of LE/LX objects kept.
pub const MAX_LE_OBJECTS: usize = 1024;
/// Largest number of LE/LX pages kept.
pub const MAX_LE_PAGES: usize = 65536;
/// Largest number of LE/LX entry-table entries kept.
pub const MAX_LE_ENTRIES: usize = 4096;
/// Largest number of LE/LX fixups kept.
pub const MAX_LE_FIXUPS: usize = 65536;
/// Largest number of LE/LX resources kept.
pub const MAX_LE_RESOURCES: usize = 4096;
/// Largest number of LE/LX import modules kept.
pub const MAX_LE_MODULES: usize = 1024;
/// Largest number of LE/LX names kept per table.
pub const MAX_LE_NAMES: usize = 4096;

/// The LE/LX header is 0xB0 bytes.
const LE_HEADER_SIZE: usize = 0xB0;

/// The LE/LX header fields that a module summary needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeHeader {
    /// True for the LX variant, false for LE.
    pub lx: bool,
    pub byte_order: u8,
    pub word_order: u8,
    pub level: u32,
    pub cpu: u16,
    pub os: u16,
    pub version: u32,
    pub flags: u32,
    pub page_count: u32,
    pub start_object: u32,
    pub entry_eip: u32,
    pub stack_object: u32,
    pub stack_esp: u32,
    pub page_size: u32,
    /// LE: the size of the last page. LX: the page alignment shift.
    pub page_shift: u32,
    pub fixup_size: u32,
    pub fixup_checksum: u32,
    pub loader_size: u32,
    pub loader_checksum: u32,
    pub object_table: u32,
    pub object_count: u32,
    pub page_map: u32,
    pub iterated_map: u32,
    pub resource_table: u32,
    pub resource_count: u32,
    pub resident_names: u32,
    pub entry_table: u32,
    pub directive_table: u32,
    pub directive_count: u32,
    pub fixup_page_table: u32,
    pub fixup_record_table: u32,
    pub import_modules: u32,
    pub import_module_count: u32,
    pub import_procedures: u32,
    pub page_checksums: u32,
    pub data_pages: u32,
    pub preload_pages: u32,
    pub non_resident_names: u32,
    pub non_resident_names_size: u32,
    pub non_resident_checksum: u32,
    pub automatic_data: u32,
    pub debug_info: u32,
    pub debug_length: u32,
    pub instance_preload: u32,
    pub instance_demand: u32,
    pub heap_size: u32,
    pub stack_size: u32,
}

impl LeHeader {
    pub const FLAG_LIBRARY_INIT: u32 = 1 << 2;
    pub const FLAG_SYSTEM_DLL: u32 = 1 << 3;
    pub const FLAG_INTERNAL_FIXUPS: u32 = 1 << 4;
    pub const FLAG_EXTERNAL_FIXUPS: u32 = 1 << 5;
    pub const FLAG_NOT_LOADABLE: u32 = 1 << 13;

    pub fn signature(&self) -> &'static str {
        if self.lx { "LX" } else { "LE" }
    }

    /// The module type from the header flags.
    pub fn module_type(&self) -> &'static str {
        match self.flags & 0x38000 {
            0 => "program module",
            0x08000 => "library",
            0x10000 => "PM library",
            0x20000 => "physical device driver",
            0x28000 => "virtual device driver",
            _ => "unknown module type",
        }
    }

    pub fn is_library(&self) -> bool {
        matches!(self.flags & 0x38000, 0x08000 | 0x10000)
    }

    pub fn target_os_name(&self) -> &'static str {
        match self.os {
            1 => "OS/2",
            2 => "Windows",
            3 => "DOS 4.x",
            4 => "Windows 386",
            5 => "IBM Microkernel",
            _ => "unknown",
        }
    }

    pub fn cpu_name(&self) -> &'static str {
        match self.cpu {
            1 => "80286",
            2 => "80386",
            3 => "80486",
            0x20 => "i860 N10",
            0x21 => "i860 N11",
            0x40 => "MIPS R3000",
            0x41 => "MIPS R6000",
            0x42 => "MIPS R4000",
            _ => "unknown",
        }
    }

    /// The entry point as `object:eip`, packed into one value.
    pub fn entry_point(&self) -> u64 {
        (u64::from(self.start_object) << 32) | u64::from(self.entry_eip)
    }
}

/// One LE/LX object table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeObject {
    /// The 1-based object number.
    pub index: u16,
    pub virtual_size: u32,
    pub base_address: u32,
    pub flags: u32,
    /// Index of the object's first page map entry.
    pub page_table_index: u32,
    pub page_count: u32,
}

impl LeObject {
    pub const FLAG_READABLE: u32 = 0x0001;
    pub const FLAG_WRITABLE: u32 = 0x0002;
    pub const FLAG_EXECUTABLE: u32 = 0x0004;
    pub const FLAG_RESOURCE: u32 = 0x0008;
    pub const FLAG_DISCARDABLE: u32 = 0x0010;
    pub const FLAG_SHARED: u32 = 0x0020;
    pub const FLAG_PRELOAD: u32 = 0x0040;
    pub const FLAG_BIG: u32 = 0x2000;

    pub fn is_readable(&self) -> bool {
        self.flags & Self::FLAG_READABLE != 0
    }

    pub fn is_writable(&self) -> bool {
        self.flags & Self::FLAG_WRITABLE != 0
    }

    pub fn is_executable(&self) -> bool {
        self.flags & Self::FLAG_EXECUTABLE != 0
    }

    pub fn is_resource(&self) -> bool {
        self.flags & Self::FLAG_RESOURCE != 0
    }

    /// Whether the object holds 32-bit segments.
    pub fn is_big(&self) -> bool {
        self.flags & Self::FLAG_BIG != 0
    }
}

/// How one page is stored in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LePageKind {
    Legal,
    Iterated,
    Invalid,
    Zeroed,
    Range,
    Compressed,
    Other(u16),
}

impl LePageKind {
    fn from_flags(flags: u16) -> Self {
        match flags & 0x7 {
            0 => Self::Legal,
            1 => Self::Iterated,
            2 => Self::Invalid,
            3 => Self::Zeroed,
            4 => Self::Range,
            5 => Self::Compressed,
            other => Self::Other(other),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Legal => "legal",
            Self::Iterated => "iterated",
            Self::Invalid => "invalid",
            Self::Zeroed => "zero-filled",
            Self::Range => "range",
            Self::Compressed => "compressed",
            Self::Other(_) => "other",
        }
    }
}

/// One entry of the LE/LX object page map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LePage {
    /// The 1-based page index in the map.
    pub index: u32,
    /// LE: the 24-bit big-endian page number. LX: the stored page offset.
    pub value: u32,
    /// LE: the flag byte. LX: the page flags word.
    pub flags: u16,
    /// LX only: the stored data size.
    pub data_size: u32,
    /// File offset of the page data, when it maps into the file.
    pub file_offset: Option<u64>,
}

impl LePage {
    pub fn kind(&self) -> LePageKind {
        LePageKind::from_flags(self.flags)
    }
}

/// The kind of one LE/LX entry-table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeEntryKind {
    Empty,
    Entry16,
    CallGate16,
    Entry32,
    Forwarder,
    Unknown(u8),
}

impl LeEntryKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Entry16 => "16-bit entry",
            Self::CallGate16 => "16-bit call gate",
            Self::Entry32 => "32-bit entry",
            Self::Forwarder => "forwarder",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// One entry of the LE/LX entry table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeEntry {
    pub ordinal: u16,
    pub kind: LeEntryKind,
    pub object: Option<u16>,
    pub offset: Option<u32>,
    pub flags: u8,
    /// A forwarder target rendered as `module.name` or `module#ordinal`.
    pub forwarder: Option<String>,
}

impl LeEntry {
    /// Whether the entry is exported.
    pub fn is_exported(&self) -> bool {
        self.flags & 1 != 0
    }

    /// The parameter count encoded in the flags.
    pub fn parameter_count(&self) -> u8 {
        self.flags >> 3
    }
}

/// One LE/LX fixup record, listed but never applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeFixup {
    pub page: u32,
    /// The source offset within the page; negative when it straddles pages.
    pub source_offset: i32,
    pub source_type: u8,
    pub target_type: u8,
    pub target_object: Option<u16>,
    /// The target offset for internal references.
    pub target_offset: Option<i64>,
    /// The ordinal or name-table offset for imported targets.
    pub target_ordinal: Option<u32>,
    pub additive: Option<i64>,
}

impl LeFixup {
    pub fn source_type_name(&self) -> &'static str {
        match self.source_type {
            0 => "byte",
            2 => "16-bit selector",
            3 => "16:16 pointer",
            5 => "16-bit offset",
            6 => "16:32 pointer",
            7 => "32-bit offset",
            8 => "32-bit self-relative",
            _ => "other",
        }
    }

    pub fn target_type_name(&self) -> &'static str {
        match self.target_type {
            0 => "internal reference",
            1 => "import ordinal",
            2 => "import name",
            _ => "internal entry",
        }
    }
}

/// One LE/LX resource table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeResource {
    pub type_id: u16,
    pub name_id: u16,
    pub size: u32,
    pub object: u16,
    pub offset: u32,
}

impl LeResource {
    pub fn type_name(&self) -> Option<&'static str> {
        le_resource_type_name(self.type_id)
    }
}

/// One name of the resident or non-resident name table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeName {
    pub name: String,
    pub ordinal: u16,
    pub resident: bool,
}

/// A parsed linear executable: header, objects, pages, entries, fixups,
/// resources and import/name tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeImage {
    header: LeHeader,
    header_offset: usize,
    objects: Vec<LeObject>,
    pages: Vec<LePage>,
    entries: Vec<LeEntry>,
    fixups: Vec<LeFixup>,
    resources: Vec<LeResource>,
    import_modules: Vec<String>,
    import_procedures: Vec<String>,
    resident_names: Vec<LeName>,
    non_resident_names: Vec<LeName>,
}

impl LeImage {
    /// Parse an LE or LX image. The DOS header stub must point at an `LE` or
    /// `LX` signature; only little-endian modules are decoded.
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        let (header_offset, signature) = mz_extended_header(bytes)?;
        let lx = match signature {
            [b'L', b'E'] => false,
            [b'L', b'X'] => true,
            _ => {
                return Err(PeError::BadExecutableHeader {
                    format: "LE/LX",
                    reason: "missing LE or LX signature",
                });
            }
        };
        let data =
            checked_slice(bytes, header_offset, LE_HEADER_SIZE).ok_or(PeError::Truncated {
                context: "LE header",
                needed: LE_HEADER_SIZE,
                available: bytes.len().saturating_sub(header_offset),
            })?;
        let header = LeHeader {
            lx,
            byte_order: data[2],
            word_order: data[3],
            level: le_u32(data, 4),
            cpu: le_u16(data, 8),
            os: le_u16(data, 10),
            version: le_u32(data, 12),
            flags: le_u32(data, 16),
            page_count: le_u32(data, 20),
            start_object: le_u32(data, 24),
            entry_eip: le_u32(data, 28),
            stack_object: le_u32(data, 32),
            stack_esp: le_u32(data, 36),
            page_size: le_u32(data, 40),
            page_shift: le_u32(data, 44),
            fixup_size: le_u32(data, 48),
            fixup_checksum: le_u32(data, 52),
            loader_size: le_u32(data, 56),
            loader_checksum: le_u32(data, 60),
            object_table: le_u32(data, 64),
            object_count: le_u32(data, 68),
            page_map: le_u32(data, 72),
            iterated_map: le_u32(data, 76),
            resource_table: le_u32(data, 80),
            resource_count: le_u32(data, 84),
            resident_names: le_u32(data, 88),
            entry_table: le_u32(data, 92),
            directive_table: le_u32(data, 96),
            directive_count: le_u32(data, 100),
            fixup_page_table: le_u32(data, 104),
            fixup_record_table: le_u32(data, 108),
            import_modules: le_u32(data, 112),
            import_module_count: le_u32(data, 116),
            import_procedures: le_u32(data, 120),
            page_checksums: le_u32(data, 124),
            data_pages: le_u32(data, 128),
            preload_pages: le_u32(data, 132),
            non_resident_names: le_u32(data, 136),
            non_resident_names_size: le_u32(data, 140),
            non_resident_checksum: le_u32(data, 144),
            automatic_data: le_u32(data, 148),
            debug_info: le_u32(data, 152),
            debug_length: le_u32(data, 156),
            instance_preload: le_u32(data, 160),
            instance_demand: le_u32(data, 164),
            heap_size: le_u32(data, 168),
            stack_size: le_u32(data, 172),
        };
        if header.byte_order != 0 || header.word_order != 0 {
            return Err(PeError::BadExecutableHeader {
                format: "LE/LX",
                reason: "only little-endian modules are decoded",
            });
        }
        let relative =
            |offset: u32| -> Option<usize> { header_offset.checked_add(offset as usize) };

        // Object table: 24-byte entries.
        let object_count = (header.object_count as usize).min(MAX_LE_OBJECTS);
        let object_offset = relative(header.object_table).ok_or(PeError::BadExecutableHeader {
            format: "LE/LX",
            reason: "object table offset overflow",
        })?;
        let object_table = checked_slice(bytes, object_offset, object_count.saturating_mul(24))
            .ok_or(PeError::Truncated {
                context: "LE object table",
                needed: object_count.saturating_mul(24),
                available: bytes.len().saturating_sub(object_offset),
            })?;
        let mut objects = Vec::with_capacity(object_count);
        for index in 0..object_count {
            let entry = &object_table[index * 24..index * 24 + 24];
            objects.push(LeObject {
                index: (index + 1) as u16,
                virtual_size: le_u32(entry, 0),
                base_address: le_u32(entry, 4),
                flags: le_u32(entry, 8),
                page_table_index: le_u32(entry, 12),
                page_count: le_u32(entry, 16),
            });
        }

        // Object page map: LE entries are 4 bytes (24-bit big-endian page
        // number plus flags), LX entries are 8 bytes (offset, size, flags).
        let page_count = (header.page_count as usize).min(MAX_LE_PAGES);
        let page_entry_size = if lx { 8 } else { 4 };
        let page_map_offset = relative(header.page_map).ok_or(PeError::BadExecutableHeader {
            format: "LE/LX",
            reason: "page map offset overflow",
        })?;
        let page_table = checked_slice(
            bytes,
            page_map_offset,
            page_count.saturating_mul(page_entry_size),
        )
        .ok_or(PeError::Truncated {
            context: "LE page map",
            needed: page_count.saturating_mul(page_entry_size),
            available: bytes.len().saturating_sub(page_map_offset),
        })?;
        let mut pages = Vec::with_capacity(page_count);
        for index in 0..page_count {
            let entry = &page_table[index * page_entry_size..];
            let page = if lx {
                let offset = le_u32(entry, 0);
                let data_size = u32::from(le_u16(entry, 4));
                let flags = le_u16(entry, 6);
                let file_offset = if LePageKind::from_flags(flags) == LePageKind::Legal {
                    u64::from(header.data_pages)
                        .checked_add(u64::from(offset) << header.page_shift.min(31))
                        .filter(|&offset| offset < bytes.len() as u64)
                } else {
                    None
                };
                LePage {
                    index: (index + 1) as u32,
                    value: offset,
                    flags,
                    data_size,
                    file_offset,
                }
            } else {
                let raw = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
                let flags = (raw & 0xFF) as u16;
                let page_number = raw >> 8;
                let file_offset = if page_number > 0 {
                    u64::from(header.data_pages)
                        .checked_add(u64::from(page_number - 1) * u64::from(header.page_size))
                        .filter(|&offset| offset < bytes.len() as u64)
                } else {
                    None
                };
                LePage {
                    index: (index + 1) as u32,
                    value: page_number,
                    flags,
                    data_size: 0,
                    file_offset,
                }
            };
            pages.push(page);
        }

        // Import module and procedure name tables.
        let mut import_modules = Vec::new();
        if let Some(mut position) = relative(header.import_modules) {
            let count = (header.import_module_count as usize).min(MAX_LE_MODULES);
            while import_modules.len() < count {
                let Some((name, next)) = counted_string(bytes, position) else {
                    break;
                };
                import_modules.push(name);
                position = next;
            }
        }
        let procedure_table: Vec<(usize, String)> = relative(header.import_procedures)
            .map(|offset| parse_counted_string_table(bytes, offset, MAX_LE_NAMES))
            .unwrap_or_default();
        let import_procedures: Vec<String> = procedure_table
            .iter()
            .map(|(_, name)| name.clone())
            .collect();

        // Entry table bundles.
        let entries = relative(header.entry_table)
            .map(|offset| {
                parse_le_entries(
                    bytes,
                    offset,
                    &import_modules,
                    &procedure_table,
                    MAX_LE_ENTRIES,
                )
            })
            .unwrap_or_default();

        // Fixups: listed, never applied.
        let fixups = parse_le_fixups(bytes, header_offset, &header, MAX_LE_FIXUPS);

        // Resource table: an array of 14-byte entries (type, name, size,
        // object, offset).
        let mut resources = Vec::new();
        let resource_count = (header.resource_count as usize).min(MAX_LE_RESOURCES);
        if let Some(table_offset) = relative(header.resource_table) {
            for index in 0..resource_count {
                let Some(entry) = checked_slice(bytes, table_offset + index * 14, 14) else {
                    break;
                };
                resources.push(LeResource {
                    type_id: le_u16(entry, 0),
                    name_id: le_u16(entry, 2),
                    size: le_u32(entry, 4),
                    object: le_u16(entry, 8),
                    offset: le_u32(entry, 10),
                });
            }
        }

        // Resident (header-relative) and non-resident (file-relative) names.
        let resident_names = relative(header.resident_names)
            .map(|offset| parse_le_names(bytes, offset, None, true))
            .unwrap_or_default();
        let non_resident_names = parse_le_names(
            bytes,
            header.non_resident_names as usize,
            Some(
                (header.non_resident_names as usize)
                    .saturating_add(header.non_resident_names_size as usize),
            ),
            false,
        );

        Ok(Self {
            header,
            header_offset,
            objects,
            pages,
            entries,
            fixups,
            resources,
            import_modules,
            import_procedures,
            resident_names,
            non_resident_names,
        })
    }

    pub fn header(&self) -> &LeHeader {
        &self.header
    }

    /// The file offset of the LE/LX header, after the DOS stub.
    pub fn header_offset(&self) -> usize {
        self.header_offset
    }

    pub fn objects(&self) -> &[LeObject] {
        &self.objects
    }

    pub fn pages(&self) -> &[LePage] {
        &self.pages
    }

    pub fn entries(&self) -> &[LeEntry] {
        &self.entries
    }

    pub fn fixups(&self) -> &[LeFixup] {
        &self.fixups
    }

    pub fn resources(&self) -> &[LeResource] {
        &self.resources
    }

    pub fn import_modules(&self) -> &[String] {
        &self.import_modules
    }

    pub fn import_procedures(&self) -> &[String] {
        &self.import_procedures
    }

    pub fn resident_names(&self) -> &[LeName] {
        &self.resident_names
    }

    pub fn non_resident_names(&self) -> &[LeName] {
        &self.non_resident_names
    }

    /// The module name: the first resident name.
    pub fn module_name(&self) -> Option<&str> {
        self.resident_names.first().map(|name| name.name.as_str())
    }

    /// A one-line module summary.
    pub fn summary(&self) -> String {
        format!(
            "{} {} \"{}\" for {} ({}): {} objects, {} pages, {} entries, {} fixups, {} imports, {} resources, entry object {} + {:#x}",
            self.header.signature(),
            self.header.module_type(),
            self.module_name().unwrap_or("<unnamed>"),
            self.header.target_os_name(),
            self.header.cpu_name(),
            self.objects.len(),
            self.pages.len(),
            self.entries.len(),
            self.fixups.len(),
            self.import_modules.len(),
            self.resources.len(),
            self.header.start_object,
            self.header.entry_eip
        )
    }
}

fn le_resource_type_name(type_id: u16) -> Option<&'static str> {
    let name = match type_id {
        1 => "pointer",
        2 => "bitmap",
        3 => "menu",
        4 => "dialog",
        5 => "string",
        6 => "font directory",
        7 => "font",
        8 => "accelerator",
        9 => "RC data",
        10 => "message table",
        11 => "dialog include",
        12 => "key table",
        13 => "key table",
        14 => "character table",
        15 => "display info",
        16 => "function key area (short)",
        17 => "function key area (long)",
        18 => "help table",
        19 => "help subtable",
        20 => "DBCS directory",
        21 => "DBCS font driver",
        _ => return None,
    };
    Some(name)
}

/// Read a table of counted strings, each followed by a 16-bit ordinal.
fn parse_le_names(bytes: &[u8], offset: usize, end: Option<usize>, resident: bool) -> Vec<LeName> {
    let mut names = Vec::new();
    let limit = end.unwrap_or(bytes.len()).min(bytes.len());
    let mut position = offset;
    while names.len() < MAX_LE_NAMES && position < limit {
        let Some((name, next)) = counted_string(bytes, position) else {
            break;
        };
        if name.is_empty() {
            break;
        }
        let Some(ordinal) = read_u16_at(bytes, next) else {
            break;
        };
        names.push(LeName {
            name,
            ordinal,
            resident,
        });
        position = next + 2;
    }
    names
}

/// Parse the LE/LX entry bundles. Each bundle is a count byte, a type byte
/// and (except for unused bundles) an object number.
fn parse_le_entries(
    bytes: &[u8],
    offset: usize,
    import_modules: &[String],
    import_procedures: &[(usize, String)],
    budget: usize,
) -> Vec<LeEntry> {
    let mut entries = Vec::new();
    let mut position = offset;
    let mut ordinal: u32 = 1;
    loop {
        if entries.len() >= budget {
            break;
        }
        let Some(&count) = bytes.get(position) else {
            break;
        };
        position += 1;
        if count == 0 {
            break;
        }
        let Some(&raw_type) = bytes.get(position) else {
            break;
        };
        position += 1;
        let entry_type = raw_type & 0x7F;
        let parameter_typing = raw_type & 0x80 != 0;
        if entry_type == 0 {
            ordinal = ordinal.saturating_add(u32::from(count));
            continue;
        }
        let Some(object) = read_u16_at(bytes, position) else {
            break;
        };
        position += 2;
        for _ in 0..count {
            if entries.len() >= budget {
                return entries;
            }
            let Some(&flags) = bytes.get(position) else {
                return entries;
            };
            let mut entry = LeEntry {
                ordinal: ordinal.min(u32::from(u16::MAX)) as u16,
                kind: LeEntryKind::Empty,
                object: Some(object),
                offset: None,
                flags,
                forwarder: None,
            };
            match entry_type {
                1 => {
                    let Some(value) = read_u16_at(bytes, position + 1) else {
                        return entries;
                    };
                    position += 3;
                    entry.kind = LeEntryKind::Entry16;
                    entry.offset = Some(u32::from(value));
                }
                2 => {
                    let Some(value) = read_u16_at(bytes, position + 1) else {
                        return entries;
                    };
                    position += 5;
                    entry.kind = LeEntryKind::CallGate16;
                    entry.offset = Some(u32::from(value));
                }
                3 => {
                    let Some(value) = read_u32_at(bytes, position + 1) else {
                        return entries;
                    };
                    position += 5;
                    entry.kind = LeEntryKind::Entry32;
                    entry.offset = Some(value);
                }
                4 => {
                    let Some(import_ordinal) = read_u16_at(bytes, position + 1) else {
                        return entries;
                    };
                    let Some(value) = read_u32_at(bytes, position + 3) else {
                        return entries;
                    };
                    position += 7;
                    entry.kind = LeEntryKind::Forwarder;
                    entry.offset = Some(value);
                    let module = import_modules
                        .get(usize::from(import_ordinal).wrapping_sub(1))
                        .map(String::as_str)
                        .unwrap_or("?");
                    entry.forwarder = Some(if flags & 1 != 0 {
                        format!("{module}#{value}")
                    } else {
                        let name = import_procedures
                            .iter()
                            .find(|(offset, _)| *offset == value as usize)
                            .map(|(_, name)| name.as_str())
                            .unwrap_or("?");
                        format!("{module}.{name}")
                    });
                }
                other => {
                    entry.kind = LeEntryKind::Unknown(other);
                    entries.push(entry);
                    return entries;
                }
            }
            if parameter_typing && entry_type != 4 {
                position = position.saturating_add(usize::from(flags & 0xF8) * 2);
            }
            entries.push(entry);
            ordinal = ordinal.saturating_add(1);
        }
    }
    entries
}

/// Parse the fixup records page by page. Malformed records stop the walk
/// without failing the module parse; nothing is ever applied.
fn parse_le_fixups(
    bytes: &[u8],
    header_offset: usize,
    header: &LeHeader,
    budget: usize,
) -> Vec<LeFixup> {
    let mut fixups = Vec::new();
    let page_count = (header.page_count as usize).min(MAX_LE_PAGES);
    if page_count == 0 {
        return fixups;
    }
    let Some(page_table_offset) = header_offset.checked_add(header.fixup_page_table as usize)
    else {
        return fixups;
    };
    let Some(record_table_offset) = header_offset.checked_add(header.fixup_record_table as usize)
    else {
        return fixups;
    };
    let fixup_end = record_table_offset
        .saturating_add(header.fixup_size as usize)
        .min(bytes.len());
    let Some(page_table) =
        checked_slice(bytes, page_table_offset, page_count.saturating_add(1) * 4)
    else {
        return fixups;
    };
    for page in 0..page_count {
        let start = le_u32(page_table, page * 4) as usize;
        let end = le_u32(page_table, (page + 1) * 4) as usize;
        if start == u32::MAX as usize || end == u32::MAX as usize || end <= start {
            continue;
        }
        let mut position = record_table_offset.saturating_add(start);
        let record_end = record_table_offset.saturating_add(end).min(fixup_end);
        while position < record_end && fixups.len() < budget {
            let Some(next) = parse_le_fixup_record(
                bytes,
                position,
                record_end,
                page as u32,
                &mut fixups,
                budget,
            ) else {
                break;
            };
            if next <= position {
                break;
            }
            position = next;
        }
        if fixups.len() >= budget {
            break;
        }
    }
    fixups
}

/// Parse one fixup record, appending its sources to `fixups`. Returns the
/// offset after the record, or `None` when it is truncated or malformed.
fn parse_le_fixup_record(
    bytes: &[u8],
    position: usize,
    limit: usize,
    page: u32,
    fixups: &mut Vec<LeFixup>,
    budget: usize,
) -> Option<usize> {
    // Every read is bounded by the page's record range, so a record can
    // never run into the next page.
    let data = bytes.get(..limit)?;
    let source = *data.get(position)?;
    let target = *data.get(position + 1)?;
    let mut cursor = position.checked_add(2)?;
    let source_type = source & 0x0F;
    let mut list_count = 0usize;
    let mut source_offset = 0i32;
    if source & 0x20 != 0 {
        list_count = usize::from(*data.get(cursor)?);
        cursor += 1;
    } else {
        source_offset = i32::from(read_u16_at(data, cursor)? as i16);
        cursor += 2;
    }
    let target_value = if target & 0x40 != 0 {
        let value = u32::from(read_u16_at(data, cursor)?);
        cursor += 2;
        value
    } else {
        let value = u32::from(*data.get(cursor)?);
        cursor += 1;
        value
    };
    let target_type = target & 0x03;
    let mut target_object = None;
    let mut target_offset = None;
    let mut target_ordinal = None;
    match target_type {
        0 => {
            target_object = Some(target_value as u16);
            if source_type != 2 {
                let value = if target & 0x10 != 0 {
                    let value = i64::from(read_u32_at(data, cursor)?);
                    cursor += 4;
                    value
                } else {
                    let value = i64::from(read_u16_at(data, cursor)?);
                    cursor += 2;
                    value
                };
                target_offset = Some(value);
            }
        }
        1 => {
            let ordinal = if target & 0x80 != 0 {
                let value = u32::from(*data.get(cursor)?);
                cursor += 1;
                value
            } else if target & 0x10 != 0 {
                let value = read_u32_at(data, cursor)?;
                cursor += 4;
                value
            } else {
                let value = u32::from(read_u16_at(data, cursor)?);
                cursor += 2;
                value
            };
            target_ordinal = Some(ordinal);
        }
        2 => {
            let value = if target & 0x10 != 0 {
                let value = read_u32_at(data, cursor)?;
                cursor += 4;
                value
            } else {
                let value = u32::from(read_u16_at(data, cursor)?);
                cursor += 2;
                value
            };
            target_ordinal = Some(value);
        }
        _ => {}
    }
    let additive = if target & 0x04 != 0 {
        let value = if target & 0x20 != 0 {
            let value = i64::from(read_u32_at(data, cursor)?);
            cursor += 4;
            value
        } else {
            let value = i64::from(read_u16_at(data, cursor)?);
            cursor += 2;
            value
        };
        Some(value)
    } else {
        None
    };
    let mut sources = Vec::new();
    if list_count > 0 {
        for _ in 0..list_count {
            let value = read_u16_at(data, cursor)?;
            cursor += 2;
            sources.push(i32::from(value as i16));
        }
    } else {
        sources.push(source_offset);
    }
    if cursor > limit {
        return None;
    }
    for offset in sources {
        if fixups.len() >= budget {
            break;
        }
        fixups.push(LeFixup {
            page,
            source_offset: offset,
            source_type,
            target_type,
            target_object,
            target_offset,
            target_ordinal,
            additive,
        });
    }
    Some(cursor)
}

// ---------------------------------------------------------------------------
// W3/W4 executable containers
// ---------------------------------------------------------------------------

/// Largest number of W3 modules kept.
pub const MAX_W3_MODULES: usize = 256;

/// One module entry of a W3 container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct W3Module {
    pub name: String,
    /// File offset of the module's LE header.
    pub offset: u32,
    pub size: u32,
}

/// A W3/W4 executable: the Windows 3.x VxD container (`WIN386.EXE`,
/// `VMM32.VXD`) that bundles LE modules under one header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct W3Image {
    /// File offset of the W3 header, after the DOS stub.
    pub header_offset: usize,
    /// The container magic: `W3` or `W4`.
    pub magic: [u8; 2],
    /// The VMM version word (minor in the low byte).
    pub vmm_version: u16,
    /// The module count declared by the header.
    pub module_count: u16,
    pub modules: Vec<W3Module>,
}

impl W3Image {
    /// Parse a W3/W4 container: the DOS header stub must point at a `W3` or
    /// `W4` signature.
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        let (header_offset, signature) = mz_extended_header(bytes)?;
        if &signature != b"W3" && &signature != b"W4" {
            return Err(PeError::BadExecutableHeader {
                format: "W3",
                reason: "missing W3 or W4 signature",
            });
        }
        let data = checked_slice(bytes, header_offset, 16).ok_or(PeError::Truncated {
            context: "W3 header",
            needed: 16,
            available: bytes.len().saturating_sub(header_offset),
        })?;
        let module_count = le_u16(data, 4);
        let count = usize::from(module_count).min(MAX_W3_MODULES);
        let table_offset = header_offset
            .checked_add(16)
            .ok_or(PeError::BadExecutableHeader {
                format: "W3",
                reason: "module table offset overflow",
            })?;
        let table = checked_slice(bytes, table_offset, count.saturating_mul(16)).unwrap_or(&[]);
        let mut modules = Vec::with_capacity(table.len() / 16);
        for index in 0..table.len() / 16 {
            let entry = &table[index * 16..];
            let name = &entry[..8];
            let end = name.iter().position(|&byte| byte == 0).unwrap_or(8);
            modules.push(W3Module {
                name: String::from_utf8_lossy(&name[..end]).into_owned(),
                offset: le_u32(entry, 8),
                size: le_u32(entry, 12),
            });
        }
        Ok(Self {
            header_offset,
            magic: signature,
            vmm_version: le_u16(data, 2),
            module_count,
            modules,
        })
    }

    pub fn vmm_major(&self) -> u8 {
        (self.vmm_version >> 8) as u8
    }

    pub fn vmm_minor(&self) -> u8 {
        (self.vmm_version & 0xFF) as u8
    }

    /// A one-line module summary.
    pub fn summary(&self) -> String {
        format!(
            "{} VMM {}.{}: {} modules",
            String::from_utf8_lossy(&self.magic),
            self.vmm_major(),
            self.vmm_minor(),
            self.module_count
        )
    }
}
