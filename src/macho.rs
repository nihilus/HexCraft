//! Mach-O and universal (fat) binary parsing.
//!
//! Thin Mach-O images in both byte orders and 32/64-bit flavours, the fat
//! universal wrapper around them, load commands, the symbol table and the
//! embedded code signature are parsed here. Every offset and size is
//! bounds-checked against the input, so a truncated or hostile file returns a
//! [`MachOError`] instead of panicking.

use sha2::Digest as _;
use std::cmp::Ordering;
use std::fmt;
use std::ops::Range;

use crate::disasm::{self, Arch, Decoder, Instruction};

/// Largest number of load commands accepted.
pub const MAX_LOAD_COMMANDS: usize = 4096;
/// Largest number of sections accepted across all segments.
pub const MAX_SECTIONS: usize = 4096;
/// Largest number of symbol table entries accepted.
pub const MAX_SYMBOLS: usize = 262_144;
/// Longest symbol name kept; entries can all point into one long string.
const MAX_SYMBOL_NAME_BYTES: usize = 4096;
/// Largest number of dylib load commands kept.
pub const MAX_DYLIBS: usize = 1024;
/// Largest number of architectures accepted in a fat binary.
pub const MAX_FAT_ARCHS: usize = 64;
/// Largest number of blobs accepted in a code signature.
pub const MAX_SIGNATURE_BLOBS: usize = 256;
/// Largest number of build tool entries accepted.
pub const MAX_BUILD_TOOLS: usize = 64;
/// Entropy at or above which a section is hinted as compressed or encrypted.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.0;

/// Errors returned for malformed or truncated Mach-O files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MachOError {
    /// The input ended before a field could be read.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// The first four bytes match no known Mach-O or fat magic.
    BadMagic(u32),
    /// A count exceeds the parser's limit.
    TooManyEntries { context: &'static str, limit: usize },
    /// A load command is malformed.
    BadLoadCommand { index: usize, reason: &'static str },
    /// A string field is malformed.
    BadString {
        context: &'static str,
        reason: &'static str,
    },
    /// A segment's file range lies beyond the end of the file.
    SegmentBeyondFile(usize),
    /// The symbol table lies beyond the end of the file.
    SymbolTableBeyondFile,
    /// The string table lies beyond the end of the file.
    StringTableBeyondFile,
    /// A symbol's name index points outside the string table.
    BadSymbolName(usize),
    /// A fat architecture entry points beyond the end of the file.
    FatArchBeyondFile(usize),
    /// A data range referenced by a command lies beyond the file.
    DataBeyondFile { context: &'static str },
    /// The embedded code signature is malformed.
    BadCodeSignature(&'static str),
    /// An export trie, fixup chain or bind stream makes no sense.
    BadLinkingData(&'static str),
}

impl fmt::Display for MachOError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MachOError::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context}: need {needed} bytes, {available} available"
            ),
            MachOError::BadMagic(magic) => {
                write!(f, "not a Mach-O file: bad magic {magic:#010X}")
            }
            MachOError::TooManyEntries { context, limit } => {
                write!(f, "too many {context} (limit {limit})")
            }
            MachOError::BadLoadCommand { index, reason } => {
                write!(f, "load command {index}: {reason}")
            }
            MachOError::BadString { context, reason } => write!(f, "bad {context}: {reason}"),
            MachOError::SegmentBeyondFile(index) => {
                write!(f, "segment {index} lies beyond the end of the file")
            }
            MachOError::SymbolTableBeyondFile => {
                write!(f, "the symbol table lies beyond the end of the file")
            }
            MachOError::StringTableBeyondFile => {
                write!(f, "the string table lies beyond the end of the file")
            }
            MachOError::BadSymbolName(index) => write!(
                f,
                "symbol {index} has a name index outside the string table"
            ),
            MachOError::FatArchBeyondFile(index) => {
                write!(
                    f,
                    "fat architecture {index} points beyond the end of the file"
                )
            }
            MachOError::DataBeyondFile { context } => {
                write!(f, "{context} lies beyond the end of the file")
            }
            MachOError::BadCodeSignature(reason) => write!(f, "bad code signature: {reason}"),
            MachOError::BadLinkingData(reason) => write!(f, "bad linking data: {reason}"),
        }
    }
}

impl std::error::Error for MachOError {}

fn checked_slice(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    data.get(offset..offset.checked_add(len)?)
}

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn be_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// The shortest NUL-terminated string at the start of a fixed-size name field.
fn fixed_string(data: &[u8]) -> String {
    let end = data
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

/// Shannon entropy in bits per byte.
fn shannon_entropy(data: &[u8]) -> f64 {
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

/// Format a packed Mach-O version (`xxxx.yy.zz`) as `major.minor.patch`.
pub fn version_string(version: u32) -> String {
    format!(
        "{}.{}.{}",
        version >> 16,
        (version >> 8) & 0xFF,
        version & 0xFF
    )
}

/// A cursor over a byte slice that reports truncation instead of panicking.
#[derive(Clone, Copy)]
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    big_endian: bool,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], big_endian: bool) -> Self {
        Self {
            bytes,
            pos: 0,
            big_endian,
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize, context: &'static str) -> Result<&'a [u8], MachOError> {
        let available = self.remaining();
        if len > available {
            return Err(MachOError::Truncated {
                context,
                needed: len,
                available,
            });
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.bytes[start..self.pos])
    }

    fn u8(&mut self, context: &'static str) -> Result<u8, MachOError> {
        Ok(self.take(1, context)?[0])
    }

    fn u16(&mut self, context: &'static str) -> Result<u16, MachOError> {
        let bytes = self.take(2, context)?;
        Ok(if self.big_endian {
            u16::from_be_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_le_bytes([bytes[0], bytes[1]])
        })
    }

    fn u32(&mut self, context: &'static str) -> Result<u32, MachOError> {
        let bytes = self.take(4, context)?;
        Ok(if self.big_endian {
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        } else {
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        })
    }

    fn u64(&mut self, context: &'static str) -> Result<u64, MachOError> {
        let bytes = self.take(8, context)?;
        let array = [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ];
        Ok(if self.big_endian {
            u64::from_be_bytes(array)
        } else {
            u64::from_le_bytes(array)
        })
    }

    fn fixed_name(&mut self, context: &'static str) -> Result<String, MachOError> {
        Ok(fixed_string(self.take(16, context)?))
    }
}

/// A Mach-O header, 28 bytes for 32-bit images and 32 for 64-bit ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MachHeader {
    /// The magic in canonical (host) order: [`Self::MH_MAGIC`] or
    /// [`Self::MH_MAGIC_64`], whichever the file carried in its own order.
    pub magic: u32,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    /// Only present in 64-bit headers.
    pub reserved: u32,
}

impl MachHeader {
    pub const MH_MAGIC: u32 = 0xFEED_FACE;
    pub const MH_CIGAM: u32 = 0xCEFA_EDFE;
    pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
    pub const MH_CIGAM_64: u32 = 0xCFFA_EDFE;

    pub const CPU_ARCH_ABI64: u32 = 0x0100_0000;
    pub const CPU_ARCH_ABI64_32: u32 = 0x0200_0000;
    pub const CPU_TYPE_ANY: u32 = 0xFFFF_FFFF;
    pub const CPU_TYPE_VAX: u32 = 1;
    pub const CPU_TYPE_MC680X0: u32 = 6;
    pub const CPU_TYPE_X86: u32 = 7;
    pub const CPU_TYPE_I386: u32 = 7;
    pub const CPU_TYPE_X86_64: u32 = 7 | Self::CPU_ARCH_ABI64;
    pub const CPU_TYPE_MIPS: u32 = 8;
    pub const CPU_TYPE_MC98000: u32 = 10;
    pub const CPU_TYPE_HPPA: u32 = 11;
    pub const CPU_TYPE_ARM: u32 = 12;
    pub const CPU_TYPE_ARM64: u32 = 12 | Self::CPU_ARCH_ABI64;
    pub const CPU_TYPE_ARM64_32: u32 = 12 | Self::CPU_ARCH_ABI64_32;
    pub const CPU_TYPE_MC88000: u32 = 13;
    pub const CPU_TYPE_SPARC: u32 = 14;
    pub const CPU_TYPE_I860: u32 = 15;
    pub const CPU_TYPE_POWERPC: u32 = 18;
    pub const CPU_TYPE_POWERPC64: u32 = 18 | Self::CPU_ARCH_ABI64;

    pub const CPU_SUBTYPE_MASK: u32 = 0xFF00_0000;
    pub const CPU_SUBTYPE_X86_ALL: u32 = 3;
    pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
    pub const CPU_SUBTYPE_X86_64_H: u32 = 8;
    pub const CPU_SUBTYPE_ARM_ALL: u32 = 0;
    pub const CPU_SUBTYPE_ARM_V7: u32 = 9;
    pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
    pub const CPU_SUBTYPE_ARM64_V8: u32 = 1;
    pub const CPU_SUBTYPE_ARM64E: u32 = 2;
    pub const CPU_SUBTYPE_POWERPC_ALL: u32 = 0;

    pub const MH_OBJECT: u32 = 1;
    pub const MH_EXECUTE: u32 = 2;
    pub const MH_FVMLIB: u32 = 3;
    pub const MH_CORE: u32 = 4;
    pub const MH_PRELOAD: u32 = 5;
    pub const MH_DYLIB: u32 = 6;
    pub const MH_DYLINKER: u32 = 7;
    pub const MH_BUNDLE: u32 = 8;
    pub const MH_DYLIB_STUB: u32 = 9;
    pub const MH_DSYM: u32 = 10;
    pub const MH_KEXT_BUNDLE: u32 = 11;
    pub const MH_FILESET: u32 = 12;
    pub const MH_GPU_EXECUTE: u32 = 13;
    pub const MH_GPU_DYLIB: u32 = 14;

    pub const MH_NOUNDEFS: u32 = 0x0000_0001;
    pub const MH_INCRLINK: u32 = 0x0000_0002;
    pub const MH_DYLDLINK: u32 = 0x0000_0004;
    pub const MH_BINDATLOAD: u32 = 0x0000_0008;
    pub const MH_PREBOUND: u32 = 0x0000_0010;
    pub const MH_SPLIT_SEGS: u32 = 0x0000_0020;
    pub const MH_LAZY_INIT: u32 = 0x0000_0040;
    pub const MH_TWOLEVEL: u32 = 0x0000_0080;
    pub const MH_FORCE_FLAT: u32 = 0x0000_0100;
    pub const MH_NOMULTIDEFS: u32 = 0x0000_0200;
    pub const MH_NOFIXPREBINDING: u32 = 0x0000_0400;
    pub const MH_PREBINDABLE: u32 = 0x0000_0800;
    pub const MH_NONLAZY: u32 = 0x0000_1000;
    pub const MH_LOAD_DYLIB: u32 = 0x0000_2000;
    pub const MH_NFVMLIB: u32 = 0x0000_4000;
    pub const MH_CANONICAL: u32 = 0x0000_4000;
    pub const MH_SUBSECTIONS_VIA_SYMBOLS: u32 = 0x0000_8000;
    pub const MH_WEAK_DEFINES: u32 = 0x0000_8000;
    pub const MH_BINDS_TO_WEAK: u32 = 0x0001_0000;
    pub const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;
    pub const MH_ROOT_SAFE: u32 = 0x0004_0000;
    pub const MH_SETUID_SAFE: u32 = 0x0008_0000;
    pub const MH_NO_REEXPORTED_DYLIBS: u32 = 0x0010_0000;
    pub const MH_PIE: u32 = 0x0020_0000;
    pub const MH_DEAD_STRIPPABLE_DYLIB: u32 = 0x0040_0000;
    pub const MH_HAS_TLV_DESCRIPTORS: u32 = 0x0080_0000;
    pub const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;
    pub const MH_APP_EXTENSION_SAFE: u32 = 0x0200_0000;
    pub const MH_NLIST_OUTOFSYNC_WITH_DYLDINFO: u32 = 0x0400_0000;
    pub const MH_SIM_SUPPORT: u32 = 0x0800_0000;
    pub const MH_DYLIB_IN_CACHE: u32 = 0x8000_0000;

    /// The architecture name of [`Self::cputype`].
    pub fn cpu_name(&self) -> &'static str {
        match self.cputype {
            Self::CPU_TYPE_ANY => "any",
            Self::CPU_TYPE_VAX => "VAX",
            Self::CPU_TYPE_MC680X0 => "MC680x0",
            Self::CPU_TYPE_X86 => "x86",
            Self::CPU_TYPE_X86_64 => "x86_64",
            Self::CPU_TYPE_MIPS => "MIPS",
            Self::CPU_TYPE_MC98000 => "MC98000",
            Self::CPU_TYPE_HPPA => "HPPA",
            Self::CPU_TYPE_ARM => "ARM",
            Self::CPU_TYPE_ARM64 => "ARM64",
            Self::CPU_TYPE_ARM64_32 => "ARM64_32",
            Self::CPU_TYPE_MC88000 => "MC88000",
            Self::CPU_TYPE_SPARC => "SPARC",
            Self::CPU_TYPE_I860 => "i860",
            Self::CPU_TYPE_POWERPC => "PowerPC",
            Self::CPU_TYPE_POWERPC64 => "PowerPC64",
            _ => "unknown",
        }
    }

    /// The subtype name, with the capability bits masked off.
    pub fn cpu_subtype_name(&self) -> &'static str {
        let subtype = self.cpusubtype & !Self::CPU_SUBTYPE_MASK;
        match self.cputype {
            Self::CPU_TYPE_X86 => match subtype {
                Self::CPU_SUBTYPE_X86_ALL => "all",
                _ => "unknown",
            },
            Self::CPU_TYPE_X86_64 => match subtype {
                Self::CPU_SUBTYPE_X86_64_ALL => "all",
                Self::CPU_SUBTYPE_X86_64_H => "haswell",
                _ => "unknown",
            },
            Self::CPU_TYPE_ARM => match subtype {
                Self::CPU_SUBTYPE_ARM_ALL => "all",
                Self::CPU_SUBTYPE_ARM_V7 => "armv7",
                _ => "unknown",
            },
            Self::CPU_TYPE_ARM64 => match subtype {
                Self::CPU_SUBTYPE_ARM64_ALL => "all",
                Self::CPU_SUBTYPE_ARM64_V8 => "armv8",
                Self::CPU_SUBTYPE_ARM64E => "arm64e",
                _ => "unknown",
            },
            Self::CPU_TYPE_POWERPC | Self::CPU_TYPE_POWERPC64 => match subtype {
                Self::CPU_SUBTYPE_POWERPC_ALL => "all",
                _ => "unknown",
            },
            _ => "unknown",
        }
    }

    /// The file type name of [`Self::filetype`].
    pub fn file_type_name(&self) -> &'static str {
        match self.filetype {
            Self::MH_OBJECT => "OBJECT",
            Self::MH_EXECUTE => "EXECUTE",
            Self::MH_FVMLIB => "FVMLIB",
            Self::MH_CORE => "CORE",
            Self::MH_PRELOAD => "PRELOAD",
            Self::MH_DYLIB => "DYLIB",
            Self::MH_DYLINKER => "DYLINKER",
            Self::MH_BUNDLE => "BUNDLE",
            Self::MH_DYLIB_STUB => "DYLIB_STUB",
            Self::MH_DSYM => "DSYM",
            Self::MH_KEXT_BUNDLE => "KEXT",
            Self::MH_FILESET => "FILESET",
            Self::MH_GPU_EXECUTE => "GPU_EXECUTE",
            Self::MH_GPU_DYLIB => "GPU_DYLIB",
            _ => "unknown",
        }
    }

    /// Whether the header came from a 64-bit image.
    pub fn is_64(&self) -> bool {
        self.magic == Self::MH_MAGIC_64
    }

    pub fn has_flag(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    /// Names of the set header flags, in bit order.
    pub fn flag_names(&self) -> Vec<&'static str> {
        const FLAGS: &[(u32, &str)] = &[
            (MachHeader::MH_NOUNDEFS, "NOUNDEFS"),
            (MachHeader::MH_INCRLINK, "INCRLINK"),
            (MachHeader::MH_DYLDLINK, "DYLDLINK"),
            (MachHeader::MH_BINDATLOAD, "BINDATLOAD"),
            (MachHeader::MH_PREBOUND, "PREBOUND"),
            (MachHeader::MH_SPLIT_SEGS, "SPLIT_SEGS"),
            (MachHeader::MH_LAZY_INIT, "LAZY_INIT"),
            (MachHeader::MH_TWOLEVEL, "TWOLEVEL"),
            (MachHeader::MH_FORCE_FLAT, "FORCE_FLAT"),
            (MachHeader::MH_NOMULTIDEFS, "NOMULTIDEFS"),
            (MachHeader::MH_NOFIXPREBINDING, "NOFIXPREBINDING"),
            (MachHeader::MH_PREBINDABLE, "PREBINDABLE"),
            (MachHeader::MH_NONLAZY, "NONLAZY"),
            (MachHeader::MH_LOAD_DYLIB, "LOAD_DYLIB"),
            (MachHeader::MH_NFVMLIB, "NFVMLIB"),
            (
                MachHeader::MH_SUBSECTIONS_VIA_SYMBOLS,
                "SUBSECTIONS_VIA_SYMBOLS",
            ),
            (MachHeader::MH_BINDS_TO_WEAK, "BINDS_TO_WEAK"),
            (
                MachHeader::MH_ALLOW_STACK_EXECUTION,
                "ALLOW_STACK_EXECUTION",
            ),
            (MachHeader::MH_ROOT_SAFE, "ROOT_SAFE"),
            (MachHeader::MH_SETUID_SAFE, "SETUID_SAFE"),
            (MachHeader::MH_NO_REEXPORTED_DYLIBS, "NO_REEXPORTED_DYLIBS"),
            (MachHeader::MH_PIE, "PIE"),
            (
                MachHeader::MH_DEAD_STRIPPABLE_DYLIB,
                "DEAD_STRIPPABLE_DYLIB",
            ),
            (MachHeader::MH_HAS_TLV_DESCRIPTORS, "HAS_TLV_DESCRIPTORS"),
            (MachHeader::MH_NO_HEAP_EXECUTION, "NO_HEAP_EXECUTION"),
            (MachHeader::MH_APP_EXTENSION_SAFE, "APP_EXTENSION_SAFE"),
            (
                MachHeader::MH_NLIST_OUTOFSYNC_WITH_DYLDINFO,
                "NLIST_OUTOFSYNC_WITH_DYLDINFO",
            ),
            (MachHeader::MH_SIM_SUPPORT, "SIM_SUPPORT"),
            (MachHeader::MH_DYLIB_IN_CACHE, "DYLIB_IN_CACHE"),
        ];
        FLAGS
            .iter()
            .filter(|(flag, _)| self.has_flag(*flag))
            .map(|(_, name)| *name)
            .collect()
    }
}

/// One load command header. The command-specific data lives in the typed
/// collections of [`ThinMachO`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    /// Offset of the command from the start of the thin image.
    pub offset: usize,
}

impl LoadCommand {
    pub const LC_REQ_DYLD: u32 = 0x8000_0000;
    pub const LC_SEGMENT: u32 = 0x1;
    pub const LC_SYMTAB: u32 = 0x2;
    pub const LC_SYMSEG: u32 = 0x3;
    pub const LC_THREAD: u32 = 0x4;
    pub const LC_UNIXTHREAD: u32 = 0x5;
    pub const LC_LOADFVMLIB: u32 = 0x6;
    pub const LC_IDFVMLIB: u32 = 0x7;
    pub const LC_IDENT: u32 = 0x8;
    pub const LC_FVMFILE: u32 = 0x9;
    pub const LC_PREPAGE: u32 = 0xA;
    pub const LC_DYSYMTAB: u32 = 0xB;
    pub const LC_LOAD_DYLIB: u32 = 0xC;
    pub const LC_ID_DYLIB: u32 = 0xD;
    pub const LC_LOAD_DYLINKER: u32 = 0xE;
    pub const LC_ID_DYLINKER: u32 = 0xF;
    pub const LC_PREBOUND_DYLIB: u32 = 0x10;
    pub const LC_ROUTINES: u32 = 0x11;
    pub const LC_SUB_FRAMEWORK: u32 = 0x12;
    pub const LC_SUB_UMBRELLA: u32 = 0x13;
    pub const LC_SUB_CLIENT: u32 = 0x14;
    pub const LC_SUB_LIBRARY: u32 = 0x15;
    pub const LC_TWOLEVEL_HINTS: u32 = 0x16;
    pub const LC_PREBIND_CKSUM: u32 = 0x17;
    pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | Self::LC_REQ_DYLD;
    pub const LC_SEGMENT_64: u32 = 0x19;
    pub const LC_ROUTINES_64: u32 = 0x1A;
    pub const LC_UUID: u32 = 0x1B;
    pub const LC_RPATH: u32 = 0x1C | Self::LC_REQ_DYLD;
    pub const LC_CODE_SIGNATURE: u32 = 0x1D;
    pub const LC_SEGMENT_SPLIT_INFO: u32 = 0x1E;
    pub const LC_REEXPORT_DYLIB: u32 = 0x1F | Self::LC_REQ_DYLD;
    pub const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
    pub const LC_ENCRYPTION_INFO: u32 = 0x21;
    pub const LC_DYLD_INFO: u32 = 0x22;
    pub const LC_DYLD_INFO_ONLY: u32 = 0x22 | Self::LC_REQ_DYLD;
    pub const LC_LOAD_UPWARD_DYLIB: u32 = 0x23 | Self::LC_REQ_DYLD;
    pub const LC_VERSION_MIN_MACOSX: u32 = 0x24;
    pub const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
    pub const LC_FUNCTION_STARTS: u32 = 0x26;
    pub const LC_DYLD_ENVIRONMENT: u32 = 0x27;
    pub const LC_MAIN: u32 = 0x28 | Self::LC_REQ_DYLD;
    pub const LC_DATA_IN_CODE: u32 = 0x29;
    pub const LC_SOURCE_VERSION: u32 = 0x2A;
    pub const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2B;
    pub const LC_ENCRYPTION_INFO_64: u32 = 0x2C;
    pub const LC_LINKER_OPTION: u32 = 0x2D;
    pub const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2E;
    pub const LC_VERSION_MIN_TVOS: u32 = 0x2F;
    pub const LC_VERSION_MIN_WATCHOS: u32 = 0x30;
    pub const LC_NOTE: u32 = 0x31;
    pub const LC_BUILD_VERSION: u32 = 0x32;
    pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | Self::LC_REQ_DYLD;
    pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | Self::LC_REQ_DYLD;
    pub const LC_FILESET_ENTRY: u32 = 0x35 | Self::LC_REQ_DYLD;
    pub const LC_ATOM_INFO: u32 = 0x36;

    pub fn name(&self) -> &'static str {
        command_name(self.cmd)
    }
}

/// The name of a load command.
pub fn command_name(cmd: u32) -> &'static str {
    match cmd {
        LoadCommand::LC_SEGMENT => "LC_SEGMENT",
        LoadCommand::LC_SYMTAB => "LC_SYMTAB",
        LoadCommand::LC_SYMSEG => "LC_SYMSEG",
        LoadCommand::LC_THREAD => "LC_THREAD",
        LoadCommand::LC_UNIXTHREAD => "LC_UNIXTHREAD",
        LoadCommand::LC_LOADFVMLIB => "LC_LOADFVMLIB",
        LoadCommand::LC_IDFVMLIB => "LC_IDFVMLIB",
        LoadCommand::LC_IDENT => "LC_IDENT",
        LoadCommand::LC_FVMFILE => "LC_FVMFILE",
        LoadCommand::LC_PREPAGE => "LC_PREPAGE",
        LoadCommand::LC_DYSYMTAB => "LC_DYSYMTAB",
        LoadCommand::LC_LOAD_DYLIB => "LC_LOAD_DYLIB",
        LoadCommand::LC_ID_DYLIB => "LC_ID_DYLIB",
        LoadCommand::LC_LOAD_DYLINKER => "LC_LOAD_DYLINKER",
        LoadCommand::LC_ID_DYLINKER => "LC_ID_DYLINKER",
        LoadCommand::LC_PREBOUND_DYLIB => "LC_PREBOUND_DYLIB",
        LoadCommand::LC_ROUTINES => "LC_ROUTINES",
        LoadCommand::LC_SUB_FRAMEWORK => "LC_SUB_FRAMEWORK",
        LoadCommand::LC_SUB_UMBRELLA => "LC_SUB_UMBRELLA",
        LoadCommand::LC_SUB_CLIENT => "LC_SUB_CLIENT",
        LoadCommand::LC_SUB_LIBRARY => "LC_SUB_LIBRARY",
        LoadCommand::LC_TWOLEVEL_HINTS => "LC_TWOLEVEL_HINTS",
        LoadCommand::LC_PREBIND_CKSUM => "LC_PREBIND_CKSUM",
        LoadCommand::LC_LOAD_WEAK_DYLIB => "LC_LOAD_WEAK_DYLIB",
        LoadCommand::LC_SEGMENT_64 => "LC_SEGMENT_64",
        LoadCommand::LC_ROUTINES_64 => "LC_ROUTINES_64",
        LoadCommand::LC_UUID => "LC_UUID",
        LoadCommand::LC_RPATH => "LC_RPATH",
        LoadCommand::LC_CODE_SIGNATURE => "LC_CODE_SIGNATURE",
        LoadCommand::LC_SEGMENT_SPLIT_INFO => "LC_SEGMENT_SPLIT_INFO",
        LoadCommand::LC_REEXPORT_DYLIB => "LC_REEXPORT_DYLIB",
        LoadCommand::LC_LAZY_LOAD_DYLIB => "LC_LAZY_LOAD_DYLIB",
        LoadCommand::LC_ENCRYPTION_INFO => "LC_ENCRYPTION_INFO",
        LoadCommand::LC_DYLD_INFO => "LC_DYLD_INFO",
        LoadCommand::LC_DYLD_INFO_ONLY => "LC_DYLD_INFO_ONLY",
        LoadCommand::LC_LOAD_UPWARD_DYLIB => "LC_LOAD_UPWARD_DYLIB",
        LoadCommand::LC_VERSION_MIN_MACOSX => "LC_VERSION_MIN_MACOSX",
        LoadCommand::LC_VERSION_MIN_IPHONEOS => "LC_VERSION_MIN_IPHONEOS",
        LoadCommand::LC_FUNCTION_STARTS => "LC_FUNCTION_STARTS",
        LoadCommand::LC_DYLD_ENVIRONMENT => "LC_DYLD_ENVIRONMENT",
        LoadCommand::LC_MAIN => "LC_MAIN",
        LoadCommand::LC_DATA_IN_CODE => "LC_DATA_IN_CODE",
        LoadCommand::LC_SOURCE_VERSION => "LC_SOURCE_VERSION",
        LoadCommand::LC_DYLIB_CODE_SIGN_DRS => "LC_DYLIB_CODE_SIGN_DRS",
        LoadCommand::LC_ENCRYPTION_INFO_64 => "LC_ENCRYPTION_INFO_64",
        LoadCommand::LC_LINKER_OPTION => "LC_LINKER_OPTION",
        LoadCommand::LC_LINKER_OPTIMIZATION_HINT => "LC_LINKER_OPTIMIZATION_HINT",
        LoadCommand::LC_VERSION_MIN_TVOS => "LC_VERSION_MIN_TVOS",
        LoadCommand::LC_VERSION_MIN_WATCHOS => "LC_VERSION_MIN_WATCHOS",
        LoadCommand::LC_NOTE => "LC_NOTE",
        LoadCommand::LC_BUILD_VERSION => "LC_BUILD_VERSION",
        LoadCommand::LC_DYLD_EXPORTS_TRIE => "LC_DYLD_EXPORTS_TRIE",
        LoadCommand::LC_DYLD_CHAINED_FIXUPS => "LC_DYLD_CHAINED_FIXUPS",
        LoadCommand::LC_FILESET_ENTRY => "LC_FILESET_ENTRY",
        LoadCommand::LC_ATOM_INFO => "LC_ATOM_INFO",
        _ => "unknown",
    }
}

/// The platform name of a build version or version-min command.
pub fn platform_name(platform: u32) -> &'static str {
    match platform {
        1 => "macOS",
        2 => "iOS",
        3 => "tvOS",
        4 => "watchOS",
        5 => "bridgeOS",
        6 => "Mac Catalyst",
        7 => "iOS simulator",
        8 => "tvOS simulator",
        9 => "watchOS simulator",
        10 => "DriverKit",
        11 => "visionOS",
        12 => "visionOS simulator",
        _ => "unknown",
    }
}

/// One `LC_SEGMENT` or `LC_SEGMENT_64` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub segname: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    /// The section count declared in the command; the sections themselves are
    /// in [`ThinMachO::sections`].
    pub nsects: u32,
    pub flags: u32,
}

impl Segment {
    pub const VM_PROT_READ: u32 = 0x1;
    pub const VM_PROT_WRITE: u32 = 0x2;
    pub const VM_PROT_EXECUTE: u32 = 0x4;

    pub fn is_readable(&self) -> bool {
        self.initprot & Self::VM_PROT_READ != 0
    }

    pub fn is_writable(&self) -> bool {
        self.initprot & Self::VM_PROT_WRITE != 0
    }

    pub fn is_executable(&self) -> bool {
        self.initprot & Self::VM_PROT_EXECUTE != 0
    }

    /// The file range the segment maps, when it fits in a `usize`.
    pub fn file_range(&self) -> Option<Range<usize>> {
        let start = usize::try_from(self.fileoff).ok()?;
        let len = usize::try_from(self.filesize).ok()?;
        Some(start..start.checked_add(len)?)
    }
}

/// One entry of a segment's section table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub sectname: String,
    pub segname: String,
    pub addr: u64,
    pub size: u64,
    /// File offset of the section data.
    pub offset: u32,
    /// Alignment as a power of two.
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    /// Only present in 64-bit section headers.
    pub reserved3: u32,
}

impl Section {
    pub const SECTION_TYPE_MASK: u32 = 0xFF;
    pub const S_REGULAR: u32 = 0x0;
    pub const S_ZEROFILL: u32 = 0x1;
    pub const S_CSTRING_LITERALS: u32 = 0x2;
    pub const S_4BYTE_LITERALS: u32 = 0x3;
    pub const S_8BYTE_LITERALS: u32 = 0x4;
    pub const S_LITERAL_POINTERS: u32 = 0x5;
    pub const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
    pub const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
    pub const S_SYMBOL_STUBS: u32 = 0x8;
    pub const S_MOD_INIT_FUNC_POINTERS: u32 = 0x9;
    pub const S_MOD_TERM_FUNC_POINTERS: u32 = 0xA;
    pub const S_COALESCED: u32 = 0xB;
    pub const S_GB_ZEROFILL: u32 = 0xC;
    pub const S_INTERPOSING: u32 = 0xD;
    pub const S_16BYTE_LITERALS: u32 = 0xE;
    pub const S_DTRACE_DOF: u32 = 0xF;
    pub const S_LAZY_DYLIB_SYMBOL_POINTERS: u32 = 0x10;
    pub const S_THREAD_LOCAL_REGULAR: u32 = 0x11;
    pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
    pub const S_THREAD_LOCAL_VARIABLES: u32 = 0x13;
    pub const S_THREAD_LOCAL_VARIABLE_POINTERS: u32 = 0x14;
    pub const S_THREAD_LOCAL_INIT_FUNCTION_POINTERS: u32 = 0x15;
    pub const S_INIT_FUNC_OFFSETS: u32 = 0x16;

    pub const S_ATTR_DEBUG: u32 = 0x0200_0000;
    pub const S_ATTR_SELF_MODIFYING_CODE: u32 = 0x0400_0000;
    pub const S_ATTR_LIVE_SUPPORT: u32 = 0x0800_0000;
    pub const S_ATTR_NO_DEAD_STRIP: u32 = 0x1000_0000;
    pub const S_ATTR_STRIP_STATIC_SYMS: u32 = 0x2000_0000;
    pub const S_ATTR_NO_TOC: u32 = 0x4000_0000;
    pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
    pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

    pub fn section_type(&self) -> u32 {
        self.flags & Self::SECTION_TYPE_MASK
    }

    /// Whether the section occupies no file space (bss and friends).
    pub fn is_zerofill(&self) -> bool {
        matches!(
            self.section_type(),
            Self::S_ZEROFILL | Self::S_GB_ZEROFILL | Self::S_THREAD_LOCAL_ZEROFILL
        )
    }

    pub fn is_cstring(&self) -> bool {
        self.section_type() == Self::S_CSTRING_LITERALS
    }

    pub fn is_code(&self) -> bool {
        self.flags & (Self::S_ATTR_PURE_INSTRUCTIONS | Self::S_ATTR_SOME_INSTRUCTIONS) != 0
    }

    /// The file range of the section data, when it fits in a `usize`.
    pub fn file_range(&self) -> Option<Range<usize>> {
        let start = self.offset as usize;
        let len = usize::try_from(self.size).ok()?;
        Some(start..start.checked_add(len)?)
    }
}

/// One section's Shannon entropy, for spotting compressed or encrypted data.
#[derive(Clone, Debug, PartialEq)]
pub struct SectionEntropyHint {
    pub section_index: usize,
    pub sectname: String,
    pub segname: String,
    /// Entropy of the section data, in bits per byte; zero for zerofill.
    pub entropy: f64,
    pub zerofill: bool,
    pub executable: bool,
}

impl SectionEntropyHint {
    pub fn is_high_entropy(&self) -> bool {
        self.entropy >= HIGH_ENTROPY_THRESHOLD
    }

    /// High entropy in a section that does occupy file space.
    pub fn looks_compressed_or_encrypted(&self) -> bool {
        self.is_high_entropy() && !self.zerofill
    }
}

/// One dylib load command (`LC_LOAD_DYLIB` and its family).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dylib {
    /// The command that introduced the entry.
    pub cmd: u32,
    pub name: String,
    /// Seconds since the Unix epoch, as stored (often zero).
    pub timestamp: u32,
    pub current_version: u32,
    pub compatibility_version: u32,
}

impl Dylib {
    pub fn current_version_string(&self) -> String {
        version_string(self.current_version)
    }

    pub fn compatibility_version_string(&self) -> String {
        version_string(self.compatibility_version)
    }

    /// Whether this is the install name of the image itself.
    pub fn is_id(&self) -> bool {
        self.cmd == LoadCommand::LC_ID_DYLIB
    }
}

/// The `LC_MAIN` payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryPoint {
    /// File offset of the entry point.
    pub entryoff: u64,
    pub stacksize: u64,
}

/// The state of an `LC_THREAD` or `LC_UNIXTHREAD` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadState<'a> {
    pub flavor: u32,
    pub count: u32,
    pub state: &'a [u8],
}

/// One tool entry of a build version command.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuildTool {
    pub tool: u32,
    pub version: u32,
}

impl BuildTool {
    pub const TOOL_CLANG: u32 = 1;
    pub const TOOL_SWIFT: u32 = 2;
    pub const TOOL_LD: u32 = 3;

    pub fn tool_name(&self) -> &'static str {
        match self.tool {
            Self::TOOL_CLANG => "clang",
            Self::TOOL_SWIFT => "swift",
            Self::TOOL_LD => "ld",
            _ => "unknown",
        }
    }

    pub fn version_string(&self) -> String {
        version_string(self.version)
    }
}

/// One `LC_BUILD_VERSION` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildVersion {
    pub platform: u32,
    pub minos: u32,
    pub sdk: u32,
    pub tools: Vec<BuildTool>,
}

impl BuildVersion {
    pub fn platform_name(&self) -> &'static str {
        platform_name(self.platform)
    }

    pub fn minos_string(&self) -> String {
        version_string(self.minos)
    }

    pub fn sdk_string(&self) -> String {
        version_string(self.sdk)
    }
}

/// One `LC_VERSION_MIN_*` command.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VersionMin {
    pub cmd: u32,
    pub version: u32,
    pub sdk: u32,
}

impl VersionMin {
    pub fn version_string(&self) -> String {
        version_string(self.version)
    }

    pub fn sdk_string(&self) -> String {
        version_string(self.sdk)
    }

    pub fn platform_name(&self) -> &'static str {
        match self.cmd {
            LoadCommand::LC_VERSION_MIN_MACOSX => "macOS",
            LoadCommand::LC_VERSION_MIN_IPHONEOS => "iOS",
            LoadCommand::LC_VERSION_MIN_TVOS => "tvOS",
            LoadCommand::LC_VERSION_MIN_WATCHOS => "watchOS",
            _ => "unknown",
        }
    }
}

/// The `LC_SYMTAB` payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SymtabCommand {
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

/// The `LC_DYSYMTAB` payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DysymtabCommand {
    pub ilocalsym: u32,
    pub nlocalsym: u32,
    pub iextdefsym: u32,
    pub nextdefsym: u32,
    pub iundefsym: u32,
    pub nundefsym: u32,
    pub tocoff: u32,
    pub ntoc: u32,
    pub modtaboff: u32,
    pub nmodtab: u32,
    pub extrefsymoff: u32,
    pub nextrefsyms: u32,
    pub indirectsymoff: u32,
    pub nindirectsyms: u32,
    pub extreloff: u32,
    pub nextrel: u32,
    pub locreloff: u32,
    pub nlocrel: u32,
}

/// One `nlist` or `nlist_64` entry with its name resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    /// Index into the string table.
    pub n_strx: u32,
    pub n_type: u8,
    pub n_sect: u8,
    /// The raw `n_desc` bits; the meaning depends on the symbol type.
    pub n_desc: u16,
    pub n_value: u64,
}

impl Symbol {
    pub const N_STAB: u8 = 0xE0;
    pub const N_PEXT: u8 = 0x10;
    pub const N_TYPE: u8 = 0x0E;
    pub const N_EXT: u8 = 0x01;

    pub const N_UNDF: u8 = 0x0;
    pub const N_ABS: u8 = 0x2;
    pub const N_INDR: u8 = 0xA;
    pub const N_PBUD: u8 = 0xC;
    pub const N_SECT: u8 = 0xE;

    /// Whether the entry is a debugging (stab) entry rather than a symbol.
    pub fn is_debug(&self) -> bool {
        self.n_type & Self::N_STAB != 0
    }

    pub fn is_external(&self) -> bool {
        self.n_type & Self::N_EXT != 0
    }

    pub fn is_private_external(&self) -> bool {
        self.n_type & Self::N_PEXT != 0
    }

    pub fn is_undefined(&self) -> bool {
        self.n_type & Self::N_TYPE == Self::N_UNDF
    }

    /// The basic type name (`N_UNDF`, `N_ABS`, `N_SECT`, ...).
    pub fn type_name(&self) -> &'static str {
        if self.is_debug() {
            return "debug";
        }
        match self.n_type & Self::N_TYPE {
            Self::N_UNDF => "N_UNDF",
            Self::N_ABS => "N_ABS",
            Self::N_INDR => "N_INDR",
            Self::N_PBUD => "N_PBUD",
            Self::N_SECT => "N_SECT",
            _ => "unknown",
        }
    }
}

/// The `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncryptionInfo {
    pub cryptoff: u32,
    pub cryptsize: u32,
    pub cryptid: u32,
}

impl EncryptionInfo {
    pub fn is_encrypted(&self) -> bool {
        self.cryptid != 0
    }
}

/// The `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DyldInfo {
    pub rebase_off: u32,
    pub rebase_size: u32,
    pub bind_off: u32,
    pub bind_size: u32,
    pub weak_bind_off: u32,
    pub weak_bind_size: u32,
    pub lazy_bind_off: u32,
    pub lazy_bind_size: u32,
    pub export_off: u32,
    pub export_size: u32,
}

/// One `LC_NOTE` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteCommand {
    pub data_owner: String,
    pub offset: u64,
    pub size: u64,
}

/// One blob of a code signature SuperBlob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureBlob {
    /// The slot type from the SuperBlob index (`CSSLOT_*`).
    pub slot: u32,
    /// The blob magic (`CSMAGIC_*`).
    pub magic: u32,
    /// Offset of the blob from the start of the SuperBlob.
    pub offset: u32,
    /// Total blob length, including the 8-byte header.
    pub length: u32,
}

impl SignatureBlob {
    pub const SLOT_CODE_DIRECTORY: u32 = 0;
    pub const SLOT_INFO: u32 = 1;
    pub const SLOT_REQUIREMENTS: u32 = 2;
    pub const SLOT_RESOURCES: u32 = 3;
    pub const SLOT_APPLICATION: u32 = 4;
    pub const SLOT_ENTITLEMENTS: u32 = 5;
    pub const SLOT_REP_ENTITLEMENTS: u32 = 6;
    pub const SLOT_DER_ENTITLEMENTS: u32 = 7;
    pub const SLOT_ALTERNATE_CODE_DIRECTORIES: u32 = 0x1000;
    pub const SLOT_SIGNATURE: u32 = 0x1_0000;

    pub const MAGIC_REQUIREMENT: u32 = 0xFADE_0C00;
    pub const MAGIC_REQUIREMENTS: u32 = 0xFADE_0C01;
    pub const MAGIC_CODE_DIRECTORY: u32 = 0xFADE_0C02;
    pub const MAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
    pub const MAGIC_EMBEDDED_SIGNATURE_OLD: u32 = 0xFADE_0B02;
    pub const MAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xFADE_7171;
    pub const MAGIC_DER_ENTITLEMENTS: u32 = 0xFADE_7172;
    pub const MAGIC_BLOB_WRAPPER: u32 = 0xFADE_0B01;
    pub const MAGIC_DETACHED_SIGNATURE: u32 = 0xFADE_0CC1;
}

/// The CodeDirectory of a code signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeDirectory {
    /// Total CodeDirectory length, as stored in its header.
    pub length: u32,
    pub version: u32,
    pub flags: u32,
    pub hash_offset: u32,
    pub identifier: String,
    pub team_id: Option<String>,
    pub n_special_slots: u32,
    pub n_code_slots: u32,
    pub code_limit: u32,
    pub hash_size: u8,
    pub hash_type: u8,
    pub platform: u8,
    /// Page size in bytes, decoded from the stored log2 exponent.
    pub page_size: u32,
    /// Scatter offset (version `0x20100` and later, else zero).
    pub scatter_offset: u32,
    /// 64-bit code limit (version `0x20300` and later, else zero).
    pub code_limit64: u64,
    /// File offset of the executable segment (version `0x20400` and later).
    pub exec_seg_base: u64,
    /// Length of the executable segment (version `0x20400` and later).
    pub exec_seg_limit: u64,
    /// Executable segment flags (version `0x20400` and later).
    pub exec_seg_flags: u64,
}

impl CodeDirectory {
    pub const CS_ADHOC: u32 = 0x2;
    pub const CS_HARD: u32 = 0x100;
    pub const CS_RESTRICT: u32 = 0x800;
    pub const CS_ENFORCEMENT: u32 = 0x1000;
    pub const CS_RUNTIME: u32 = 0x1_0000;

    pub fn hash_type_name(&self) -> &'static str {
        match self.hash_type {
            0 => "none",
            1 => "SHA-1",
            2 => "SHA-256",
            3 => "SHA-256 truncated",
            4 => "SHA-384",
            5 => "SHA-512",
            _ => "unknown",
        }
    }

    pub fn is_adhoc(&self) -> bool {
        self.flags & Self::CS_ADHOC != 0
    }

    pub fn has_runtime(&self) -> bool {
        self.flags & Self::CS_RUNTIME != 0
    }
}

/// The embedded code signature of an image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeSignature {
    /// The SuperBlob length, as stored.
    pub length: u32,
    pub blobs: Vec<SignatureBlob>,
    pub code_directories: Vec<CodeDirectory>,
    /// The XML entitlements, as text.
    pub entitlements: Option<String>,
}

impl CodeSignature {
    pub fn entitlements(&self) -> Option<&str> {
        self.entitlements.as_deref()
    }

    pub fn code_directory(&self) -> Option<&CodeDirectory> {
        self.code_directories.first()
    }

    /// The first blob with the given slot type.
    pub fn blob(&self, slot: u32) -> Option<&SignatureBlob> {
        self.blobs.iter().find(|blob| blob.slot == slot)
    }

    pub fn has_blob(&self, slot: u32) -> bool {
        self.blob(slot).is_some()
    }

    /// Whether the first CodeDirectory is an ad-hoc signature.
    pub fn is_adhoc(&self) -> bool {
        self.code_directory().is_some_and(CodeDirectory::is_adhoc)
    }
}

/// The outcome of verifying an embedded code signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeSignatureOutcome {
    /// Every checked page and embedded special slot matched the
    /// CodeDirectory, and every CMS signer verified over it.
    Valid,
    /// The image carries no code signature.
    Unsigned,
    /// A code page hash does not match the CodeDirectory slot for `page`.
    HashMismatchPage { page: usize },
    /// The embedded blob for special slot `slot` (1 = Info.plist,
    /// 2 = requirements, 3 = resource directory, 4 = application,
    /// 5 = entitlements) does not match its CodeDirectory hash.
    HashMismatchSpecialSlot { slot: u32 },
    /// The CMS signature is missing, malformed, or does not verify over
    /// the CodeDirectory with an embedded signer certificate.
    SignatureInvalid { reason: &'static str },
    /// The signature uses a feature verification does not implement (an
    /// unknown hash or CMS digest algorithm, a non-RSA signer, a special
    /// slot hash with no blob in the image to check it against, and so on).
    Unsupported { reason: &'static str },
}

impl CodeSignatureOutcome {
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }

    pub fn is_unsigned(&self) -> bool {
        matches!(self, Self::Unsigned)
    }
}

/// A code signature verification report for one thin image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeSignatureReport {
    pub outcome: CodeSignatureOutcome,
    /// The identifier of the verified CodeDirectory.
    pub identifier: Option<String>,
    /// The CodeDirectory hash type, or zero when there is none.
    pub hash_type: u8,
    /// Code pages whose hashes were compared.
    pub code_pages_checked: usize,
    /// Special slots with an embedded blob that were compared.
    pub special_slots_checked: usize,
    /// CMS signers whose signatures verified.
    pub signers_checked: usize,
}

impl CodeSignatureReport {
    pub fn is_valid(&self) -> bool {
        self.outcome.is_valid()
    }

    fn new(outcome: CodeSignatureOutcome) -> Self {
        Self {
            outcome,
            identifier: None,
            hash_type: 0,
            code_pages_checked: 0,
            special_slots_checked: 0,
            signers_checked: 0,
        }
    }
}

/// A parsed thin Mach-O image.
#[derive(Clone)]
pub struct ThinMachO<'a> {
    bytes: &'a [u8],
    big_endian: bool,
    header: MachHeader,
    commands: Vec<LoadCommand>,
    segments: Vec<Segment>,
    sections: Vec<Section>,
    dylibs: Vec<Dylib>,
    uuid: Option<[u8; 16]>,
    main: Option<EntryPoint>,
    unix_threads: Vec<ThreadState<'a>>,
    dylinker: Option<String>,
    rpaths: Vec<String>,
    build_versions: Vec<BuildVersion>,
    version_mins: Vec<VersionMin>,
    symtab: Option<SymtabCommand>,
    dysymtab: Option<DysymtabCommand>,
    symbols: Vec<Symbol>,
    section_hints: Vec<SectionEntropyHint>,
    code_signature: Option<CodeSignature>,
    code_signature_range: Option<Range<usize>>,
    encryption_info: Option<EncryptionInfo>,
    dyld_info: Option<DyldInfo>,
    notes: Vec<NoteCommand>,
}

impl fmt::Debug for ThinMachO<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThinMachO")
            .field("header", &self.header)
            .field("commands", &self.commands)
            .field("segments", &self.segments)
            .field("sections", &self.sections)
            .field("dylibs", &self.dylibs)
            .field("uuid", &self.uuid)
            .field("main", &self.main)
            .field("symbols", &self.symbols)
            .field("code_signature", &self.code_signature)
            .finish()
    }
}

impl<'a> ThinMachO<'a> {
    /// Parse a thin Mach-O image. The input must start with one of the four
    /// thin magics in its own byte order.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, MachOError> {
        let magic_bytes = bytes.get(..4).ok_or(MachOError::Truncated {
            context: "Mach-O magic",
            needed: 4,
            available: bytes.len(),
        })?;
        let magic_be = u32::from_be_bytes([
            magic_bytes[0],
            magic_bytes[1],
            magic_bytes[2],
            magic_bytes[3],
        ]);
        let magic_le = u32::from_le_bytes([
            magic_bytes[0],
            magic_bytes[1],
            magic_bytes[2],
            magic_bytes[3],
        ]);
        let (big_endian, is_64) =
            if magic_be == MachHeader::MH_MAGIC || magic_be == MachHeader::MH_MAGIC_64 {
                (true, magic_be == MachHeader::MH_MAGIC_64)
            } else if magic_le == MachHeader::MH_MAGIC || magic_le == MachHeader::MH_MAGIC_64 {
                (false, magic_le == MachHeader::MH_MAGIC_64)
            } else {
                return Err(MachOError::BadMagic(magic_be));
            };

        let mut reader = Reader::new(bytes, big_endian);
        let magic = reader.u32("Mach-O magic")?;
        let cputype = reader.u32("cpu type")?;
        let cpusubtype = reader.u32("cpu subtype")?;
        let filetype = reader.u32("file type")?;
        let ncmds = reader.u32("load command count")?;
        let sizeofcmds = reader.u32("load command size")?;
        let flags = reader.u32("header flags")?;
        let reserved = if is_64 {
            reader.u32("reserved header field")?
        } else {
            0
        };
        let header = MachHeader {
            magic,
            cputype,
            cpusubtype,
            filetype,
            ncmds,
            sizeofcmds,
            flags,
            reserved,
        };
        if ncmds as usize > MAX_LOAD_COMMANDS {
            return Err(MachOError::TooManyEntries {
                context: "load commands",
                limit: MAX_LOAD_COMMANDS,
            });
        }
        let header_size: usize = if is_64 { 32 } else { 28 };
        let commands_end =
            header_size
                .checked_add(sizeofcmds as usize)
                .ok_or(MachOError::Truncated {
                    context: "load commands",
                    needed: sizeofcmds as usize,
                    available: bytes.len().saturating_sub(header_size),
                })?;
        let commands_data = bytes
            .get(header_size..commands_end)
            .ok_or(MachOError::Truncated {
                context: "load commands",
                needed: sizeofcmds as usize,
                available: bytes.len().saturating_sub(header_size),
            })?;

        let mut thin = ThinMachO {
            bytes,
            big_endian,
            header,
            commands: Vec::new(),
            segments: Vec::new(),
            sections: Vec::new(),
            dylibs: Vec::new(),
            uuid: None,
            main: None,
            unix_threads: Vec::new(),
            dylinker: None,
            rpaths: Vec::new(),
            build_versions: Vec::new(),
            version_mins: Vec::new(),
            symtab: None,
            dysymtab: None,
            symbols: Vec::new(),
            section_hints: Vec::new(),
            code_signature: None,
            code_signature_range: None,
            encryption_info: None,
            dyld_info: None,
            notes: Vec::new(),
        };
        thin.parse_load_commands(commands_data)?;
        thin.compute_section_hints();
        Ok(thin)
    }

    /// Where the byte at a virtual address is in this image, when a segment
    /// maps it from the file.
    pub fn file_offset(&self, address: u64) -> Option<u64> {
        self.segments.iter().find_map(|segment| {
            let within = address.checked_sub(segment.vmaddr)?;
            (within < segment.filesize).then(|| segment.fileoff.checked_add(within))?
        })
    }

    /// The disassembler for this image's processor, when there is one.
    pub fn decoder(&self) -> Option<&'static dyn Decoder> {
        disasm::decoder_for(match self.cpu_type() {
            MachHeader::CPU_TYPE_X86 => Arch::I386,
            MachHeader::CPU_TYPE_X86_64 => Arch::X86_64,
            MachHeader::CPU_TYPE_ARM => {
                if self.big_endian {
                    Arch::AArch32BigEndian
                } else {
                    Arch::AArch32
                }
            }
            MachHeader::CPU_TYPE_ARM64 | MachHeader::CPU_TYPE_ARM64_32 => {
                if self.big_endian {
                    Arch::AArch64BigEndian
                } else {
                    Arch::AArch64
                }
            }
            MachHeader::CPU_TYPE_POWERPC => {
                if self.big_endian {
                    Arch::Ppc32
                } else {
                    Arch::Ppc32LittleEndian
                }
            }
            MachHeader::CPU_TYPE_POWERPC64 => {
                if self.big_endian {
                    Arch::Ppc64
                } else {
                    Arch::Ppc64LittleEndian
                }
            }
            _ => return None,
        })
    }

    /// Disassemble at most `limit` instructions of a section.
    pub fn disassemble(&self, section: &Section, limit: usize) -> Vec<Instruction> {
        let Some(decoder) = self.decoder() else {
            return Vec::new();
        };
        let code = usize::try_from(section.size)
            .ok()
            .filter(|_| section.offset != 0)
            .and_then(|size| {
                let start = section.offset as usize;
                self.bytes.get(start..start.checked_add(size)?)
            })
            .unwrap_or_default();
        let word: Option<fn([u8; 4]) -> u32> = match self.cpu_type() {
            MachHeader::CPU_TYPE_X86 | MachHeader::CPU_TYPE_X86_64 => None,
            // 32-bit ARM code here is mostly Thumb, of mixed length.
            MachHeader::CPU_TYPE_ARM => None,
            _ if self.big_endian => Some(u32::from_be_bytes),
            _ => Some(u32::from_le_bytes),
        };
        let thumb = u64::from(self.cpu_type() == MachHeader::CPU_TYPE_ARM);
        disasm::listing(decoder, code, section.addr | thumb, word, limit)
    }

    pub fn header(&self) -> &MachHeader {
        &self.header
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Whether the image stores its fields in big-endian order.
    pub fn is_big_endian(&self) -> bool {
        self.big_endian
    }

    pub fn is_64(&self) -> bool {
        self.header.is_64()
    }

    pub fn cpu_type(&self) -> u32 {
        self.header.cputype
    }

    pub fn cpu_subtype(&self) -> u32 {
        self.header.cpusubtype
    }

    pub fn cpu_name(&self) -> &'static str {
        self.header.cpu_name()
    }

    pub fn cpu_subtype_name(&self) -> &'static str {
        self.header.cpu_subtype_name()
    }

    pub fn file_type(&self) -> u32 {
        self.header.filetype
    }

    pub fn file_type_name(&self) -> &'static str {
        self.header.file_type_name()
    }

    pub fn flags(&self) -> u32 {
        self.header.flags
    }

    pub fn has_flag(&self, flag: u32) -> bool {
        self.header.has_flag(flag)
    }

    pub fn flag_names(&self) -> Vec<&'static str> {
        self.header.flag_names()
    }

    pub fn commands(&self) -> &[LoadCommand] {
        &self.commands
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// The segment with the given name, usually `__TEXT` or `__LINKEDIT`.
    pub fn segment(&self, name: &str) -> Option<&Segment> {
        self.segments.iter().find(|segment| segment.segname == name)
    }

    pub fn dylibs(&self) -> &[Dylib] {
        &self.dylibs
    }

    pub fn uuid(&self) -> Option<[u8; 16]> {
        self.uuid
    }

    /// The UUID in `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` form.
    pub fn uuid_string(&self) -> Option<String> {
        let uuid = self.uuid?;
        Some(format!(
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            uuid[0],
            uuid[1],
            uuid[2],
            uuid[3],
            uuid[4],
            uuid[5],
            uuid[6],
            uuid[7],
            uuid[8],
            uuid[9],
            uuid[10],
            uuid[11],
            uuid[12],
            uuid[13],
            uuid[14],
            uuid[15],
        ))
    }

    /// The `LC_MAIN` entry point as a file offset.
    pub fn entry_point(&self) -> Option<u64> {
        self.main.map(|main| main.entryoff)
    }

    pub fn main_entry(&self) -> Option<EntryPoint> {
        self.main
    }

    pub fn unix_threads(&self) -> &[ThreadState<'a>] {
        &self.unix_threads
    }

    pub fn dylinker(&self) -> Option<&str> {
        self.dylinker.as_deref()
    }

    pub fn rpaths(&self) -> &[String] {
        &self.rpaths
    }

    pub fn build_versions(&self) -> &[BuildVersion] {
        &self.build_versions
    }

    pub fn version_mins(&self) -> &[VersionMin] {
        &self.version_mins
    }

    pub fn symtab(&self) -> Option<SymtabCommand> {
        self.symtab
    }

    pub fn dysymtab(&self) -> Option<DysymtabCommand> {
        self.dysymtab
    }

    pub fn symbols(&self) -> &[Symbol] {
        &self.symbols
    }

    /// The Shannon entropy of every section, in section order.
    pub fn section_entropy_hints(&self) -> &[SectionEntropyHint] {
        &self.section_hints
    }

    /// The platform named by the first `LC_BUILD_VERSION` or `LC_VERSION_MIN_*`
    /// command.
    pub fn platform_name(&self) -> Option<&'static str> {
        if let Some(build) = self.build_versions.first() {
            return Some(build.platform_name());
        }
        self.version_mins.first().map(VersionMin::platform_name)
    }

    /// The minimum OS version from the first build version or version-min
    /// command, as `major.minor.patch`.
    pub fn minimum_os_version(&self) -> Option<String> {
        if let Some(build) = self.build_versions.first() {
            return Some(build.minos_string());
        }
        self.version_mins.first().map(VersionMin::version_string)
    }

    pub fn code_signature(&self) -> Option<&CodeSignature> {
        self.code_signature.as_ref()
    }

    /// The XML entitlements from the embedded code signature.
    pub fn entitlements(&self) -> Option<&str> {
        self.code_signature
            .as_ref()
            .and_then(CodeSignature::entitlements)
    }

    /// Verify the embedded code signature of this image.
    ///
    /// Code slots hash the executable range in `page_size` pages (the last
    /// page unpadded): `[exec_seg_base, exec_seg_base + exec_seg_limit)`
    /// when the CodeDirectory is version `0x20400` or later and
    /// `exec_seg_limit` is nonzero, otherwise `[0, code_limit64)` or
    /// `[0, code_limit)`. Special slot `i` sits at
    /// `hash_offset - i * hash_size` and is checked, over the full blob,
    /// only when the SuperBlob carries blob slot `i`; an all-zero hash
    /// without a blob is skipped. The CMS content is the exact
    /// CodeDirectory bytes, encapsulated or detached, with SHA-256 or
    /// SHA-512 RSA signers; certificate chain, trust and validity dates
    /// are not checked. Alternate CodeDirectories are not verified.
    pub fn verify_code_signature(&self) -> CodeSignatureReport {
        let Some(signature) = self.code_signature.as_ref() else {
            return CodeSignatureReport::new(CodeSignatureOutcome::Unsigned);
        };
        let unsupported = |reason: &'static str, report: &CodeSignatureReport| {
            let mut report = report.clone();
            report.outcome = CodeSignatureOutcome::Unsupported { reason };
            report
        };
        let mut code_directory_index = 0usize;
        let mut cd_blob_count = 0usize;
        let mut primary_blob: Option<&SignatureBlob> = None;
        for blob in &signature.blobs {
            if blob.magic == SignatureBlob::MAGIC_CODE_DIRECTORY {
                if blob.slot == SignatureBlob::SLOT_CODE_DIRECTORY && primary_blob.is_none() {
                    primary_blob = Some(blob);
                    code_directory_index = cd_blob_count;
                }
                cd_blob_count += 1;
            }
        }
        if primary_blob.is_none() {
            primary_blob = signature
                .blobs
                .iter()
                .find(|blob| blob.magic == SignatureBlob::MAGIC_CODE_DIRECTORY);
        }
        let Some(cd) = signature.code_directories.get(code_directory_index) else {
            return unsupported(
                "no CodeDirectory blob",
                &CodeSignatureReport::new(CodeSignatureOutcome::Unsupported {
                    reason: "no CodeDirectory blob",
                }),
            );
        };
        let mut report = CodeSignatureReport::new(CodeSignatureOutcome::Valid);
        report.identifier = Some(cd.identifier.clone());
        report.hash_type = cd.hash_type;
        let Some(cd_blob) = primary_blob else {
            return unsupported("no CodeDirectory blob", &report);
        };
        if cs_hash(cd.hash_type, cd.hash_size, b"").is_none() {
            return unsupported("unsupported CodeDirectory hash", &report);
        }
        let Some(superblob) = self
            .code_signature_range
            .as_ref()
            .and_then(|range| self.bytes.get(range.clone()))
        else {
            return unsupported("code signature range missing", &report);
        };
        let cd_offset = cd_blob.offset as usize;
        let Some(cd_full) = superblob.get(cd_offset..cd_offset + cd_blob.length as usize) else {
            return unsupported("CodeDirectory blob outside SuperBlob", &report);
        };
        let cd_length = match usize::try_from(cd.length) {
            Ok(length) if length > 0 && length < cd_full.len() => length,
            _ => cd_full.len(),
        };
        let cd_bytes = &cd_full[..cd_length];
        if cd.page_size == 0 || !cd.page_size.is_power_of_two() {
            return unsupported("invalid CodeDirectory page size", &report);
        }
        let page_size = u64::from(cd.page_size);
        let (base, span) = if cd.version >= 0x20400 && cd.exec_seg_limit != 0 {
            (cd.exec_seg_base, cd.exec_seg_limit)
        } else if cd.code_limit64 != 0 {
            (0, cd.code_limit64)
        } else {
            (0, u64::from(cd.code_limit))
        };
        let Some(span_end) = base.checked_add(span) else {
            return unsupported("hashed range beyond file", &report);
        };
        if span_end > self.bytes.len() as u64 {
            return unsupported("hashed range beyond file", &report);
        }
        let Ok(expected_pages) = usize::try_from(span.div_ceil(page_size)) else {
            return unsupported("code slot count mismatch", &report);
        };
        if expected_pages != cd.n_code_slots as usize {
            return unsupported("code slot count does not match hashed range", &report);
        }
        let hash_size = cd.hash_size as usize;
        let n_special = cd.n_special_slots as usize;
        let n_code = cd.n_code_slots as usize;
        let hash_offset = cd.hash_offset as usize;
        let hash_area_ok = n_special
            .checked_mul(hash_size)
            .and_then(|special_bytes| hash_offset.checked_sub(special_bytes))
            .is_some()
            && n_code
                .checked_mul(hash_size)
                .and_then(|code_bytes| hash_offset.checked_add(code_bytes))
                .is_some_and(|end| end <= cd_length);
        if !hash_area_ok {
            return unsupported("hash slots outside CodeDirectory", &report);
        }
        let Ok(base) = usize::try_from(base) else {
            return unsupported("hashed range beyond file", &report);
        };
        let Ok(span) = usize::try_from(span) else {
            return unsupported("hashed range beyond file", &report);
        };
        let page_size = page_size as usize;
        for page in 0..n_code {
            let start = base + page * page_size;
            let end = (start + page_size).min(base + span);
            let Some(data) = self.bytes.get(start..end) else {
                return unsupported("hashed range beyond file", &report);
            };
            let computed = cs_hash(cd.hash_type, cd.hash_size, data).unwrap_or_default();
            let stored_start = hash_offset + page * hash_size;
            report.code_pages_checked += 1;
            if cd_bytes.get(stored_start..stored_start + hash_size) != Some(computed.as_slice()) {
                report.outcome = CodeSignatureOutcome::HashMismatchPage { page };
                return report;
            }
        }
        for slot in 1..=cd.n_special_slots {
            let stored_start = hash_offset - slot as usize * hash_size;
            let Some(stored) = cd_bytes.get(stored_start..stored_start + hash_size) else {
                return unsupported("hash slots outside CodeDirectory", &report);
            };
            if let Some(blob) = signature.blob(slot) {
                let blob_offset = blob.offset as usize;
                let Some(source) = superblob.get(blob_offset..blob_offset + blob.length as usize)
                else {
                    return unsupported("special slot blob outside SuperBlob", &report);
                };
                let computed = cs_hash(cd.hash_type, cd.hash_size, source).unwrap_or_default();
                report.special_slots_checked += 1;
                if computed.as_slice() != stored {
                    report.outcome = CodeSignatureOutcome::HashMismatchSpecialSlot { slot };
                    return report;
                }
            } else if stored.iter().any(|byte| *byte != 0) {
                return unsupported("special slot hash has no embedded blob", &report);
            }
        }
        let Some(cms_blob) = signature.blob(SignatureBlob::SLOT_SIGNATURE) else {
            report.outcome = if cd.is_adhoc() {
                CodeSignatureOutcome::Unsupported {
                    reason: "ad-hoc CodeDirectory without CMS signature",
                }
            } else {
                CodeSignatureOutcome::SignatureInvalid {
                    reason: "no CMS signature blob",
                }
            };
            return report;
        };
        if cms_blob.magic != SignatureBlob::MAGIC_BLOB_WRAPPER {
            report.outcome = CodeSignatureOutcome::SignatureInvalid {
                reason: "signature blob is not a CMS wrapper",
            };
            return report;
        }
        let cms_offset = cms_blob.offset as usize;
        let Some(cms_full) = superblob.get(cms_offset..cms_offset + cms_blob.length as usize)
        else {
            return unsupported("CMS blob outside SuperBlob", &report);
        };
        let Some(cms_der) = cms_full.get(8..) else {
            report.outcome = CodeSignatureOutcome::SignatureInvalid {
                reason: "CMS blob shorter than its header",
            };
            return report;
        };
        match verify_cs_cms_signature(cms_der, cd_bytes) {
            Ok(signers) => {
                report.signers_checked = signers;
                report.outcome = CodeSignatureOutcome::Valid;
                report
            }
            Err(CsCmsFailure::Invalid(reason)) => {
                report.outcome = CodeSignatureOutcome::SignatureInvalid { reason };
                report
            }
            Err(CsCmsFailure::Unsupported(reason)) => unsupported(reason, &report),
        }
    }

    pub fn encryption_info(&self) -> Option<EncryptionInfo> {
        self.encryption_info
    }

    pub fn dyld_info(&self) -> Option<DyldInfo> {
        self.dyld_info
    }

    pub fn notes(&self) -> &[NoteCommand] {
        &self.notes
    }

    fn parse_load_commands(&mut self, commands_data: &'a [u8]) -> Result<(), MachOError> {
        let count = self.header.ncmds as usize;
        let alignment = if self.is_64() { 8 } else { 4 };
        let base = if self.is_64() { 32 } else { 28 };
        let mut reader = Reader::new(commands_data, self.big_endian);
        for index in 0..count {
            let start = reader.pos;
            if reader.remaining() < 8 {
                return Err(MachOError::BadLoadCommand {
                    index,
                    reason: "missing command header",
                });
            }
            let cmd = reader.u32("load command")?;
            let cmdsize = reader.u32("load command size")?;
            if cmdsize < 8 {
                return Err(MachOError::BadLoadCommand {
                    index,
                    reason: "cmdsize is smaller than the command header",
                });
            }
            if !(cmdsize as usize).is_multiple_of(alignment) {
                return Err(MachOError::BadLoadCommand {
                    index,
                    reason: "cmdsize is not aligned",
                });
            }
            if cmdsize as usize > commands_data.len() - start {
                return Err(MachOError::BadLoadCommand {
                    index,
                    reason: "command extends beyond sizeofcmds",
                });
            }
            reader.take(cmdsize as usize - 8, "load command")?;
            let command = &commands_data[start..start + cmdsize as usize];
            self.commands.push(LoadCommand {
                cmd,
                cmdsize,
                offset: base + start,
            });
            self.parse_command(index, cmd, command)?;
        }
        Ok(())
    }

    /// Measure every section once, after all segments are known.
    fn compute_section_hints(&mut self) {
        let mut hints = Vec::with_capacity(self.sections.len());
        for (index, section) in self.sections.iter().enumerate() {
            let entropy = if section.is_zerofill() {
                0.0
            } else {
                section
                    .file_range()
                    .and_then(|range| self.bytes.get(range))
                    .map_or(0.0, shannon_entropy)
            };
            hints.push(SectionEntropyHint {
                section_index: index,
                sectname: section.sectname.clone(),
                segname: section.segname.clone(),
                entropy,
                zerofill: section.is_zerofill(),
                executable: section.is_code(),
            });
        }
        self.section_hints = hints;
    }

    fn parse_command(
        &mut self,
        index: usize,
        cmd: u32,
        command: &'a [u8],
    ) -> Result<(), MachOError> {
        match cmd {
            LoadCommand::LC_SEGMENT => self.parse_segment(index, command, false)?,
            LoadCommand::LC_SEGMENT_64 => self.parse_segment(index, command, true)?,
            LoadCommand::LC_SYMTAB => self.parse_symtab(index, command)?,
            LoadCommand::LC_DYSYMTAB => self.parse_dysymtab(index, command)?,
            LoadCommand::LC_LOAD_DYLIB
            | LoadCommand::LC_ID_DYLIB
            | LoadCommand::LC_LOAD_WEAK_DYLIB
            | LoadCommand::LC_REEXPORT_DYLIB
            | LoadCommand::LC_LAZY_LOAD_DYLIB
            | LoadCommand::LC_LOAD_UPWARD_DYLIB => self.parse_dylib(index, cmd, command)?,
            LoadCommand::LC_UUID => self.parse_uuid(index, command)?,
            LoadCommand::LC_MAIN => self.parse_main(index, command)?,
            LoadCommand::LC_UNIXTHREAD | LoadCommand::LC_THREAD => {
                self.parse_unixthread(index, command)?
            }
            LoadCommand::LC_LOAD_DYLINKER => self.parse_dylinker(index, command)?,
            LoadCommand::LC_RPATH => self.parse_rpath(index, command)?,
            LoadCommand::LC_BUILD_VERSION => self.parse_build_version(index, command)?,
            LoadCommand::LC_VERSION_MIN_MACOSX
            | LoadCommand::LC_VERSION_MIN_IPHONEOS
            | LoadCommand::LC_VERSION_MIN_TVOS
            | LoadCommand::LC_VERSION_MIN_WATCHOS => self.parse_version_min(index, cmd, command)?,
            LoadCommand::LC_CODE_SIGNATURE => self.parse_code_signature(index, command)?,
            LoadCommand::LC_ENCRYPTION_INFO => self.parse_encryption_info(index, command, false)?,
            LoadCommand::LC_ENCRYPTION_INFO_64 => {
                self.parse_encryption_info(index, command, true)?
            }
            LoadCommand::LC_DYLD_INFO | LoadCommand::LC_DYLD_INFO_ONLY => {
                self.parse_dyld_info(index, command)?
            }
            LoadCommand::LC_NOTE => self.parse_note(index, command)?,
            _ => {}
        }
        Ok(())
    }

    fn parse_segment(
        &mut self,
        index: usize,
        command: &'a [u8],
        is_64: bool,
    ) -> Result<(), MachOError> {
        let header_size = if is_64 { 72 } else { 56 };
        if command.len() < header_size {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "segment command smaller than its header",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let segname = reader.fixed_name("segment name")?;
        let (vmaddr, vmsize, fileoff, filesize) = if is_64 {
            (
                reader.u64("segment vmaddr")?,
                reader.u64("segment vmsize")?,
                reader.u64("segment file offset")?,
                reader.u64("segment file size")?,
            )
        } else {
            (
                u64::from(reader.u32("segment vmaddr")?),
                u64::from(reader.u32("segment vmsize")?),
                u64::from(reader.u32("segment file offset")?),
                u64::from(reader.u32("segment file size")?),
            )
        };
        let maxprot = reader.u32("segment maximum protection")?;
        let initprot = reader.u32("segment initial protection")?;
        let nsects = reader.u32("segment section count")?;
        let flags = reader.u32("segment flags")?;

        let file_end = fileoff
            .checked_add(filesize)
            .ok_or(MachOError::SegmentBeyondFile(index))?;
        if file_end > self.bytes.len() as u64 {
            return Err(MachOError::SegmentBeyondFile(index));
        }

        let section_size = if is_64 { 80 } else { 68 };
        let section_count = nsects as usize;
        let needed = section_count
            .checked_mul(section_size)
            .ok_or(MachOError::TooManyEntries {
                context: "sections",
                limit: MAX_SECTIONS,
            })?;
        if header_size
            .checked_add(needed)
            .is_none_or(|end| end > command.len())
        {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "sections exceed the command size",
            });
        }
        if self.sections.len().saturating_add(section_count) > MAX_SECTIONS {
            return Err(MachOError::TooManyEntries {
                context: "sections",
                limit: MAX_SECTIONS,
            });
        }

        for _ in 0..section_count {
            let section = parse_section(&mut reader, is_64)?;
            if !section.is_zerofill()
                && section.size != 0
                && section
                    .file_range()
                    .is_none_or(|range| range.end > self.bytes.len())
            {
                return Err(MachOError::BadLoadCommand {
                    index,
                    reason: "section data lies beyond the file",
                });
            }
            self.sections.push(section);
        }
        self.segments.push(Segment {
            segname,
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            maxprot,
            initprot,
            nsects,
            flags,
        });
        Ok(())
    }

    fn parse_symtab(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 24 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "symbol table command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let symtab = SymtabCommand {
            symoff: reader.u32("symbol table offset")?,
            nsyms: reader.u32("symbol count")?,
            stroff: reader.u32("string table offset")?,
            strsize: reader.u32("string table size")?,
        };
        if self.symtab.is_some() {
            return Ok(());
        }
        if symtab.nsyms as usize > MAX_SYMBOLS {
            return Err(MachOError::TooManyEntries {
                context: "symbols",
                limit: MAX_SYMBOLS,
            });
        }
        let entry_size = if self.is_64() { 16 } else { 12 };
        let table_size = (symtab.nsyms as usize)
            .checked_mul(entry_size)
            .ok_or(MachOError::SymbolTableBeyondFile)?;
        let sym_start = symtab.symoff as usize;
        let sym_data = checked_slice(self.bytes, sym_start, table_size)
            .ok_or(MachOError::SymbolTableBeyondFile)?;
        let str_start = symtab.stroff as usize;
        let str_data = checked_slice(self.bytes, str_start, symtab.strsize as usize)
            .ok_or(MachOError::StringTableBeyondFile)?;

        let mut symbols = Vec::with_capacity(symtab.nsyms as usize);
        for symbol_index in 0..symtab.nsyms as usize {
            let entry = &sym_data[symbol_index * entry_size..(symbol_index + 1) * entry_size];
            let mut reader = Reader::new(entry, self.big_endian);
            let n_strx = reader.u32("symbol name index")?;
            let n_type = reader.u8("symbol type")?;
            let n_sect = reader.u8("symbol section")?;
            let n_desc = reader.u16("symbol description")?;
            let n_value = if self.is_64() {
                reader.u64("symbol value")?
            } else {
                u64::from(reader.u32("symbol value")?)
            };
            let name = if n_strx == 0 {
                String::new()
            } else {
                let rest = str_data
                    .get(n_strx as usize..)
                    .ok_or(MachOError::BadSymbolName(symbol_index))?;
                let rest = &rest[..rest.len().min(MAX_SYMBOL_NAME_BYTES)];
                let end = rest
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(rest.len());
                String::from_utf8_lossy(&rest[..end]).into_owned()
            };
            symbols.push(Symbol {
                name,
                n_strx,
                n_type,
                n_sect,
                n_desc,
                n_value,
            });
        }
        self.symtab = Some(symtab);
        self.symbols = symbols;
        Ok(())
    }

    fn parse_dysymtab(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 80 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "dynamic symbol table command too small",
            });
        }
        if self.dysymtab.is_some() {
            return Ok(());
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let dysymtab = DysymtabCommand {
            ilocalsym: reader.u32("local symbols index")?,
            nlocalsym: reader.u32("local symbol count")?,
            iextdefsym: reader.u32("external symbols index")?,
            nextdefsym: reader.u32("external symbol count")?,
            iundefsym: reader.u32("undefined symbols index")?,
            nundefsym: reader.u32("undefined symbol count")?,
            tocoff: reader.u32("table of contents offset")?,
            ntoc: reader.u32("table of contents count")?,
            modtaboff: reader.u32("module table offset")?,
            nmodtab: reader.u32("module table count")?,
            extrefsymoff: reader.u32("external reference offset")?,
            nextrefsyms: reader.u32("external reference count")?,
            indirectsymoff: reader.u32("indirect symbol offset")?,
            nindirectsyms: reader.u32("indirect symbol count")?,
            extreloff: reader.u32("external relocation offset")?,
            nextrel: reader.u32("external relocation count")?,
            locreloff: reader.u32("local relocation offset")?,
            nlocrel: reader.u32("local relocation count")?,
        };
        self.dysymtab = Some(dysymtab);
        Ok(())
    }

    fn parse_dylib(&mut self, index: usize, cmd: u32, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 24 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "dylib command too small",
            });
        }
        if self.dylibs.len() >= MAX_DYLIBS {
            return Err(MachOError::TooManyEntries {
                context: "dylibs",
                limit: MAX_DYLIBS,
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let name_offset = reader.u32("dylib name offset")?;
        let timestamp = reader.u32("dylib timestamp")?;
        let current_version = reader.u32("dylib current version")?;
        let compatibility_version = reader.u32("dylib compatibility version")?;
        if name_offset < 24 {
            return Err(MachOError::BadString {
                context: "dylib name",
                reason: "name offset overlaps the command header",
            });
        }
        let name = command_string(command, name_offset, "dylib name")?;
        self.dylibs.push(Dylib {
            cmd,
            name,
            timestamp,
            current_version,
            compatibility_version,
        });
        Ok(())
    }

    fn parse_uuid(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        let bytes = command.get(8..24).ok_or(MachOError::BadLoadCommand {
            index,
            reason: "UUID command too small",
        })?;
        if self.uuid.is_none() {
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(bytes);
            self.uuid = Some(uuid);
        }
        Ok(())
    }

    fn parse_main(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 24 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "main command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let entry = EntryPoint {
            entryoff: reader.u64("entry point offset")?,
            stacksize: reader.u64("entry point stack size")?,
        };
        if self.main.is_none() {
            self.main = Some(entry);
        }
        Ok(())
    }

    fn parse_unixthread(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 16 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "thread command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let flavor = reader.u32("thread flavor")?;
        let count = reader.u32("thread state count")?;
        let needed = (count as usize)
            .checked_mul(4)
            .ok_or(MachOError::BadLoadCommand {
                index,
                reason: "thread state count overflow",
            })?;
        if needed > command.len() - 16 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "thread state exceeds the command size",
            });
        }
        let state = &command[16..16 + needed];
        self.unix_threads.push(ThreadState {
            flavor,
            count,
            state,
        });
        Ok(())
    }

    fn parse_dylinker(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 12 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "dylinker command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let name_offset = reader.u32("dylinker name offset")?;
        if name_offset < 12 {
            return Err(MachOError::BadString {
                context: "dylinker name",
                reason: "name offset overlaps the command header",
            });
        }
        let name = command_string(command, name_offset, "dylinker name")?;
        if self.dylinker.is_none() {
            self.dylinker = Some(name);
        }
        Ok(())
    }

    fn parse_rpath(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 12 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "rpath command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let path_offset = reader.u32("rpath offset")?;
        if path_offset < 12 {
            return Err(MachOError::BadString {
                context: "rpath",
                reason: "path offset overlaps the command header",
            });
        }
        self.rpaths
            .push(command_string(command, path_offset, "rpath")?);
        Ok(())
    }

    fn parse_build_version(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 24 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "build version command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let platform = reader.u32("build platform")?;
        let minos = reader.u32("minimum OS version")?;
        let sdk = reader.u32("SDK version")?;
        let ntools = reader.u32("build tool count")?;
        if ntools as usize > MAX_BUILD_TOOLS {
            return Err(MachOError::TooManyEntries {
                context: "build tools",
                limit: MAX_BUILD_TOOLS,
            });
        }
        let needed = (ntools as usize)
            .checked_mul(8)
            .ok_or(MachOError::BadLoadCommand {
                index,
                reason: "build tool count overflow",
            })?;
        if 24 + needed > command.len() {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "build tools exceed the command size",
            });
        }
        let mut tools = Vec::with_capacity(ntools as usize);
        for _ in 0..ntools {
            tools.push(BuildTool {
                tool: reader.u32("build tool")?,
                version: reader.u32("build tool version")?,
            });
        }
        self.build_versions.push(BuildVersion {
            platform,
            minos,
            sdk,
            tools,
        });
        Ok(())
    }

    fn parse_version_min(
        &mut self,
        index: usize,
        cmd: u32,
        command: &'a [u8],
    ) -> Result<(), MachOError> {
        if command.len() < 16 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "version min command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let version = reader.u32("minimum version")?;
        let sdk = reader.u32("SDK version")?;
        self.version_mins.push(VersionMin { cmd, version, sdk });
        Ok(())
    }

    fn parse_code_signature(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 16 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "code signature command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let dataoff = reader.u32("code signature offset")?;
        let datasize = reader.u32("code signature size")?;
        if datasize == 0 || self.code_signature.is_some() {
            return Ok(());
        }
        let data = checked_slice(self.bytes, dataoff as usize, datasize as usize).ok_or(
            MachOError::DataBeyondFile {
                context: "code signature",
            },
        )?;
        self.code_signature_range = Some(dataoff as usize..dataoff as usize + datasize as usize);
        self.code_signature = Some(parse_code_signature(data)?);
        Ok(())
    }

    fn parse_encryption_info(
        &mut self,
        index: usize,
        command: &'a [u8],
        is_64: bool,
    ) -> Result<(), MachOError> {
        let minimum = if is_64 { 24 } else { 20 };
        if command.len() < minimum {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "encryption info command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let info = EncryptionInfo {
            cryptoff: reader.u32("encrypted range offset")?,
            cryptsize: reader.u32("encrypted range size")?,
            cryptid: reader.u32("encryption system identifier")?,
        };
        if is_64 {
            reader.u32("encryption info padding")?;
        }
        if info.cryptsize != 0
            && checked_slice(self.bytes, info.cryptoff as usize, info.cryptsize as usize).is_none()
        {
            return Err(MachOError::DataBeyondFile {
                context: "encrypted range",
            });
        }
        if self.encryption_info.is_none() {
            self.encryption_info = Some(info);
        }
        Ok(())
    }

    fn parse_dyld_info(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 48 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "dyld info command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let info = DyldInfo {
            rebase_off: reader.u32("rebase offset")?,
            rebase_size: reader.u32("rebase size")?,
            bind_off: reader.u32("bind offset")?,
            bind_size: reader.u32("bind size")?,
            weak_bind_off: reader.u32("weak bind offset")?,
            weak_bind_size: reader.u32("weak bind size")?,
            lazy_bind_off: reader.u32("lazy bind offset")?,
            lazy_bind_size: reader.u32("lazy bind size")?,
            export_off: reader.u32("export offset")?,
            export_size: reader.u32("export size")?,
        };
        for (context, offset, size) in [
            ("rebase info", info.rebase_off, info.rebase_size),
            ("bind info", info.bind_off, info.bind_size),
            ("weak bind info", info.weak_bind_off, info.weak_bind_size),
            ("lazy bind info", info.lazy_bind_off, info.lazy_bind_size),
            ("export info", info.export_off, info.export_size),
        ] {
            if size != 0 && checked_slice(self.bytes, offset as usize, size as usize).is_none() {
                return Err(MachOError::DataBeyondFile { context });
            }
        }
        if self.dyld_info.is_none() {
            self.dyld_info = Some(info);
        }
        Ok(())
    }

    fn parse_note(&mut self, index: usize, command: &'a [u8]) -> Result<(), MachOError> {
        if command.len() < 40 {
            return Err(MachOError::BadLoadCommand {
                index,
                reason: "note command too small",
            });
        }
        let mut reader = Reader::new(command, self.big_endian);
        reader.pos = 8;
        let data_owner = reader.fixed_name("note data owner")?;
        let offset = reader.u64("note offset")?;
        let size = reader.u64("note size")?;
        let start = usize::try_from(offset).map_err(|_| MachOError::DataBeyondFile {
            context: "note data",
        })?;
        let len = usize::try_from(size).map_err(|_| MachOError::DataBeyondFile {
            context: "note data",
        })?;
        if checked_slice(self.bytes, start, len).is_none() {
            return Err(MachOError::DataBeyondFile {
                context: "note data",
            });
        }
        self.notes.push(NoteCommand {
            data_owner,
            offset,
            size,
        });
        Ok(())
    }
}

fn parse_section<'a>(reader: &mut Reader<'a>, is_64: bool) -> Result<Section, MachOError> {
    let sectname = reader.fixed_name("section name")?;
    let segname = reader.fixed_name("section segment name")?;
    let (addr, size) = if is_64 {
        (reader.u64("section address")?, reader.u64("section size")?)
    } else {
        (
            u64::from(reader.u32("section address")?),
            u64::from(reader.u32("section size")?),
        )
    };
    let offset = reader.u32("section offset")?;
    let align = reader.u32("section alignment")?;
    let reloff = reader.u32("section relocation offset")?;
    let nreloc = reader.u32("section relocation count")?;
    let flags = reader.u32("section flags")?;
    let reserved1 = reader.u32("section reserved1")?;
    let reserved2 = reader.u32("section reserved2")?;
    let reserved3 = if is_64 {
        reader.u32("section reserved3")?
    } else {
        0
    };
    Ok(Section {
        sectname,
        segname,
        addr,
        size,
        offset,
        align,
        reloff,
        nreloc,
        flags,
        reserved1,
        reserved2,
        reserved3,
    })
}

/// The NUL-terminated string at `offset` inside a load command.
fn command_string(
    command: &[u8],
    offset: u32,
    context: &'static str,
) -> Result<String, MachOError> {
    let rest = command
        .get(offset as usize..)
        .ok_or(MachOError::BadString {
            context,
            reason: "string offset beyond the command",
        })?;
    let end = rest
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(MachOError::BadString {
            context,
            reason: "unterminated string",
        })?;
    Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
}

fn parse_code_signature(data: &[u8]) -> Result<CodeSignature, MachOError> {
    if data.len() < 12 {
        return Err(MachOError::BadCodeSignature("SuperBlob header truncated"));
    }
    let magic =
        be_u32(data, 0).ok_or(MachOError::BadCodeSignature("SuperBlob header truncated"))?;
    if magic != SignatureBlob::MAGIC_EMBEDDED_SIGNATURE {
        return Err(MachOError::BadCodeSignature(
            "not an embedded signature SuperBlob",
        ));
    }
    let length =
        be_u32(data, 4).ok_or(MachOError::BadCodeSignature("SuperBlob header truncated"))? as usize;
    let count =
        be_u32(data, 8).ok_or(MachOError::BadCodeSignature("SuperBlob header truncated"))? as usize;
    if length < 12 || length > data.len() {
        return Err(MachOError::BadCodeSignature(
            "SuperBlob length out of range",
        ));
    }
    if count > MAX_SIGNATURE_BLOBS {
        return Err(MachOError::TooManyEntries {
            context: "signature blobs",
            limit: MAX_SIGNATURE_BLOBS,
        });
    }
    let index_size = count
        .checked_mul(8)
        .ok_or(MachOError::BadCodeSignature("blob index size overflow"))?;
    if 12usize
        .checked_add(index_size)
        .is_none_or(|end| end > length)
    {
        return Err(MachOError::BadCodeSignature(
            "blob index beyond the SuperBlob",
        ));
    }

    let mut signature = CodeSignature {
        length: length as u32,
        blobs: Vec::with_capacity(count),
        code_directories: Vec::new(),
        entitlements: None,
    };
    for blob_index in 0..count {
        let slot = be_u32(data, 12 + blob_index * 8)
            .ok_or(MachOError::BadCodeSignature("blob index truncated"))?;
        let offset = be_u32(data, 16 + blob_index * 8)
            .ok_or(MachOError::BadCodeSignature("blob index truncated"))?
            as usize;
        let header = offset
            .checked_add(8)
            .ok_or(MachOError::BadCodeSignature("blob offset overflow"))?;
        if header > length {
            return Err(MachOError::BadCodeSignature(
                "blob header beyond the SuperBlob",
            ));
        }
        let magic =
            be_u32(data, offset).ok_or(MachOError::BadCodeSignature("blob header truncated"))?;
        let blob_length = be_u32(data, offset + 4)
            .ok_or(MachOError::BadCodeSignature("blob header truncated"))?
            as usize;
        if blob_length < 8 {
            return Err(MachOError::BadCodeSignature("blob shorter than its header"));
        }
        let blob_end = offset
            .checked_add(blob_length)
            .ok_or(MachOError::BadCodeSignature("blob length overflow"))?;
        if blob_end > length {
            return Err(MachOError::BadCodeSignature(
                "blob extends beyond the SuperBlob",
            ));
        }
        let blob = &data[offset..blob_end];
        match magic {
            SignatureBlob::MAGIC_CODE_DIRECTORY => {
                signature.code_directories.push(parse_code_directory(blob)?);
            }
            SignatureBlob::MAGIC_EMBEDDED_ENTITLEMENTS if signature.entitlements.is_none() => {
                let text = &blob[8..];
                let end = text
                    .iter()
                    .rposition(|&byte| byte != 0)
                    .map_or(0, |index| index + 1);
                signature.entitlements = Some(String::from_utf8_lossy(&text[..end]).into_owned());
            }
            _ => {}
        }
        signature.blobs.push(SignatureBlob {
            slot,
            magic,
            offset: offset as u32,
            length: blob_length as u32,
        });
    }
    Ok(signature)
}

fn parse_code_directory(blob: &[u8]) -> Result<CodeDirectory, MachOError> {
    if blob.len() < 44 {
        return Err(MachOError::BadCodeSignature(
            "CodeDirectory header truncated",
        ));
    }
    let length = be_u32(blob, 4).ok_or(MachOError::BadCodeSignature(
        "CodeDirectory header truncated",
    ))? as usize;
    if length < 44 || length > blob.len() {
        return Err(MachOError::BadCodeSignature(
            "CodeDirectory length out of range",
        ));
    }
    let version = be_u32(blob, 8).ok_or(MachOError::BadCodeSignature(
        "CodeDirectory header truncated",
    ))?;
    let flags = be_u32(blob, 12).ok_or(MachOError::BadCodeSignature(
        "CodeDirectory header truncated",
    ))?;
    let hash_offset = be_u32(blob, 16).ok_or(MachOError::BadCodeSignature(
        "CodeDirectory header truncated",
    ))?;
    let ident_offset = be_u32(blob, 20).ok_or(MachOError::BadCodeSignature(
        "CodeDirectory header truncated",
    ))? as usize;
    let n_special_slots = be_u32(blob, 24).ok_or(MachOError::BadCodeSignature(
        "CodeDirectory header truncated",
    ))?;
    let n_code_slots = be_u32(blob, 28).ok_or(MachOError::BadCodeSignature(
        "CodeDirectory header truncated",
    ))?;
    let code_limit = be_u32(blob, 32).ok_or(MachOError::BadCodeSignature(
        "CodeDirectory header truncated",
    ))?;
    let hash_size = blob[36];
    let hash_type = blob[37];
    let platform = blob[38];
    let page_size_shift = blob[39];
    let identifier = blob_string(blob, length, ident_offset, "CodeDirectory identifier")?;
    let team_offset = if version >= 0x20200 && length >= 52 {
        be_u32(blob, 48).unwrap_or(0) as usize
    } else {
        0
    };
    let team_id = if team_offset != 0 {
        Some(blob_string(
            blob,
            length,
            team_offset,
            "CodeDirectory team id",
        )?)
    } else {
        None
    };
    let field_u32 = |offset: usize, minimum_version: u32| {
        if version >= minimum_version && length >= offset + 4 {
            be_u32(blob, offset).unwrap_or(0)
        } else {
            0
        }
    };
    let field_u64 = |offset: usize, minimum_version: u32| {
        if version >= minimum_version && length >= offset + 8 {
            be_u64(blob, offset).unwrap_or(0)
        } else {
            0
        }
    };
    Ok(CodeDirectory {
        length: length as u32,
        version,
        flags,
        hash_offset,
        identifier,
        team_id,
        n_special_slots,
        n_code_slots,
        code_limit,
        hash_size,
        hash_type,
        platform,
        page_size: 1u32.checked_shl(u32::from(page_size_shift)).unwrap_or(0),
        scatter_offset: field_u32(44, 0x20100),
        code_limit64: field_u64(56, 0x20300),
        exec_seg_base: field_u64(64, 0x20400),
        exec_seg_limit: field_u64(72, 0x20400),
        exec_seg_flags: field_u64(80, 0x20400),
    })
}

fn blob_string(
    blob: &[u8],
    length: usize,
    offset: usize,
    context: &'static str,
) -> Result<String, MachOError> {
    if offset >= length {
        return Err(MachOError::BadCodeSignature(context));
    }
    let rest = &blob[offset..length];
    let end = rest
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(rest.len());
    Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
}

// ---------------------------------------------------------------------------
// Code signature verification: CodeDirectory hashes and CMS SignedData
// ---------------------------------------------------------------------------
//
// The DER walking and RSA PKCS#1 v1.5 verification follow the Authenticode
// code in `pe.rs` and the PKCS#7 code in `ubifs.rs`; both are
// module-private, so the pieces this verification needs are adapted here
// with `cs_` names. Unlike `ubifs::verify_pkcs7_signature`, the CMS here
// may be detached (no encapsulated content), as Apple signs: the signed
// content is then the CodeDirectory bytes supplied by the caller.

/// Most certificates taken from one CMS SignedData.
const MAX_CS_CMS_CERTIFICATES: usize = 32;
/// Most signers taken from one CMS SignedData.
const MAX_CS_CMS_SIGNERS: usize = 32;
/// Largest RSA modulus or RSA signature accepted, in bytes (4096-bit RSA).
const MAX_CS_CMS_RSA_BYTES: usize = 512;
/// Largest message digest accepted, in bytes (SHA-512).
const MAX_CS_CMS_DIGEST_BYTES: usize = 64;

const CS_OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const CS_OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
const CS_OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const CS_OID_DATA: &str = "1.2.840.113549.1.7.1";
const CS_OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const CS_OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const CS_OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";

/// Digest `data` with a CodeDirectory hash type, truncated to `hash_size`.
fn cs_hash(hash_type: u8, hash_size: u8, data: &[u8]) -> Option<Vec<u8>> {
    if hash_size == 0 {
        return None;
    }
    let digest: Vec<u8> = match hash_type {
        1 => sha1::Sha1::digest(data).to_vec(),
        2 | 3 => sha2::Sha256::digest(data).to_vec(),
        4 => sha2::Sha384::digest(data).to_vec(),
        5 => sha2::Sha512::digest(data).to_vec(),
        _ => return None,
    };
    let hash_size = hash_size as usize;
    if hash_size > digest.len() {
        return None;
    }
    Some(digest[..hash_size].to_vec())
}

/// Digest `data` with the SHA-256 or SHA-512 CMS digest algorithm `oid`.
fn cs_cms_digest(oid: &str, data: &[u8]) -> Option<Vec<u8>> {
    match oid {
        CS_OID_SHA256 => Some(sha2::Sha256::digest(data).to_vec()),
        CS_OID_SHA512 => Some(sha2::Sha512::digest(data).to_vec()),
        _ => None,
    }
}

/// Why CMS verification did not succeed.
enum CsCmsFailure {
    Invalid(&'static str),
    Unsupported(&'static str),
}

/// One DER element: its tag and value bytes.
#[derive(Clone, Copy)]
struct CsDerElement<'a> {
    tag: u8,
    value: &'a [u8],
}

impl<'a> CsDerElement<'a> {
    fn children(&self) -> CsDerIter<'a> {
        CsDerIter {
            data: self.value,
            pos: 0,
        }
    }
}

/// Iterates the DER elements that fill a slice.
struct CsDerIter<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for CsDerIter<'a> {
    type Item = CsDerElement<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (element, next) = cs_der_element(self.data, self.pos)?;
        self.pos = next;
        Some(element)
    }
}

/// Read one DER element at `offset`, with its end offset.
fn cs_der_element(data: &[u8], offset: usize) -> Option<(CsDerElement<'_>, usize)> {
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
    Some((CsDerElement { tag, value }, end))
}

fn cs_der_child<'a>(element: &CsDerElement<'a>, index: usize) -> Option<CsDerElement<'a>> {
    element.children().nth(index)
}

/// Decode an OBJECT IDENTIFIER value into dotted form.
fn cs_der_oid(value: &[u8]) -> Option<String> {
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

/// The dotted OID of an AlgorithmIdentifier's contents.
fn cs_algorithm_oid(value: &[u8]) -> Option<String> {
    let oid_element = CsDerIter {
        data: value,
        pos: 0,
    }
    .next()?;
    if oid_element.tag != 0x06 {
        return None;
    }
    cs_der_oid(oid_element.value)
}

/// Re-encode an element's tag and value as canonical DER.
fn cs_der_encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(value.len() + 6);
    encoded.push(tag);
    if value.len() < 0x80 {
        encoded.push(value.len() as u8);
    } else {
        let length = (value.len() as u64).to_be_bytes();
        let first = length
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(length.len() - 1);
        encoded.push(0x80 | (length.len() - first) as u8);
        encoded.extend_from_slice(&length[first..]);
    }
    encoded.extend_from_slice(value);
    encoded
}

/// An X.509 certificate embedded in a SignedData.
struct CsCertificate {
    issuer: Vec<u8>,
    serial: Vec<u8>,
    subject_key_identifier: Option<Vec<u8>>,
    rsa_key: Option<CsRsaPublicKey>,
}

/// One SignerInfo of a SignedData.
#[derive(Default)]
struct CsSigner {
    issuer: Option<Vec<u8>>,
    serial: Option<Vec<u8>>,
    subject_key_identifier: Option<Vec<u8>>,
    digest_algorithm_oid: Option<String>,
    signature_algorithm_oid: Option<String>,
    /// The authenticated attributes re-tagged as a SET, the form the
    /// signature hashes.
    signed_attributes: Option<Vec<u8>>,
    content_type: Option<String>,
    message_digest: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
}

/// The parsed pieces of one CMS SignedData.
struct CsSignedData<'a> {
    content_type_oid: Option<String>,
    encapsulated: Option<&'a [u8]>,
    certificates: Vec<CsCertificate>,
    signers: Vec<CsSigner>,
}

impl CsSignedData<'_> {
    fn signer_certificate(&self, signer: &CsSigner) -> Option<&CsCertificate> {
        if let (Some(issuer), Some(serial)) = (&signer.issuer, &signer.serial)
            && let Some(certificate) = self
                .certificates
                .iter()
                .find(|certificate| &certificate.issuer == issuer && &certificate.serial == serial)
        {
            return Some(certificate);
        }
        signer
            .subject_key_identifier
            .as_ref()
            .and_then(|identifier| {
                self.certificates.iter().find(|certificate| {
                    certificate.subject_key_identifier.as_ref() == Some(identifier)
                })
            })
    }

    fn signer_verifies(&self, signer: &CsSigner, content: &[u8]) -> Result<(), CsCmsFailure> {
        let Some(oid) = signer.digest_algorithm_oid.as_deref() else {
            return Err(CsCmsFailure::Invalid("CMS signer has no digest algorithm"));
        };
        if cs_cms_digest(oid, b"").is_none() {
            return Err(CsCmsFailure::Unsupported(
                "unsupported CMS digest algorithm",
            ));
        }
        if let Some(signature_oid) = signer.signature_algorithm_oid.as_deref()
            && signature_oid != CS_OID_RSA_ENCRYPTION
        {
            return Err(CsCmsFailure::Unsupported(
                "unsupported CMS signature algorithm",
            ));
        }
        let Some(certificate) = self.signer_certificate(signer) else {
            return Err(CsCmsFailure::Invalid("no certificate for CMS signer"));
        };
        let Some(key) = certificate.rsa_key.as_ref() else {
            return Err(CsCmsFailure::Unsupported(
                "CMS signer certificate has no RSA key",
            ));
        };
        let Some(signature) = signer.signature.as_deref() else {
            return Err(CsCmsFailure::Invalid("CMS signer has no signature"));
        };
        let digest = match &signer.signed_attributes {
            Some(attributes) => {
                let Some(message_digest) = signer.message_digest.as_deref() else {
                    return Err(CsCmsFailure::Invalid("CMS signer has no message digest"));
                };
                if signer
                    .content_type
                    .as_deref()
                    .is_some_and(|oid| oid != CS_OID_DATA)
                {
                    return Err(CsCmsFailure::Invalid("CMS content type mismatch"));
                }
                if cs_cms_digest(oid, content).as_deref() != Some(message_digest) {
                    return Err(CsCmsFailure::Invalid("CMS message digest mismatch"));
                }
                cs_cms_digest(oid, attributes).unwrap_or_default()
            }
            None => cs_cms_digest(oid, content).unwrap_or_default(),
        };
        if cs_rsa_pkcs1_verify(key, signature, oid, &digest) {
            Ok(())
        } else {
            Err(CsCmsFailure::Invalid("CMS signature does not verify"))
        }
    }
}

/// Verify a CMS SignedData over the CodeDirectory bytes `content` and
/// return the signer count. Encapsulated content, when present, must
/// equal `content`; a detached SignedData is verified over `content` as
/// the external content.
fn verify_cs_cms_signature(cms: &[u8], content: &[u8]) -> Result<usize, CsCmsFailure> {
    let Some(parsed) = parse_cs_signed_data(cms) else {
        return Err(CsCmsFailure::Invalid("malformed CMS SignedData"));
    };
    match parsed.content_type_oid.as_deref() {
        Some(CS_OID_DATA) => {}
        Some(_) => {
            return Err(CsCmsFailure::Unsupported("unsupported CMS content type"));
        }
        None => return Err(CsCmsFailure::Invalid("malformed CMS SignedData")),
    }
    if let Some(encapsulated) = parsed.encapsulated
        && encapsulated != content
    {
        return Err(CsCmsFailure::Invalid(
            "encapsulated content does not match CodeDirectory",
        ));
    }
    if parsed.signers.is_empty() {
        return Err(CsCmsFailure::Invalid("no CMS signer"));
    }
    for signer in &parsed.signers {
        parsed.signer_verifies(signer, content)?;
    }
    Ok(parsed.signers.len())
}

/// Parse the parts of a CMS SignedData that verification needs. Every
/// offset and length is checked by the DER walker.
fn parse_cs_signed_data(blob: &[u8]) -> Option<CsSignedData<'_>> {
    let (content_info, _) = cs_der_element(blob, 0)?;
    if content_info.tag != 0x30 {
        return None;
    }
    let content_type = cs_der_child(&content_info, 0)?;
    if cs_der_oid(content_type.value).as_deref() != Some(CS_OID_SIGNED_DATA) {
        return None;
    }
    let explicit = cs_der_child(&content_info, 1)?;
    if explicit.tag != 0xA0 {
        return None;
    }
    let signed_data = cs_der_child(&explicit, 0)?;
    if signed_data.tag != 0x30 {
        return None;
    }
    let mut parsed = CsSignedData {
        content_type_oid: None,
        encapsulated: None,
        certificates: Vec::new(),
        signers: Vec::new(),
    };
    if let Some(encapsulated) = cs_der_child(&signed_data, 2) {
        if let Some(oid) = cs_der_child(&encapsulated, 0) {
            parsed.content_type_oid = cs_der_oid(oid.value);
        }
        if let Some(explicit_content) = cs_der_child(&encapsulated, 1)
            && explicit_content.tag == 0xA0
            && let Some(content) = cs_der_child(&explicit_content, 0)
            && content.tag == 0x04
        {
            parsed.encapsulated = Some(content.value);
        }
    }
    for child in signed_data.children().skip(3) {
        if child.tag == 0xA0 {
            for certificate in child.children() {
                if parsed.certificates.len() >= MAX_CS_CMS_CERTIFICATES {
                    break;
                }
                if let Some(certificate) = parse_cs_certificate(&certificate) {
                    parsed.certificates.push(certificate);
                }
            }
        } else if child.tag == 0x31 {
            for signer in child.children() {
                if parsed.signers.len() >= MAX_CS_CMS_SIGNERS {
                    break;
                }
                if let Some(signer) = parse_cs_signer(&signer) {
                    parsed.signers.push(signer);
                }
            }
        }
    }
    Some(parsed)
}

/// Parse an embedded X.509 certificate's identifier and RSA public key.
fn parse_cs_certificate(element: &CsDerElement<'_>) -> Option<CsCertificate> {
    if element.tag != 0x30 {
        return None;
    }
    let tbs = cs_der_child(element, 0)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let first = cs_der_child(&tbs, 0)?;
    let index = if first.tag == 0xA0 { 1 } else { 0 };
    let serial = cs_der_child(&tbs, index)?;
    if serial.tag != 0x02 {
        return None;
    }
    let issuer = cs_der_child(&tbs, index + 2)?;
    let rsa_key = cs_der_child(&tbs, index + 5).and_then(|spki| parse_cs_rsa_public_key(&spki));
    Some(CsCertificate {
        issuer: issuer.value.to_vec(),
        serial: serial.value.to_vec(),
        subject_key_identifier: parse_cs_subject_key_identifier(&tbs, index + 6),
        rsa_key,
    })
}

/// Parse one SignerInfo's identifier, algorithms, signed attributes and
/// signature.
fn parse_cs_signer(element: &CsDerElement<'_>) -> Option<CsSigner> {
    if element.tag != 0x30 {
        return None;
    }
    let mut signer = CsSigner::default();
    match cs_der_child(element, 1) {
        Some(identifier) if identifier.tag == 0x30 => {
            if let Some(issuer) = cs_der_child(&identifier, 0) {
                signer.issuer = Some(issuer.value.to_vec());
            }
            if let Some(serial) = cs_der_child(&identifier, 1) {
                signer.serial = Some(serial.value.iter().copied().take(64).collect());
            }
        }
        Some(identifier) if identifier.tag == 0x80 => {
            signer.subject_key_identifier =
                Some(identifier.value.iter().copied().take(64).collect());
        }
        _ => {}
    }
    if let Some(digest) = cs_der_child(element, 2) {
        signer.digest_algorithm_oid = cs_algorithm_oid(digest.value);
    }
    let mut index = 3;
    let mut next = cs_der_child(element, index)?;
    if next.tag == 0xA0 {
        signer.signed_attributes = Some(cs_der_encode(0x31, next.value));
        for attribute in next.children() {
            let Some(kind) = cs_der_child(&attribute, 0) else {
                continue;
            };
            let Some(values) = cs_der_child(&attribute, 1) else {
                continue;
            };
            let Some(value) = values.children().next() else {
                continue;
            };
            match cs_der_oid(kind.value).as_deref() {
                Some(CS_OID_MESSAGE_DIGEST)
                    if value.tag == 0x04 && value.value.len() <= MAX_CS_CMS_DIGEST_BYTES =>
                {
                    signer.message_digest = Some(value.value.to_vec());
                }
                Some(CS_OID_CONTENT_TYPE) if value.tag == 0x06 => {
                    signer.content_type = cs_der_oid(value.value);
                }
                _ => {}
            }
        }
        index += 1;
        next = cs_der_child(element, index)?;
    }
    if next.tag != 0x30 {
        return None;
    }
    signer.signature_algorithm_oid = cs_algorithm_oid(next.value);
    if let Some(signature) = cs_der_child(element, index + 1)
        && signature.tag == 0x04
        && signature.value.len() <= MAX_CS_CMS_RSA_BYTES
    {
        signer.signature = Some(signature.value.to_vec());
    }
    Some(signer)
}

/// The subjectKeyIdentifier extension of a TBSCertificate, when present.
fn parse_cs_subject_key_identifier(tbs: &CsDerElement<'_>, start: usize) -> Option<Vec<u8>> {
    let extensions = tbs.children().skip(start).find(|child| child.tag == 0xA3)?;
    let sequence = cs_der_child(&extensions, 0)?;
    for extension in sequence.children() {
        let Some(oid) = cs_der_child(&extension, 0) else {
            continue;
        };
        if cs_der_oid(oid.value).as_deref() != Some("2.5.29.14") {
            continue;
        }
        let mut value = cs_der_child(&extension, 1)?;
        if value.tag == 0x01 {
            value = cs_der_child(&extension, 2)?;
        }
        if value.tag != 0x04 {
            return None;
        }
        let (identifier, _) = cs_der_element(value.value, 0)?;
        if identifier.tag != 0x04 {
            return None;
        }
        return Some(identifier.value.iter().copied().take(64).collect());
    }
    None
}

/// Strip the DER INTEGER sign padding, rejecting a negative value.
fn cs_positive_integer(value: &[u8]) -> Option<&[u8]> {
    if value.first()? & 0x80 != 0 {
        return None;
    }
    let start = value.iter().position(|byte| *byte != 0)?;
    Some(&value[start..])
}

/// An RSA public key from a signer certificate.
struct CsRsaPublicKey {
    /// Little-endian 64-bit limbs of the modulus.
    modulus: Vec<u64>,
    /// Little-endian 64-bit limbs of the public exponent.
    exponent: Vec<u64>,
    /// The modulus length in bytes.
    modulus_len: usize,
}

/// The RSA public key of a SubjectPublicKeyInfo, when it holds one.
/// Non-RSA keys (for example ECDSA) yield `None`.
fn parse_cs_rsa_public_key(spki: &CsDerElement<'_>) -> Option<CsRsaPublicKey> {
    if spki.tag != 0x30 {
        return None;
    }
    let algorithm = cs_der_child(spki, 0)?;
    if cs_algorithm_oid(algorithm.value).as_deref() != Some(CS_OID_RSA_ENCRYPTION) {
        return None;
    }
    let bit_string = cs_der_child(spki, 1)?;
    if bit_string.tag != 0x03 || bit_string.value.first() != Some(&0) {
        return None;
    }
    let (key, _) = cs_der_element(bit_string.value, 1)?;
    if key.tag != 0x30 {
        return None;
    }
    let modulus = cs_der_child(&key, 0)?;
    let exponent = cs_der_child(&key, 1)?;
    if modulus.tag != 0x02 || exponent.tag != 0x02 {
        return None;
    }
    let modulus = cs_positive_integer(modulus.value)?;
    let exponent = cs_positive_integer(exponent.value)?;
    if modulus.len() > MAX_CS_CMS_RSA_BYTES {
        return None;
    }
    let modulus = cs_limbs_from_be_bytes(modulus);
    let exponent = cs_limbs_from_be_bytes(exponent);
    let modulus_bits = cs_bit_length(&modulus);
    if modulus_bits < 512 || modulus.first().is_none_or(|limb| limb & 1 == 0) {
        return None;
    }
    if exponent.is_empty()
        || exponent[0] & 1 == 0
        || (exponent.len() == 1 && exponent[0] == 1)
        || exponent.len() > modulus.len()
        || cs_bit_length(&exponent) > modulus_bits
        || cs_compare_limbs(&exponent, &modulus) != Ordering::Less
    {
        return None;
    }
    Some(CsRsaPublicKey {
        modulus,
        exponent,
        modulus_len: modulus_bits.div_ceil(8),
    })
}

/// Verify an RSA PKCS#1 v1.5 signature over `digest`, made with `oid`.
fn cs_rsa_pkcs1_verify(key: &CsRsaPublicKey, signature: &[u8], oid: &str, digest: &[u8]) -> bool {
    if signature.len() != key.modulus_len {
        return false;
    }
    let value = cs_limbs_from_be_bytes(signature);
    if cs_compare_limbs(&value, &key.modulus) != Ordering::Less {
        return false;
    }
    let Some(montgomery) = CsMontgomery::new(key.modulus.clone()) else {
        return false;
    };
    let message = montgomery.pow(&value, &key.exponent);
    let encoded = cs_limbs_to_be_bytes(&message, key.modulus_len);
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
    let Some((digest_info, end)) = cs_der_element(&encoded, index + 1) else {
        return false;
    };
    if end != encoded.len() || digest_info.tag != 0x30 {
        return false;
    }
    let Some(algorithm) = cs_der_child(&digest_info, 0) else {
        return false;
    };
    if cs_algorithm_oid(algorithm.value).as_deref() != Some(oid) {
        return false;
    }
    let Some(signed) = cs_der_child(&digest_info, 1) else {
        return false;
    };
    signed.tag == 0x04 && signed.value == digest
}

/// Montgomery arithmetic modulo an odd modulus, over little-endian 64-bit
/// limbs: `mul` computes `a * b * R^-1 mod n` for `R = 2^(64 * limbs)`.
struct CsMontgomery {
    modulus: Vec<u64>,
    /// `-n^-1 mod 2^64`.
    inverse: u64,
}

impl CsMontgomery {
    fn new(modulus: Vec<u64>) -> Option<Self> {
        let lowest = *modulus.first()?;
        if lowest & 1 == 0 || modulus.len() > MAX_CS_CMS_RSA_BYTES / 8 {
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
            cs_add_limbs(&mut doubled, &value);
            if cs_compare_limbs(&doubled, &self.modulus) != Ordering::Less {
                cs_sub_limbs(&mut doubled, &self.modulus);
                cs_normalize_limbs(&mut doubled);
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
        if cs_compare_limbs(&result, modulus) != Ordering::Less {
            cs_sub_limbs(&mut result, modulus);
            cs_normalize_limbs(&mut result);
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
        let base = self.mul(&cs_pad_limbs(base, length), &r2);
        let mut accumulator = self.mul(&one, &r2);
        for bit in (0..cs_bit_length(exponent)).rev() {
            accumulator = self.mul(&accumulator, &accumulator);
            if cs_bit_set(exponent, bit) {
                accumulator = self.mul(&accumulator, &base);
            }
        }
        self.mul(&accumulator, &one)
    }
}

/// `left += right`, growing `left` by a limb on carry.
fn cs_add_limbs(left: &mut Vec<u64>, right: &[u64]) {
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
fn cs_sub_limbs(left: &mut [u64], right: &[u64]) {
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
fn cs_normalize_limbs(limbs: &mut Vec<u64>) {
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
}

/// Compare two limb slices by value.
fn cs_compare_limbs(left: &[u64], right: &[u64]) -> Ordering {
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
fn cs_bit_length(limbs: &[u64]) -> usize {
    match limbs.iter().rposition(|limb| *limb != 0) {
        Some(index) => index * 64 + (64 - limbs[index].leading_zeros() as usize),
        None => 0,
    }
}

/// Whether bit `index` is set.
fn cs_bit_set(limbs: &[u64], index: usize) -> bool {
    limbs
        .get(index / 64)
        .is_some_and(|limb| (limb >> (index % 64)) & 1 != 0)
}

/// Big-endian bytes to little-endian 64-bit limbs without high zero limbs.
fn cs_limbs_from_be_bytes(bytes: &[u8]) -> Vec<u64> {
    let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
    for chunk in bytes.rchunks(8) {
        let mut value = 0u64;
        for byte in chunk {
            value = (value << 8) | u64::from(*byte);
        }
        limbs.push(value);
    }
    cs_normalize_limbs(&mut limbs);
    limbs
}

/// Big-endian bytes of `length` bytes, left-padded with zeros.
fn cs_limbs_to_be_bytes(limbs: &[u64], length: usize) -> Vec<u8> {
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
fn cs_pad_limbs(limbs: &[u64], length: usize) -> Vec<u64> {
    let mut padded = vec![0u64; length];
    let copy = limbs.len().min(length);
    padded[..copy].copy_from_slice(&limbs[..copy]);
    padded
}

/// One row of a universal file's architecture table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FatEntry {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
    pub reserved: u32,
    /// The slice within the input.
    pub range: Range<usize>,
}

/// One architecture of a fat binary, or the single image of a thin file.
#[derive(Clone, Debug)]
pub struct MachSlice<'a> {
    pub cputype: u32,
    pub cpusubtype: u32,
    /// Offset of the slice from the start of the input.
    pub offset: u64,
    pub size: u64,
    /// Alignment as a power of two (0 for a thin file).
    pub align: u32,
    /// Only present in 64-bit fat headers.
    pub reserved: u32,
    pub macho: ThinMachO<'a>,
}

impl<'a> MachSlice<'a> {
    pub fn cpu_name(&self) -> &'static str {
        self.macho.cpu_name()
    }

    pub fn is_64(&self) -> bool {
        self.macho.is_64()
    }
}

/// A Mach-O file: a thin image or a universal (fat) container.
pub struct MachO<'a> {
    bytes: &'a [u8],
    fat: bool,
    fat_64: bool,
    slices: Vec<MachSlice<'a>>,
}

impl fmt::Debug for MachO<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachO")
            .field("fat", &self.fat)
            .field("fat_64", &self.fat_64)
            .field("slices", &self.slices)
            .finish()
    }
}

impl<'a> MachO<'a> {
    pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
    pub const FAT_CIGAM: u32 = 0xBEBA_FECA;
    pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
    pub const FAT_CIGAM_64: u32 = 0xBFBA_FECA;

    /// Parse a thin Mach-O image or a fat universal binary.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, MachOError> {
        let magic_bytes = bytes.get(..4).ok_or(MachOError::Truncated {
            context: "Mach-O magic",
            needed: 4,
            available: bytes.len(),
        })?;
        if let Some(entries) = Self::fat_table(bytes)? {
            let wide = Self::FAT_MAGIC_64;
            let fat_64 = magic_bytes == wide.to_be_bytes() || magic_bytes == wide.to_le_bytes();
            Self::parse_fat(bytes, entries, fat_64)
        } else {
            let macho = ThinMachO::parse(bytes)?;
            Ok(MachO {
                bytes,
                fat: false,
                fat_64: false,
                slices: vec![MachSlice {
                    cputype: macho.cpu_type(),
                    cpusubtype: macho.cpu_subtype(),
                    offset: 0,
                    size: bytes.len() as u64,
                    align: 0,
                    reserved: 0,
                    macho,
                }],
            })
        }
    }

    /// The architecture table of a universal file, or `None` for any other
    /// input. A slice may hold a Mach-O image or a static library.
    pub fn fat_table(bytes: &[u8]) -> Result<Option<Vec<FatEntry>>, MachOError> {
        let magic = bytes
            .get(..4)
            .and_then(|magic| <[u8; 4]>::try_from(magic).ok());
        let Some(magic) = magic else {
            return Ok(None);
        };
        let (big_endian, fat_64) = match (u32::from_be_bytes(magic), u32::from_le_bytes(magic)) {
            (Self::FAT_MAGIC, _) => (true, false),
            (Self::FAT_MAGIC_64, _) => (true, true),
            (_, Self::FAT_MAGIC) => (false, false),
            (_, Self::FAT_MAGIC_64) => (false, true),
            _ => return Ok(None),
        };
        let mut reader = Reader::new(bytes, big_endian);
        reader.u32("fat magic")?;
        let nfat_arch = reader.u32("fat architecture count")?;
        if nfat_arch as usize > MAX_FAT_ARCHS {
            return Err(MachOError::TooManyEntries {
                context: "fat architectures",
                limit: MAX_FAT_ARCHS,
            });
        }
        let mut entries = Vec::with_capacity(nfat_arch as usize);
        for index in 0..nfat_arch as usize {
            let cputype = reader.u32("fat cpu type")?;
            let cpusubtype = reader.u32("fat cpu subtype")?;
            let (offset, size, align, reserved) = if fat_64 {
                (
                    reader.u64("fat architecture offset")?,
                    reader.u64("fat architecture size")?,
                    reader.u32("fat architecture alignment")?,
                    reader.u32("fat architecture reserved")?,
                )
            } else {
                (
                    u64::from(reader.u32("fat architecture offset")?),
                    u64::from(reader.u32("fat architecture size")?),
                    reader.u32("fat architecture alignment")?,
                    0,
                )
            };
            let start =
                usize::try_from(offset).map_err(|_| MachOError::FatArchBeyondFile(index))?;
            let len = usize::try_from(size).map_err(|_| MachOError::FatArchBeyondFile(index))?;
            let end = start
                .checked_add(len)
                .ok_or(MachOError::FatArchBeyondFile(index))?;
            if end > bytes.len() {
                return Err(MachOError::FatArchBeyondFile(index));
            }
            entries.push(FatEntry {
                cputype,
                cpusubtype,
                offset,
                size,
                align,
                reserved,
                range: start..end,
            });
        }
        Ok(Some(entries))
    }

    fn parse_fat(
        bytes: &'a [u8],
        entries: Vec<FatEntry>,
        fat_64: bool,
    ) -> Result<Self, MachOError> {
        let mut slices = Vec::with_capacity(entries.len());
        for entry in entries {
            slices.push(MachSlice {
                cputype: entry.cputype,
                cpusubtype: entry.cpusubtype,
                offset: entry.offset,
                size: entry.size,
                align: entry.align,
                reserved: entry.reserved,
                macho: ThinMachO::parse(&bytes[entry.range])?,
            });
        }
        Ok(MachO {
            bytes,
            fat: true,
            fat_64,
            slices,
        })
    }

    /// The whole input.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn is_fat(&self) -> bool {
        self.fat
    }

    /// Whether a fat container used 64-bit architecture entries. Always false
    /// for a thin image.
    pub fn is_fat_64(&self) -> bool {
        self.fat_64
    }

    /// The architecture slices; a thin image has exactly one, covering the
    /// whole input.
    pub fn slices(&self) -> &[MachSlice<'a>] {
        &self.slices
    }

    /// The thin Mach-O at `index`.
    pub fn thin(&self, index: usize) -> Option<&ThinMachO<'a>> {
        self.slices.get(index).map(|slice| &slice.macho)
    }

    /// Architecture names of the slices, in order.
    pub fn architecture_names(&self) -> Vec<&'static str> {
        self.slices.iter().map(MachSlice::cpu_name).collect()
    }

    /// Verify the code signature of every slice. The report is `Valid`
    /// only when every slice is; otherwise it is the first failing
    /// slice's report, in slice order.
    pub fn verify_code_signature(&self) -> CodeSignatureReport {
        let mut combined = CodeSignatureReport::new(CodeSignatureOutcome::Valid);
        for slice in &self.slices {
            let report = slice.macho.verify_code_signature();
            if !report.is_valid() {
                return report;
            }
            if combined.identifier.is_none() {
                combined.identifier = report.identifier.clone();
            }
            combined.hash_type = report.hash_type;
            combined.code_pages_checked += report.code_pages_checked;
            combined.special_slots_checked += report.special_slots_checked;
            combined.signers_checked += report.signers_checked;
        }
        if self.slices.is_empty() {
            return CodeSignatureReport::new(CodeSignatureOutcome::Unsigned);
        }
        combined
    }
}

// ---------------------------------------------------------------------------
// dyld shared cache
// ---------------------------------------------------------------------------
//
// Layouts follow `mach-o/dyld_cache_format.h`. Caches for every supported
// architecture store their fields little-endian.

/// Largest number of mappings accepted in a dyld shared cache.
pub const MAX_DYLD_MAPPINGS: usize = 64;
/// Largest number of images accepted in a dyld shared cache.
pub const MAX_DYLD_IMAGES: usize = 100_000;
/// Largest number of image text entries accepted.
pub const MAX_DYLD_IMAGE_TEXTS: usize = 100_000;
/// Largest number of subcache entries accepted.
pub const MAX_DYLD_SUBCACHES: usize = 64;
/// Largest number of local symbol entries accepted.
pub const MAX_DYLD_SYMBOL_ENTRIES: usize = 100_000;
/// Largest number of nlist entries accepted in a local symbol table.
pub const MAX_DYLD_NLIST: usize = 4_000_000;
/// Largest image [`DyldCache::extract`] will build, in bytes.
pub const MAX_EXTRACTED_IMAGE_BYTES: u64 = 256 * 1024 * 1024;
/// Longest image path accepted, in bytes.
pub const MAX_DYLD_PATH_BYTES: usize = 1024;

const DYLD_MAPPING_INFO_BYTES: usize = 32;
const DYLD_MAPPING_WITH_SLIDE_BYTES: usize = 56;
const DYLD_IMAGE_INFO_BYTES: usize = 32;
const DYLD_IMAGE_TEXT_BYTES: usize = 32;
const DYLD_SUBCACHE_V1_BYTES: usize = 24;
const DYLD_SUBCACHE_BYTES: usize = 56;
const DYLD_LOCAL_SYMBOLS_INFO_BYTES: usize = 24;
const DYLD_LOCAL_SYMBOLS_ENTRY_BYTES: usize = 12;
const DYLD_LOCAL_SYMBOLS_ENTRY_64_BYTES: usize = 16;
const DYLD_NLIST_32_BYTES: usize = 12;
const DYLD_NLIST_64_BYTES: usize = 16;

/// Errors returned for malformed or truncated dyld shared caches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DyldCacheError {
    /// The input ended before a field could be read.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// The input does not start with a `dyld_v0`/`dyld_v1` magic.
    BadMagic([u8; 16]),
    /// A header field is inconsistent with the rest of the file.
    BadHeader(&'static str),
    /// A count exceeds the parser's limit.
    TooManyEntries { context: &'static str, limit: usize },
    /// The mapping table lies beyond the end of the file.
    MappingTableBeyondFile,
    /// A mapping points beyond the end of the file.
    MappingBeyondFile(usize),
    /// The image info table lies beyond the end of the file.
    ImageTableBeyondFile,
    /// The image text info table lies beyond the end of the file.
    ImageTextTableBeyondFile,
    /// An image path is missing, unterminated or too long.
    BadImagePath(usize),
    /// An image text path is missing, unterminated or too long.
    BadImageTextPath(usize),
    /// The subcache table lies beyond the end of the file.
    SubCacheTableBeyondFile,
    /// The slide info lies beyond the end of the file.
    SlideInfoBeyondFile,
    /// The local symbols information lies beyond the end of the file.
    LocalSymbolsBeyondFile,
    /// The local symbols information is malformed.
    BadLocalSymbols(&'static str),
    /// An image's Mach-O header could not be used.
    ImageHeader { image: usize, reason: &'static str },
    /// Extracting an image would need more bytes than the cap allows.
    ExtractionTooLarge { size: u64, limit: u64 },
}

impl fmt::Display for DyldCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DyldCacheError::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context}: need {needed} bytes, {available} available"
            ),
            DyldCacheError::BadMagic(magic) => write!(
                f,
                "not a dyld shared cache: bad magic {:?}",
                String::from_utf8_lossy(magic)
            ),
            DyldCacheError::BadHeader(reason) => write!(f, "bad dyld cache header: {reason}"),
            DyldCacheError::TooManyEntries { context, limit } => {
                write!(f, "too many {context} (limit {limit})")
            }
            DyldCacheError::MappingTableBeyondFile => {
                write!(
                    f,
                    "the dyld cache mapping table lies beyond the end of the file"
                )
            }
            DyldCacheError::MappingBeyondFile(index) => {
                write!(
                    f,
                    "dyld cache mapping {index} points beyond the end of the file"
                )
            }
            DyldCacheError::ImageTableBeyondFile => {
                write!(
                    f,
                    "the dyld cache image table lies beyond the end of the file"
                )
            }
            DyldCacheError::ImageTextTableBeyondFile => write!(
                f,
                "the dyld cache image text table lies beyond the end of the file"
            ),
            DyldCacheError::BadImagePath(index) => {
                write!(
                    f,
                    "image {index} has a missing, unterminated or too long path"
                )
            }
            DyldCacheError::BadImageTextPath(index) => write!(
                f,
                "image text entry {index} has a missing, unterminated or too long path"
            ),
            DyldCacheError::SubCacheTableBeyondFile => {
                write!(f, "the dyld subcache table lies beyond the end of the file")
            }
            DyldCacheError::SlideInfoBeyondFile => {
                write!(
                    f,
                    "the dyld cache slide info lies beyond the end of the file"
                )
            }
            DyldCacheError::LocalSymbolsBeyondFile => {
                write!(f, "the dyld local symbols lie beyond the end of the file")
            }
            DyldCacheError::BadLocalSymbols(reason) => {
                write!(f, "bad dyld local symbols: {reason}")
            }
            DyldCacheError::ImageHeader { image, reason } => {
                write!(f, "image {image}: {reason}")
            }
            DyldCacheError::ExtractionTooLarge { size, limit } => {
                write!(f, "extracted image would need {size} bytes (limit {limit})")
            }
        }
    }
}

impl std::error::Error for DyldCacheError {}

/// The `dyld_cache_header` fields this parser uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DyldCacheHeader {
    /// The raw 16-byte magic, e.g. `dyld_v1   arm64e`.
    pub magic: [u8; 16],
    /// The architecture named after the magic.
    pub architecture: String,
    pub mapping_offset: u32,
    pub mapping_count: u32,
    /// The effective image table offset (the new field when present).
    pub images_offset: u32,
    /// The effective image count (the new field when present).
    pub images_count: u32,
    /// The legacy image table offset at 0x18.
    pub images_offset_old: u32,
    /// The legacy image count at 0x1C.
    pub images_count_old: u32,
    pub dyld_base_address: u64,
    pub code_signature_offset: u64,
    pub code_signature_size: u64,
    /// Legacy slide info fields, unused by newer caches.
    pub slide_info_offset: u64,
    pub slide_info_size: u64,
    pub local_symbols_offset: u64,
    pub local_symbols_size: u64,
    pub uuid: [u8; 16],
    pub cache_type: u64,
    pub platform: u32,
    pub format_version: u8,
    pub dylibs_expected_on_disk: bool,
    pub simulator: bool,
    pub locally_built_cache: bool,
    pub built_from_chained_fixups: bool,
    pub new_format_tlvs: bool,
    pub shared_region_start: u64,
    pub shared_region_size: u64,
    pub max_slide: u64,
    pub mapping_with_slide_offset: u32,
    pub mapping_with_slide_count: u32,
    pub images_text_offset: u64,
    pub images_text_count: u64,
    pub os_version: u32,
    pub alt_platform: u32,
    pub alt_os_version: u32,
    pub sub_cache_array_offset: u32,
    pub sub_cache_array_count: u32,
    pub symbol_file_uuid: [u8; 16],
    pub cache_sub_type: u32,
    /// Slide info parsed from the per-mapping table or the legacy fields.
    pub slide_info: Option<DyldSlideInfo>,
}

impl DyldCacheHeader {
    /// The magic with trailing spaces and NULs trimmed.
    pub fn magic_string(&self) -> String {
        String::from_utf8_lossy(&self.magic)
            .trim_matches([' ', '\0'])
            .to_string()
    }

    pub fn uuid_string(&self) -> String {
        format_uuid(self.uuid)
    }

    pub fn symbol_file_uuid_string(&self) -> String {
        format_uuid(self.symbol_file_uuid)
    }

    pub fn platform_name(&self) -> &'static str {
        platform_name(self.platform)
    }

    pub fn is_arm64e(&self) -> bool {
        self.architecture == "arm64e"
    }

    /// Whether the header names a separate symbols file.
    pub fn has_symbol_file(&self) -> bool {
        self.symbol_file_uuid != [0u8; 16]
    }
}

/// The slide info of a dyld cache, in whichever format version it uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DyldSlideInfo {
    pub version: u32,
    pub page_size: u32,
    pub page_starts_count: u32,
    pub page_extras_count: u32,
    pub delta_mask: u64,
    /// Shift from the masked delta to the next rebase offset.
    pub delta_shift: u32,
    pub value_add: u64,
    pub auth_value_add: u64,
    /// File offset of the slide info.
    pub file_offset: u64,
    /// Size of the slide info.
    pub size: u64,
}

impl DyldSlideInfo {
    /// Whether entries carry pointer-authentication bits (versions 3 and 5).
    pub fn is_authenticated(&self) -> bool {
        matches!(self.version, 3 | 5)
    }
}

/// One `dyld_cache_mapping_info` entry, with slide info when present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DyldMapping {
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub max_protection: u32,
    pub init_protection: u32,
    /// From `dyld_cache_mapping_and_slide_info`, zero when absent.
    pub slide_info_offset: u64,
    /// From `dyld_cache_mapping_and_slide_info`, zero when absent.
    pub slide_info_size: u64,
    /// `DYLD_CACHE_MAPPING_*` flags, zero when absent.
    pub flags: u64,
}

impl DyldMapping {
    pub fn contains_address(&self, address: u64) -> bool {
        address
            .checked_sub(self.address)
            .is_some_and(|within| within < self.size)
    }

    /// The file range the mapping covers, when it fits in a `usize`.
    pub fn file_range(&self) -> Option<Range<usize>> {
        let start = usize::try_from(self.file_offset).ok()?;
        let len = usize::try_from(self.size).ok()?;
        Some(start..start.checked_add(len)?)
    }

    pub fn is_readable(&self) -> bool {
        self.init_protection & Segment::VM_PROT_READ != 0
    }

    pub fn is_writable(&self) -> bool {
        self.init_protection & Segment::VM_PROT_WRITE != 0
    }

    pub fn is_executable(&self) -> bool {
        self.init_protection & Segment::VM_PROT_EXECUTE != 0
    }
}

/// One `dyld_cache_image_info` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DyldImage {
    pub address: u64,
    pub mod_time: u64,
    pub inode: u64,
    pub path_offset: u32,
    pub pad: u32,
    pub path: String,
}

/// One `dyld_cache_image_text_info` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DyldImageText {
    pub uuid: [u8; 16],
    pub load_address: u64,
    pub text_segment_size: u32,
    pub path_offset: u32,
    pub path: String,
}

impl DyldImageText {
    pub fn uuid_string(&self) -> String {
        format_uuid(self.uuid)
    }
}

/// The kind of a subcache, read from its file name suffix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DyldSubcacheKind {
    /// Unmapped local symbols (`.symbols`).
    Symbols,
    /// Data pages (`.data`).
    Data,
    /// Development variant (`.development`).
    Development,
    Other,
}

/// One entry of the subcache array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DyldSubcache {
    pub uuid: [u8; 16],
    pub vm_offset: u64,
    pub file_suffix: String,
}

impl DyldSubcache {
    pub fn uuid_string(&self) -> String {
        format_uuid(self.uuid)
    }

    pub fn kind(&self) -> DyldSubcacheKind {
        if self.file_suffix.contains(".symbols") {
            DyldSubcacheKind::Symbols
        } else if self.file_suffix.contains(".data") {
            DyldSubcacheKind::Data
        } else if self.file_suffix.contains(".development") {
            DyldSubcacheKind::Development
        } else {
            DyldSubcacheKind::Other
        }
    }

    pub fn is_symbols(&self) -> bool {
        self.kind() == DyldSubcacheKind::Symbols
    }
}

/// The `dyld_cache_local_symbols_info` fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DyldLocalSymbolsInfo {
    pub nlist_offset: u32,
    pub nlist_count: u32,
    pub strings_offset: u32,
    pub strings_size: u32,
    pub entries_offset: u32,
    pub entries_count: u32,
}

/// One `dyld_cache_local_symbols_entry` (or its 64-bit variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DyldLocalSymbolsEntry {
    /// Dylib VM offset in new caches, file offset in old ones.
    pub dylib_offset: u64,
    pub nlist_start_index: u32,
    pub nlist_count: u32,
}

/// The local symbols chunk of a cache (or of a `.symbols` subcache).
#[derive(Clone)]
pub struct DyldLocalSymbols<'a> {
    pub info: DyldLocalSymbolsInfo,
    pub entries: Vec<DyldLocalSymbolsEntry>,
    entries_are_64: bool,
    nlist: &'a [u8],
    strings: &'a [u8],
    nlist_entry_size: usize,
}

impl fmt::Debug for DyldLocalSymbols<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DyldLocalSymbols")
            .field("info", &self.info)
            .field("entries", &self.entries)
            .field("entries_are_64", &self.entries_are_64)
            .field("nlist_entry_size", &self.nlist_entry_size)
            .finish()
    }
}

impl<'a> DyldLocalSymbols<'a> {
    /// Whether entries carry 64-bit VM offsets (new caches) rather than
    /// 32-bit file offsets (old caches).
    pub fn entries_are_64(&self) -> bool {
        self.entries_are_64
    }

    pub fn nlist_entry_size(&self) -> usize {
        self.nlist_entry_size
    }

    /// The entry whose dylib offset matches exactly.
    pub fn entry_for_dylib_offset(&self, offset: u64) -> Option<&DyldLocalSymbolsEntry> {
        self.entries
            .iter()
            .find(|entry| entry.dylib_offset == offset)
    }

    /// The nlist symbols of one entry, with names resolved.
    pub fn symbols(&self, entry: &DyldLocalSymbolsEntry) -> Vec<Symbol> {
        let mut symbols = Vec::new();
        let count = (entry.nlist_count as usize).min(MAX_SYMBOLS);
        for index in 0..count {
            let Some(start) = (entry.nlist_start_index as usize).checked_add(index) else {
                break;
            };
            let Some(position) = start.checked_mul(self.nlist_entry_size) else {
                break;
            };
            let Some(entry_bytes) = checked_slice(self.nlist, position, self.nlist_entry_size)
            else {
                break;
            };
            let n_strx = u32::from_le_bytes([
                entry_bytes[0],
                entry_bytes[1],
                entry_bytes[2],
                entry_bytes[3],
            ]);
            let n_type = entry_bytes[4];
            let n_sect = entry_bytes[5];
            let n_desc = u16::from_le_bytes([entry_bytes[6], entry_bytes[7]]);
            let n_value = if self.nlist_entry_size == DYLD_NLIST_64_BYTES {
                u64::from_le_bytes([
                    entry_bytes[8],
                    entry_bytes[9],
                    entry_bytes[10],
                    entry_bytes[11],
                    entry_bytes[12],
                    entry_bytes[13],
                    entry_bytes[14],
                    entry_bytes[15],
                ])
            } else {
                u64::from(u32::from_le_bytes([
                    entry_bytes[8],
                    entry_bytes[9],
                    entry_bytes[10],
                    entry_bytes[11],
                ]))
            };
            let name = if n_strx == 0 {
                String::new()
            } else {
                self.strings
                    .get(n_strx as usize..)
                    .map(|rest| {
                        let rest = &rest[..rest.len().min(MAX_SYMBOL_NAME_BYTES)];
                        let end = rest
                            .iter()
                            .position(|&byte| byte == 0)
                            .unwrap_or(rest.len());
                        String::from_utf8_lossy(&rest[..end]).into_owned()
                    })
                    .unwrap_or_default()
            };
            symbols.push(Symbol {
                name,
                n_strx,
                n_type,
                n_sect,
                n_desc,
                n_value,
            });
        }
        symbols
    }

    /// The nlist symbols recorded for a dylib offset.
    pub fn symbols_for_dylib_offset(&self, offset: u64) -> Vec<Symbol> {
        self.entry_for_dylib_offset(offset)
            .map(|entry| self.symbols(entry))
            .unwrap_or_default()
    }
}

/// One segment of a cached image's Mach-O header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DyldImageSegment {
    pub segname: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub max_protection: u32,
    pub init_protection: u32,
}

impl DyldImageSegment {
    pub fn is_text(&self) -> bool {
        self.segname == "__TEXT"
    }

    pub fn is_data(&self) -> bool {
        self.segname.starts_with("__DATA")
            || self.segname == "__AUTH"
            || self.segname == "__AUTH_CONST"
    }

    pub fn is_linkedit(&self) -> bool {
        self.segname == "__LINKEDIT"
    }

    /// The file range of the segment, when it fits in a `usize`.
    pub fn file_range(&self) -> Option<Range<usize>> {
        let start = usize::try_from(self.file_offset).ok()?;
        let len = usize::try_from(self.file_size).ok()?;
        Some(start..start.checked_add(len)?)
    }
}

/// The segments of one image, with the usual ones found by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DyldImageSegments {
    pub segments: Vec<DyldImageSegment>,
}

impl DyldImageSegments {
    pub fn text(&self) -> Option<&DyldImageSegment> {
        self.segments.iter().find(|segment| segment.is_text())
    }

    pub fn data(&self) -> Option<&DyldImageSegment> {
        self.segments.iter().find(|segment| segment.is_data())
    }

    pub fn linkedit(&self) -> Option<&DyldImageSegment> {
        self.segments.iter().find(|segment| segment.is_linkedit())
    }
}

/// The code signature a cached image's load commands point at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DyldImageCodeSignature {
    /// File offset in the cache, as stored in `LC_CODE_SIGNATURE`.
    pub data_offset: u32,
    pub data_size: u32,
    /// Whether the blob lies inside the bytes given to the parser.
    pub in_cache: bool,
}

/// A Mach-O image extracted from a dyld shared cache.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtractedImage {
    pub path: String,
    /// Cache address of the original header.
    pub address: u64,
    /// Address the extracted image was rebased from.
    pub base_address: u64,
    pub bytes: Vec<u8>,
    /// What could not be recomputed, one line each.
    pub notes: Vec<String>,
}

impl fmt::Debug for ExtractedImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractedImage")
            .field("path", &self.path)
            .field("address", &self.address)
            .field("base_address", &self.base_address)
            .field("bytes", &format_args!("{} bytes", self.bytes.len()))
            .field("notes", &self.notes)
            .finish()
    }
}

impl ExtractedImage {
    /// Whether every load command could be recomputed.
    pub fn is_complete(&self) -> bool {
        self.notes.is_empty()
    }
}

/// A parsed dyld shared cache, one of its subcaches, or a `.symbols` file.
pub struct DyldCache<'a> {
    bytes: &'a [u8],
    header: DyldCacheHeader,
    mappings: Vec<DyldMapping>,
    images: Vec<DyldImage>,
    image_texts: Vec<DyldImageText>,
    subcaches: Vec<DyldSubcache>,
    local_symbols: Option<DyldLocalSymbols<'a>>,
}

impl fmt::Debug for DyldCache<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DyldCache")
            .field("header", &self.header)
            .field("mappings", &self.mappings.len())
            .field("images", &self.images.len())
            .field("image_texts", &self.image_texts.len())
            .field("subcaches", &self.subcaches.len())
            .field("local_symbols", &self.local_symbols)
            .finish()
    }
}

impl<'a> DyldCache<'a> {
    /// Parse a dyld shared cache header and the tables it points at.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, DyldCacheError> {
        let mut header = parse_dyld_header(bytes)?;
        let mappings = parse_dyld_mappings(bytes, &mut header)?;
        let images = parse_dyld_images(bytes, header.images_offset, header.images_count)?;
        let image_texts =
            parse_dyld_image_texts(bytes, header.images_text_offset, header.images_text_count)?;
        let subcaches = parse_dyld_subcaches(bytes, &header)?;
        let local_symbols = parse_dyld_local_symbols(bytes, &header)?;
        Ok(DyldCache {
            bytes,
            header,
            mappings,
            images,
            image_texts,
            subcaches,
            local_symbols,
        })
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn header(&self) -> &DyldCacheHeader {
        &self.header
    }

    pub fn magic(&self) -> [u8; 16] {
        self.header.magic
    }

    pub fn architecture(&self) -> &str {
        &self.header.architecture
    }

    pub fn platform(&self) -> u32 {
        self.header.platform
    }

    pub fn platform_name(&self) -> &'static str {
        self.header.platform_name()
    }

    pub fn uuid(&self) -> [u8; 16] {
        self.header.uuid
    }

    pub fn uuid_string(&self) -> String {
        self.header.uuid_string()
    }

    /// Whether the cache is built for arm64e (pointer authentication).
    pub fn is_arm64e(&self) -> bool {
        self.header.is_arm64e()
    }

    pub fn mappings(&self) -> &[DyldMapping] {
        &self.mappings
    }

    /// The parsed slide info, when the cache has any.
    pub fn slide_info(&self) -> Option<&DyldSlideInfo> {
        self.header.slide_info.as_ref()
    }

    /// Every image in the cache's image table.
    pub fn images(&self) -> Vec<DyldImage> {
        self.images.clone()
    }

    /// The image with exactly this path.
    pub fn image(&self, path: &str) -> Option<&DyldImage> {
        self.images.iter().find(|image| image.path == path)
    }

    /// The image whose Mach-O header starts at this address.
    pub fn image_by_address(&self, address: u64) -> Option<&DyldImage> {
        self.images.iter().find(|image| image.address == address)
    }

    /// Index of an image in the image table.
    pub fn image_index(&self, path: &str) -> Option<usize> {
        self.images.iter().position(|image| image.path == path)
    }

    /// The base address of the shared region, as the mappings describe it.
    pub fn base_address(&self) -> Option<u64> {
        self.mappings
            .first()
            .map(|mapping| mapping.address)
            .or_else(|| {
                (self.header.shared_region_start != 0).then_some(self.header.shared_region_start)
            })
    }

    /// The file offset of an image's Mach-O header in this cache file.
    pub fn image_file_offset(&self, path: &str) -> Option<u64> {
        let image = self.image(path)?;
        self.address_to_file_offset(image.address)
    }

    /// The VM offset of an image from the shared region base.
    pub fn image_vm_offset(&self, path: &str) -> Option<u64> {
        let image = self.image(path)?;
        image.address.checked_sub(self.base_address()?)
    }

    /// The file offset for a cache VM address.
    pub fn address_to_file_offset(&self, address: u64) -> Option<u64> {
        for mapping in &self.mappings {
            if let Some(within) = address.checked_sub(mapping.address)
                && within < mapping.size
            {
                let offset = mapping.file_offset.checked_add(within)?;
                if offset >= self.bytes.len() as u64 {
                    return None;
                }
                return Some(offset);
            }
        }
        None
    }

    /// The cache VM address for a file offset.
    pub fn file_offset_to_address(&self, offset: u64) -> Option<u64> {
        for mapping in &self.mappings {
            if let Some(within) = offset.checked_sub(mapping.file_offset)
                && within < mapping.size
            {
                return mapping.address.checked_add(within);
            }
        }
        None
    }

    /// The `dyld_cache_image_text_info` entries.
    pub fn image_texts(&self) -> &[DyldImageText] {
        &self.image_texts
    }

    /// The text info entry for an image path.
    pub fn text_info(&self, path: &str) -> Option<&DyldImageText> {
        self.image_texts.iter().find(|text| text.path == path)
    }

    /// The subcaches named by the main cache header.
    pub fn subcaches(&self) -> &[DyldSubcache] {
        &self.subcaches
    }

    /// The `.symbols` subcache entry, when the header names one.
    pub fn symbols_subcache(&self) -> Option<&DyldSubcache> {
        self.subcaches.iter().find(|subcache| subcache.is_symbols())
    }

    /// The whole code signature blob, when it is present in the input.
    pub fn code_signature(&self) -> Option<&'a [u8]> {
        let range = self.code_signature_range()?;
        self.bytes.get(range)
    }

    /// The file range of the code signature blob.
    pub fn code_signature_range(&self) -> Option<Range<usize>> {
        let start = usize::try_from(self.header.code_signature_offset).ok()?;
        if start == 0 || start >= self.bytes.len() {
            return None;
        }
        let end = if self.header.code_signature_size == 0 {
            self.bytes.len()
        } else {
            start.checked_add(usize::try_from(self.header.code_signature_size).ok()?)?
        };
        (end <= self.bytes.len()).then_some(start..end)
    }

    /// The cache code signature parsed as a SuperBlob, when it is one.
    pub fn code_signature_superblob(&self) -> Option<CodeSignature> {
        parse_code_signature(self.code_signature()?).ok()
    }

    /// The segments of an image's Mach-O header.
    pub fn image_segments(&self, path: &str) -> Option<DyldImageSegments> {
        let index = self.image_index(path)?;
        let macho = self.parse_image_header(index).ok()?;
        Some(DyldImageSegments {
            segments: macho
                .segments
                .iter()
                .map(|segment| DyldImageSegment {
                    segname: segment.segname.clone(),
                    vmaddr: segment.vmaddr,
                    vmsize: segment.vmsize,
                    file_offset: segment.fileoff,
                    file_size: segment.filesize,
                    max_protection: segment.maxprot,
                    init_protection: segment.initprot,
                })
                .collect(),
        })
    }

    /// The code signature an image's load commands point at.
    pub fn image_code_signature(&self, path: &str) -> Option<DyldImageCodeSignature> {
        let index = self.image_index(path)?;
        let macho = self.parse_image_header(index).ok()?;
        let command = macho
            .commands
            .iter()
            .find(|command| command.cmd == LoadCommand::LC_CODE_SIGNATURE)?;
        let position = macho.header_offset.checked_add(command.offset)?;
        let data_offset = endian_u32(self.bytes, position + 8, macho.big_endian)?;
        let data_size = endian_u32(self.bytes, position + 12, macho.big_endian)?;
        let in_cache = data_size != 0
            && checked_slice(self.bytes, data_offset as usize, data_size as usize).is_some();
        Some(DyldImageCodeSignature {
            data_offset,
            data_size,
            in_cache,
        })
    }

    /// Whether an image carries a non-empty code signature command.
    pub fn has_code_signature(&self, path: &str) -> bool {
        self.image_code_signature(path)
            .is_some_and(|signature| signature.data_size != 0)
    }

    /// The local symbols chunk, when the input carries one.
    pub fn local_symbols(&self) -> Option<&DyldLocalSymbols<'a>> {
        self.local_symbols.as_ref()
    }

    /// The local symbols of an image, when this input carries both.
    pub fn image_symbols(&self, path: &str) -> Vec<Symbol> {
        self.symbols_for_image_in(self, path)
    }

    /// The local symbols of an image, read from a separate `.symbols` cache.
    pub fn symbols_for_image_in(&self, symbols: &DyldCache<'_>, path: &str) -> Vec<Symbol> {
        let Some(image) = self.image(path) else {
            return Vec::new();
        };
        let Some(local) = symbols.local_symbols() else {
            return Vec::new();
        };
        let offset = if local.entries_are_64() {
            self.base_address()
                .and_then(|base| image.address.checked_sub(base))
        } else {
            self.image_file_offset(path)
        };
        offset
            .map(|offset| local.symbols_for_dylib_offset(offset))
            .unwrap_or_default()
    }

    /// Extract one image, or `None` when it is not in this file or cannot be
    /// bounded.
    pub fn extract(&self, path: &str) -> Option<Vec<u8>> {
        self.extract_image(path).map(|image| image.bytes)
    }

    /// Extract one image with notes on what could not be recomputed.
    pub fn extract_image(&self, path: &str) -> Option<ExtractedImage> {
        self.try_extract_image(path).ok().flatten()
    }

    /// Extract one image, reporting why it could not be extracted.
    pub fn try_extract_image(&self, path: &str) -> Result<Option<ExtractedImage>, DyldCacheError> {
        let Some(index) = self.image_index(path) else {
            return Ok(None);
        };
        self.extract_image_at(index).map(Some)
    }

    fn extract_image_at(&self, index: usize) -> Result<ExtractedImage, DyldCacheError> {
        let image = self.images.get(index).ok_or(DyldCacheError::ImageHeader {
            image: index,
            reason: "image index out of range",
        })?;
        let macho = self.parse_image_header(index)?;
        let text = macho
            .segments
            .iter()
            .find(|segment| segment.segname == "__TEXT")
            .or_else(|| {
                macho.segments.iter().find(|segment| {
                    segment.vmaddr <= image.address
                        && image.address < segment.vmaddr.saturating_add(segment.vmsize)
                })
            })
            .ok_or(DyldCacheError::ImageHeader {
                image: index,
                reason: "no __TEXT segment",
            })?;
        let base = text.vmaddr;
        if image.address < base {
            return Err(DyldCacheError::ImageHeader {
                image: index,
                reason: "header lies below __TEXT",
            });
        }
        let mut end = base;
        for segment in &macho.segments {
            if segment.segname == "__PAGEZERO" || segment.vmsize == 0 {
                continue;
            }
            let segment_end =
                segment
                    .vmaddr
                    .checked_add(segment.vmsize)
                    .ok_or(DyldCacheError::ImageHeader {
                        image: index,
                        reason: "segment end overflows",
                    })?;
            end = end.max(segment_end);
        }
        let size = end.checked_sub(base).ok_or(DyldCacheError::ImageHeader {
            image: index,
            reason: "image range is inverted",
        })?;
        if size > MAX_EXTRACTED_IMAGE_BYTES {
            return Err(DyldCacheError::ExtractionTooLarge {
                size,
                limit: MAX_EXTRACTED_IMAGE_BYTES,
            });
        }
        let span = usize::try_from(size).map_err(|_| DyldCacheError::ExtractionTooLarge {
            size,
            limit: MAX_EXTRACTED_IMAGE_BYTES,
        })?;
        let mut out = vec![0u8; span];
        let mut notes = Vec::new();
        for segment in &macho.segments {
            if segment.segname == "__PAGEZERO" {
                continue;
            }
            let Some(relative) = segment.vmaddr.checked_sub(base) else {
                notes.push(format!(
                    "segment {} starts before __TEXT and was not copied",
                    segment.segname
                ));
                continue;
            };
            let Ok(relative) = usize::try_from(relative) else {
                notes.push(format!("segment {} offset does not fit", segment.segname));
                continue;
            };
            if relative >= span {
                notes.push(format!(
                    "segment {} starts beyond the image",
                    segment.segname
                ));
                continue;
            }
            let length = segment
                .filesize
                .min(segment.vmsize)
                .min((span - relative) as u64) as usize;
            if length == 0 {
                continue;
            }
            let copied = self.copy_vm_range(
                segment.vmaddr,
                length,
                &mut out[relative..relative + length],
            );
            if copied != length {
                notes.push(format!(
                    "segment {} truncated: copied {copied} of {length} bytes",
                    segment.segname
                ));
            }
        }
        notes.extend(patch_extracted_commands(self, &mut out, base, span, &macho));
        Ok(ExtractedImage {
            path: image.path.clone(),
            address: image.address,
            base_address: base,
            bytes: out,
            notes,
        })
    }

    /// The mapping holding an address, with the offset into it.
    fn mapping_for_address(&self, address: u64) -> Option<(&DyldMapping, u64)> {
        self.mappings.iter().find_map(|mapping| {
            let within = address.checked_sub(mapping.address)?;
            (within < mapping.size).then_some((mapping, within))
        })
    }

    /// Copy up to `length` bytes of a VM range into `out`, crossing mappings.
    fn copy_vm_range(&self, address: u64, length: usize, out: &mut [u8]) -> usize {
        let mut copied = 0usize;
        let mut current = address;
        while copied < length {
            let Some((mapping, within)) = self.mapping_for_address(current) else {
                break;
            };
            let remaining_in_mapping = mapping.size - within;
            let file_start = mapping.file_offset.saturating_add(within);
            let available_in_file = (self.bytes.len() as u64).saturating_sub(file_start);
            let chunk_limit =
                usize::try_from(remaining_in_mapping.min(available_in_file)).unwrap_or(usize::MAX);
            let chunk = (length - copied).min(chunk_limit);
            if chunk == 0 {
                break;
            }
            let Ok(file_start) = usize::try_from(file_start) else {
                break;
            };
            out[copied..copied + chunk]
                .copy_from_slice(&self.bytes[file_start..file_start + chunk]);
            copied += chunk;
            let Some(next) = current.checked_add(chunk as u64) else {
                break;
            };
            current = next;
        }
        copied
    }

    fn parse_image_header(&self, index: usize) -> Result<CacheImageHeader, DyldCacheError> {
        let image = self.images.get(index).ok_or(DyldCacheError::ImageHeader {
            image: index,
            reason: "image index out of range",
        })?;
        let header_offset_u64 =
            self.address_to_file_offset(image.address)
                .ok_or(DyldCacheError::ImageHeader {
                    image: index,
                    reason: "header is not mapped in this cache file",
                })?;
        let header_offset =
            usize::try_from(header_offset_u64).map_err(|_| DyldCacheError::ImageHeader {
                image: index,
                reason: "header offset does not fit",
            })?;
        let magic =
            checked_slice(self.bytes, header_offset, 4).ok_or(DyldCacheError::ImageHeader {
                image: index,
                reason: "truncated header",
            })?;
        let magic_le = u32::from_le_bytes([magic[0], magic[1], magic[2], magic[3]]);
        let magic_be = u32::from_be_bytes([magic[0], magic[1], magic[2], magic[3]]);
        let (big_endian, is_64) =
            if magic_le == MachHeader::MH_MAGIC || magic_le == MachHeader::MH_MAGIC_64 {
                (false, magic_le == MachHeader::MH_MAGIC_64)
            } else if magic_be == MachHeader::MH_MAGIC || magic_be == MachHeader::MH_MAGIC_64 {
                (true, magic_be == MachHeader::MH_MAGIC_64)
            } else {
                return Err(DyldCacheError::ImageHeader {
                    image: index,
                    reason: "not a Mach-O header",
                });
            };
        let header_size = if is_64 { 32 } else { 28 };
        let header = checked_slice(self.bytes, header_offset, header_size).ok_or(
            DyldCacheError::ImageHeader {
                image: index,
                reason: "truncated header",
            },
        )?;
        let ncmds = endian_u32(header, 16, big_endian).unwrap_or(0);
        let sizeofcmds = endian_u32(header, 20, big_endian).unwrap_or(0);
        if ncmds as usize > MAX_LOAD_COMMANDS {
            return Err(DyldCacheError::TooManyEntries {
                context: "cache image load commands",
                limit: MAX_LOAD_COMMANDS,
            });
        }
        let commands = checked_slice(self.bytes, header_offset + header_size, sizeofcmds as usize)
            .ok_or(DyldCacheError::ImageHeader {
                image: index,
                reason: "load commands lie beyond the file",
            })?;
        let alignment = if is_64 { 8 } else { 4 };
        let mut position = 0usize;
        let mut parsed_commands = Vec::with_capacity(ncmds as usize);
        let mut segments = Vec::new();
        let mut section_total = 0usize;
        for _ in 0..ncmds {
            let command_header = commands
                .get(position..)
                .and_then(|rest| rest.get(..8))
                .ok_or(DyldCacheError::ImageHeader {
                    image: index,
                    reason: "missing load command header",
                })?;
            let cmd = endian_u32(command_header, 0, big_endian).unwrap_or(0);
            let cmdsize = endian_u32(command_header, 4, big_endian).unwrap_or(0);
            if cmdsize < 8 || !(cmdsize as usize).is_multiple_of(alignment) {
                return Err(DyldCacheError::ImageHeader {
                    image: index,
                    reason: "bad load command size",
                });
            }
            let command_end =
                position
                    .checked_add(cmdsize as usize)
                    .ok_or(DyldCacheError::ImageHeader {
                        image: index,
                        reason: "load command size overflows",
                    })?;
            let command =
                commands
                    .get(position..command_end)
                    .ok_or(DyldCacheError::ImageHeader {
                        image: index,
                        reason: "load command extends beyond sizeofcmds",
                    })?;
            if cmd == LoadCommand::LC_SEGMENT || cmd == LoadCommand::LC_SEGMENT_64 {
                let segment_is_64 = cmd == LoadCommand::LC_SEGMENT_64;
                let segment_header = if segment_is_64 { 72 } else { 56 };
                if command.len() < segment_header {
                    return Err(DyldCacheError::ImageHeader {
                        image: index,
                        reason: "segment command smaller than its header",
                    });
                }
                let mut reader = Reader::new(command, big_endian);
                reader.pos = 8;
                let segname =
                    reader
                        .fixed_name("segment name")
                        .map_err(|_| DyldCacheError::ImageHeader {
                            image: index,
                            reason: "bad segment name",
                        })?;
                let (vmaddr, vmsize, fileoff, filesize) = if segment_is_64 {
                    (
                        reader.u64("segment vmaddr").unwrap_or(0),
                        reader.u64("segment vmsize").unwrap_or(0),
                        reader.u64("segment file offset").unwrap_or(0),
                        reader.u64("segment file size").unwrap_or(0),
                    )
                } else {
                    (
                        u64::from(reader.u32("segment vmaddr").unwrap_or(0)),
                        u64::from(reader.u32("segment vmsize").unwrap_or(0)),
                        u64::from(reader.u32("segment file offset").unwrap_or(0)),
                        u64::from(reader.u32("segment file size").unwrap_or(0)),
                    )
                };
                let maxprot = reader.u32("segment maximum protection").unwrap_or(0);
                let initprot = reader.u32("segment initial protection").unwrap_or(0);
                let nsects = reader.u32("segment section count").unwrap_or(0);
                let section_size = if segment_is_64 { 80 } else { 68 };
                let needed = (nsects as usize).checked_mul(section_size).ok_or(
                    DyldCacheError::TooManyEntries {
                        context: "cache image sections",
                        limit: MAX_SECTIONS,
                    },
                )?;
                if segment_header
                    .checked_add(needed)
                    .is_none_or(|end| end > command.len())
                {
                    return Err(DyldCacheError::ImageHeader {
                        image: index,
                        reason: "section table exceeds the segment command",
                    });
                }
                section_total = section_total.saturating_add(nsects as usize);
                if section_total > MAX_SECTIONS {
                    return Err(DyldCacheError::TooManyEntries {
                        context: "cache image sections",
                        limit: MAX_SECTIONS,
                    });
                }
                segments.push(CacheImageSegment {
                    command_offset: header_size + position,
                    is_64: segment_is_64,
                    segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    maxprot,
                    initprot,
                    nsects,
                });
            }
            parsed_commands.push(CacheImageCommand {
                cmd,
                offset: header_size + position,
            });
            position += cmdsize as usize;
        }
        Ok(CacheImageHeader {
            header_offset,
            is_64,
            big_endian,
            commands: parsed_commands,
            segments,
        })
    }
}

struct CacheImageCommand {
    cmd: u32,
    /// Offset from the start of the image.
    offset: usize,
}

struct CacheImageSegment {
    command_offset: usize,
    is_64: bool,
    segname: String,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    nsects: u32,
}

struct CacheImageHeader {
    header_offset: usize,
    is_64: bool,
    big_endian: bool,
    commands: Vec<CacheImageCommand>,
    segments: Vec<CacheImageSegment>,
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = checked_slice(data, offset, 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn le_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = checked_slice(data, offset, 8)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn dyld_u32(data: &[u8], offset: usize, context: &'static str) -> Result<u32, DyldCacheError> {
    le_u32(data, offset).ok_or(DyldCacheError::Truncated {
        context,
        needed: offset.saturating_add(4),
        available: data.len(),
    })
}

fn format_uuid(uuid: [u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        uuid[0],
        uuid[1],
        uuid[2],
        uuid[3],
        uuid[4],
        uuid[5],
        uuid[6],
        uuid[7],
        uuid[8],
        uuid[9],
        uuid[10],
        uuid[11],
        uuid[12],
        uuid[13],
        uuid[14],
        uuid[15],
    )
}

/// A NUL-terminated path within `max` bytes.
fn dyld_path(data: &[u8], offset: u32, max: usize) -> Option<String> {
    let rest = data.get(offset as usize..)?;
    let window = &rest[..rest.len().min(max)];
    let end = window.iter().position(|&byte| byte == 0)?;
    Some(String::from_utf8_lossy(&window[..end]).into_owned())
}

/// Whether an architecture name uses 64-bit pointers.
fn dyld_architecture_is_64(architecture: &str) -> bool {
    architecture.contains("64") && architecture != "arm64_32"
}

fn parse_dyld_header(bytes: &[u8]) -> Result<DyldCacheHeader, DyldCacheError> {
    let magic_bytes = checked_slice(bytes, 0, 16).ok_or(DyldCacheError::Truncated {
        context: "dyld cache magic",
        needed: 16,
        available: bytes.len(),
    })?;
    let mut magic = [0u8; 16];
    magic.copy_from_slice(magic_bytes);
    if !magic.starts_with(b"dyld_v0") && !magic.starts_with(b"dyld_v1") {
        return Err(DyldCacheError::BadMagic(magic));
    }
    let architecture = String::from_utf8_lossy(&magic[7..])
        .trim_matches([' ', '\0'])
        .to_string();
    let mapping_offset = dyld_u32(bytes, 0x10, "dyld cache header")?;
    let mapping_count = dyld_u32(bytes, 0x14, "dyld cache header")?;
    if mapping_offset < 0x18 {
        return Err(DyldCacheError::BadHeader(
            "the mapping table overlaps the magic",
        ));
    }
    let images_offset_old = dyld_u32(bytes, 0x18, "dyld cache header")?;
    let images_count_old = dyld_u32(bytes, 0x1C, "dyld cache header")?;
    let header_size = mapping_offset as usize;
    let u32_field = |offset: usize| {
        if header_size > offset {
            le_u32(bytes, offset)
        } else {
            None
        }
    };
    let u64_field = |offset: usize| {
        if header_size > offset {
            le_u64(bytes, offset)
        } else {
            None
        }
    };
    let (images_offset, images_count) = match (u32_field(0x1C0), u32_field(0x1C4)) {
        (Some(offset), Some(count)) if offset != 0 || count != 0 => (offset, count),
        _ => (images_offset_old, images_count_old),
    };
    let uuid = if header_size > 0x68 {
        checked_slice(bytes, 0x58, 16)
            .and_then(|slice| <[u8; 16]>::try_from(slice).ok())
            .unwrap_or_default()
    } else {
        [0u8; 16]
    };
    let symbol_file_uuid = if header_size > 0x190 {
        checked_slice(bytes, 0x190, 16)
            .and_then(|slice| <[u8; 16]>::try_from(slice).ok())
            .unwrap_or_default()
    } else {
        [0u8; 16]
    };
    let format_flags = u32_field(0xDC).unwrap_or(0);
    Ok(DyldCacheHeader {
        magic,
        architecture,
        mapping_offset,
        mapping_count,
        images_offset,
        images_count,
        images_offset_old,
        images_count_old,
        dyld_base_address: u64_field(0x20).unwrap_or(0),
        code_signature_offset: u64_field(0x28).unwrap_or(0),
        code_signature_size: u64_field(0x30).unwrap_or(0),
        slide_info_offset: u64_field(0x38).unwrap_or(0),
        slide_info_size: u64_field(0x40).unwrap_or(0),
        local_symbols_offset: u64_field(0x48).unwrap_or(0),
        local_symbols_size: u64_field(0x50).unwrap_or(0),
        uuid,
        cache_type: u64_field(0x68).unwrap_or(0),
        platform: u32_field(0xD8).unwrap_or(0),
        format_version: (format_flags & 0xFF) as u8,
        dylibs_expected_on_disk: format_flags & (1 << 8) != 0,
        simulator: format_flags & (1 << 9) != 0,
        locally_built_cache: format_flags & (1 << 10) != 0,
        built_from_chained_fixups: format_flags & (1 << 11) != 0,
        new_format_tlvs: format_flags & (1 << 12) != 0,
        shared_region_start: u64_field(0xE0).unwrap_or(0),
        shared_region_size: u64_field(0xE8).unwrap_or(0),
        max_slide: u64_field(0xF0).unwrap_or(0),
        mapping_with_slide_offset: u32_field(0x138).unwrap_or(0),
        mapping_with_slide_count: u32_field(0x13C).unwrap_or(0),
        images_text_offset: u64_field(0x88).unwrap_or(0),
        images_text_count: u64_field(0x90).unwrap_or(0),
        os_version: u32_field(0x16C).unwrap_or(0),
        alt_platform: u32_field(0x170).unwrap_or(0),
        alt_os_version: u32_field(0x174).unwrap_or(0),
        sub_cache_array_offset: u32_field(0x188).unwrap_or(0),
        sub_cache_array_count: u32_field(0x18C).unwrap_or(0),
        symbol_file_uuid,
        cache_sub_type: u32_field(0x1C8).unwrap_or(0),
        slide_info: None,
    })
}

fn parse_dyld_mappings(
    bytes: &[u8],
    header: &mut DyldCacheHeader,
) -> Result<Vec<DyldMapping>, DyldCacheError> {
    let count = header.mapping_count as usize;
    if count > MAX_DYLD_MAPPINGS {
        return Err(DyldCacheError::TooManyEntries {
            context: "dyld cache mappings",
            limit: MAX_DYLD_MAPPINGS,
        });
    }
    let mut mappings = Vec::with_capacity(count);
    if count != 0 {
        let table_len = count
            .checked_mul(DYLD_MAPPING_INFO_BYTES)
            .ok_or(DyldCacheError::MappingTableBeyondFile)?;
        let table = checked_slice(bytes, header.mapping_offset as usize, table_len)
            .ok_or(DyldCacheError::MappingTableBeyondFile)?;
        for (index, entry) in table.chunks_exact(DYLD_MAPPING_INFO_BYTES).enumerate() {
            let file_offset = le_u64(entry, 16).unwrap_or(0);
            if file_offset > bytes.len() as u64 {
                return Err(DyldCacheError::MappingBeyondFile(index));
            }
            mappings.push(DyldMapping {
                address: le_u64(entry, 0).unwrap_or(0),
                size: le_u64(entry, 8).unwrap_or(0),
                file_offset,
                max_protection: le_u32(entry, 24).unwrap_or(0),
                init_protection: le_u32(entry, 28).unwrap_or(0),
                slide_info_offset: 0,
                slide_info_size: 0,
                flags: 0,
            });
        }
    }

    let slide_count = header.mapping_with_slide_count as usize;
    if slide_count > MAX_DYLD_MAPPINGS {
        return Err(DyldCacheError::TooManyEntries {
            context: "dyld cache mappings",
            limit: MAX_DYLD_MAPPINGS,
        });
    }
    if slide_count != 0 {
        let table_len = slide_count
            .checked_mul(DYLD_MAPPING_WITH_SLIDE_BYTES)
            .ok_or(DyldCacheError::MappingTableBeyondFile)?;
        let table = checked_slice(bytes, header.mapping_with_slide_offset as usize, table_len)
            .ok_or(DyldCacheError::MappingTableBeyondFile)?;
        for (index, entry) in table
            .chunks_exact(DYLD_MAPPING_WITH_SLIDE_BYTES)
            .enumerate()
        {
            if let Some(mapping) = mappings.get_mut(index) {
                mapping.slide_info_offset = le_u64(entry, 24).unwrap_or(0);
                mapping.slide_info_size = le_u64(entry, 32).unwrap_or(0);
                mapping.flags = le_u64(entry, 40).unwrap_or(0);
            }
        }
    }

    let slide_range = mappings
        .iter()
        .find(|mapping| mapping.slide_info_size != 0)
        .map(|mapping| (mapping.slide_info_offset, mapping.slide_info_size))
        .or_else(|| {
            (header.slide_info_size != 0)
                .then_some((header.slide_info_offset, header.slide_info_size))
        });
    if let Some((offset, size)) = slide_range {
        header.slide_info = Some(parse_dyld_slide_info(bytes, offset, size)?);
    }
    Ok(mappings)
}

fn parse_dyld_slide_info(
    bytes: &[u8],
    offset: u64,
    size: u64,
) -> Result<DyldSlideInfo, DyldCacheError> {
    let start = usize::try_from(offset).map_err(|_| DyldCacheError::SlideInfoBeyondFile)?;
    let len = usize::try_from(size).map_err(|_| DyldCacheError::SlideInfoBeyondFile)?;
    let data = checked_slice(bytes, start, len).ok_or(DyldCacheError::SlideInfoBeyondFile)?;
    let version = le_u32(data, 0).ok_or(DyldCacheError::SlideInfoBeyondFile)?;
    let mut info = DyldSlideInfo {
        version,
        page_size: 0x1000,
        file_offset: offset,
        size,
        ..DyldSlideInfo::default()
    };
    match version {
        1 => {
            info.page_starts_count = le_u32(data, 8).unwrap_or(0);
        }
        2 | 4 => {
            info.page_size = le_u32(data, 4).unwrap_or(info.page_size);
            info.page_starts_count = le_u32(data, 12).unwrap_or(0);
            info.page_extras_count = le_u32(data, 20).unwrap_or(0);
            info.delta_mask = le_u64(data, 24).unwrap_or(0);
            info.delta_shift = info.delta_mask.trailing_zeros().saturating_sub(2);
            info.value_add = le_u64(data, 32).unwrap_or(0);
        }
        3 => {
            info.page_size = le_u32(data, 4).unwrap_or(info.page_size);
            info.page_starts_count = le_u32(data, 8).unwrap_or(0);
            info.auth_value_add = le_u64(data, 16).unwrap_or(0);
        }
        5 => {
            info.page_size = le_u32(data, 4).unwrap_or(info.page_size);
            info.page_starts_count = le_u32(data, 8).unwrap_or(0);
            info.value_add = le_u64(data, 16).unwrap_or(0);
        }
        _ => {}
    }
    Ok(info)
}

fn parse_dyld_images(
    bytes: &[u8],
    offset: u32,
    count: u32,
) -> Result<Vec<DyldImage>, DyldCacheError> {
    let count = count as usize;
    if count > MAX_DYLD_IMAGES {
        return Err(DyldCacheError::TooManyEntries {
            context: "dyld images",
            limit: MAX_DYLD_IMAGES,
        });
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let table_len = count
        .checked_mul(DYLD_IMAGE_INFO_BYTES)
        .ok_or(DyldCacheError::ImageTableBeyondFile)?;
    let table = checked_slice(bytes, offset as usize, table_len)
        .ok_or(DyldCacheError::ImageTableBeyondFile)?;
    let mut images = Vec::with_capacity(count);
    for (index, entry) in table.chunks_exact(DYLD_IMAGE_INFO_BYTES).enumerate() {
        let path_offset = le_u32(entry, 24).unwrap_or(0);
        let path = dyld_path(bytes, path_offset, MAX_DYLD_PATH_BYTES)
            .ok_or(DyldCacheError::BadImagePath(index))?;
        images.push(DyldImage {
            address: le_u64(entry, 0).unwrap_or(0),
            mod_time: le_u64(entry, 8).unwrap_or(0),
            inode: le_u64(entry, 16).unwrap_or(0),
            path_offset,
            pad: le_u32(entry, 28).unwrap_or(0),
            path,
        });
    }
    Ok(images)
}

fn parse_dyld_image_texts(
    bytes: &[u8],
    offset: u64,
    count: u64,
) -> Result<Vec<DyldImageText>, DyldCacheError> {
    let count = usize::try_from(count).map_err(|_| DyldCacheError::TooManyEntries {
        context: "dyld image text entries",
        limit: MAX_DYLD_IMAGE_TEXTS,
    })?;
    if count > MAX_DYLD_IMAGE_TEXTS {
        return Err(DyldCacheError::TooManyEntries {
            context: "dyld image text entries",
            limit: MAX_DYLD_IMAGE_TEXTS,
        });
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let start = usize::try_from(offset).map_err(|_| DyldCacheError::ImageTextTableBeyondFile)?;
    let table_len = count
        .checked_mul(DYLD_IMAGE_TEXT_BYTES)
        .ok_or(DyldCacheError::ImageTextTableBeyondFile)?;
    let table =
        checked_slice(bytes, start, table_len).ok_or(DyldCacheError::ImageTextTableBeyondFile)?;
    let mut texts = Vec::with_capacity(count);
    for (index, entry) in table.chunks_exact(DYLD_IMAGE_TEXT_BYTES).enumerate() {
        let path_offset = le_u32(entry, 28).unwrap_or(0);
        let path = dyld_path(bytes, path_offset, MAX_DYLD_PATH_BYTES)
            .ok_or(DyldCacheError::BadImageTextPath(index))?;
        let uuid = <[u8; 16]>::try_from(&entry[..16]).unwrap_or_default();
        texts.push(DyldImageText {
            uuid,
            load_address: le_u64(entry, 16).unwrap_or(0),
            text_segment_size: le_u32(entry, 24).unwrap_or(0),
            path_offset,
            path,
        });
    }
    Ok(texts)
}

fn parse_dyld_subcaches(
    bytes: &[u8],
    header: &DyldCacheHeader,
) -> Result<Vec<DyldSubcache>, DyldCacheError> {
    let count = header.sub_cache_array_count as usize;
    if count > MAX_DYLD_SUBCACHES {
        return Err(DyldCacheError::TooManyEntries {
            context: "dyld subcaches",
            limit: MAX_DYLD_SUBCACHES,
        });
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let wide = header.mapping_offset as usize > 0x1C8;
    let entry_size = if wide {
        DYLD_SUBCACHE_BYTES
    } else {
        DYLD_SUBCACHE_V1_BYTES
    };
    let table_len = count
        .checked_mul(entry_size)
        .ok_or(DyldCacheError::SubCacheTableBeyondFile)?;
    let table = checked_slice(bytes, header.sub_cache_array_offset as usize, table_len)
        .ok_or(DyldCacheError::SubCacheTableBeyondFile)?;
    let mut subcaches = Vec::with_capacity(count);
    for entry in table.chunks_exact(entry_size) {
        let uuid = <[u8; 16]>::try_from(&entry[..16]).unwrap_or_default();
        let file_suffix = if wide {
            entry.get(24..56).map(fixed_string).unwrap_or_default()
        } else {
            String::new()
        };
        subcaches.push(DyldSubcache {
            uuid,
            vm_offset: le_u64(entry, 16).unwrap_or(0),
            file_suffix,
        });
    }
    Ok(subcaches)
}

fn parse_dyld_local_symbols<'a>(
    bytes: &'a [u8],
    header: &DyldCacheHeader,
) -> Result<Option<DyldLocalSymbols<'a>>, DyldCacheError> {
    if header.local_symbols_offset == 0 {
        return Ok(None);
    }
    let start = usize::try_from(header.local_symbols_offset)
        .map_err(|_| DyldCacheError::LocalSymbolsBeyondFile)?;
    let size = if header.local_symbols_size == 0 {
        bytes
            .len()
            .checked_sub(start)
            .ok_or(DyldCacheError::LocalSymbolsBeyondFile)?
    } else {
        usize::try_from(header.local_symbols_size)
            .map_err(|_| DyldCacheError::LocalSymbolsBeyondFile)?
    };
    let chunk = checked_slice(bytes, start, size).ok_or(DyldCacheError::LocalSymbolsBeyondFile)?;
    if chunk.len() < DYLD_LOCAL_SYMBOLS_INFO_BYTES {
        return Err(DyldCacheError::Truncated {
            context: "dyld local symbols info",
            needed: DYLD_LOCAL_SYMBOLS_INFO_BYTES,
            available: chunk.len(),
        });
    }
    let info = DyldLocalSymbolsInfo {
        nlist_offset: le_u32(chunk, 0).unwrap_or(0),
        nlist_count: le_u32(chunk, 4).unwrap_or(0),
        strings_offset: le_u32(chunk, 8).unwrap_or(0),
        strings_size: le_u32(chunk, 12).unwrap_or(0),
        entries_offset: le_u32(chunk, 16).unwrap_or(0),
        entries_count: le_u32(chunk, 20).unwrap_or(0),
    };
    if info.nlist_count as usize > MAX_DYLD_NLIST {
        return Err(DyldCacheError::TooManyEntries {
            context: "dyld nlist entries",
            limit: MAX_DYLD_NLIST,
        });
    }
    if info.entries_count as usize > MAX_DYLD_SYMBOL_ENTRIES {
        return Err(DyldCacheError::TooManyEntries {
            context: "dyld local symbol entries",
            limit: MAX_DYLD_SYMBOL_ENTRIES,
        });
    }
    let nlist_entry_size = if dyld_architecture_is_64(&header.architecture) {
        DYLD_NLIST_64_BYTES
    } else {
        DYLD_NLIST_32_BYTES
    };
    let nlist_start = info.nlist_offset as usize;
    let nlist_bytes = (info.nlist_count as usize)
        .checked_mul(nlist_entry_size)
        .ok_or(DyldCacheError::BadLocalSymbols("nlist size overflow"))?;
    checked_slice(chunk, nlist_start, nlist_bytes)
        .ok_or(DyldCacheError::BadLocalSymbols("nlist table out of range"))?;
    let strings_start = info.strings_offset as usize;
    let strings_size = info.strings_size as usize;
    checked_slice(chunk, strings_start, strings_size)
        .ok_or(DyldCacheError::BadLocalSymbols("string pool out of range"))?;

    // Newer caches use 64-bit dylib offsets; dyld keys that on the header
    // reaching the symbolFileUUID field.
    let entries_are_64 = header.mapping_offset as usize >= 0x190;
    let entry_size = if entries_are_64 {
        DYLD_LOCAL_SYMBOLS_ENTRY_64_BYTES
    } else {
        DYLD_LOCAL_SYMBOLS_ENTRY_BYTES
    };
    let entries_start = info.entries_offset as usize;
    let entries_bytes = (info.entries_count as usize)
        .checked_mul(entry_size)
        .ok_or(DyldCacheError::BadLocalSymbols("entry table size overflow"))?;
    checked_slice(chunk, entries_start, entries_bytes)
        .ok_or(DyldCacheError::BadLocalSymbols("entry table out of range"))?;
    let mut entries = Vec::with_capacity(info.entries_count as usize);
    for index in 0..info.entries_count as usize {
        let position = entries_start + index * entry_size;
        let entry = &chunk[position..position + entry_size];
        let (dylib_offset, nlist_start_index, nlist_count) = if entries_are_64 {
            (
                le_u64(entry, 0).unwrap_or(0),
                le_u32(entry, 8).unwrap_or(0),
                le_u32(entry, 12).unwrap_or(0),
            )
        } else {
            (
                u64::from(le_u32(entry, 0).unwrap_or(0)),
                le_u32(entry, 4).unwrap_or(0),
                le_u32(entry, 8).unwrap_or(0),
            )
        };
        let end = nlist_start_index
            .checked_add(nlist_count)
            .ok_or(DyldCacheError::BadLocalSymbols("symbol range overflow"))?;
        if end > info.nlist_count {
            return Err(DyldCacheError::BadLocalSymbols(
                "entry symbol range exceeds the nlist table",
            ));
        }
        entries.push(DyldLocalSymbolsEntry {
            dylib_offset,
            nlist_start_index,
            nlist_count,
        });
    }
    Ok(Some(DyldLocalSymbols {
        info,
        entries,
        entries_are_64,
        nlist: &chunk[nlist_start..nlist_start + nlist_bytes],
        strings: &chunk[strings_start..strings_start + strings_size],
        nlist_entry_size,
    }))
}

fn endian_u32(data: &[u8], offset: usize, big_endian: bool) -> Option<u32> {
    let bytes = checked_slice(data, offset, 4)?;
    let value = [bytes[0], bytes[1], bytes[2], bytes[3]];
    Some(if big_endian {
        u32::from_be_bytes(value)
    } else {
        u32::from_le_bytes(value)
    })
}

fn endian_u64(data: &[u8], offset: usize, big_endian: bool) -> Option<u64> {
    let bytes = checked_slice(data, offset, 8)?;
    let value = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ];
    Some(if big_endian {
        u64::from_be_bytes(value)
    } else {
        u64::from_le_bytes(value)
    })
}

fn endian_set_u32(data: &mut [u8], offset: usize, value: u32, big_endian: bool) -> bool {
    let Some(end) = offset.checked_add(4) else {
        return false;
    };
    let Some(field) = data.get_mut(offset..end) else {
        return false;
    };
    field.copy_from_slice(&if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    });
    true
}

fn endian_set_u64(data: &mut [u8], offset: usize, value: u64, big_endian: bool) -> bool {
    let Some(end) = offset.checked_add(8) else {
        return false;
    };
    let Some(field) = data.get_mut(offset..end) else {
        return false;
    };
    field.copy_from_slice(&if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    });
    true
}

#[allow(clippy::too_many_arguments)]
fn patch_cache_offset(
    cache: &DyldCache<'_>,
    out: &mut [u8],
    offset_field: usize,
    size_field: Option<usize>,
    payload_size: Option<u64>,
    big_endian: bool,
    base: u64,
    span: usize,
    notes: &mut Vec<String>,
    what: &'static str,
) -> bool {
    let Some(old) = endian_u32(out, offset_field, big_endian) else {
        return false;
    };
    if old == 0 {
        return true;
    }
    let size = payload_size
        .or_else(|| {
            size_field
                .and_then(|field| endian_u32(out, field, big_endian))
                .map(u64::from)
        })
        .unwrap_or(0);
    let new = cache
        .file_offset_to_address(u64::from(old))
        .and_then(|address| address.checked_sub(base))
        .filter(|&relative| {
            relative < span as u64
                && relative.saturating_add(size) <= span as u64
                && relative <= u64::from(u32::MAX)
        })
        .map(|relative| relative as u32);
    match new {
        Some(new) => {
            endian_set_u32(out, offset_field, new, big_endian);
            true
        }
        None => {
            endian_set_u32(out, offset_field, 0, big_endian);
            if let Some(field) = size_field {
                endian_set_u32(out, field, 0, big_endian);
            }
            notes.push(format!("{what} dropped: data is outside the image"));
            false
        }
    }
}

fn patch_extracted_sections(
    out: &mut [u8],
    segment: &CacheImageSegment,
    base: u64,
    span: usize,
    big_endian: bool,
    notes: &mut Vec<String>,
) {
    let section_size = if segment.is_64 { 80 } else { 68 };
    let segment_header = if segment.is_64 { 72 } else { 56 };
    let (offset_field, addr_field, size_field, flags_field) = if segment.is_64 {
        (48, 32, 40, 64)
    } else {
        (40, 32, 36, 56)
    };
    for index in 0..segment.nsects as usize {
        let Some(position) = index.checked_mul(section_size).and_then(|delta| {
            segment
                .command_offset
                .checked_add(segment_header)?
                .checked_add(delta)
        }) else {
            break;
        };
        let Some(old_offset) = endian_u32(out, position + offset_field, big_endian) else {
            break;
        };
        if old_offset == 0 {
            continue;
        }
        let address = if segment.is_64 {
            endian_u64(out, position + addr_field, big_endian)
        } else {
            endian_u32(out, position + addr_field, big_endian).map(u64::from)
        };
        let size = if segment.is_64 {
            endian_u64(out, position + size_field, big_endian)
        } else {
            endian_u32(out, position + size_field, big_endian).map(u64::from)
        };
        let flags = endian_u32(out, position + flags_field, big_endian).unwrap_or(0);
        let zerofill = matches!(
            flags & Section::SECTION_TYPE_MASK,
            Section::S_ZEROFILL | Section::S_GB_ZEROFILL | Section::S_THREAD_LOCAL_ZEROFILL
        );
        let relative = address
            .and_then(|address| address.checked_sub(base))
            .filter(|&relative| relative < span as u64 && relative <= u64::from(u32::MAX));
        match relative {
            Some(relative) => {
                if segment.is_64 {
                    endian_set_u64(out, position + addr_field, relative, big_endian);
                } else {
                    endian_set_u32(out, position + addr_field, relative as u32, big_endian);
                }
                let has_data =
                    !zerofill && relative.saturating_add(size.unwrap_or(0)) <= span as u64;
                endian_set_u32(
                    out,
                    position + offset_field,
                    if has_data { relative as u32 } else { 0 },
                    big_endian,
                );
            }
            None => {
                endian_set_u32(out, position + offset_field, 0, big_endian);
                if !zerofill {
                    notes.push(format!(
                        "section {index} of {} offset cleared",
                        segment.segname
                    ));
                }
            }
        }
    }
}

fn rebase_extracted_symbols(
    out: &mut [u8],
    command_offset: usize,
    is_64: bool,
    base: u64,
    big_endian: bool,
) {
    let (Some(symoff), Some(nsyms)) = (
        endian_u32(out, command_offset + 8, big_endian),
        endian_u32(out, command_offset + 12, big_endian),
    ) else {
        return;
    };
    let entry_size = if is_64 {
        DYLD_NLIST_64_BYTES
    } else {
        DYLD_NLIST_32_BYTES
    };
    for index in 0..(nsyms as usize).min(MAX_SYMBOLS) {
        let Some(entry) = index
            .checked_mul(entry_size)
            .and_then(|delta| (symoff as usize).checked_add(delta))
        else {
            break;
        };
        let Some(n_type) = out.get(entry + 4).copied() else {
            break;
        };
        if n_type & Symbol::N_TYPE != Symbol::N_SECT {
            continue;
        }
        if is_64 {
            if let Some(value) = endian_u64(out, entry + 8, big_endian)
                && value >= base
            {
                endian_set_u64(out, entry + 8, value - base, big_endian);
            }
        } else if let Some(value) = endian_u32(out, entry + 8, big_endian) {
            let value = u64::from(value);
            if value >= base {
                endian_set_u32(
                    out,
                    entry + 8,
                    (value - base).min(u64::from(u32::MAX)) as u32,
                    big_endian,
                );
            }
        }
    }
}

fn patch_extracted_commands(
    cache: &DyldCache<'_>,
    out: &mut [u8],
    base: u64,
    span: usize,
    macho: &CacheImageHeader,
) -> Vec<String> {
    let mut notes = Vec::new();
    let big = macho.big_endian;
    if let Some(flags) = endian_u32(out, 24, big) {
        endian_set_u32(out, 24, flags & !MachHeader::MH_DYLIB_IN_CACHE, big);
    }
    for command in &macho.commands {
        let cmd = command.cmd;
        let o = command.offset;
        match cmd {
            LoadCommand::LC_SEGMENT | LoadCommand::LC_SEGMENT_64 => {
                let Some(segment) = macho
                    .segments
                    .iter()
                    .find(|segment| segment.command_offset == o)
                else {
                    continue;
                };
                let Some(relative) = segment.vmaddr.checked_sub(base) else {
                    if segment.segname != "__PAGEZERO" {
                        notes.push(format!(
                            "segment {} lies below __TEXT and was left unchanged",
                            segment.segname
                        ));
                    }
                    continue;
                };
                let available = (span as u64).saturating_sub(relative);
                let filesize = segment.filesize.min(segment.vmsize).min(available);
                if segment.is_64 {
                    endian_set_u64(out, o + 24, relative, big);
                    endian_set_u64(out, o + 40, relative, big);
                    endian_set_u64(out, o + 48, filesize, big);
                } else {
                    let relative32 = relative.min(u64::from(u32::MAX)) as u32;
                    endian_set_u32(out, o + 24, relative32, big);
                    endian_set_u32(out, o + 32, relative32, big);
                    endian_set_u32(out, o + 36, filesize as u32, big);
                }
                patch_extracted_sections(out, segment, base, span, big, &mut notes);
            }
            LoadCommand::LC_SYMTAB => {
                let nsyms = endian_u32(out, o + 12, big).unwrap_or(0);
                if nsyms != 0 {
                    let entry_size = if macho.is_64 {
                        DYLD_NLIST_64_BYTES
                    } else {
                        DYLD_NLIST_32_BYTES
                    };
                    let payload = u64::from(nsyms).saturating_mul(entry_size as u64);
                    if patch_cache_offset(
                        cache,
                        out,
                        o + 8,
                        Some(o + 12),
                        Some(payload),
                        big,
                        base,
                        span,
                        &mut notes,
                        "symbol table",
                    ) {
                        rebase_extracted_symbols(out, o, macho.is_64, base, big);
                    }
                }
                let strsize = endian_u32(out, o + 20, big).unwrap_or(0);
                if strsize != 0 {
                    patch_cache_offset(
                        cache,
                        out,
                        o + 16,
                        Some(o + 20),
                        Some(u64::from(strsize)),
                        big,
                        base,
                        span,
                        &mut notes,
                        "string table",
                    );
                }
            }
            LoadCommand::LC_DYSYMTAB => {
                let pairs: [(usize, usize, u64, &'static str); 6] = [
                    (32, 36, 8, "table of contents"),
                    (40, 44, if macho.is_64 { 56 } else { 52 }, "module table"),
                    (48, 52, 4, "external references"),
                    (56, 60, 4, "indirect symbols"),
                    (64, 68, 8, "external relocations"),
                    (72, 76, 8, "local relocations"),
                ];
                for (offset_field, count_field, entry_size, what) in pairs {
                    let count = endian_u32(out, o + count_field, big).unwrap_or(0);
                    if count == 0 {
                        continue;
                    }
                    let payload = u64::from(count).saturating_mul(entry_size);
                    patch_cache_offset(
                        cache,
                        out,
                        o + offset_field,
                        Some(o + count_field),
                        Some(payload),
                        big,
                        base,
                        span,
                        &mut notes,
                        what,
                    );
                }
            }
            LoadCommand::LC_DYLD_INFO | LoadCommand::LC_DYLD_INFO_ONLY => {
                let names = [
                    "rebase info",
                    "bind info",
                    "weak bind info",
                    "lazy bind info",
                    "export info",
                ];
                let mut present = false;
                for (index, name) in names.into_iter().enumerate() {
                    let offset_field = o + 8 + index * 8;
                    if endian_u32(out, offset_field, big).unwrap_or(0) == 0 {
                        continue;
                    }
                    present = true;
                    patch_cache_offset(
                        cache,
                        out,
                        offset_field,
                        Some(offset_field + 4),
                        None,
                        big,
                        base,
                        span,
                        &mut notes,
                        name,
                    );
                }
                if present {
                    notes.push("dyld info opcodes are not rebased".to_string());
                }
            }
            LoadCommand::LC_CODE_SIGNATURE => {
                if endian_u32(out, o + 8, big).unwrap_or(0) != 0
                    && patch_cache_offset(
                        cache,
                        out,
                        o + 8,
                        Some(o + 12),
                        None,
                        big,
                        base,
                        span,
                        &mut notes,
                        "code signature",
                    )
                {
                    notes.push("code signature no longer covers the image".to_string());
                }
            }
            LoadCommand::LC_ENCRYPTION_INFO | LoadCommand::LC_ENCRYPTION_INFO_64 => {
                if endian_u32(out, o + 8, big).unwrap_or(0) != 0
                    && !patch_cache_offset(
                        cache,
                        out,
                        o + 8,
                        Some(o + 12),
                        None,
                        big,
                        base,
                        span,
                        &mut notes,
                        "encryption info",
                    )
                {
                    endian_set_u32(out, o + 16, 0, big);
                }
            }
            LoadCommand::LC_MAIN => {
                if let Some(old) = endian_u64(out, o + 8, big)
                    && old != 0
                {
                    let new = cache
                        .file_offset_to_address(old)
                        .and_then(|address| address.checked_sub(base))
                        .filter(|&relative| relative < span as u64);
                    match new {
                        Some(new) => {
                            endian_set_u64(out, o + 8, new, big);
                        }
                        None => {
                            endian_set_u64(out, o + 8, 0, big);
                            notes.push("entry point dropped: outside the image".to_string());
                        }
                    }
                }
            }
            LoadCommand::LC_NOTE => {
                let offset = endian_u64(out, o + 24, big).unwrap_or(0);
                let size = endian_u64(out, o + 32, big).unwrap_or(0);
                if offset != 0 && size != 0 {
                    let new = cache
                        .file_offset_to_address(offset)
                        .and_then(|address| address.checked_sub(base))
                        .filter(|&relative| relative.saturating_add(size) <= span as u64);
                    match new {
                        Some(new) => {
                            endian_set_u64(out, o + 24, new, big);
                        }
                        None => {
                            endian_set_u64(out, o + 32, 0, big);
                            notes.push("note data dropped: outside the image".to_string());
                        }
                    }
                }
            }
            LoadCommand::LC_FUNCTION_STARTS
            | LoadCommand::LC_DATA_IN_CODE
            | LoadCommand::LC_DYLD_EXPORTS_TRIE
            | LoadCommand::LC_DYLD_CHAINED_FIXUPS
            | LoadCommand::LC_LINKER_OPTIMIZATION_HINT
            | LoadCommand::LC_ATOM_INFO
            | LoadCommand::LC_SEGMENT_SPLIT_INFO
            | LoadCommand::LC_DYLIB_CODE_SIGN_DRS => {
                patch_cache_offset(
                    cache,
                    out,
                    o + 8,
                    Some(o + 12),
                    None,
                    big,
                    base,
                    span,
                    &mut notes,
                    command_name(cmd),
                );
                if cmd == LoadCommand::LC_DYLD_CHAINED_FIXUPS {
                    notes.push("chained fixups are not rebased".to_string());
                }
            }
            LoadCommand::LC_UNIXTHREAD | LoadCommand::LC_THREAD => {
                notes.push("thread state is not rebased".to_string());
            }
            _ => {}
        }
    }
    notes
}

// ---------------------------------------------------------------------------
// Objective-C and Swift metadata
// ---------------------------------------------------------------------------

/// Longest string kept from Objective-C or Swift metadata.
pub const MAX_METADATA_STRING_BYTES: usize = 4096;
/// Largest number of Objective-C classes kept.
pub const MAX_OBJC_CLASSES: usize = 4096;
/// Largest number of Objective-C categories kept.
pub const MAX_OBJC_CATEGORIES: usize = 4096;
/// Largest number of Objective-C protocols kept.
pub const MAX_OBJC_PROTOCOLS: usize = 4096;
/// Largest number of Objective-C selectors kept.
pub const MAX_OBJC_SELECTORS: usize = 65536;
/// Largest number of methods kept from one Objective-C method list.
pub const MAX_OBJC_METHODS: usize = 4096;
/// Largest number of methods kept across one image's Objective-C metadata.
pub const MAX_OBJC_TOTAL_METHODS: usize = 65536;
/// Largest number of ivars kept for one Objective-C class.
pub const MAX_OBJC_IVARS: usize = 1024;
/// Largest number of properties kept from one Objective-C property list.
pub const MAX_OBJC_PROPERTIES: usize = 1024;
/// Largest number of protocol references kept from one protocol list.
pub const MAX_OBJC_PROTOCOL_REFS: usize = 1024;
/// Largest number of Swift types kept.
pub const MAX_SWIFT_TYPES: usize = 4096;
/// Largest number of fields kept for one Swift type.
pub const MAX_SWIFT_FIELDS: usize = 4096;
/// Largest number of Swift protocol conformances kept.
pub const MAX_SWIFT_CONFORMANCES: usize = 8192;
/// Largest number of multi-payload enum descriptors kept.
pub const MAX_SWIFT_MPENUMS: usize = 4096;
/// Longest Swift symbol the demangler reads.
pub const MAX_SWIFT_SYMBOL_BYTES: usize = 4096;

/// One Objective-C method.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjcMethod {
    pub name: String,
    /// The type encoding, such as `v24@0:8@16`.
    pub types: String,
    /// Whether the method is a class method.
    pub class_method: bool,
}

/// One Objective-C instance variable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjcIvar {
    pub name: String,
    /// The ivar type encoding, such as `i` for an `int`.
    pub type_encoding: String,
    /// Byte offset in the instance, when the offset field is readable.
    pub offset: Option<u32>,
}

/// One Objective-C property.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjcProperty {
    pub name: String,
    /// The attribute string, such as `T@"NSString",&,N,V_name`.
    pub attributes: String,
}

/// One Objective-C class.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjcClass {
    pub name: String,
    /// The superclass name, empty for a root class.
    pub superclass: String,
    pub methods: Vec<ObjcMethod>,
    pub ivars: Vec<ObjcIvar>,
    pub properties: Vec<ObjcProperty>,
    /// Names of the protocols the class adopts.
    pub protocols: Vec<String>,
}

impl ObjcClass {
    /// The first method with exactly this name.
    pub fn method(&self, name: &str) -> Option<&ObjcMethod> {
        self.methods.iter().find(|method| method.name == name)
    }
}

/// One Objective-C category.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjcCategory {
    pub name: String,
    /// The class the category extends.
    pub class_name: String,
    pub methods: Vec<ObjcMethod>,
    pub properties: Vec<ObjcProperty>,
    pub protocols: Vec<String>,
}

/// One Objective-C protocol.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjcProtocol {
    pub name: String,
    pub methods: Vec<ObjcMethod>,
    pub properties: Vec<ObjcProperty>,
    /// Names of the protocols this protocol inherits.
    pub protocols: Vec<String>,
}

/// Objective-C metadata of one image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjcMetadata {
    pub classes: Vec<ObjcClass>,
    pub categories: Vec<ObjcCategory>,
    pub protocols: Vec<ObjcProtocol>,
    /// Selector names from `__objc_selrefs`.
    pub selectors: Vec<String>,
}

impl ObjcMetadata {
    pub fn is_empty(&self) -> bool {
        self.classes.is_empty()
            && self.categories.is_empty()
            && self.protocols.is_empty()
            && self.selectors.is_empty()
    }

    /// The first class with exactly this name.
    pub fn class(&self, name: &str) -> Option<&ObjcClass> {
        self.classes.iter().find(|class| class.name == name)
    }
}

/// One stored field of a Swift type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwiftField {
    pub name: String,
    /// The mangled type name stored in the field record.
    pub mangled_type: String,
    /// The demangled type name, or the mangled one when the demangler does
    /// not know the form.
    pub type_name: String,
    /// Offset of the field record from the start of its field descriptor.
    pub offset: u32,
}

/// One Swift nominal type with the fields of its reflection descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwiftType {
    pub name: String,
    pub fields: Vec<SwiftField>,
}

impl SwiftType {
    /// The first field with exactly this name.
    pub fn field(&self, name: &str) -> Option<&SwiftField> {
        self.fields.iter().find(|field| field.name == name)
    }
}

/// One Swift protocol conformance from `__swift5_proto`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwiftConformance {
    pub protocol_name: String,
    pub type_name: String,
}

/// Swift metadata of one image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwiftMetadata {
    /// Types referenced by `__swift5_types`, with fields read through
    /// `__swift5_fieldmd`.
    pub types: Vec<SwiftType>,
    /// Conformances referenced by `__swift5_proto`.
    pub conformances: Vec<SwiftConformance>,
    /// Names from `__swift5_mpenum` descriptors.
    pub multi_payload_enums: Vec<String>,
}

impl SwiftMetadata {
    pub fn is_empty(&self) -> bool {
        self.types.is_empty() && self.conformances.is_empty() && self.multi_payload_enums.is_empty()
    }

    /// The first type with exactly this name.
    pub fn type_named(&self, name: &str) -> Option<&SwiftType> {
        self.types.iter().find(|ty| ty.name == name)
    }
}

/// A file offset with the virtual address it was reached through. Relative
/// pointers are relative to the address of the field that holds them, so both
/// halves have to travel together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MetadataAt {
    file: usize,
    vm: u64,
}

impl<'a> ThinMachO<'a> {
    /// The first section with this name and its file data.
    fn metadata_section(&self, name: &str) -> Option<(&Section, &'a [u8])> {
        let section = self
            .sections
            .iter()
            .find(|section| section.sectname == name && !section.is_zerofill())?;
        let data = self.bytes.get(section.file_range()?)?;
        Some((section, data))
    }

    fn pointer_size(&self) -> usize {
        if self.is_64() { 8 } else { 4 }
    }

    fn read_u16_at(&self, offset: usize) -> Option<u16> {
        let bytes = checked_slice(self.bytes, offset, 2)?;
        Some(if self.big_endian {
            u16::from_be_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_le_bytes([bytes[0], bytes[1]])
        })
    }

    fn read_u32_at(&self, offset: usize) -> Option<u32> {
        let bytes = checked_slice(self.bytes, offset, 4)?;
        Some(if self.big_endian {
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        } else {
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        })
    }

    fn read_i32_at(&self, offset: usize) -> Option<i32> {
        self.read_u32_at(offset).map(|value| value as i32)
    }

    fn read_u64_at(&self, offset: usize) -> Option<u64> {
        let bytes = checked_slice(self.bytes, offset, 8)?;
        let value = [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ];
        Some(if self.big_endian {
            u64::from_be_bytes(value)
        } else {
            u64::from_le_bytes(value)
        })
    }

    fn read_pointer_at(&self, offset: usize) -> Option<u64> {
        if self.is_64() {
            self.read_u64_at(offset)
        } else {
            self.read_u32_at(offset).map(u64::from)
        }
    }

    /// A NUL-terminated string, capped at [`MAX_METADATA_STRING_BYTES`].
    fn metadata_string(&self, offset: usize) -> Option<String> {
        let rest = self.bytes.get(offset..)?;
        let window = &rest[..rest.len().min(MAX_METADATA_STRING_BYTES)];
        let end = window.iter().position(|&byte| byte == 0)?;
        Some(String::from_utf8_lossy(&window[..end]).into_owned())
    }

    /// Resolve an on-disk pointer to a file offset. Pointer-authentication
    /// and TBI bits are stripped before giving up.
    fn resolve_metadata_pointer(&self, value: u64) -> Option<MetadataAt> {
        if value == 0 {
            return None;
        }
        let mut candidates = [value, 0, 0];
        let mut count = 1;
        if self.is_64() {
            for mask in [0x0000_FFFF_FFFF_FFFF, 0x0000_7FFF_FFFF_FFFF] {
                let candidate = value & mask;
                if candidate != 0 && !candidates[..count].contains(&candidate) {
                    candidates[count] = candidate;
                    count += 1;
                }
            }
        }
        for candidate in &candidates[..count] {
            let Some(address) = self.file_offset(*candidate) else {
                continue;
            };
            let Ok(file) = usize::try_from(address) else {
                continue;
            };
            if file < self.bytes.len() {
                return Some(MetadataAt {
                    file,
                    vm: *candidate,
                });
            }
        }
        None
    }

    fn read_metadata_pointer_at(&self, offset: usize) -> Option<MetadataAt> {
        self.resolve_metadata_pointer(self.read_pointer_at(offset)?)
    }

    /// Follow the signed 32-bit relative pointer stored at `field`.
    fn relative_metadata_at(&self, field: usize, field_vm: u64) -> Option<MetadataAt> {
        let delta = self.read_i32_at(field)?;
        self.relative_metadata_target(field_vm, delta)
    }

    fn relative_metadata_target(&self, field_vm: u64, delta: i32) -> Option<MetadataAt> {
        let target = field_vm.checked_add_signed(i64::from(delta))?;
        let file = usize::try_from(self.file_offset(target)?).ok()?;
        if file >= self.bytes.len() {
            return None;
        }
        Some(MetadataAt { file, vm: target })
    }

    /// The relative pointer at entry `index` of a section of 32-bit offsets.
    fn relative_section_entry(&self, section: &Section, index: usize) -> Option<MetadataAt> {
        let within = index.checked_mul(4)?;
        let field = (section.offset as usize).checked_add(within)?;
        let field_vm = section.addr.checked_add(within as u64)?;
        self.relative_metadata_at(field, field_vm)
    }

    /// Parse the Objective-C metadata carried by this image's sections.
    pub fn objc_metadata(&self) -> ObjcMetadata {
        parse_objc_metadata(self)
    }

    /// Parse the Swift metadata carried by this image's sections.
    pub fn swift_metadata(&self) -> SwiftMetadata {
        parse_swift_metadata(self)
    }
}

// class_ro_t starts with flags, instanceStart, instanceSize and (64-bit only)
// reserved, followed by ivarLayout, name, methods, protocols, ivars,
// weakIvarLayout and properties.
fn objc_ro_offset(thin: &ThinMachO<'_>, field: usize) -> usize {
    let header = if thin.is_64() { 16 } else { 12 };
    header + field * thin.pointer_size()
}

fn objc_class_data_offset(thin: &ThinMachO<'_>) -> usize {
    if thin.is_64() { 32 } else { 16 }
}

fn objc_class_superclass_offset(thin: &ThinMachO<'_>) -> usize {
    if thin.is_64() { 8 } else { 4 }
}

/// The class_ro_t of a class_t, reading through a realized class_rw_t when the
/// data bits say the class has one.
fn objc_class_ro(thin: &ThinMachO<'_>, class_file: usize) -> Option<usize> {
    let data_offset = class_file.checked_add(objc_class_data_offset(thin))?;
    let data = thin.read_pointer_at(data_offset)?;
    let pointer = if thin.is_64() && data & 0x8000_0000_0000_0000 != 0 {
        let rw = thin.resolve_metadata_pointer(data & 0x0000_FFFF_FFFF_FFF8)?;
        let ro_or_ext = thin.read_pointer_at(rw.file.checked_add(8)?)?;
        ro_or_ext & !0x3
    } else {
        data
    };
    let mask = if thin.is_64() {
        0x0000_FFFF_FFFF_FFF8
    } else {
        0xFFFF_FFFC
    };
    thin.resolve_metadata_pointer(pointer & mask)
        .map(|at| at.file)
}

fn objc_string_at(thin: &ThinMachO<'_>, field: usize) -> String {
    thin.read_metadata_pointer_at(field)
        .and_then(|at| thin.metadata_string(at.file))
        .unwrap_or_default()
}

fn objc_protocol_name(thin: &ThinMachO<'_>, protocol_file: usize) -> String {
    thin.pointer_size()
        .checked_add(protocol_file)
        .map(|name_field| objc_string_at(thin, name_field))
        .unwrap_or_default()
}

fn parse_objc_metadata(thin: &ThinMachO<'_>) -> ObjcMetadata {
    let mut metadata = ObjcMetadata::default();
    let mut method_budget = MAX_OBJC_TOTAL_METHODS;

    if let Some((section, data)) = thin.metadata_section("__objc_selrefs") {
        let stride = thin.pointer_size();
        let count = (data.len() / stride).min(MAX_OBJC_SELECTORS);
        for index in 0..count {
            let Some(field) = (section.offset as usize).checked_add(index * stride) else {
                break;
            };
            if let Some(name) = thin
                .read_metadata_pointer_at(field)
                .and_then(|at| thin.metadata_string(at.file))
            {
                metadata.selectors.push(name);
            }
        }
    }

    if let Some((section, data)) = thin.metadata_section("__objc_classlist") {
        let stride = thin.pointer_size();
        let count = (data.len() / stride).min(MAX_OBJC_CLASSES);
        for index in 0..count {
            let Some(field) = (section.offset as usize).checked_add(index * stride) else {
                break;
            };
            if let Some(class) = thin
                .read_metadata_pointer_at(field)
                .and_then(|at| parse_objc_class(thin, at, &mut method_budget))
            {
                metadata.classes.push(class);
            }
        }
    }

    if let Some((section, data)) = thin.metadata_section("__objc_catlist") {
        let stride = thin.pointer_size();
        let count = (data.len() / stride).min(MAX_OBJC_CATEGORIES);
        for index in 0..count {
            let Some(field) = (section.offset as usize).checked_add(index * stride) else {
                break;
            };
            if let Some(at) = thin.read_metadata_pointer_at(field) {
                metadata
                    .categories
                    .push(parse_objc_category(thin, at, &mut method_budget));
            }
        }
    }

    if let Some((section, data)) = thin.metadata_section("__objc_protolist") {
        let stride = thin.pointer_size();
        let count = (data.len() / stride).min(MAX_OBJC_PROTOCOLS);
        for index in 0..count {
            let Some(field) = (section.offset as usize).checked_add(index * stride) else {
                break;
            };
            if let Some(at) = thin.read_metadata_pointer_at(field) {
                metadata
                    .protocols
                    .push(parse_objc_protocol(thin, at, &mut method_budget));
            }
        }
    }

    metadata
}

fn parse_objc_class(
    thin: &ThinMachO<'_>,
    at: MetadataAt,
    method_budget: &mut usize,
) -> Option<ObjcClass> {
    let ro = objc_class_ro(thin, at.file)?;
    let name_field = ro.checked_add(objc_ro_offset(thin, 1))?;
    let superclass_field = at.file.checked_add(objc_class_superclass_offset(thin))?;
    let superclass = thin
        .read_metadata_pointer_at(superclass_field)
        .and_then(|superclass| objc_class_ro(thin, superclass.file))
        .and_then(|ro| ro.checked_add(objc_ro_offset(thin, 1)))
        .map(|field| objc_string_at(thin, field))
        .unwrap_or_default();
    let mut class = ObjcClass {
        name: objc_string_at(thin, name_field),
        superclass,
        ..ObjcClass::default()
    };
    if let Some(list) = thin.read_metadata_pointer_at(ro.checked_add(objc_ro_offset(thin, 2))?) {
        parse_objc_method_list(thin, list, false, &mut class.methods, method_budget);
    }
    if let Some(list) = thin.read_metadata_pointer_at(ro.checked_add(objc_ro_offset(thin, 3))?) {
        parse_objc_protocol_list(thin, list, &mut class.protocols);
    }
    if let Some(list) = thin.read_metadata_pointer_at(ro.checked_add(objc_ro_offset(thin, 4))?) {
        parse_objc_ivar_list(thin, list, &mut class.ivars);
    }
    if let Some(list) = thin.read_metadata_pointer_at(ro.checked_add(objc_ro_offset(thin, 6))?) {
        parse_objc_property_list(thin, list, &mut class.properties);
    }
    Some(class)
}

fn parse_objc_category(
    thin: &ThinMachO<'_>,
    at: MetadataAt,
    method_budget: &mut usize,
) -> ObjcCategory {
    let stride = thin.pointer_size();
    let class_name = thin
        .read_metadata_pointer_at(at.file.saturating_add(stride))
        .and_then(|cls| objc_class_ro(thin, cls.file))
        .and_then(|ro| ro.checked_add(objc_ro_offset(thin, 1)))
        .map(|field| objc_string_at(thin, field))
        .unwrap_or_default();
    let mut category = ObjcCategory {
        name: objc_string_at(thin, at.file),
        class_name,
        ..ObjcCategory::default()
    };
    for (field, class_method) in [(2, false), (3, true)] {
        let Some(entry) = at.file.checked_add(field * stride) else {
            continue;
        };
        if let Some(list) = thin.read_metadata_pointer_at(entry) {
            parse_objc_method_list(
                thin,
                list,
                class_method,
                &mut category.methods,
                method_budget,
            );
        }
    }
    if let Some(list) = at
        .file
        .checked_add(4 * stride)
        .and_then(|field| thin.read_metadata_pointer_at(field))
    {
        parse_objc_protocol_list(thin, list, &mut category.protocols);
    }
    if let Some(list) = at
        .file
        .checked_add(5 * stride)
        .and_then(|field| thin.read_metadata_pointer_at(field))
    {
        parse_objc_property_list(thin, list, &mut category.properties);
    }
    category
}

fn parse_objc_protocol(
    thin: &ThinMachO<'_>,
    at: MetadataAt,
    method_budget: &mut usize,
) -> ObjcProtocol {
    let stride = thin.pointer_size();
    let name = thin
        .read_metadata_pointer_at(at.file.saturating_add(stride))
        .and_then(|at| thin.metadata_string(at.file))
        .unwrap_or_default();
    let mut protocol = ObjcProtocol {
        name,
        ..ObjcProtocol::default()
    };
    for (field, class_method) in [(3, false), (4, true), (5, false), (6, true)] {
        let Some(entry) = at.file.checked_add(field * stride) else {
            continue;
        };
        if let Some(list) = thin.read_metadata_pointer_at(entry) {
            parse_objc_method_list(
                thin,
                list,
                class_method,
                &mut protocol.methods,
                method_budget,
            );
        }
    }
    if let Some(list) = at
        .file
        .checked_add(7 * stride)
        .and_then(|field| thin.read_metadata_pointer_at(field))
    {
        parse_objc_property_list(thin, list, &mut protocol.properties);
    }
    if let Some(list) = at
        .file
        .checked_add(2 * stride)
        .and_then(|field| thin.read_metadata_pointer_at(field))
    {
        parse_objc_protocol_list(thin, list, &mut protocol.protocols);
    }
    protocol
}

/// The selector a small method's name field points at: either the selector
/// string itself or a selector reference holding it.
fn objc_relative_selector(thin: &ThinMachO<'_>, field: usize, field_vm: u64) -> Option<String> {
    let target = thin.relative_metadata_at(field, field_vm)?;
    if let Some(name) = thin
        .read_metadata_pointer_at(target.file)
        .and_then(|sel| thin.metadata_string(sel.file))
    {
        return Some(name);
    }
    thin.metadata_string(target.file)
}

fn parse_objc_method_list(
    thin: &ThinMachO<'_>,
    list: MetadataAt,
    class_method: bool,
    out: &mut Vec<ObjcMethod>,
    method_budget: &mut usize,
) {
    let (Some(entsize_flags), Some(count)) = (
        thin.read_u32_at(list.file),
        list.file
            .checked_add(4)
            .and_then(|field| thin.read_u32_at(field)),
    ) else {
        return;
    };
    let entry_size = (entsize_flags & !0xffff_0003) as usize;
    let small = entsize_flags & 0x8000_0000 != 0;
    let minimum = if small { 12 } else { 2 * thin.pointer_size() };
    if entry_size < minimum {
        return;
    }
    let count = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(MAX_OBJC_METHODS)
        .min(*method_budget);
    for index in 0..count {
        let Some(delta) = index.checked_mul(entry_size) else {
            break;
        };
        let Some(entry) = list
            .file
            .checked_add(8)
            .and_then(|start| start.checked_add(delta))
        else {
            break;
        };
        let Some(entry_vm) = list
            .vm
            .checked_add(8)
            .and_then(|start| start.checked_add(delta as u64))
        else {
            break;
        };
        let (name, types) = if small {
            let name = objc_relative_selector(thin, entry, entry_vm);
            let types = thin
                .relative_metadata_at(entry + 4, entry_vm + 4)
                .and_then(|at| thin.metadata_string(at.file));
            (name, types)
        } else {
            let name = thin
                .read_metadata_pointer_at(entry)
                .and_then(|at| thin.metadata_string(at.file));
            let types = thin
                .read_metadata_pointer_at(entry + thin.pointer_size())
                .and_then(|at| thin.metadata_string(at.file));
            (name, types)
        };
        let Some(name) = name else {
            continue;
        };
        out.push(ObjcMethod {
            name,
            types: types.unwrap_or_default(),
            class_method,
        });
        *method_budget -= 1;
    }
}

fn parse_objc_ivar_list(thin: &ThinMachO<'_>, list: MetadataAt, out: &mut Vec<ObjcIvar>) {
    let (Some(entsize), Some(count)) = (
        thin.read_u32_at(list.file),
        list.file
            .checked_add(4)
            .and_then(|field| thin.read_u32_at(field)),
    ) else {
        return;
    };
    let entry_size = entsize as usize;
    let stride = thin.pointer_size();
    if entry_size < 3 * stride {
        return;
    }
    let count = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(MAX_OBJC_IVARS);
    for index in 0..count {
        let Some(entry) = index
            .checked_mul(entry_size)
            .and_then(|delta| list.file.checked_add(8)?.checked_add(delta))
        else {
            break;
        };
        let offset = thin
            .read_metadata_pointer_at(entry)
            .and_then(|at| thin.read_u32_at(at.file));
        let name = thin
            .read_metadata_pointer_at(entry + stride)
            .and_then(|at| thin.metadata_string(at.file))
            .unwrap_or_default();
        let type_encoding = thin
            .read_metadata_pointer_at(entry + 2 * stride)
            .and_then(|at| thin.metadata_string(at.file))
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        out.push(ObjcIvar {
            name,
            type_encoding,
            offset,
        });
    }
}

fn parse_objc_property_list(thin: &ThinMachO<'_>, list: MetadataAt, out: &mut Vec<ObjcProperty>) {
    let (Some(entsize), Some(count)) = (
        thin.read_u32_at(list.file),
        list.file
            .checked_add(4)
            .and_then(|field| thin.read_u32_at(field)),
    ) else {
        return;
    };
    let entry_size = entsize as usize;
    let stride = thin.pointer_size();
    if entry_size < 2 * stride {
        return;
    }
    let count = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(MAX_OBJC_PROPERTIES);
    for index in 0..count {
        let Some(entry) = index
            .checked_mul(entry_size)
            .and_then(|delta| list.file.checked_add(8)?.checked_add(delta))
        else {
            break;
        };
        let name = thin
            .read_metadata_pointer_at(entry)
            .and_then(|at| thin.metadata_string(at.file))
            .unwrap_or_default();
        let attributes = thin
            .read_metadata_pointer_at(entry + stride)
            .and_then(|at| thin.metadata_string(at.file))
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        out.push(ObjcProperty { name, attributes });
    }
}

fn parse_objc_protocol_list(thin: &ThinMachO<'_>, list: MetadataAt, out: &mut Vec<String>) {
    let stride = thin.pointer_size();
    let Some(count) = thin.read_pointer_at(list.file) else {
        return;
    };
    let count = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(MAX_OBJC_PROTOCOL_REFS);
    for index in 0..count {
        let Some(field) = index
            .checked_mul(stride)
            .and_then(|delta| list.file.checked_add(stride)?.checked_add(delta))
        else {
            break;
        };
        if let Some(at) = thin.read_metadata_pointer_at(field) {
            let name = objc_protocol_name(thin, at.file);
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
}

fn parse_swift_metadata(thin: &ThinMachO<'_>) -> SwiftMetadata {
    let mut metadata = SwiftMetadata::default();
    parse_swift_types(thin, &mut metadata);
    parse_swift_conformances(thin, &mut metadata);
    parse_swift_multi_payload_enums(thin, &mut metadata);
    metadata
}

/// The name of a Swift context descriptor, demangled when it is a mangled
/// symbolic name.
fn swift_context_name(thin: &ThinMachO<'_>, at: MetadataAt) -> Option<String> {
    let flags = thin.read_u32_at(at.file)?;
    match flags & 0x1F {
        0 | 3 | 16..=31 => {
            let field = at.file.checked_add(8)?;
            let field_vm = at.vm.checked_add(8)?;
            let name_at = thin.relative_metadata_at(field, field_vm)?;
            let raw = thin.metadata_string(name_at.file)?;
            Some(swift_type_name(&raw))
        }
        _ => None,
    }
}

/// Demangle a symbolic name when it looks mangled, otherwise keep it.
fn swift_type_name(raw: &str) -> String {
    if looks_like_mangled_name(raw) {
        demangle_swift(raw)
    } else {
        raw.to_string()
    }
}

fn looks_like_mangled_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    name.starts_with("$s")
        || name.starts_with("$S")
        || name.starts_with("_T")
        || bytes.first().is_some_and(|byte| byte.is_ascii_digit())
        || (bytes.first() == Some(&b's') && bytes.get(1).is_some_and(|byte| byte.is_ascii_digit()))
}

fn parse_swift_types(thin: &ThinMachO<'_>, metadata: &mut SwiftMetadata) {
    let Some((section, data)) = thin.metadata_section("__swift5_types") else {
        return;
    };
    let count = (data.len() / 4).min(MAX_SWIFT_TYPES);
    for index in 0..count {
        let Some(at) = thin.relative_section_entry(section, index) else {
            continue;
        };
        if let Some(ty) = parse_swift_type(thin, at) {
            metadata.types.push(ty);
        }
    }
}

fn parse_swift_type(thin: &ThinMachO<'_>, at: MetadataAt) -> Option<SwiftType> {
    let flags = thin.read_u32_at(at.file)?;
    let kind = flags & 0x1F;
    if !(16..=31).contains(&kind) {
        return None;
    }
    let name = swift_context_name(thin, at)?;
    let mut ty = SwiftType {
        name,
        fields: Vec::new(),
    };
    let fields_field = at.file.checked_add(16)?;
    let fields_vm = at.vm.checked_add(16)?;
    if let Some(fields_at) = thin.relative_metadata_at(fields_field, fields_vm) {
        ty.fields = parse_swift_fields(thin, fields_at);
    }
    Some(ty)
}

fn parse_swift_fields(thin: &ThinMachO<'_>, at: MetadataAt) -> Vec<SwiftField> {
    let mut fields = Vec::new();
    let Some(header) = at.file.checked_add(8) else {
        return fields;
    };
    let (Some(_kind), Some(record_size), Some(count)) = (
        thin.read_u16_at(header),
        header
            .checked_add(2)
            .and_then(|field| thin.read_u16_at(field)),
        header
            .checked_add(4)
            .and_then(|field| thin.read_u32_at(field)),
    ) else {
        return fields;
    };
    let record_size = record_size as usize;
    // A field record is a flags word and two relative pointers.
    if record_size < 12 {
        return fields;
    }
    let count = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(MAX_SWIFT_FIELDS);
    for index in 0..count {
        let Some(delta) = index.checked_mul(record_size) else {
            break;
        };
        let Some(record) = at
            .file
            .checked_add(16)
            .and_then(|start| start.checked_add(delta))
        else {
            break;
        };
        let Some(record_vm) = at
            .vm
            .checked_add(16)
            .and_then(|start| start.checked_add(delta as u64))
        else {
            break;
        };
        let mangled_type = record
            .checked_add(4)
            .zip(record_vm.checked_add(4))
            .and_then(|(field, field_vm)| thin.relative_metadata_at(field, field_vm))
            .and_then(|target| thin.metadata_string(target.file))
            .unwrap_or_default();
        let name = record
            .checked_add(8)
            .zip(record_vm.checked_add(8))
            .and_then(|(field, field_vm)| thin.relative_metadata_at(field, field_vm))
            .and_then(|target| thin.metadata_string(target.file))
            .unwrap_or_default();
        if name.is_empty() && mangled_type.is_empty() {
            continue;
        }
        fields.push(SwiftField {
            name,
            type_name: demangle_swift(&mangled_type),
            mangled_type,
            offset: u32::try_from(16usize.saturating_add(delta)).unwrap_or(u32::MAX),
        });
    }
    fields
}

fn parse_swift_conformances(thin: &ThinMachO<'_>, metadata: &mut SwiftMetadata) {
    let Some((section, data)) = thin.metadata_section("__swift5_proto") else {
        return;
    };
    let count = (data.len() / 4).min(MAX_SWIFT_CONFORMANCES);
    for index in 0..count {
        let Some(at) = thin.relative_section_entry(section, index) else {
            continue;
        };
        if let Some(conformance) = parse_swift_conformance(thin, at) {
            metadata.conformances.push(conformance);
        }
    }
}

fn parse_swift_conformance(thin: &ThinMachO<'_>, at: MetadataAt) -> Option<SwiftConformance> {
    let protocol_at = thin.relative_metadata_at(at.file, at.vm)?;
    let protocol_name = swift_context_name(thin, protocol_at)?;
    let field = at.file.checked_add(4)?;
    let field_vm = at.vm.checked_add(4)?;
    let type_ref = thin.read_u32_at(field)?;
    let kind = type_ref & 0x3;
    let delta = (type_ref as i32) & !0x3;
    let type_at = thin.relative_metadata_target(field_vm, delta)?;
    let type_name = match kind {
        0 => swift_context_name(thin, type_at),
        1 => thin
            .read_metadata_pointer_at(type_at.file)
            .and_then(|pointer| swift_context_name(thin, pointer)),
        2 => thin.metadata_string(type_at.file),
        _ => None,
    }?;
    Some(SwiftConformance {
        protocol_name,
        type_name,
    })
}

fn parse_swift_multi_payload_enums(thin: &ThinMachO<'_>, metadata: &mut SwiftMetadata) {
    let Some((section, data)) = thin.metadata_section("__swift5_mpenum") else {
        return;
    };
    let count = (data.len() / 4).min(MAX_SWIFT_MPENUMS);
    for index in 0..count {
        let Some(at) = thin.relative_section_entry(section, index) else {
            continue;
        };
        let Some(contents) = thin.read_u32_at(at.file) else {
            continue;
        };
        // The low bit marks the name as a relative pointer.
        let delta = (contents & !1) as i32;
        let Some(name_at) = thin.relative_metadata_target(at.vm, delta) else {
            continue;
        };
        let Some(name) = thin.metadata_string(name_at.file) else {
            continue;
        };
        if looks_like_mangled_name(&name) {
            metadata.multi_payload_enums.push(demangle_swift(&name));
        }
    }
}

// ---------------------------------------------------------------------------
// Swift symbol demangling
// ---------------------------------------------------------------------------

/// Demangle a Swift symbol.
///
/// The common `$s`, `_T0` and `_T` forms for modules, nominal types, functions
/// and their argument labels are rendered as a readable string. Any form
/// outside that subset is returned verbatim.
pub fn demangle_swift(symbol: &str) -> String {
    let bytes = symbol.as_bytes();
    let limit = bytes.len().min(MAX_SWIFT_SYMBOL_BYTES);
    match demangle_swift_bytes(&bytes[..limit]) {
        Some(text) => text,
        None => symbol.to_string(),
    }
}

fn demangle_swift_bytes(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes
        .strip_prefix(b"_$s")
        .or_else(|| bytes.strip_prefix(b"$s"))
        .or_else(|| bytes.strip_prefix(b"$S"))
        .or_else(|| bytes.strip_prefix(b"_T0"))
    {
        return demangle_modern(rest);
    }
    if let Some(rest) = bytes.strip_prefix(b"_T") {
        return demangle_old(rest);
    }
    let symbolic = bytes.first().is_some_and(|byte| byte.is_ascii_digit())
        || matches!(bytes.first(), Some(&b'S'))
        || (bytes.first() == Some(&b's') && bytes.get(1).is_some_and(|byte| byte.is_ascii_digit()));
    if symbolic {
        demangle_modern(bytes)
    } else {
        None
    }
}

/// A cursor over a mangled name that never reads past its end.
struct SwiftCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SwiftCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, ahead: usize) -> Option<u8> {
        self.bytes.get(self.pos.checked_add(ahead)?).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn remaining(&self) -> &'a [u8] {
        self.bytes.get(self.pos..).unwrap_or_default()
    }

    /// A positive decimal number, the length prefix of identifiers and the
    /// counts inside operators.
    fn natural(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut value: usize = 0;
        while let Some(byte) = self.peek() {
            if !byte.is_ascii_digit() {
                break;
            }
            // A leading zero starts the word-substitution form, unsupported.
            if self.pos == start && byte == b'0' {
                return None;
            }
            value = value
                .checked_mul(10)?
                .checked_add(usize::from(byte - b'0'))?;
            self.pos += 1;
        }
        (self.pos > start).then_some(value)
    }

    fn identifier(&mut self) -> Option<String> {
        let length = self.natural()?;
        if length == 0 || length > MAX_METADATA_STRING_BYTES {
            return None;
        }
        let end = self.pos.checked_add(length)?;
        let text = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(String::from_utf8_lossy(text).into_owned())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SwiftToken {
    Ident(String),
    /// A nominal type kind operator (`C`, `V`, `O`, `P`).
    Kind,
    Type(String),
    EmptyLabel,
    Annotation(&'static str),
    Accessor(&'static str),
    FunctionEnd,
}

/// The stdlib types the demangler knows by their substitution code.
fn swift_stdlib_type(kind: u8) -> Option<&'static str> {
    Some(match kind {
        b'A' => "Swift.AutoreleasingUnsafeMutablePointer",
        b'a' => "Swift.Array",
        b'B' => "Swift.BinaryFloatingPoint",
        b'b' => "Swift.Bool",
        b'D' => "Swift.Dictionary",
        b'd' => "Swift.Double",
        b'E' => "Swift.Encodable",
        b'e' => "Swift.Decodable",
        b'F' => "Swift.FloatingPoint",
        b'f' => "Swift.Float",
        b'G' => "Swift.RandomNumberGenerator",
        b'H' => "Swift.Hashable",
        b'h' => "Swift.Set",
        b'I' => "Swift.DefaultIndices",
        b'i' => "Swift.Int",
        b'J' => "Swift.Character",
        b'j' => "Swift.Numeric",
        b'K' => "Swift.BidirectionalCollection",
        b'k' => "Swift.RandomAccessCollection",
        b'L' => "Swift.Comparable",
        b'l' => "Swift.Collection",
        b'M' => "Swift.MutableCollection",
        b'm' => "Swift.RangeReplaceableCollection",
        b'N' => "Swift.ClosedRange",
        b'n' => "Swift.Range",
        b'O' => "Swift.ObjectIdentifier",
        b'P' => "Swift.UnsafePointer",
        b'p' => "Swift.UnsafeMutablePointer",
        b'Q' => "Swift.Equatable",
        b'q' => "Swift.Optional",
        b'R' => "Swift.UnsafeBufferPointer",
        b'r' => "Swift.UnsafeMutableBufferPointer",
        b'S' => "Swift.String",
        b's' => "Swift.Substring",
        b'T' => "Swift.Sequence",
        b't' => "Swift.IteratorProtocol",
        b'U' => "Swift.UnsignedInteger",
        b'u' => "Swift.UInt",
        b'V' => "Swift.UnsafeRawPointer",
        b'v' => "Swift.UnsafeMutableRawPointer",
        b'W' => "Swift.UnsafeRawBufferPointer",
        b'w' => "Swift.UnsafeMutableRawBufferPointer",
        b'X' => "Swift.RangeExpression",
        b'x' => "Swift.Strideable",
        b'Y' => "Swift.RawRepresentable",
        b'y' => "Swift.StringProtocol",
        b'Z' => "Swift.SignedInteger",
        b'z' => "Swift.BinaryInteger",
        _ => return None,
    })
}

fn swift_accessor(code: u8) -> Option<&'static str> {
    Some(match code {
        b'g' => "getter",
        b's' => "setter",
        b'w' => "willSet",
        b'W' => "didSet",
        b'r' => "read",
        b'M' | b'x' => "modify",
        b'y' => "read",
        b'b' => "borrow",
        b'z' => "mutate",
        b'p' => "storage",
        b'm' => "materializeForSet",
        _ => return None,
    })
}

/// Global suffixes the demangler understands, rendered after the entity.
fn swift_global_suffix(bytes: &[u8]) -> Option<&'static str> {
    const SUFFIXES: &[(&[u8], &str)] = &[
        (b"N", "type metadata"),
        (b"Mf", "full type metadata"),
        (b"Ma", "type metadata accessor"),
        (b"Mn", "nominal type descriptor"),
        (b"Mr", "generic type completion"),
        (b"Mi", "generic type instantiation"),
        (b"Mm", "metaclass"),
        (b"Hn", "nominal type descriptor record"),
        (b"Hc", "protocol conformance record"),
        (b"Mp", "protocol descriptor"),
        (b"WP", "protocol witness table"),
        (b"Mc", "protocol conformance descriptor"),
        (b"Wl", "lazy protocol witness table"),
        (b"Tj", "dispatch thunk"),
        (b"TO", "objc thunk"),
        (b"To", "swift-as-objc thunk"),
        (b"TD", "dynamic dispatch thunk"),
        (b"Tq", "method descriptor"),
    ];
    SUFFIXES
        .iter()
        .find(|(pattern, _)| *pattern == bytes)
        .map(|(_, name)| *name)
}

fn with_swift_suffix(text: String, suffix: &str) -> String {
    if suffix.is_empty() {
        text
    } else {
        format!("{text} ({suffix})")
    }
}

fn demangle_modern(bytes: &[u8]) -> Option<String> {
    let mut cursor = SwiftCursor::new(bytes);
    let mut tokens = Vec::new();
    let module = match cursor.peek()? {
        b's' if cursor.peek_at(1).is_some_and(|byte| byte.is_ascii_digit()) => {
            cursor.next();
            "Swift".to_string()
        }
        // "So" is the C and Objective-C module of imported types.
        b'S' if cursor.peek_at(1) == Some(b'o') => {
            cursor.pos += 2;
            "ObjectiveC".to_string()
        }
        b'S' => {
            cursor.next();
            let kind = cursor.next()?;
            tokens.push(SwiftToken::Type(swift_stdlib_type(kind)?.to_string()));
            "Swift".to_string()
        }
        b'0'..=b'9' => cursor.identifier()?,
        _ => return None,
    };

    while let Some(byte) = cursor.peek() {
        match byte {
            b'0'..=b'9' => tokens.push(SwiftToken::Ident(cursor.identifier()?)),
            b'C' | b'V' | b'O' | b'P' => {
                cursor.next();
                tokens.push(SwiftToken::Kind);
            }
            b'F' => {
                cursor.next();
                tokens.push(SwiftToken::FunctionEnd);
                break;
            }
            b'v' => {
                cursor.next();
                tokens.push(SwiftToken::Accessor(swift_accessor(cursor.next()?)?));
                break;
            }
            b'_' => {
                cursor.next();
                tokens.push(SwiftToken::EmptyLabel);
            }
            b'y' => {
                cursor.next();
                tokens.push(SwiftToken::Type("()".to_string()));
            }
            b'S' => {
                cursor.next();
                let kind = cursor.next()?;
                tokens.push(SwiftToken::Type(swift_stdlib_type(kind)?.to_string()));
            }
            b'z' => {
                cursor.next();
                match tokens.last_mut() {
                    Some(SwiftToken::Type(text)) => *text = format!("inout {text}"),
                    _ => return None,
                }
            }
            b'K' => {
                cursor.next();
                tokens.push(SwiftToken::Annotation("throws"));
            }
            b'Y' => {
                cursor.next();
                tokens.push(SwiftToken::Annotation("async"));
            }
            // Anything else is a global suffix or an unknown operator.
            _ => break,
        }
    }

    let suffix = if cursor.pos < bytes.len() {
        swift_global_suffix(cursor.remaining())?
    } else {
        ""
    };
    render_swift_entity(&module, &tokens, suffix)
}

fn render_swift_entity(module: &str, tokens: &[SwiftToken], suffix: &str) -> Option<String> {
    let mut path = vec![module.to_string()];
    let mut index = 0;
    // Module and nested nominal types are identifiers followed by a kind.
    while let Some(SwiftToken::Ident(text)) = tokens.get(index) {
        if matches!(tokens.get(index + 1), Some(SwiftToken::Kind)) {
            path.push(text.clone());
            index += 2;
        } else {
            break;
        }
    }
    let mut name = None;
    if let Some(SwiftToken::Ident(text)) = tokens.get(index) {
        name = Some(text.clone());
        index += 1;
    }
    let tail = tokens.get(index..)?;

    if tail.is_empty() {
        if name.is_none() && path.len() == 1 {
            return None;
        }
        if let Some(name) = name {
            path.push(name);
        }
        return Some(with_swift_suffix(path.join("."), suffix));
    }

    // A lone stdlib type is the whole symbol.
    if name.is_none()
        && path.len() == 1
        && tail
            .iter()
            .all(|token| matches!(token, SwiftToken::Type(_)))
    {
        let text = tail
            .iter()
            .filter_map(|token| match token {
                SwiftToken::Type(text) => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(".");
        return Some(with_swift_suffix(text, suffix));
    }

    if matches!(tail.last(), Some(SwiftToken::FunctionEnd)) {
        let name = name?;
        path.push(name);
        return render_swift_function(&path, tail).map(|text| with_swift_suffix(text, suffix));
    }

    if let Some(SwiftToken::Accessor(accessor)) = tail.last() {
        if let Some(name) = name {
            path.push(name);
        }
        let mut text = format!("{}.{accessor}", path.join("."));
        if let Some(type_name) = tail[..tail.len() - 1].iter().find_map(|token| match token {
            SwiftToken::Type(text) => Some(text.as_str()),
            _ => None,
        }) {
            text.push_str(" : ");
            text.push_str(type_name);
        }
        return Some(with_swift_suffix(text, suffix));
    }
    None
}

fn render_swift_function(path: &[String], tokens: &[SwiftToken]) -> Option<String> {
    let mut entries: Vec<(Option<String>, String)> = Vec::new();
    let mut annotations = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index] {
            SwiftToken::FunctionEnd => {
                index += 1;
                break;
            }
            SwiftToken::Annotation(text) => {
                annotations.push(*text);
                index += 1;
            }
            SwiftToken::EmptyLabel | SwiftToken::Ident(_) => {
                let label = match &tokens[index] {
                    SwiftToken::EmptyLabel => String::new(),
                    SwiftToken::Ident(text) => text.clone(),
                    _ => return None,
                };
                index += 1;
                match tokens.get(index) {
                    Some(SwiftToken::Type(text)) => {
                        entries.push((Some(label), text.clone()));
                        index += 1;
                    }
                    _ => return None,
                }
            }
            SwiftToken::Type(text) => {
                entries.push((None, text.clone()));
                index += 1;
            }
            _ => return None,
        }
    }
    if index != tokens.len() {
        return None;
    }
    // The last unlabelled type is the result type.
    let result = match entries.last() {
        Some((None, _)) => entries.pop().map(|(_, text)| text),
        _ => None,
    };
    let mut text = path.join(".");
    text.push('(');
    if !(entries.len() == 1 && entries[0].0.is_none() && entries[0].1 == "()") {
        for (position, (label, ty)) in entries.iter().enumerate() {
            if position > 0 {
                text.push_str(", ");
            }
            if let Some(label) = label {
                if label.is_empty() {
                    text.push_str("_: ");
                } else {
                    text.push_str(label);
                    text.push_str(": ");
                }
            }
            text.push_str(ty);
        }
    }
    text.push(')');
    for annotation in annotations {
        text.push(' ');
        text.push_str(annotation);
    }
    if let Some(result) = result {
        text.push_str(" -> ");
        text.push_str(&result);
    }
    Some(text)
}

/// The pre-Swift-4 `_T` scheme, limited to the nominal type form used for
/// Objective-C class names.
fn demangle_old(bytes: &[u8]) -> Option<String> {
    let mut cursor = SwiftCursor::new(bytes);
    if cursor.next()? != b't' {
        return None;
    }
    if !matches!(cursor.next()?, b'C' | b'O' | b'V' | b'P') {
        return None;
    }
    let module = cursor.identifier()?;
    let mut path = vec![module];
    while cursor.peek().is_some() {
        path.push(cursor.identifier()?);
    }
    if path.len() < 2 {
        return None;
    }
    Some(path.join("."))
}
