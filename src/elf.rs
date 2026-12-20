//! ELF object parsing.
//!
//! Every offset, size and count is bounds-checked against the input, so a
//! truncated or hostile file returns an [`ElfError`] instead of panicking.
//! Both ELF classes and both byte orders are supported.

use std::collections::HashMap;
use std::fmt;

/// Largest number of program headers accepted.
pub const MAX_SEGMENTS: usize = 1024;
/// Largest number of section headers accepted.
pub const MAX_SECTIONS: usize = 4096;
/// Largest number of symbols kept across all symbol tables.
pub const MAX_SYMBOLS: usize = 65536;
/// Largest number of dynamic entries kept.
pub const MAX_DYNAMIC_ENTRIES: usize = 4096;
/// Largest number of notes kept.
pub const MAX_NOTES: usize = 1024;
/// Largest number of relocations kept across all relocation sections.
pub const MAX_RELOCATIONS: usize = 65536;
/// Largest number of strings kept from `.comment` sections.
pub const MAX_COMMENTS: usize = 64;
/// Longest string read from a string table, in bytes.
pub const MAX_NAME: usize = 512;
/// Entropy at or above which a section is hinted as compressed or encrypted.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.0;

/// The four-byte ELF magic.
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// `EI_CLASS` value for 32-bit objects.
pub const ELFCLASS32: u8 = 1;
/// `EI_CLASS` value for 64-bit objects.
pub const ELFCLASS64: u8 = 2;
/// `EI_DATA` value for little-endian objects.
pub const ELFDATA2LSB: u8 = 1;
/// `EI_DATA` value for big-endian objects.
pub const ELFDATA2MSB: u8 = 2;
/// `EI_VERSION` and `e_version` value for the current format.
pub const EV_CURRENT: u8 = 1;
/// Program header count meaning the real count is in section 0's `sh_info`.
pub const PN_XNUM: u16 = 0xffff;
/// Section index meaning the real index is in the extended table.
pub const SHN_XINDEX: u16 = 0xffff;

/// Errors returned for malformed or truncated ELF files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// The input ended before a field could be read.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// The file does not start with `\x7fELF`.
    BadMagic,
    /// `EI_CLASS` is neither ELFCLASS32 nor ELFCLASS64.
    UnsupportedClass(u8),
    /// `EI_DATA` is neither ELFDATA2LSB nor ELFDATA2MSB.
    UnsupportedData(u8),
    /// A header field is inconsistent with the rest of the file.
    BadHeader(&'static str),
    /// The program header table does not fit in the file.
    ProgramHeadersBeyondFile,
    /// The section header table does not fit in the file.
    SectionTableBeyondFile,
    /// A section's data lies beyond the end of the file.
    SectionBeyondFile(usize),
    /// A segment's data lies beyond the end of the file.
    SegmentBeyondFile(usize),
    /// A count exceeds the parser's limit.
    TooManyEntries { context: &'static str, limit: usize },
    /// A table or string table is malformed.
    BadTable {
        context: &'static str,
        reason: &'static str,
    },
    /// A note header describes data past the end of its note section.
    BadNote(&'static str),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ElfError::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context}: need {needed} bytes, {available} available"
            ),
            ElfError::BadMagic => write!(f, "not an ELF file: missing \\x7fELF magic"),
            ElfError::UnsupportedClass(class) => write!(f, "unsupported ELF class {class}"),
            ElfError::UnsupportedData(data) => {
                write!(f, "unsupported ELF data encoding {data}")
            }
            ElfError::BadHeader(reason) => write!(f, "bad ELF header: {reason}"),
            ElfError::ProgramHeadersBeyondFile => {
                write!(
                    f,
                    "the program header table lies beyond the end of the file"
                )
            }
            ElfError::SectionTableBeyondFile => {
                write!(
                    f,
                    "the section header table lies beyond the end of the file"
                )
            }
            ElfError::SectionBeyondFile(index) => {
                write!(f, "section {index} has data beyond the end of the file")
            }
            ElfError::SegmentBeyondFile(index) => {
                write!(f, "segment {index} has data beyond the end of the file")
            }
            ElfError::TooManyEntries { context, limit } => {
                write!(f, "too many {context} (limit {limit})")
            }
            ElfError::BadTable { context, reason } => write!(f, "bad {context}: {reason}"),
            ElfError::BadNote(reason) => write!(f, "bad note: {reason}"),
        }
    }
}

impl std::error::Error for ElfError {}

fn truncated(context: &'static str, needed: usize, available: usize) -> ElfError {
    ElfError::Truncated {
        context,
        needed,
        available,
    }
}

fn checked_slice(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    data.get(offset..offset.checked_add(len)?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, data: &[u8]) -> u16 {
        let bytes: [u8; 2] = match data.try_into() {
            Ok(bytes) => bytes,
            Err(_) => return 0,
        };
        match self {
            Endian::Little => u16::from_le_bytes(bytes),
            Endian::Big => u16::from_be_bytes(bytes),
        }
    }

    fn u32(self, data: &[u8]) -> u32 {
        let bytes: [u8; 4] = match data.try_into() {
            Ok(bytes) => bytes,
            Err(_) => return 0,
        };
        match self {
            Endian::Little => u32::from_le_bytes(bytes),
            Endian::Big => u32::from_be_bytes(bytes),
        }
    }

    fn u64(self, data: &[u8]) -> u64 {
        let bytes: [u8; 8] = match data.try_into() {
            Ok(bytes) => bytes,
            Err(_) => return 0,
        };
        match self {
            Endian::Little => u64::from_le_bytes(bytes),
            Endian::Big => u64::from_be_bytes(bytes),
        }
    }
}

fn read_u16(data: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    Some(endian.u16(checked_slice(data, offset, 2)?))
}

fn read_u32(data: &[u8], offset: usize, endian: Endian) -> Option<u32> {
    Some(endian.u32(checked_slice(data, offset, 4)?))
}

fn read_u64(data: &[u8], offset: usize, endian: Endian) -> Option<u64> {
    Some(endian.u64(checked_slice(data, offset, 8)?))
}

fn read_i32(data: &[u8], offset: usize, endian: Endian) -> Option<i32> {
    read_u32(data, offset, endian).map(|value| value as i32)
}

fn read_i64(data: &[u8], offset: usize, endian: Endian) -> Option<i64> {
    read_u64(data, offset, endian).map(|value| value as i64)
}

/// Bounds-checked field reads that report truncation with a context name.
struct Fields<'a> {
    bytes: &'a [u8],
    endian: Endian,
    context: &'static str,
}

impl<'a> Fields<'a> {
    fn new(bytes: &'a [u8], endian: Endian, context: &'static str) -> Self {
        Self {
            bytes,
            endian,
            context,
        }
    }

    fn truncated(&self, offset: usize, size: usize) -> ElfError {
        truncated(self.context, size, self.bytes.len().saturating_sub(offset))
    }

    fn u16(&self, offset: usize) -> Result<u16, ElfError> {
        read_u16(self.bytes, offset, self.endian).ok_or_else(|| self.truncated(offset, 2))
    }

    fn u32(&self, offset: usize) -> Result<u32, ElfError> {
        read_u32(self.bytes, offset, self.endian).ok_or_else(|| self.truncated(offset, 4))
    }

    fn u64(&self, offset: usize) -> Result<u64, ElfError> {
        read_u64(self.bytes, offset, self.endian).ok_or_else(|| self.truncated(offset, 8))
    }
}

/// The shortest NUL-terminated string at `offset` of `table`, capped at `max`
/// bytes. Invalid UTF-8 is replaced rather than rejected.
fn string_at(table: &[u8], offset: usize, max: usize) -> Option<String> {
    let rest = table.get(offset..)?;
    let limit = rest.len().min(max);
    let end = rest[..limit]
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(limit);
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// Align `value` up to a multiple of four, or `None` on overflow.
fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|value| value & !3)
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

fn to_usize(value: u64) -> Option<usize> {
    usize::try_from(value).ok()
}

/// The machine-independent name of an `e_machine` value.
pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        0 => "none",
        2 => "SPARC",
        3 => "x86",
        4 => "m68k",
        8 => "MIPS",
        20 => "PowerPC",
        21 => "PowerPC64",
        22 => "s390",
        40 => "ARM",
        42 => "SuperH",
        43 => "SPARC v9",
        50 => "IA-64",
        62 => "x86-64",
        183 => "AArch64",
        243 => "RISC-V",
        258 => "LoongArch",
        _ => "unknown",
    }
}

/// The name of an `e_type` value.
pub fn file_type_name(file_type: u16) -> &'static str {
    match file_type {
        0 => "none",
        1 => "relocatable",
        2 => "executable",
        3 => "shared object",
        4 => "core",
        0xfe00..=0xfeff => "OS-specific",
        0xff00..=0xffff => "processor-specific",
        _ => "unknown",
    }
}

/// The name of a program header `p_type` value.
pub fn segment_type_name(p_type: u32) -> &'static str {
    match p_type {
        0 => "NULL",
        1 => "LOAD",
        2 => "DYNAMIC",
        3 => "INTERP",
        4 => "NOTE",
        5 => "SHLIB",
        6 => "PHDR",
        7 => "TLS",
        0x6474_e550 => "GNU_EH_FRAME",
        0x6474_e551 => "GNU_STACK",
        0x6474_e552 => "GNU_RELRO",
        0x6474_e553 => "GNU_PROPERTY",
        0x6fff_fffa => "SUNWBSS",
        0x6fff_fffb => "SUNWSTACK",
        _ => "unknown",
    }
}

/// The name of a section header `sh_type` value.
pub fn section_type_name(sh_type: u32) -> &'static str {
    match sh_type {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        10 => "SHLIB",
        11 => "DYNSYM",
        14 => "INIT_ARRAY",
        15 => "FINI_ARRAY",
        16 => "PREINIT_ARRAY",
        17 => "GROUP",
        18 => "SYMTAB_SHNDX",
        19 => "RELR",
        0x6fff_fff5 => "GNU_ATTRIBUTES",
        0x6fff_fff6 => "GNU_HASH",
        0x6fff_fffd => "GNU_VERDEF",
        0x6fff_fffe => "GNU_VERNEED",
        0x6fff_ffff => "GNU_VERSYM",
        _ => "unknown",
    }
}

/// The name of a relocation type for the common architectures.
pub fn relocation_type_name(machine: u16, r_type: u32) -> &'static str {
    match machine {
        3 => match r_type {
            0 => "R_386_NONE",
            1 => "R_386_32",
            2 => "R_386_PC32",
            3 => "R_386_GOT32",
            4 => "R_386_PLT32",
            5 => "R_386_COPY",
            6 => "R_386_GLOB_DAT",
            7 => "R_386_JMP_SLOT",
            8 => "R_386_RELATIVE",
            9 => "R_386_GOTOFF",
            10 => "R_386_GOTPC",
            20 => "R_386_16",
            21 => "R_386_PC16",
            22 => "R_386_8",
            23 => "R_386_PC8",
            _ => "R_386_UNKNOWN",
        },
        62 => match r_type {
            0 => "R_X86_64_NONE",
            1 => "R_X86_64_64",
            2 => "R_X86_64_PC32",
            3 => "R_X86_64_GOT32",
            4 => "R_X86_64_PLT32",
            5 => "R_X86_64_COPY",
            6 => "R_X86_64_GLOB_DAT",
            7 => "R_X86_64_JUMP_SLOT",
            8 => "R_X86_64_RELATIVE",
            9 => "R_X86_64_GOTPCREL",
            10 => "R_X86_64_32",
            11 => "R_X86_64_32S",
            16 => "R_X86_64_16",
            17 => "R_X86_64_PC16",
            18 => "R_X86_64_8",
            19 => "R_X86_64_PC8",
            24 => "R_X86_64_PC64",
            25 => "R_X86_64_GOTOFF64",
            26 => "R_X86_64_GOTPC32",
            32 => "R_X86_64_32PLT",
            36 => "R_X86_64_GOTPCRELX",
            37 => "R_X86_64_REX_GOTPCRELX",
            _ => "R_X86_64_UNKNOWN",
        },
        183 => match r_type {
            0 => "R_AARCH64_NONE",
            257 => "R_AARCH64_ABS64",
            258 => "R_AARCH64_ABS32",
            259 => "R_AARCH64_ABS16",
            260 => "R_AARCH64_PREL64",
            261 => "R_AARCH64_PREL32",
            262 => "R_AARCH64_PREL16",
            275 => "R_AARCH64_ADR_PREL_PG_HI21",
            277 => "R_AARCH64_ADD_ABS_LO12_NC",
            282 => "R_AARCH64_JUMP26",
            283 => "R_AARCH64_CALL26",
            1024 => "R_AARCH64_COPY",
            1025 => "R_AARCH64_GLOB_DAT",
            1026 => "R_AARCH64_JUMP_SLOT",
            1027 => "R_AARCH64_RELATIVE",
            1028 => "R_AARCH64_TLS_DTPMOD64",
            1029 => "R_AARCH64_TLS_DTPREL64",
            1030 => "R_AARCH64_TLS_TPREL64",
            1031 => "R_AARCH64_TLSDESC",
            1032 => "R_AARCH64_IRELATIVE",
            _ => "R_AARCH64_UNKNOWN",
        },
        _ => "relocation",
    }
}

/// The ELF file header fields after `e_ident`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Header {
    file_type: u16,
    machine: u16,
    version: u32,
    entry: u64,
    phoff: u64,
    shoff: u64,
    flags: u32,
    ehsize: u16,
    phentsize: u16,
    phnum: u16,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
}

impl Header {
    fn parse(fields: &Fields<'_>, is_64: bool) -> Result<Self, ElfError> {
        Ok(if is_64 {
            Self {
                file_type: fields.u16(16)?,
                machine: fields.u16(18)?,
                version: fields.u32(20)?,
                entry: fields.u64(24)?,
                phoff: fields.u64(32)?,
                shoff: fields.u64(40)?,
                flags: fields.u32(48)?,
                ehsize: fields.u16(52)?,
                phentsize: fields.u16(54)?,
                phnum: fields.u16(56)?,
                shentsize: fields.u16(58)?,
                shnum: fields.u16(60)?,
                shstrndx: fields.u16(62)?,
            }
        } else {
            Self {
                file_type: fields.u16(16)?,
                machine: fields.u16(18)?,
                version: fields.u32(20)?,
                entry: u64::from(fields.u32(24)?),
                phoff: u64::from(fields.u32(28)?),
                shoff: u64::from(fields.u32(32)?),
                flags: fields.u32(36)?,
                ehsize: fields.u16(40)?,
                phentsize: fields.u16(42)?,
                phnum: fields.u16(44)?,
                shentsize: fields.u16(46)?,
                shnum: fields.u16(48)?,
                shstrndx: fields.u16(50)?,
            }
        })
    }
}

/// The raw fields of one section header.
#[derive(Clone, Copy, Debug, Default)]
struct SectionHeader {
    name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

impl SectionHeader {
    fn parse(bytes: &[u8], offset: usize, endian: Endian, is_64: bool) -> Result<Self, ElfError> {
        let size = if is_64 { 64 } else { 40 };
        let data = checked_slice(bytes, offset, size)
            .ok_or_else(|| truncated("section header", size, bytes.len().saturating_sub(offset)))?;
        let fields = Fields::new(data, endian, "section header");
        Ok(if is_64 {
            Self {
                name: fields.u32(0)?,
                sh_type: fields.u32(4)?,
                flags: fields.u64(8)?,
                addr: fields.u64(16)?,
                offset: fields.u64(24)?,
                size: fields.u64(32)?,
                link: fields.u32(40)?,
                info: fields.u32(44)?,
                addralign: fields.u64(48)?,
                entsize: fields.u64(56)?,
            }
        } else {
            Self {
                name: fields.u32(0)?,
                sh_type: fields.u32(4)?,
                flags: u64::from(fields.u32(8)?),
                addr: u64::from(fields.u32(12)?),
                offset: u64::from(fields.u32(16)?),
                size: u64::from(fields.u32(20)?),
                link: fields.u32(24)?,
                info: fields.u32(28)?,
                addralign: u64::from(fields.u32(32)?),
                entsize: u64::from(fields.u32(36)?),
            }
        })
    }
}

/// One program header (segment).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

impl Segment {
    pub const PT_NULL: u32 = 0;
    pub const PT_LOAD: u32 = 1;
    pub const PT_DYNAMIC: u32 = 2;
    pub const PT_INTERP: u32 = 3;
    pub const PT_NOTE: u32 = 4;
    pub const PT_SHLIB: u32 = 5;
    pub const PT_PHDR: u32 = 6;
    pub const PT_TLS: u32 = 7;
    pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
    pub const PT_GNU_STACK: u32 = 0x6474_e551;
    pub const PT_GNU_RELRO: u32 = 0x6474_e552;
    pub const PT_GNU_PROPERTY: u32 = 0x6474_e553;

    pub const PF_X: u32 = 1;
    pub const PF_W: u32 = 2;
    pub const PF_R: u32 = 4;

    fn parse(bytes: &[u8], offset: usize, endian: Endian, is_64: bool) -> Result<Self, ElfError> {
        let size = if is_64 { 56 } else { 32 };
        let data = checked_slice(bytes, offset, size)
            .ok_or_else(|| truncated("program header", size, bytes.len().saturating_sub(offset)))?;
        let fields = Fields::new(data, endian, "program header");
        Ok(if is_64 {
            Self {
                p_type: fields.u32(0)?,
                flags: fields.u32(4)?,
                offset: fields.u64(8)?,
                vaddr: fields.u64(16)?,
                paddr: fields.u64(24)?,
                filesz: fields.u64(32)?,
                memsz: fields.u64(40)?,
                align: fields.u64(48)?,
            }
        } else {
            Self {
                p_type: fields.u32(0)?,
                offset: u64::from(fields.u32(4)?),
                vaddr: u64::from(fields.u32(8)?),
                paddr: u64::from(fields.u32(12)?),
                filesz: u64::from(fields.u32(16)?),
                memsz: u64::from(fields.u32(20)?),
                flags: fields.u32(24)?,
                align: u64::from(fields.u32(28)?),
            }
        })
    }

    pub fn type_name(&self) -> &'static str {
        segment_type_name(self.p_type)
    }

    pub fn is_load(&self) -> bool {
        self.p_type == Self::PT_LOAD
    }

    pub fn is_readable(&self) -> bool {
        self.flags & Self::PF_R != 0
    }

    pub fn is_writable(&self) -> bool {
        self.flags & Self::PF_W != 0
    }

    pub fn is_executable(&self) -> bool {
        self.flags & Self::PF_X != 0
    }

    /// Whether `address` falls in the file-backed part of the segment.
    pub fn contains_vaddr(&self, address: u64) -> bool {
        address >= self.vaddr && address - self.vaddr < self.filesz
    }
}

/// One section header, with its name resolved through the section name table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub index: usize,
    pub name: String,
    /// Offset of the name in the section name string table.
    pub name_offset: u32,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
}

impl Section {
    pub const SHT_NULL: u32 = 0;
    pub const SHT_PROGBITS: u32 = 1;
    pub const SHT_SYMTAB: u32 = 2;
    pub const SHT_STRTAB: u32 = 3;
    pub const SHT_RELA: u32 = 4;
    pub const SHT_HASH: u32 = 5;
    pub const SHT_DYNAMIC: u32 = 6;
    pub const SHT_NOTE: u32 = 7;
    pub const SHT_NOBITS: u32 = 8;
    pub const SHT_REL: u32 = 9;
    pub const SHT_SHLIB: u32 = 10;
    pub const SHT_DYNSYM: u32 = 11;
    pub const SHT_INIT_ARRAY: u32 = 14;
    pub const SHT_FINI_ARRAY: u32 = 15;
    pub const SHT_PREINIT_ARRAY: u32 = 16;
    pub const SHT_GROUP: u32 = 17;
    pub const SHT_SYMTAB_SHNDX: u32 = 18;
    pub const SHT_RELR: u32 = 19;
    pub const SHT_GNU_ATTRIBUTES: u32 = 0x6fff_fff5;
    pub const SHT_GNU_HASH: u32 = 0x6fff_fff6;
    pub const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
    pub const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
    pub const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;

    pub const SHF_WRITE: u64 = 0x1;
    pub const SHF_ALLOC: u64 = 0x2;
    pub const SHF_EXECINSTR: u64 = 0x4;
    pub const SHF_MERGE: u64 = 0x10;
    pub const SHF_STRINGS: u64 = 0x20;
    pub const SHF_INFO_LINK: u64 = 0x40;
    pub const SHF_LINK_ORDER: u64 = 0x80;
    pub const SHF_OS_NONCONFORMING: u64 = 0x100;
    pub const SHF_GROUP: u64 = 0x200;
    pub const SHF_TLS: u64 = 0x400;
    pub const SHF_COMPRESSED: u64 = 0x800;

    pub fn type_name(&self) -> &'static str {
        section_type_name(self.sh_type)
    }

    pub fn is_alloc(&self) -> bool {
        self.flags & Self::SHF_ALLOC != 0
    }

    pub fn is_writable(&self) -> bool {
        self.flags & Self::SHF_WRITE != 0
    }

    pub fn is_executable(&self) -> bool {
        self.flags & Self::SHF_EXECINSTR != 0
    }

    pub fn is_nobits(&self) -> bool {
        self.sh_type == Self::SHT_NOBITS
    }

    /// The section's file-backed bytes. Returns an empty slice for `NOBITS`
    /// sections and an error when the data lies beyond the file.
    pub fn data<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], ElfError> {
        if self.is_nobits() || self.size == 0 {
            return Ok(&[]);
        }
        let start = to_usize(self.offset).ok_or(ElfError::SectionBeyondFile(self.index))?;
        let len = to_usize(self.size).ok_or(ElfError::SectionBeyondFile(self.index))?;
        let end = start
            .checked_add(len)
            .ok_or(ElfError::SectionBeyondFile(self.index))?;
        bytes
            .get(start..end)
            .ok_or(ElfError::SectionBeyondFile(self.index))
    }

    fn check_bounds(&self, bytes: &[u8]) -> Result<(), ElfError> {
        if self.sh_type == Self::SHT_NULL || self.is_nobits() || self.size == 0 {
            return Ok(());
        }
        let start = to_usize(self.offset).ok_or(ElfError::SectionBeyondFile(self.index))?;
        let len = to_usize(self.size).ok_or(ElfError::SectionBeyondFile(self.index))?;
        let end = start
            .checked_add(len)
            .ok_or(ElfError::SectionBeyondFile(self.index))?;
        if end > bytes.len() {
            return Err(ElfError::SectionBeyondFile(self.index));
        }
        Ok(())
    }
}

/// One section's Shannon entropy, for spotting compressed or encrypted data.
#[derive(Clone, Debug, PartialEq)]
pub struct SectionEntropyHint {
    pub section_index: usize,
    pub name: String,
    /// Entropy of the file-backed data, in bits per byte.
    pub entropy: f64,
    /// The section declares itself compressed (`SHF_COMPRESSED`).
    pub compressed: bool,
    pub alloc: bool,
    pub executable: bool,
    pub writable: bool,
}

impl SectionEntropyHint {
    /// Whether the data is close to uniform, as compressed or encrypted data is.
    pub fn is_high_entropy(&self) -> bool {
        self.entropy >= HIGH_ENTROPY_THRESHOLD
    }

    /// High entropy that the section does not itself declare as compression:
    /// the data is likely packed, encrypted or embedded in some other format.
    pub fn looks_compressed_or_encrypted(&self) -> bool {
        self.is_high_entropy() && !self.compressed
    }
}

/// One symbol from a `SHT_SYMTAB` or `SHT_DYNSYM` table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    /// `st_info` high nibble: LOCAL, GLOBAL, WEAK, GNU_UNIQUE.
    pub bind: u8,
    /// `st_info` low nibble: NOTYPE, OBJECT, FUNC, SECTION, FILE, TLS.
    pub sym_type: u8,
    /// `st_other` low two bits: DEFAULT, INTERNAL, HIDDEN, PROTECTED.
    pub visibility: u8,
    /// Section index, or one of the `SHN_*` special values.
    pub shndx: u16,
}

impl Symbol {
    pub const STB_LOCAL: u8 = 0;
    pub const STB_GLOBAL: u8 = 1;
    pub const STB_WEAK: u8 = 2;
    pub const STB_GNU_UNIQUE: u8 = 10;

    pub const STT_NOTYPE: u8 = 0;
    pub const STT_OBJECT: u8 = 1;
    pub const STT_FUNC: u8 = 2;
    pub const STT_SECTION: u8 = 3;
    pub const STT_FILE: u8 = 4;
    pub const STT_COMMON: u8 = 5;
    pub const STT_TLS: u8 = 6;
    pub const STT_GNU_IFUNC: u8 = 10;

    pub const STV_DEFAULT: u8 = 0;
    pub const STV_INTERNAL: u8 = 1;
    pub const STV_HIDDEN: u8 = 2;
    pub const STV_PROTECTED: u8 = 3;

    pub const SHN_UNDEF: u16 = 0;
    pub const SHN_ABS: u16 = 0xfff1;
    pub const SHN_COMMON: u16 = 0xfff2;

    fn parse(entry: &[u8], strings: Option<&[u8]>, endian: Endian, is_64: bool) -> Self {
        let (name_offset, value, size, info, other, shndx) = if is_64 {
            (
                read_u32(entry, 0, endian).unwrap_or(0),
                read_u64(entry, 8, endian).unwrap_or(0),
                read_u64(entry, 16, endian).unwrap_or(0),
                entry.get(4).copied().unwrap_or(0),
                entry.get(5).copied().unwrap_or(0),
                read_u16(entry, 6, endian).unwrap_or(0),
            )
        } else {
            (
                read_u32(entry, 0, endian).unwrap_or(0),
                u64::from(read_u32(entry, 4, endian).unwrap_or(0)),
                u64::from(read_u32(entry, 8, endian).unwrap_or(0)),
                entry.get(12).copied().unwrap_or(0),
                entry.get(13).copied().unwrap_or(0),
                read_u16(entry, 14, endian).unwrap_or(0),
            )
        };
        Self {
            name: strings
                .and_then(|table| string_at(table, name_offset as usize, MAX_NAME))
                .unwrap_or_default(),
            value,
            size,
            bind: info >> 4,
            sym_type: info & 0xf,
            visibility: other & 0x3,
            shndx,
        }
    }

    pub fn is_defined(&self) -> bool {
        self.shndx != Self::SHN_UNDEF
    }

    pub fn is_undefined(&self) -> bool {
        !self.is_defined()
    }

    pub fn bind_name(&self) -> &'static str {
        match self.bind {
            Self::STB_LOCAL => "LOCAL",
            Self::STB_GLOBAL => "GLOBAL",
            Self::STB_WEAK => "WEAK",
            Self::STB_GNU_UNIQUE => "UNIQUE",
            _ => "unknown",
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self.sym_type {
            Self::STT_NOTYPE => "NOTYPE",
            Self::STT_OBJECT => "OBJECT",
            Self::STT_FUNC => "FUNC",
            Self::STT_SECTION => "SECTION",
            Self::STT_FILE => "FILE",
            Self::STT_COMMON => "COMMON",
            Self::STT_TLS => "TLS",
            Self::STT_GNU_IFUNC => "IFUNC",
            _ => "unknown",
        }
    }

    pub fn visibility_name(&self) -> &'static str {
        match self.visibility {
            Self::STV_DEFAULT => "DEFAULT",
            Self::STV_INTERNAL => "INTERNAL",
            Self::STV_HIDDEN => "HIDDEN",
            Self::STV_PROTECTED => "PROTECTED",
            _ => "unknown",
        }
    }

    /// The name of a special section index, `None` for a real section.
    pub fn shndx_name(&self) -> Option<&'static str> {
        match self.shndx {
            Self::SHN_UNDEF => Some("UNDEF"),
            Self::SHN_ABS => Some("ABS"),
            Self::SHN_COMMON => Some("COMMON"),
            SHN_XINDEX => Some("XINDEX"),
            _ => None,
        }
    }
}

/// One symbol table section and the range of [`Elf::symbols`] it fills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolTable {
    pub section_index: usize,
    pub name: String,
    /// `true` for `SHT_DYNSYM`, `false` for `SHT_SYMTAB`.
    pub is_dynamic: bool,
    /// Index of the first symbol in [`Elf::symbols`].
    pub first_symbol: usize,
    pub symbol_count: usize,
}

/// One entry of the dynamic array.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DynamicEntry {
    pub tag: i64,
    pub value: u64,
}

impl DynamicEntry {
    pub const DT_NULL: i64 = 0;
    pub const DT_NEEDED: i64 = 1;
    pub const DT_PLTRELSZ: i64 = 2;
    pub const DT_PLTGOT: i64 = 3;
    pub const DT_HASH: i64 = 4;
    pub const DT_STRTAB: i64 = 5;
    pub const DT_SYMTAB: i64 = 6;
    pub const DT_RELA: i64 = 7;
    pub const DT_RELASZ: i64 = 8;
    pub const DT_RELAENT: i64 = 9;
    pub const DT_STRSZ: i64 = 10;
    pub const DT_SYMENT: i64 = 11;
    pub const DT_INIT: i64 = 12;
    pub const DT_FINI: i64 = 13;
    pub const DT_SONAME: i64 = 14;
    pub const DT_RPATH: i64 = 15;
    pub const DT_SYMBOLIC: i64 = 16;
    pub const DT_REL: i64 = 17;
    pub const DT_RELSZ: i64 = 18;
    pub const DT_RELENT: i64 = 19;
    pub const DT_PLTREL: i64 = 20;
    pub const DT_DEBUG: i64 = 21;
    pub const DT_TEXTREL: i64 = 22;
    pub const DT_JMPREL: i64 = 23;
    pub const DT_BIND_NOW: i64 = 24;
    pub const DT_INIT_ARRAY: i64 = 25;
    pub const DT_FINI_ARRAY: i64 = 26;
    pub const DT_INIT_ARRAYSZ: i64 = 27;
    pub const DT_FINI_ARRAYSZ: i64 = 28;
    pub const DT_RUNPATH: i64 = 29;
    pub const DT_FLAGS: i64 = 30;
    pub const DT_PREINIT_ARRAY: i64 = 32;
    pub const DT_PREINIT_ARRAYSZ: i64 = 33;
    pub const DT_SYMTAB_SHNDX: i64 = 34;
    pub const DT_RELRSZ: i64 = 35;
    pub const DT_RELR: i64 = 36;
    pub const DT_RELRENT: i64 = 37;
    pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
    pub const DT_VERSYM: i64 = 0x6fff_fff0;
    pub const DT_RELACOUNT: i64 = 0x6fff_fff9;
    pub const DT_RELCOUNT: i64 = 0x6fff_fffa;
    pub const DT_FLAGS_1: i64 = 0x6fff_fffb;
    pub const DT_VERDEF: i64 = 0x6fff_fffc;
    pub const DT_VERDEFNUM: i64 = 0x6fff_fffd;
    pub const DT_VERNEED: i64 = 0x6fff_fffe;
    pub const DT_VERNEEDNUM: i64 = 0x6fff_ffff;

    pub const DF_ORIGIN: u64 = 0x1;
    pub const DF_SYMBOLIC: u64 = 0x2;
    pub const DF_TEXTREL: u64 = 0x4;
    pub const DF_BIND_NOW: u64 = 0x8;
    pub const DF_STATIC_TLS: u64 = 0x10;

    pub fn tag_name(&self) -> &'static str {
        match self.tag {
            Self::DT_NULL => "NULL",
            Self::DT_NEEDED => "NEEDED",
            Self::DT_PLTRELSZ => "PLTRELSZ",
            Self::DT_PLTGOT => "PLTGOT",
            Self::DT_HASH => "HASH",
            Self::DT_STRTAB => "STRTAB",
            Self::DT_SYMTAB => "SYMTAB",
            Self::DT_RELA => "RELA",
            Self::DT_RELASZ => "RELASZ",
            Self::DT_RELAENT => "RELAENT",
            Self::DT_STRSZ => "STRSZ",
            Self::DT_SYMENT => "SYMENT",
            Self::DT_INIT => "INIT",
            Self::DT_FINI => "FINI",
            Self::DT_SONAME => "SONAME",
            Self::DT_RPATH => "RPATH",
            Self::DT_SYMBOLIC => "SYMBOLIC",
            Self::DT_REL => "REL",
            Self::DT_RELSZ => "RELSZ",
            Self::DT_RELENT => "RELENT",
            Self::DT_PLTREL => "PLTREL",
            Self::DT_DEBUG => "DEBUG",
            Self::DT_TEXTREL => "TEXTREL",
            Self::DT_JMPREL => "JMPREL",
            Self::DT_BIND_NOW => "BIND_NOW",
            Self::DT_INIT_ARRAY => "INIT_ARRAY",
            Self::DT_FINI_ARRAY => "FINI_ARRAY",
            Self::DT_INIT_ARRAYSZ => "INIT_ARRAYSZ",
            Self::DT_FINI_ARRAYSZ => "FINI_ARRAYSZ",
            Self::DT_RUNPATH => "RUNPATH",
            Self::DT_FLAGS => "FLAGS",
            Self::DT_PREINIT_ARRAY => "PREINIT_ARRAY",
            Self::DT_PREINIT_ARRAYSZ => "PREINIT_ARRAYSZ",
            Self::DT_SYMTAB_SHNDX => "SYMTAB_SHNDX",
            Self::DT_RELRSZ => "RELRSZ",
            Self::DT_RELR => "RELR",
            Self::DT_RELRENT => "RELRENT",
            Self::DT_GNU_HASH => "GNU_HASH",
            Self::DT_VERSYM => "VERSYM",
            Self::DT_RELACOUNT => "RELACOUNT",
            Self::DT_RELCOUNT => "RELCOUNT",
            Self::DT_FLAGS_1 => "FLAGS_1",
            Self::DT_VERDEF => "VERDEF",
            Self::DT_VERDEFNUM => "VERDEFNUM",
            Self::DT_VERNEED => "VERNEED",
            Self::DT_VERNEEDNUM => "VERNEEDNUM",
            _ => "unknown",
        }
    }
}

/// The GNU ABI tag carried by a `NT_GNU_ABI_TAG` note.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GnuAbiTag {
    /// 0 Linux, 1 GNU, 2 Solaris, 3 FreeBSD, 4 NetBSD, 5 Syllable, 6 NaCl.
    pub os: u32,
    pub major: u32,
    pub minor: u32,
    pub subminor: u32,
}

impl GnuAbiTag {
    pub fn os_name(&self) -> &'static str {
        match self.os {
            0 => "Linux",
            1 => "GNU",
            2 => "Solaris",
            3 => "FreeBSD",
            4 => "NetBSD",
            5 => "Syllable",
            6 => "NaCl",
            _ => "unknown",
        }
    }
}

/// One note from a `PT_NOTE` segment or `SHT_NOTE` section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Note {
    /// The owner name, without its trailing NUL.
    pub name: String,
    pub note_type: u32,
    pub desc: Vec<u8>,
    /// The decoded fields of a GNU ABI tag note.
    pub abi_tag: Option<GnuAbiTag>,
}

impl Note {
    pub const NT_GNU_ABI_TAG: u32 = 1;
    pub const NT_GNU_HWCAP: u32 = 2;
    pub const NT_GNU_BUILD_ID: u32 = 3;
    pub const NT_GNU_GOLD_VERSION: u32 = 4;
    pub const NT_GNU_PROPERTY_TYPE_0: u32 = 5;

    pub fn type_name(&self) -> &'static str {
        match (self.name.as_str(), self.note_type) {
            ("GNU", Self::NT_GNU_ABI_TAG) => "ABI tag",
            ("GNU", Self::NT_GNU_HWCAP) => "hardware capabilities",
            ("GNU", Self::NT_GNU_BUILD_ID) => "build ID",
            ("GNU", Self::NT_GNU_GOLD_VERSION) => "gold version",
            ("GNU", Self::NT_GNU_PROPERTY_TYPE_0) => "program property",
            _ => "note",
        }
    }

    /// The GNU build-id as lowercase hex, when this is a build-id note.
    pub fn build_id(&self) -> Option<String> {
        if self.name != "GNU" || self.note_type != Self::NT_GNU_BUILD_ID {
            return None;
        }
        Some(self.description_hex())
    }

    /// The descriptor bytes as lowercase hex.
    pub fn description_hex(&self) -> String {
        self.desc.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// One entry of a relocation section.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Relocation {
    pub offset: u64,
    pub r_type: u32,
    pub symbol: u32,
    /// Present for `SHT_RELA` entries only.
    pub addend: Option<i64>,
}

impl Relocation {
    pub fn type_name(&self, machine: u16) -> &'static str {
        relocation_type_name(machine, self.r_type)
    }
}

/// A relocation section with its entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelocationSection {
    pub section_index: usize,
    pub name: String,
    /// `true` for `SHT_RELA`, `false` for `SHT_REL`.
    pub is_rela: bool,
    /// The index of the linked symbol table, when it is one.
    pub symbol_table: Option<usize>,
    pub entries: Vec<Relocation>,
}

fn parse_dynamic(
    data: &[u8],
    entry_size: usize,
    expected: usize,
    endian: Endian,
    is_64: bool,
    out: &mut Vec<DynamicEntry>,
) -> Result<(), ElfError> {
    let count = data.len() / entry_size;
    if out.len().saturating_add(count) > MAX_DYNAMIC_ENTRIES {
        return Err(ElfError::TooManyEntries {
            context: "dynamic entries",
            limit: MAX_DYNAMIC_ENTRIES,
        });
    }
    for index in 0..count {
        let entry = &data[index * entry_size..index * entry_size + expected];
        let tag = if is_64 {
            read_i64(entry, 0, endian).unwrap_or(0)
        } else {
            i64::from(read_i32(entry, 0, endian).unwrap_or(0))
        };
        let value = if is_64 {
            read_u64(entry, 8, endian).unwrap_or(0)
        } else {
            u64::from(read_u32(entry, 4, endian).unwrap_or(0))
        };
        if tag == DynamicEntry::DT_NULL {
            break;
        }
        out.push(DynamicEntry { tag, value });
    }
    Ok(())
}

fn parse_notes(data: &[u8], endian: Endian, out: &mut Vec<Note>) -> Result<(), ElfError> {
    let mut offset = 0usize;
    while offset.saturating_add(12) <= data.len() {
        let namesz = read_u32(data, offset, endian).unwrap_or(0) as usize;
        let descsz = read_u32(data, offset + 4, endian).unwrap_or(0) as usize;
        let note_type = read_u32(data, offset + 8, endian).unwrap_or(0);
        let name_start = offset + 12;
        let name_end = name_start
            .checked_add(namesz)
            .ok_or(ElfError::BadNote("note name size overflow"))?;
        if name_end > data.len() {
            return Err(ElfError::BadNote("note name beyond its section"));
        }
        let name_bytes = &data[name_start..name_end];
        let name_end_nul = name_bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_end_nul.min(MAX_NAME)]).into_owned();
        let desc_start = align4(name_end).ok_or(ElfError::BadNote("note size overflow"))?;
        let desc_end = desc_start
            .checked_add(descsz)
            .ok_or(ElfError::BadNote("note descriptor size overflow"))?;
        if desc_end > data.len() {
            return Err(ElfError::BadNote("note descriptor beyond its section"));
        }
        if out.len() >= MAX_NOTES {
            return Err(ElfError::TooManyEntries {
                context: "notes",
                limit: MAX_NOTES,
            });
        }
        let desc = &data[desc_start..desc_end];
        let abi_tag = if name == "GNU" && note_type == Note::NT_GNU_ABI_TAG && desc.len() >= 16 {
            Some(GnuAbiTag {
                os: read_u32(desc, 0, endian).unwrap_or(0),
                major: read_u32(desc, 4, endian).unwrap_or(0),
                minor: read_u32(desc, 8, endian).unwrap_or(0),
                subminor: read_u32(desc, 12, endian).unwrap_or(0),
            })
        } else {
            None
        };
        out.push(Note {
            name,
            note_type,
            desc: desc.to_vec(),
            abi_tag,
        });
        offset = align4(desc_end).ok_or(ElfError::BadNote("note size overflow"))?;
    }
    Ok(())
}

fn segment_data<'a>(
    bytes: &'a [u8],
    segment: &Segment,
    index: usize,
) -> Result<&'a [u8], ElfError> {
    let start = to_usize(segment.offset).ok_or(ElfError::SegmentBeyondFile(index))?;
    let len = to_usize(segment.filesz).ok_or(ElfError::SegmentBeyondFile(index))?;
    let end = start
        .checked_add(len)
        .ok_or(ElfError::SegmentBeyondFile(index))?;
    bytes
        .get(start..end)
        .ok_or(ElfError::SegmentBeyondFile(index))
}

/// Map a virtual address to a file offset through `PT_LOAD` segments, then
/// through allocated sections.
fn vaddr_to_offset(segments: &[Segment], sections: &[Section], address: u64) -> Option<usize> {
    for segment in segments {
        if segment.p_type != Segment::PT_LOAD || address < segment.vaddr {
            continue;
        }
        let delta = address - segment.vaddr;
        if delta < segment.filesz {
            return to_usize(segment.offset.checked_add(delta)?);
        }
    }
    for section in sections {
        if section.sh_type == Section::SHT_NOBITS || address < section.addr {
            continue;
        }
        let delta = address - section.addr;
        if delta < section.size {
            return to_usize(section.offset.checked_add(delta)?);
        }
    }
    None
}

/// A parsed ELF object.
#[derive(Clone, Debug)]
pub struct Elf {
    class: u8,
    data_encoding: u8,
    ident_version: u8,
    osabi: u8,
    abiversion: u8,
    file_type: u16,
    machine: u16,
    version: u32,
    entry: u64,
    phoff: u64,
    shoff: u64,
    flags: u32,
    ehsize: u16,
    phentsize: u16,
    phnum: u32,
    shentsize: u16,
    shnum: u32,
    shstrndx: u32,
    segments: Vec<Segment>,
    sections: Vec<Section>,
    symbols: Vec<Symbol>,
    symbol_tables: Vec<SymbolTable>,
    dynamic: Vec<DynamicEntry>,
    notes: Vec<Note>,
    relocations: Vec<RelocationSection>,
    section_entropy_hints: Vec<SectionEntropyHint>,
    comments: Vec<String>,
    debug_info: DebugInfo,
    interpreter: Option<String>,
    needed_libraries: Vec<String>,
    soname: Option<String>,
    rpath: Option<String>,
    runpath: Option<String>,
    dynamic_strtab: Option<u64>,
    dynamic_strsz: Option<u64>,
    dynamic_symtab: Option<u64>,
    dynamic_syment: Option<u64>,
    dynamic_flags: Option<u64>,
}

impl Elf {
    pub const ET_NONE: u16 = 0;
    pub const ET_REL: u16 = 1;
    pub const ET_EXEC: u16 = 2;
    pub const ET_DYN: u16 = 3;
    pub const ET_CORE: u16 = 4;

    pub const EM_386: u16 = 3;
    pub const EM_MIPS: u16 = 8;
    pub const EM_PPC: u16 = 20;
    pub const EM_PPC64: u16 = 21;
    pub const EM_S390: u16 = 22;
    pub const EM_ARM: u16 = 40;
    pub const EM_X86_64: u16 = 62;
    pub const EM_AARCH64: u16 = 183;
    pub const EM_RISCV: u16 = 243;
    pub const EM_LOONGARCH: u16 = 258;
    pub const EM_NDS32: u16 = 167;
    pub const EM_ALPHA: u16 = 0x9026;

    pub const OSABI_SYSV: u8 = 0;
    pub const OSABI_HPUX: u8 = 1;
    pub const OSABI_NETBSD: u8 = 2;
    pub const OSABI_LINUX: u8 = 3;
    pub const OSABI_SOLARIS: u8 = 6;
    pub const OSABI_FREEBSD: u8 = 9;
    pub const OSABI_OPENBSD: u8 = 12;

    /// Parse an ELF object.
    pub fn parse(bytes: &[u8]) -> Result<Elf, ElfError> {
        let ident = bytes
            .get(..16)
            .ok_or_else(|| truncated("ELF identification", 16, bytes.len()))?;
        if ident[..4] != ELF_MAGIC {
            return Err(ElfError::BadMagic);
        }
        let class = ident[4];
        if class != ELFCLASS32 && class != ELFCLASS64 {
            return Err(ElfError::UnsupportedClass(class));
        }
        let data_encoding = ident[5];
        let endian = match data_encoding {
            ELFDATA2LSB => Endian::Little,
            ELFDATA2MSB => Endian::Big,
            other => return Err(ElfError::UnsupportedData(other)),
        };
        let ident_version = ident[6];
        let osabi = ident[7];
        let abiversion = ident[8];
        let is_64 = class == ELFCLASS64;
        let header_size = if is_64 { 64 } else { 52 };
        if bytes.len() < header_size {
            return Err(truncated("ELF header", header_size, bytes.len()));
        }
        let fields = Fields::new(&bytes[..header_size], endian, "ELF header");
        let header = Header::parse(&fields, is_64)?;

        let section_entry_size = if is_64 { 64 } else { 40 };
        let program_entry_size = if is_64 { 56 } else { 32 };

        // Extended numbering moves the real counts into section header 0.
        let mut phnum = u32::from(header.phnum);
        let mut shnum = u32::from(header.shnum);
        let mut shstrndx = u32::from(header.shstrndx);
        let extended =
            header.phnum == PN_XNUM || header.shnum == 0 || header.shstrndx == SHN_XINDEX;
        if extended && header.shoff != 0 {
            let entry_size = header.shentsize as usize;
            if entry_size < section_entry_size {
                return Err(ElfError::BadHeader("section header entry size too small"));
            }
            let offset = to_usize(header.shoff).ok_or(ElfError::SectionTableBeyondFile)?;
            let end = offset
                .checked_add(section_entry_size)
                .ok_or(ElfError::SectionTableBeyondFile)?;
            if end > bytes.len() {
                return Err(ElfError::SectionTableBeyondFile);
            }
            let section_zero = SectionHeader::parse(bytes, offset, endian, is_64)?;
            if header.phnum == PN_XNUM {
                phnum = section_zero.info;
            }
            if header.shnum == 0 {
                if section_zero.size > MAX_SECTIONS as u64 {
                    return Err(ElfError::TooManyEntries {
                        context: "section headers",
                        limit: MAX_SECTIONS,
                    });
                }
                shnum = section_zero.size as u32;
            }
            if header.shstrndx == SHN_XINDEX {
                shstrndx = section_zero.link;
            }
        } else if extended && (header.phnum == PN_XNUM || header.shstrndx == SHN_XINDEX) {
            return Err(ElfError::BadHeader(
                "extended numbering without a section header table",
            ));
        }
        if phnum as usize > MAX_SEGMENTS {
            return Err(ElfError::TooManyEntries {
                context: "program headers",
                limit: MAX_SEGMENTS,
            });
        }
        if shnum as usize > MAX_SECTIONS {
            return Err(ElfError::TooManyEntries {
                context: "section headers",
                limit: MAX_SECTIONS,
            });
        }

        let mut segments = Vec::new();
        if phnum > 0 {
            if header.phoff == 0 {
                return Err(ElfError::BadHeader("program header offset is zero"));
            }
            let entry_size = header.phentsize as usize;
            if entry_size < program_entry_size {
                return Err(ElfError::BadHeader("program header entry size too small"));
            }
            let start = to_usize(header.phoff).ok_or(ElfError::ProgramHeadersBeyondFile)?;
            let table_size = (phnum as usize)
                .checked_mul(entry_size)
                .ok_or(ElfError::ProgramHeadersBeyondFile)?;
            let end = start
                .checked_add(table_size)
                .ok_or(ElfError::ProgramHeadersBeyondFile)?;
            if end > bytes.len() {
                return Err(ElfError::ProgramHeadersBeyondFile);
            }
            segments.reserve(phnum as usize);
            for index in 0..phnum as usize {
                let offset = start + index * entry_size;
                segments.push(Segment::parse(bytes, offset, endian, is_64)?);
            }
        }

        let mut sections = Vec::new();
        if shnum > 0 {
            if header.shoff == 0 {
                return Err(ElfError::BadHeader("section header offset is zero"));
            }
            let entry_size = header.shentsize as usize;
            if entry_size < section_entry_size {
                return Err(ElfError::BadHeader("section header entry size too small"));
            }
            let start = to_usize(header.shoff).ok_or(ElfError::SectionTableBeyondFile)?;
            let table_size = (shnum as usize)
                .checked_mul(entry_size)
                .ok_or(ElfError::SectionTableBeyondFile)?;
            let end = start
                .checked_add(table_size)
                .ok_or(ElfError::SectionTableBeyondFile)?;
            if end > bytes.len() {
                return Err(ElfError::SectionTableBeyondFile);
            }
            sections.reserve(shnum as usize);
            for index in 0..shnum as usize {
                let raw = SectionHeader::parse(bytes, start + index * entry_size, endian, is_64)?;
                sections.push(Section {
                    index,
                    name: String::new(),
                    name_offset: raw.name,
                    sh_type: raw.sh_type,
                    flags: raw.flags,
                    addr: raw.addr,
                    offset: raw.offset,
                    size: raw.size,
                    link: raw.link,
                    info: raw.info,
                    addralign: raw.addralign,
                    entsize: raw.entsize,
                });
            }
            for section in &sections {
                section.check_bounds(bytes)?;
            }
            if shstrndx != 0 {
                let table = sections.get(shstrndx as usize).ok_or(ElfError::BadTable {
                    context: "section name string table",
                    reason: "index out of range",
                })?;
                if table.sh_type == Section::SHT_STRTAB {
                    let names = table.data(bytes)?;
                    for section in &mut sections {
                        section.name = string_at(names, section.name_offset as usize, MAX_NAME)
                            .unwrap_or_default();
                    }
                }
            }
        }

        let mut symbols = Vec::new();
        let mut symbol_tables = Vec::new();
        let symbol_entry_size = if is_64 { 24 } else { 16 };
        for section in &sections {
            if section.sh_type != Section::SHT_SYMTAB && section.sh_type != Section::SHT_DYNSYM {
                continue;
            }
            let data = section.data(bytes)?;
            let entry_size = if section.entsize == 0 {
                symbol_entry_size
            } else {
                to_usize(section.entsize).ok_or(ElfError::BadTable {
                    context: "symbol table",
                    reason: "entry size out of range",
                })?
            };
            if entry_size < symbol_entry_size {
                return Err(ElfError::BadTable {
                    context: "symbol table",
                    reason: "entry size too small",
                });
            }
            let count = data.len() / entry_size;
            if symbols.len().saturating_add(count) > MAX_SYMBOLS {
                return Err(ElfError::TooManyEntries {
                    context: "symbols",
                    limit: MAX_SYMBOLS,
                });
            }
            let strings = sections
                .get(section.link as usize)
                .filter(|table| table.sh_type == Section::SHT_STRTAB)
                .map(|table| table.data(bytes))
                .transpose()?;
            let first_symbol = symbols.len();
            for index in 0..count {
                let entry = &data[index * entry_size..index * entry_size + symbol_entry_size];
                symbols.push(Symbol::parse(entry, strings, endian, is_64));
            }
            symbol_tables.push(SymbolTable {
                section_index: section.index,
                name: section.name.clone(),
                is_dynamic: section.sh_type == Section::SHT_DYNSYM,
                first_symbol,
                symbol_count: symbols.len() - first_symbol,
            });
        }

        let mut dynamic = Vec::new();
        for section in &sections {
            if section.sh_type != Section::SHT_DYNAMIC {
                continue;
            }
            let data = section.data(bytes)?;
            let expected = if is_64 { 16 } else { 8 };
            let entry_size = if section.entsize == 0 {
                expected
            } else {
                to_usize(section.entsize).ok_or(ElfError::BadTable {
                    context: "dynamic table",
                    reason: "entry size out of range",
                })?
            };
            if entry_size < expected {
                return Err(ElfError::BadTable {
                    context: "dynamic table",
                    reason: "entry size too small",
                });
            }
            parse_dynamic(data, entry_size, expected, endian, is_64, &mut dynamic)?;
        }
        if dynamic.is_empty() {
            for (index, segment) in segments.iter().enumerate() {
                if segment.p_type != Segment::PT_DYNAMIC {
                    continue;
                }
                let data = segment_data(bytes, segment, index)?;
                let expected = if is_64 { 16 } else { 8 };
                parse_dynamic(data, expected, expected, endian, is_64, &mut dynamic)?;
            }
        }

        let dynamic_value = |tag: i64| {
            dynamic
                .iter()
                .find(|entry| entry.tag == tag)
                .map(|entry| entry.value)
        };
        let dynamic_strtab = dynamic_value(DynamicEntry::DT_STRTAB);
        let dynamic_strsz = dynamic_value(DynamicEntry::DT_STRSZ);
        let dynamic_symtab = dynamic_value(DynamicEntry::DT_SYMTAB);
        let dynamic_syment = dynamic_value(DynamicEntry::DT_SYMENT);
        let dynamic_flags = dynamic_value(DynamicEntry::DT_FLAGS);

        let string_table = dynamic_strtab
            .and_then(|address| {
                let offset = vaddr_to_offset(&segments, &sections, address)?;
                let size = to_usize(dynamic_strsz?)?;
                bytes.get(offset..offset.checked_add(size)?)
            })
            .or_else(|| {
                sections
                    .iter()
                    .find(|section| section.sh_type == Section::SHT_DYNSYM)
                    .and_then(|section| sections.get(section.link as usize))
                    .filter(|table| table.sh_type == Section::SHT_STRTAB)
                    .and_then(|table| table.data(bytes).ok())
            });

        let mut needed_libraries = Vec::new();
        let mut soname = None;
        let mut rpath = None;
        let mut runpath = None;
        if let Some(table) = string_table {
            for entry in &dynamic {
                let value = to_usize(entry.value).unwrap_or(usize::MAX);
                match entry.tag {
                    DynamicEntry::DT_NEEDED => {
                        if let Some(name) = string_at(table, value, MAX_NAME) {
                            needed_libraries.push(name);
                        }
                    }
                    DynamicEntry::DT_SONAME => soname = string_at(table, value, MAX_NAME),
                    DynamicEntry::DT_RPATH => rpath = string_at(table, value, MAX_NAME),
                    DynamicEntry::DT_RUNPATH => runpath = string_at(table, value, MAX_NAME),
                    _ => {}
                }
            }
        }

        let mut interpreter = None;
        for (index, segment) in segments.iter().enumerate() {
            if segment.p_type != Segment::PT_INTERP {
                continue;
            }
            let data = segment_data(bytes, segment, index)?;
            interpreter = string_at(data, 0, MAX_NAME);
            break;
        }

        let mut notes = Vec::new();
        let mut note_ranges = Vec::new();
        for (index, segment) in segments.iter().enumerate() {
            if segment.p_type != Segment::PT_NOTE {
                continue;
            }
            let start = to_usize(segment.offset).ok_or(ElfError::SegmentBeyondFile(index))?;
            let data = segment_data(bytes, segment, index)?;
            note_ranges.push((start, start + data.len()));
            parse_notes(data, endian, &mut notes)?;
        }
        for section in &sections {
            if section.sh_type != Section::SHT_NOTE {
                continue;
            }
            let start = to_usize(section.offset).unwrap_or(usize::MAX);
            let end = start.saturating_add(to_usize(section.size).unwrap_or(usize::MAX));
            if note_ranges
                .iter()
                .any(|&(range_start, range_end)| start >= range_start && end <= range_end)
            {
                continue;
            }
            let data = section.data(bytes)?;
            parse_notes(data, endian, &mut notes)?;
        }

        let mut relocations = Vec::new();
        let mut relocation_count = 0usize;
        for section in &sections {
            let is_rela = match section.sh_type {
                Section::SHT_RELA => true,
                Section::SHT_REL => false,
                _ => continue,
            };
            let data = section.data(bytes)?;
            let expected = match (is_64, is_rela) {
                (false, false) => 8,
                (false, true) => 12,
                (true, false) => 16,
                (true, true) => 24,
            };
            let entry_size = if section.entsize == 0 {
                expected
            } else {
                to_usize(section.entsize).ok_or(ElfError::BadTable {
                    context: "relocation section",
                    reason: "entry size out of range",
                })?
            };
            if entry_size < expected {
                return Err(ElfError::BadTable {
                    context: "relocation section",
                    reason: "entry size too small",
                });
            }
            let count = data.len() / entry_size;
            if relocation_count.saturating_add(count) > MAX_RELOCATIONS {
                return Err(ElfError::TooManyEntries {
                    context: "relocations",
                    limit: MAX_RELOCATIONS,
                });
            }
            relocation_count += count;
            let mut entries = Vec::with_capacity(count);
            for index in 0..count {
                let entry = &data[index * entry_size..index * entry_size + expected];
                entries.push(Relocation::parse(entry, endian, is_64, is_rela));
            }
            relocations.push(RelocationSection {
                section_index: section.index,
                name: section.name.clone(),
                is_rela,
                symbol_table: sections
                    .get(section.link as usize)
                    .filter(|table| {
                        table.sh_type == Section::SHT_SYMTAB || table.sh_type == Section::SHT_DYNSYM
                    })
                    .map(|table| table.index),
                entries,
            });
        }

        let mut section_entropy_hints = Vec::new();
        let mut comments = Vec::new();
        for section in &sections {
            if section.sh_type == Section::SHT_NULL || section.is_nobits() || section.size == 0 {
                continue;
            }
            let data = section.data(bytes)?;
            if data.is_empty() {
                continue;
            }
            section_entropy_hints.push(SectionEntropyHint {
                section_index: section.index,
                name: section.name.clone(),
                entropy: shannon_entropy(data),
                compressed: section.flags & Section::SHF_COMPRESSED != 0,
                alloc: section.is_alloc(),
                executable: section.is_executable(),
                writable: section.is_writable(),
            });
            if section.name == ".comment" {
                for text in data.split(|&byte| byte == 0) {
                    if comments.len() >= MAX_COMMENTS {
                        break;
                    }
                    if text.is_empty() {
                        continue;
                    }
                    comments.push(
                        String::from_utf8_lossy(&text[..text.len().min(MAX_NAME)]).into_owned(),
                    );
                }
            }
        }

        let debug_sections = DebugSections::from_sections(&sections, bytes);
        let debug_info = parse_debug_sections(&debug_sections, endian);

        Ok(Elf {
            class,
            data_encoding,
            ident_version,
            osabi,
            abiversion,
            file_type: header.file_type,
            machine: header.machine,
            version: header.version,
            entry: header.entry,
            phoff: header.phoff,
            shoff: header.shoff,
            flags: header.flags,
            ehsize: header.ehsize,
            phentsize: header.phentsize,
            phnum,
            shentsize: header.shentsize,
            shnum,
            shstrndx,
            segments,
            sections,
            symbols,
            symbol_tables,
            dynamic,
            notes,
            relocations,
            section_entropy_hints,
            comments,
            debug_info,
            interpreter,
            needed_libraries,
            soname,
            rpath,
            runpath,
            dynamic_strtab,
            dynamic_strsz,
            dynamic_symtab,
            dynamic_syment,
            dynamic_flags,
        })
    }

    pub fn class(&self) -> u8 {
        self.class
    }

    pub fn class_name(&self) -> &'static str {
        match self.class {
            ELFCLASS32 => "ELF32",
            ELFCLASS64 => "ELF64",
            _ => "unknown",
        }
    }

    pub fn data_encoding(&self) -> u8 {
        self.data_encoding
    }

    pub fn is_64(&self) -> bool {
        self.class == ELFCLASS64
    }

    pub fn is_little_endian(&self) -> bool {
        self.data_encoding == ELFDATA2LSB
    }

    pub fn ident_version(&self) -> u8 {
        self.ident_version
    }

    pub fn osabi(&self) -> u8 {
        self.osabi
    }

    pub fn abiversion(&self) -> u8 {
        self.abiversion
    }

    pub fn file_type(&self) -> u16 {
        self.file_type
    }

    pub fn file_type_name(&self) -> &'static str {
        file_type_name(self.file_type)
    }

    pub fn machine(&self) -> u16 {
        self.machine
    }

    pub fn machine_name(&self) -> &'static str {
        machine_name(self.machine)
    }

    /// The architecture a disassembly of this file's code would use.
    ///
    /// The data encoding (`EI_DATA`) selects the byte order for the
    /// bi-endian targets (ARM, AArch64, RISC-V, MIPS, PowerPC, NDS32); a
    /// nanoMIPS file carries `EM_MIPS` too and is reported as MIPS.
    pub fn disassembly_arch(&self) -> Option<crate::disasm::Arch> {
        use crate::disasm::Arch;
        let little = self.is_little_endian();
        Some(match self.machine {
            Self::EM_386 => Arch::I386,
            Self::EM_X86_64 => Arch::X86_64,
            Self::EM_MIPS => {
                if little {
                    Arch::MipsLittleEndian
                } else {
                    Arch::Mips
                }
            }
            Self::EM_PPC => {
                if little {
                    Arch::Ppc32LittleEndian
                } else {
                    Arch::Ppc32
                }
            }
            Self::EM_PPC64 => {
                if little {
                    Arch::Ppc64LittleEndian
                } else {
                    Arch::Ppc64
                }
            }
            Self::EM_S390 => Arch::S390x,
            Self::EM_ARM => {
                if little {
                    Arch::AArch32
                } else {
                    Arch::AArch32BigEndian
                }
            }
            Self::EM_AARCH64 => {
                if little {
                    Arch::AArch64
                } else {
                    Arch::AArch64BigEndian
                }
            }
            Self::EM_RISCV => match (self.is_64(), little) {
                (true, true) => Arch::Rv64,
                (true, false) => Arch::Rv64BigEndian,
                (false, true) => Arch::Rv32,
                (false, false) => Arch::Rv32BigEndian,
            },
            Self::EM_LOONGARCH => {
                if self.is_64() {
                    Arch::LoongArch64
                } else {
                    Arch::LoongArch32
                }
            }
            Self::EM_NDS32 => {
                if little {
                    Arch::Nds32LittleEndian
                } else {
                    Arch::Nds32
                }
            }
            Self::EM_ALPHA => Arch::Alpha,
            _ => return None,
        })
    }

    /// The disassembler for this file's code, if there is one.
    pub fn decoder(&self) -> Option<&'static dyn crate::disasm::Decoder> {
        self.disassembly_arch().and_then(crate::disasm::decoder_for)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn entry(&self) -> u64 {
        self.entry
    }

    pub fn program_header_offset(&self) -> u64 {
        self.phoff
    }

    pub fn section_header_offset(&self) -> u64 {
        self.shoff
    }

    pub fn flags(&self) -> u32 {
        self.flags
    }

    pub fn header_size(&self) -> u16 {
        self.ehsize
    }

    pub fn program_header_entry_size(&self) -> u16 {
        self.phentsize
    }

    /// The program header count, after extended numbering.
    pub fn program_header_count(&self) -> u32 {
        self.phnum
    }

    pub fn section_header_entry_size(&self) -> u16 {
        self.shentsize
    }

    /// The section header count, after extended numbering.
    pub fn section_header_count(&self) -> u32 {
        self.shnum
    }

    /// The section name string table index, after extended numbering.
    pub fn section_name_table_index(&self) -> u32 {
        self.shstrndx
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    pub fn symbols(&self) -> &[Symbol] {
        &self.symbols
    }

    /// The `SHT_SYMTAB` and `SHT_DYNSYM` sections, in file order, with the
    /// range of [`Self::symbols`] each one fills.
    pub fn symbol_tables(&self) -> &[SymbolTable] {
        &self.symbol_tables
    }

    /// The symbols of one table.
    pub fn table_symbols(&self, table: &SymbolTable) -> &[Symbol] {
        let start = table.first_symbol.min(self.symbols.len());
        let end = table
            .first_symbol
            .saturating_add(table.symbol_count)
            .min(self.symbols.len());
        &self.symbols[start..end]
    }

    /// The symbols of the first `SHT_DYNSYM` table.
    pub fn dynamic_symbols(&self) -> &[Symbol] {
        self.symbol_tables
            .iter()
            .find(|table| table.is_dynamic)
            .map_or(&[], |table| self.table_symbols(table))
    }

    /// The symbols of the first `SHT_SYMTAB` table.
    pub fn static_symbols(&self) -> &[Symbol] {
        self.symbol_tables
            .iter()
            .find(|table| !table.is_dynamic)
            .map_or(&[], |table| self.table_symbols(table))
    }

    /// The strings of every `.comment` section, in file order.
    pub fn comments(&self) -> &[String] {
        &self.comments
    }

    /// Parsed DWARF debugging information: compile units, functions and line
    /// table rows. Objects without debug sections return an empty value, and
    /// malformed sections yield whatever could be parsed safely.
    pub fn debug_info(&self) -> DebugInfo {
        self.debug_info.clone()
    }

    /// The first `.comment` string, usually the compiler identification.
    pub fn compiler_comment(&self) -> Option<&str> {
        self.comments.first().map(String::as_str)
    }

    /// The Shannon entropy of every section with file-backed data.
    pub fn section_entropy_hints(&self) -> &[SectionEntropyHint] {
        &self.section_entropy_hints
    }

    pub fn dynamic_entries(&self) -> &[DynamicEntry] {
        &self.dynamic
    }

    pub fn notes(&self) -> &[Note] {
        &self.notes
    }

    pub fn relocations(&self) -> &[RelocationSection] {
        &self.relocations
    }

    /// The PT_INTERP string, when the object has one.
    pub fn interpreter(&self) -> Option<&str> {
        self.interpreter.as_deref()
    }

    pub fn needed_libraries(&self) -> &[String] {
        &self.needed_libraries
    }

    pub fn soname(&self) -> Option<&str> {
        self.soname.as_deref()
    }

    pub fn rpath(&self) -> Option<&str> {
        self.rpath.as_deref()
    }

    pub fn runpath(&self) -> Option<&str> {
        self.runpath.as_deref()
    }

    /// The first value of a dynamic tag, when present.
    pub fn dynamic_value(&self, tag: i64) -> Option<u64> {
        self.dynamic
            .iter()
            .find(|entry| entry.tag == tag)
            .map(|entry| entry.value)
    }

    pub fn dynamic_strtab(&self) -> Option<u64> {
        self.dynamic_strtab
    }

    pub fn dynamic_strsz(&self) -> Option<u64> {
        self.dynamic_strsz
    }

    pub fn dynamic_symtab(&self) -> Option<u64> {
        self.dynamic_symtab
    }

    pub fn dynamic_syment(&self) -> Option<u64> {
        self.dynamic_syment
    }

    pub fn dynamic_flags(&self) -> Option<u64> {
        self.dynamic_flags
    }

    /// The GNU build-id as lowercase hex, when a build-id note is present.
    pub fn build_id(&self) -> Option<String> {
        self.notes.iter().find_map(|note| note.build_id())
    }

    /// `PT_LOAD` segments that are both writable and executable.
    pub fn wx_segments(&self) -> Vec<&Segment> {
        self.segments
            .iter()
            .filter(|segment| {
                segment.p_type == Segment::PT_LOAD
                    && segment.is_writable()
                    && segment.is_executable()
            })
            .collect()
    }

    /// Whether a `PT_GNU_STACK` segment requests an executable stack. A
    /// missing segment means the loader's default applies and is reported
    /// as false.
    pub fn has_executable_stack(&self) -> bool {
        self.segments
            .iter()
            .any(|segment| segment.p_type == Segment::PT_GNU_STACK && segment.is_executable())
    }

    /// Map a virtual address to a file offset.
    pub fn vaddr_to_offset(&self, address: u64) -> Option<usize> {
        vaddr_to_offset(&self.segments, &self.sections, address)
    }
}

impl Relocation {
    fn parse(entry: &[u8], endian: Endian, is_64: bool, is_rela: bool) -> Self {
        if is_64 {
            let offset = read_u64(entry, 0, endian).unwrap_or(0);
            let info = read_u64(entry, 8, endian).unwrap_or(0);
            Self {
                offset,
                r_type: info as u32,
                symbol: (info >> 32) as u32,
                addend: if is_rela {
                    read_i64(entry, 16, endian)
                } else {
                    None
                },
            }
        } else {
            let info = read_u32(entry, 4, endian).unwrap_or(0);
            Self {
                offset: u64::from(read_u32(entry, 0, endian).unwrap_or(0)),
                r_type: info & 0xff,
                symbol: info >> 8,
                addend: if is_rela {
                    read_i32(entry, 8, endian).map(i64::from)
                } else {
                    None
                },
            }
        }
    }
}

// ------------------------------------------------------------------ DWARF
//
// The debug sections are parsed independently of the ELF error machinery:
// every limit is checked, every offset is bounds-checked against its section,
// and a malformed or missing section yields empty or partial data instead of
// failing the ELF parse. DWARF 2 through 5 are supported, including the
// split-unit forms that read strings and addresses through `.debug_str_offsets`
// and `.debug_addr`.

/// Largest number of DWARF compilation units kept.
pub const MAX_DEBUG_UNITS: usize = 65_536;
/// Largest number of debugging information entries kept.
pub const MAX_DEBUG_DIES: usize = 1_000_000;
/// Largest number of DWARF attributes kept across all entries.
pub const MAX_DEBUG_ATTRIBUTES: usize = 4_000_000;
/// Largest number of abbreviation declarations kept.
pub const MAX_DEBUG_ABBREVIATIONS: usize = 65_536;
/// Largest number of attributes in one abbreviation declaration.
pub const MAX_DEBUG_ABBREV_ATTRIBUTES: usize = 1024;
/// Deepest DIE nesting followed.
pub const MAX_DEBUG_DIE_DEPTH: u32 = 512;
/// Largest number of line table rows kept.
pub const MAX_DEBUG_LINE_ENTRIES: usize = 1_000_000;
/// Largest number of line table directories and files kept.
pub const MAX_DEBUG_FILES: usize = 4096;
/// Largest number of functions kept.
pub const MAX_DEBUG_FUNCTIONS: usize = 262_144;
/// Largest number of parameters kept for one function.
pub const MAX_DEBUG_PARAMS: usize = 256;
/// Largest number of address ranges kept for one function.
pub const MAX_DEBUG_RANGES: usize = 4096;
/// Largest number of bytes kept from one block attribute.
pub const MAX_DEBUG_BLOCK: usize = 4096;

/// Deepest chain of abstract origins and specifications followed.
const MAX_DEBUG_ORIGIN_DEPTH: u32 = 8;

const DW_TAG_FORMAL_PARAMETER: u16 = 0x05;
const DW_TAG_INLINED_SUBROUTINE: u16 = 0x1d;
const DW_TAG_SUBPROGRAM: u16 = 0x2e;

const DW_AT_NAME: u16 = 0x03;
const DW_AT_STMT_LIST: u16 = 0x10;
const DW_AT_LOW_PC: u16 = 0x11;
const DW_AT_HIGH_PC: u16 = 0x12;
const DW_AT_COMP_DIR: u16 = 0x1b;
const DW_AT_PRODUCER: u16 = 0x25;
const DW_AT_ABSTRACT_ORIGIN: u16 = 0x31;
const DW_AT_DECL_FILE: u16 = 0x3a;
const DW_AT_DECL_LINE: u16 = 0x3b;
const DW_AT_SPECIFICATION: u16 = 0x47;
const DW_AT_RANGES: u16 = 0x55;
const DW_AT_CALL_FILE: u16 = 0x58;
const DW_AT_CALL_LINE: u16 = 0x59;
const DW_AT_LINKAGE_NAME: u16 = 0x6e;
const DW_AT_STR_OFFSETS_BASE: u16 = 0x72;
const DW_AT_ADDR_BASE: u16 = 0x73;
const DW_AT_RNGLISTS_BASE: u16 = 0x74;
const DW_AT_MIPS_LINKAGE_NAME: u16 = 0x2007;

const DW_LNCT_PATH: u64 = 1;
const DW_LNCT_DIRECTORY_INDEX: u64 = 2;

const DW_UT_TYPE: u8 = 2;
const DW_UT_SKELETON: u8 = 4;
const DW_UT_SPLIT_COMPILE: u8 = 5;
const DW_UT_SPLIT_TYPE: u8 = 6;

/// One attribute value decoded from a DWARF form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebugValue {
    /// An address (`DW_FORM_addr`, `DW_FORM_addrx*`).
    Address(u64),
    /// An unsigned constant (`DW_FORM_data*`, `DW_FORM_udata`).
    Unsigned(u64),
    /// A signed constant (`DW_FORM_sdata`, `DW_FORM_implicit_const`).
    Signed(i64),
    /// A string, inline or resolved through a string table.
    String(String),
    /// Block or expression bytes, capped at [`MAX_DEBUG_BLOCK`].
    Bytes(Vec<u8>),
    /// A boolean (`DW_FORM_flag`, `DW_FORM_flag_present`).
    Flag(bool),
    /// A reference to another DIE, as an absolute `.debug_info` offset.
    Reference(u64),
    /// An offset into another section (`DW_FORM_sec_offset`).
    SectionOffset(u64),
    /// An index into a table (`DW_FORM_strx*`, `DW_FORM_addrx*`, range
    /// lists), left unresolved when the table is not available.
    Index(u64),
}

impl DebugValue {
    /// The value as an unsigned number, for the forms that carry one.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            DebugValue::Address(value)
            | DebugValue::Unsigned(value)
            | DebugValue::SectionOffset(value)
            | DebugValue::Index(value) => Some(*value),
            DebugValue::Signed(value) => u64::try_from(*value).ok(),
            DebugValue::Flag(value) => Some(if *value { 1 } else { 0 }),
            DebugValue::String(_) | DebugValue::Bytes(_) | DebugValue::Reference(_) => None,
        }
    }

    /// The value as a signed number, for the forms that carry one.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            DebugValue::Signed(value) => Some(*value),
            _ => self.as_u64().and_then(|value| i64::try_from(value).ok()),
        }
    }

    /// The value as a string, for the string forms.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            DebugValue::String(text) => Some(text),
            _ => None,
        }
    }
}

/// One attribute of a debugging information entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugAttribute {
    /// `DW_AT_*` name.
    pub name: u16,
    /// `DW_FORM_*` form the value was read with.
    pub form: u16,
    pub value: DebugValue,
}

impl DebugAttribute {
    pub fn as_u64(&self) -> Option<u64> {
        self.value.as_u64()
    }

    pub fn as_str(&self) -> Option<&str> {
        self.value.as_str()
    }
}

/// One debugging information entry (DIE).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugDie {
    /// Offset of the entry in `.debug_info`.
    pub offset: u64,
    /// Nesting depth; the compile unit entry is at depth 0.
    pub depth: u32,
    pub abbrev_code: u64,
    /// `DW_TAG_*` tag.
    pub tag: u16,
    pub has_children: bool,
    /// Index of the parent entry in the owning unit's `dies`.
    pub parent: Option<usize>,
    pub attributes: Vec<DebugAttribute>,
}

impl DebugDie {
    /// A lowercase name for the common tags.
    pub fn tag_name(&self) -> &'static str {
        match self.tag {
            0x01 => "array_type",
            0x02 => "class_type",
            0x03 => "entry_point",
            0x04 => "enumeration_type",
            DW_TAG_FORMAL_PARAMETER => "formal_parameter",
            0x08 => "member",
            0x0b => "lexical_block",
            0x0d => "member",
            0x11 => "compile_unit",
            0x15 => "subroutine_type",
            DW_TAG_INLINED_SUBROUTINE => "inlined_subroutine",
            0x1e => "pointer_type",
            0x21 => "structure_type",
            0x22 => "subroutine_type",
            0x24 => "union_type",
            DW_TAG_SUBPROGRAM => "subprogram",
            0x34 => "variable",
            0x35 => "volatile_type",
            0x37 => "namespace",
            0x38 => "enumerator",
            0x39 => "subrange_type",
            0x3c => "partial_unit",
            0x41 => "type_unit",
            0x48 => "call_site",
            0x4a => "skeleton_unit",
            0x4b => "immutable_type",
            _ => "unknown",
        }
    }

    pub fn is_subprogram(&self) -> bool {
        self.tag == DW_TAG_SUBPROGRAM
    }

    pub fn is_inlined_subroutine(&self) -> bool {
        self.tag == DW_TAG_INLINED_SUBROUTINE
    }

    /// The first attribute with the given `DW_AT_*` name.
    pub fn attribute(&self, name: u16) -> Option<&DebugAttribute> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name == name)
    }

    /// The value of the first attribute with the given `DW_AT_*` name.
    pub fn attribute_value(&self, name: u16) -> Option<&DebugValue> {
        self.attribute(name).map(|attribute| &attribute.value)
    }

    /// The DIE reference carried by an attribute such as `DW_AT_abstract_origin`.
    pub fn reference(&self, name: u16) -> Option<u64> {
        match self.attribute_value(name)? {
            DebugValue::Reference(offset) => Some(*offset),
            _ => None,
        }
    }

    /// `DW_AT_name`.
    pub fn name(&self) -> Option<&str> {
        self.attribute_value(DW_AT_NAME)?.as_str()
    }

    /// `DW_AT_low_pc`.
    pub fn low_pc(&self) -> Option<u64> {
        match self.attribute_value(DW_AT_LOW_PC)? {
            DebugValue::Address(address) | DebugValue::Unsigned(address) => Some(*address),
            _ => None,
        }
    }

    /// The raw `DW_AT_high_pc` value; see [`Self::pc_range`] for the resolved
    /// range, since the attribute may be an address or a length.
    pub fn high_pc(&self) -> Option<u64> {
        self.attribute_value(DW_AT_HIGH_PC)?.as_u64()
    }

    /// The code range, resolving `DW_AT_high_pc` as an address when its form
    /// is an address form and as a length from `DW_AT_low_pc` otherwise.
    pub fn pc_range(&self) -> Option<(u64, u64)> {
        let low = self.low_pc()?;
        let attribute = self.attribute(DW_AT_HIGH_PC)?;
        let high = attribute.value.as_u64()?;
        if is_address_form(attribute.form) {
            Some((low, high))
        } else {
            Some((low, low.wrapping_add(high)))
        }
    }
}

/// One DWARF compilation unit and its DIE tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompileUnit {
    /// Offset of the unit header in `.debug_info`.
    pub offset: u64,
    /// Length of the unit, excluding the length field.
    pub length: u64,
    pub version: u16,
    /// `DW_UT_*` unit type for DWARF 5, 0 for earlier versions.
    pub unit_type: u8,
    pub address_size: u8,
    /// 4 for DWARF32, 8 for DWARF64.
    pub offset_size: u8,
    /// Offset of the unit's abbreviation table in `.debug_abbrev`.
    pub abbrev_offset: u64,
    /// `DW_AT_name` of the unit entry.
    pub name: Option<String>,
    /// `DW_AT_producer` of the unit entry.
    pub producer: Option<String>,
    /// `DW_AT_comp_dir` of the unit entry.
    pub comp_dir: Option<String>,
    /// `DW_AT_low_pc` of the unit entry.
    pub low_pc: Option<u64>,
    /// `DW_AT_stmt_list`, the offset of the line program in `.debug_line`.
    pub stmt_list: Option<u64>,
    pub dies: Vec<DebugDie>,
    /// File names from the line program, indexed by DWARF file index (for
    /// DWARF 2-4 index 0 is unused and index 1 is the first file).
    pub files: Vec<String>,
    /// Directory names from the line program.
    pub directories: Vec<String>,
}

impl CompileUnit {
    /// The unit entry, the root of the DIE tree.
    pub fn root(&self) -> Option<&DebugDie> {
        self.dies.first()
    }

    /// The file name for a DWARF file index.
    pub fn file(&self, index: u64) -> Option<&str> {
        self.files
            .get(usize::try_from(index).ok()?)
            .map(String::as_str)
    }

    /// The entry at an absolute `.debug_info` offset.
    pub fn die_at_offset(&self, offset: u64) -> Option<&DebugDie> {
        self.dies.iter().find(|die| die.offset == offset)
    }
}

/// One function or inlined subroutine with a code range.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebugFunction {
    pub name: String,
    pub low_pc: u64,
    pub high_pc: u64,
    /// Declaration file, resolved through the line program when available.
    pub decl_file: Option<String>,
    pub decl_line: u32,
    /// Parameter names, resolved through abstract origins.
    pub params: Vec<String>,
}

impl DebugFunction {
    /// Whether `address` falls in `[low_pc, high_pc)`.
    pub fn contains(&self, address: u64) -> bool {
        self.high_pc > self.low_pc
            && address >= self.low_pc
            && address - self.low_pc < self.high_pc - self.low_pc
    }

    pub fn size(&self) -> u64 {
        self.high_pc.saturating_sub(self.low_pc)
    }
}

/// One row of a DWARF line program.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineEntry {
    pub address: u64,
    /// The file name, resolved through the line program's file table.
    pub file: String,
    pub file_index: u32,
    pub line: u32,
    pub column: u32,
    pub discriminator: u32,
    pub is_stmt: bool,
    /// The row ends a sequence; `address` is one past its last instruction.
    pub end_sequence: bool,
}

/// Parsed DWARF debugging information.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebugInfo {
    pub units: Vec<CompileUnit>,
    pub functions: Vec<DebugFunction>,
    pub lines: Vec<LineEntry>,
}

impl DebugInfo {
    pub fn is_empty(&self) -> bool {
        self.units.is_empty() && self.functions.is_empty() && self.lines.is_empty()
    }

    /// The narrowest function whose range contains `address`, so an inlined
    /// subroutine wins over the function that encloses it.
    pub fn function_at(&self, address: u64) -> Option<&DebugFunction> {
        let mut best: Option<&DebugFunction> = None;
        for function in &self.functions {
            if !function.contains(address) {
                continue;
            }
            if best.is_none_or(|current| function.size() < current.size()) {
                best = Some(function);
            }
        }
        best
    }

    /// The first function with exactly this name.
    pub fn function_by_name(&self, name: &str) -> Option<&DebugFunction> {
        self.functions.iter().find(|function| function.name == name)
    }

    /// Every function with exactly this name, in file order.
    pub fn functions_named<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = &'a DebugFunction> + 'a {
        self.functions
            .iter()
            .filter(move |function| function.name == name)
    }

    /// The line table row in force at `address`: the last row at or below it
    /// within a sequence that covers it.
    pub fn line_at(&self, address: u64) -> Option<&LineEntry> {
        let mut best: Option<&LineEntry> = None;
        let mut current: Option<&LineEntry> = None;
        for entry in &self.lines {
            if entry.end_sequence {
                if entry.address > address
                    && let Some(row) = current
                    && best.is_none_or(|best| row.address >= best.address)
                {
                    best = Some(row);
                }
                current = None;
            } else if entry.address <= address {
                current = Some(entry);
            }
        }
        if let Some(row) = current
            && best.is_none_or(|best| row.address >= best.address)
        {
            best = Some(row);
        }
        best
    }
}

/// The debug sections of one object; missing sections are empty slices.
struct DebugSections<'a> {
    info: &'a [u8],
    abbrev: &'a [u8],
    strings: &'a [u8],
    line: &'a [u8],
    line_strings: &'a [u8],
    str_offsets: &'a [u8],
    addr: &'a [u8],
    ranges: &'a [u8],
    rnglists: &'a [u8],
}

impl<'a> DebugSections<'a> {
    fn from_sections(sections: &[Section], bytes: &'a [u8]) -> Self {
        let find = |names: &[&str]| -> &'a [u8] {
            for name in names {
                let section = sections.iter().find(|section| {
                    section.name == *name
                        && !section.is_nobits()
                        && section.flags & Section::SHF_COMPRESSED == 0
                });
                if let Some(section) = section
                    && let Ok(data) = section.data(bytes)
                {
                    return data;
                }
            }
            &[]
        };
        Self {
            info: find(&[".debug_info", ".debug_info.dwo"]),
            abbrev: find(&[".debug_abbrev", ".debug_abbrev.dwo"]),
            strings: find(&[".debug_str", ".debug_str.dwo"]),
            line: find(&[".debug_line", ".debug_line.dwo"]),
            line_strings: find(&[".debug_line_str"]),
            str_offsets: find(&[".debug_str_offsets", ".debug_str_offsets.dwo"]),
            addr: find(&[".debug_addr", ".debug_addr.dwo"]),
            ranges: find(&[".debug_ranges"]),
            rnglists: find(&[".debug_rnglists", ".debug_rnglists.dwo"]),
        }
    }
}

/// A bounds-checked cursor over one debug section.
#[derive(Clone, Copy)]
struct DwarfReader<'a> {
    data: &'a [u8],
    offset: usize,
    endian: Endian,
}

impl<'a> DwarfReader<'a> {
    fn at(data: &'a [u8], offset: usize, endian: Endian) -> Option<Self> {
        if offset > data.len() {
            return None;
        }
        Some(Self {
            data,
            offset,
            endian,
        })
    }

    fn u8(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.offset)?;
        self.offset += 1;
        Some(byte)
    }

    fn uint(&mut self, size: usize) -> Option<u64> {
        if size == 0 || size > 8 {
            return None;
        }
        let bytes = self.bytes(size)?;
        let mut value = 0u64;
        match self.endian {
            Endian::Little => {
                for (index, &byte) in bytes.iter().enumerate() {
                    value |= u64::from(byte) << (index * 8);
                }
            }
            Endian::Big => {
                for &byte in bytes {
                    value = (value << 8) | u64::from(byte);
                }
            }
        }
        Some(value)
    }

    fn u16(&mut self) -> Option<u16> {
        self.uint(2).map(|value| value as u16)
    }

    fn u24(&mut self) -> Option<u32> {
        self.uint(3).map(|value| value as u32)
    }

    fn u32(&mut self) -> Option<u32> {
        self.uint(4).map(|value| value as u32)
    }

    fn u64(&mut self) -> Option<u64> {
        self.uint(8)
    }

    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(len)?;
        let slice = self.data.get(self.offset..end)?;
        self.offset = end;
        Some(slice)
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        self.bytes(len).map(|_| ())
    }

    fn seek(&mut self, offset: usize) -> Option<()> {
        if offset > self.data.len() {
            return None;
        }
        self.offset = offset;
        Some(())
    }

    /// A NUL-terminated string, returned up to `max` bytes; the cursor always
    /// moves past the full string so a long one does not desynchronise it.
    fn cstr(&mut self, max: usize) -> Option<String> {
        let rest = self.data.get(self.offset..)?;
        let end = rest.iter().position(|&byte| byte == 0)?;
        let text = String::from_utf8_lossy(&rest[..end.min(max)]).into_owned();
        self.offset = self.offset.checked_add(end + 1)?;
        Some(text)
    }

    /// Unsigned LEB128, capped at ten bytes and at the u64 range.
    fn uleb(&mut self) -> Option<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = self.u8()?;
            let low = u64::from(byte & 0x7f);
            if shift >= 64 || low > (u64::MAX >> shift) {
                return None;
            }
            result |= low << shift;
            if byte & 0x80 == 0 {
                return Some(result);
            }
            shift += 7;
        }
        None
    }

    /// Signed LEB128, capped at ten bytes and at the i64 range.
    fn sleb(&mut self) -> Option<i64> {
        let mut result = 0i64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = self.u8()?;
            let low = i64::from(byte & 0x7f);
            if shift < 64 {
                result |= low << shift;
            } else if byte & 0x7f != 0 {
                return None;
            }
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    result |= -1i64 << shift;
                }
                return Some(result);
            }
        }
        None
    }
}

/// A DWARF initial length: the length and the offset size it selects.
fn read_initial_length(reader: &mut DwarfReader<'_>) -> Option<(u64, u8)> {
    let first = reader.u32()?;
    match first {
        0xffff_ffff => Some((reader.u64()?, 8)),
        0xffff_fff0..=0xffff_fffe => None,
        length => Some((u64::from(length), 4)),
    }
}

fn capped_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes[..bytes.len().min(MAX_DEBUG_BLOCK)].to_vec()
}

fn read_uint_at(data: &[u8], offset: u64, size: u8, endian: Endian) -> Option<u64> {
    let offset = to_usize(offset)?;
    let mut reader = DwarfReader::at(data, offset, endian)?;
    reader.uint(size as usize)
}

fn is_address_form(form: u16) -> bool {
    matches!(form, 0x01 | 0x1b | 0x29..=0x2c | 0x1f01)
}

fn is_string_index_form(form: u16) -> bool {
    matches!(form, 0x1a | 0x25..=0x28 | 0x1f02)
}

fn is_address_index_form(form: u16) -> bool {
    matches!(form, 0x1b | 0x29..=0x2c | 0x1f01)
}

/// Everything the form readers need from the owning unit.
struct UnitContext<'a> {
    sections: &'a DebugSections<'a>,
    endian: Endian,
    address_size: u8,
    offset_size: u8,
    version: u16,
    /// Offset of the unit header in `.debug_info`, for unit-relative refs.
    unit_offset: u64,
}

/// Bases used to resolve index forms after a unit entry has been read.
struct DebugBases<'a> {
    sections: &'a DebugSections<'a>,
    endian: Endian,
    offset_size: u8,
    address_size: u8,
    str_offsets_base: u64,
    addr_base: u64,
}

fn resolve_string_index(index: u64, bases: &DebugBases<'_>) -> Option<String> {
    let entry = bases
        .str_offsets_base
        .checked_add(index.checked_mul(u64::from(bases.offset_size))?)?;
    let offset = read_uint_at(
        bases.sections.str_offsets,
        entry,
        bases.offset_size,
        bases.endian,
    )?;
    string_at(bases.sections.strings, to_usize(offset)?, MAX_NAME)
}

fn resolve_address_index(index: u64, bases: &DebugBases<'_>) -> Option<u64> {
    let entry = bases
        .addr_base
        .checked_add(index.checked_mul(u64::from(bases.address_size))?)?;
    read_uint_at(bases.sections.addr, entry, bases.address_size, bases.endian)
}

fn resolve_value(value: DebugValue, form: u16, bases: &DebugBases<'_>) -> DebugValue {
    let DebugValue::Index(index) = value else {
        return value;
    };
    if is_string_index_form(form)
        && let Some(text) = resolve_string_index(index, bases)
    {
        return DebugValue::String(text);
    } else if is_address_index_form(form)
        && let Some(address) = resolve_address_index(index, bases)
    {
        return DebugValue::Address(address);
    }
    DebugValue::Index(index)
}

/// Read one attribute value. Returns `None` when the form is unknown or the
/// value does not fit in its section, which abandons the enclosing unit.
fn read_form(
    reader: &mut DwarfReader<'_>,
    form: u16,
    context: &UnitContext<'_>,
    depth: u8,
) -> Option<DebugValue> {
    if depth > 4 {
        return None;
    }
    let offset_size = context.offset_size as usize;
    let address_size = context.address_size as usize;
    Some(match form {
        0x01 => DebugValue::Address(reader.uint(address_size)?),
        0x03 => {
            let len = reader.u16()? as usize;
            DebugValue::Bytes(capped_bytes(reader.bytes(len)?))
        }
        0x04 => {
            let len = to_usize(u64::from(reader.u32()?))?;
            DebugValue::Bytes(capped_bytes(reader.bytes(len)?))
        }
        0x05 => DebugValue::Unsigned(u64::from(reader.u16()?)),
        0x06 => DebugValue::Unsigned(u64::from(reader.u32()?)),
        0x07 => DebugValue::Unsigned(reader.u64()?),
        0x08 => DebugValue::String(reader.cstr(MAX_NAME)?),
        0x09 => {
            let len = to_usize(reader.uleb()?)?;
            DebugValue::Bytes(capped_bytes(reader.bytes(len)?))
        }
        0x0a => {
            let len = reader.u8()? as usize;
            DebugValue::Bytes(capped_bytes(reader.bytes(len)?))
        }
        0x0b => DebugValue::Unsigned(u64::from(reader.u8()?)),
        0x0c => DebugValue::Flag(reader.u8()? != 0),
        0x0d => DebugValue::Signed(reader.sleb()?),
        0x0e => {
            let offset = reader.uint(offset_size)?;
            match to_usize(offset)
                .and_then(|offset| string_at(context.sections.strings, offset, MAX_NAME))
            {
                Some(text) => DebugValue::String(text),
                None => DebugValue::Index(offset),
            }
        }
        0x0f => DebugValue::Unsigned(reader.uleb()?),
        0x10 => {
            let size = if context.version == 2 {
                address_size
            } else {
                offset_size
            };
            DebugValue::Reference(reader.uint(size)?)
        }
        0x11 => DebugValue::Reference(context.unit_offset.saturating_add(u64::from(reader.u8()?))),
        0x12 => DebugValue::Reference(context.unit_offset.saturating_add(u64::from(reader.u16()?))),
        0x13 => DebugValue::Reference(context.unit_offset.saturating_add(u64::from(reader.u32()?))),
        0x14 => DebugValue::Reference(context.unit_offset.saturating_add(reader.u64()?)),
        0x15 => {
            let offset = reader.uleb()?;
            DebugValue::Reference(context.unit_offset.saturating_add(offset))
        }
        0x16 => {
            let actual = u16::try_from(reader.uleb()?).ok()?;
            read_form(reader, actual, context, depth + 1)?
        }
        0x17 => DebugValue::SectionOffset(reader.uint(offset_size)?),
        0x18 => {
            let len = to_usize(reader.uleb()?)?;
            DebugValue::Bytes(capped_bytes(reader.bytes(len)?))
        }
        0x19 => DebugValue::Flag(true),
        0x1a => DebugValue::Index(reader.uleb()?),
        0x1b => DebugValue::Index(reader.uleb()?),
        0x1c => DebugValue::Unsigned(u64::from(reader.u32()?)),
        0x1d => DebugValue::Unsigned(reader.uint(offset_size)?),
        0x1e => DebugValue::Bytes(capped_bytes(reader.bytes(16)?)),
        0x1f => {
            let offset = reader.uint(offset_size)?;
            match to_usize(offset)
                .and_then(|offset| string_at(context.sections.line_strings, offset, MAX_NAME))
            {
                Some(text) => DebugValue::String(text),
                None => DebugValue::Index(offset),
            }
        }
        0x20 => DebugValue::Unsigned(reader.u64()?),
        0x21 => DebugValue::Signed(reader.sleb()?),
        0x22 | 0x23 => DebugValue::Index(reader.uleb()?),
        0x24 => DebugValue::Unsigned(reader.u64()?),
        0x25 => DebugValue::Index(u64::from(reader.u8()?)),
        0x26 => DebugValue::Index(u64::from(reader.u16()?)),
        0x27 => DebugValue::Index(u64::from(reader.u24()?)),
        0x28 => DebugValue::Index(u64::from(reader.u32()?)),
        0x29 => DebugValue::Index(u64::from(reader.u8()?)),
        0x2a => DebugValue::Index(u64::from(reader.u16()?)),
        0x2b => DebugValue::Index(u64::from(reader.u24()?)),
        0x2c => DebugValue::Index(u64::from(reader.u32()?)),
        0x1f01 => DebugValue::Index(reader.uleb()?),
        0x1f02 => DebugValue::Index(reader.uleb()?),
        0x1f20 => DebugValue::Unsigned(reader.uint(offset_size)?),
        0x1f21 => DebugValue::Unsigned(reader.uint(offset_size)?),
        _ => return None,
    })
}

#[derive(Clone, Debug, Default)]
struct Abbrev {
    tag: u16,
    has_children: bool,
    attributes: Vec<(u16, u16)>,
}

fn parse_abbrev_table(
    data: &[u8],
    offset: u64,
    endian: Endian,
    budget: &mut usize,
) -> HashMap<u64, Abbrev> {
    let mut table = HashMap::new();
    let Some(start) = to_usize(offset) else {
        return table;
    };
    let Some(mut reader) = DwarfReader::at(data, start, endian) else {
        return table;
    };
    while *budget > 0 {
        let Some(code) = reader.uleb() else { break };
        if code == 0 {
            break;
        }
        let Some(tag) = reader.uleb() else { break };
        let Ok(tag) = u16::try_from(tag) else { break };
        let Some(children) = reader.u8() else { break };
        let mut attributes = Vec::new();
        let mut terminated = false;
        while let (Some(name), Some(form)) = (reader.uleb(), reader.uleb()) {
            if name == 0 && form == 0 {
                terminated = true;
                break;
            }
            let (Ok(name), Ok(form)) = (u16::try_from(name), u16::try_from(form)) else {
                break;
            };
            if attributes.len() >= MAX_DEBUG_ABBREV_ATTRIBUTES {
                break;
            }
            attributes.push((name, form));
        }
        if !terminated {
            break;
        }
        *budget -= 1;
        table.entry(code).or_insert(Abbrev {
            tag,
            has_children: children != 0,
            attributes,
        });
    }
    table
}

#[derive(Default)]
struct DebugCounters {
    dies: usize,
    attributes: usize,
}

/// Walk the DIE tree of one unit. Stops at the first entry it cannot read.
fn parse_die_stream(
    unit_data: &[u8],
    header_end: usize,
    context: &UnitContext<'_>,
    abbrevs: &HashMap<u64, Abbrev>,
    counters: &mut DebugCounters,
) -> Vec<DebugDie> {
    let mut dies = Vec::new();
    let Some(mut reader) = DwarfReader::at(unit_data, header_end, context.endian) else {
        return dies;
    };
    let mut depth = 0u32;
    let mut parents: Vec<usize> = Vec::new();
    loop {
        if counters.dies >= MAX_DEBUG_DIES {
            break;
        }
        let die_offset = reader.offset as u64;
        let Some(code) = reader.uleb() else { break };
        if code == 0 {
            if depth == 0 {
                break;
            }
            depth -= 1;
            parents.truncate(depth as usize);
            continue;
        }
        let Some(abbrev) = abbrevs.get(&code) else {
            break;
        };
        let mut attributes = Vec::new();
        let mut complete = true;
        for &(name, form) in &abbrev.attributes {
            if counters.attributes >= MAX_DEBUG_ATTRIBUTES {
                complete = false;
                break;
            }
            match read_form(&mut reader, form, context, 0) {
                Some(value) => {
                    attributes.push(DebugAttribute { name, form, value });
                    counters.attributes += 1;
                }
                None => {
                    complete = false;
                    break;
                }
            }
        }
        if !complete {
            break;
        }
        let index = dies.len();
        let parent = if depth == 0 {
            None
        } else {
            parents.get(depth as usize - 1).copied()
        };
        dies.push(DebugDie {
            offset: die_offset,
            depth,
            abbrev_code: code,
            tag: abbrev.tag,
            has_children: abbrev.has_children,
            parent,
            attributes,
        });
        counters.dies += 1;
        if abbrev.has_children {
            parents.truncate(depth as usize);
            parents.push(index);
            depth += 1;
            if depth > MAX_DEBUG_DIE_DEPTH {
                break;
            }
        }
    }
    dies
}

/// One line program state machine register set.
#[derive(Clone, Copy)]
struct LineState {
    address: u64,
    op_index: u64,
    file: u64,
    line: u64,
    column: u64,
    is_stmt: bool,
    basic_block: bool,
    end_sequence: bool,
    prologue_end: bool,
    epilogue_begin: bool,
    isa: u64,
    discriminator: u32,
}

impl LineState {
    fn new(default_is_stmt: bool) -> Self {
        Self {
            address: 0,
            op_index: 0,
            file: 1,
            line: 1,
            column: 0,
            is_stmt: default_is_stmt,
            basic_block: false,
            end_sequence: false,
            prologue_end: false,
            epilogue_begin: false,
            isa: 0,
            discriminator: 0,
        }
    }
}

fn advance_address(
    state: &mut LineState,
    operation_advance: u64,
    min_inst_length: u8,
    max_ops: u8,
) {
    let min_inst_length = u64::from(min_inst_length);
    if max_ops <= 1 {
        state.address = state
            .address
            .wrapping_add(min_inst_length.wrapping_mul(operation_advance));
        state.op_index = 0;
    } else {
        let max_ops = u64::from(max_ops);
        let operation = state.op_index.wrapping_add(operation_advance);
        state.address = state
            .address
            .wrapping_add(min_inst_length.wrapping_mul(operation / max_ops));
        state.op_index = operation % max_ops;
    }
}

fn add_line(line: u64, delta: i64) -> u64 {
    let line = i64::try_from(line).unwrap_or(i64::MAX);
    line.saturating_add(delta).max(0) as u64
}

fn join_path(directory: &str, name: &str) -> String {
    if name.is_empty() {
        return directory.to_string();
    }
    if directory.is_empty() || name.starts_with('/') {
        return name.to_string();
    }
    let mut path = directory.trim_end_matches('/').to_string();
    path.push('/');
    path.push_str(name);
    path
}

fn emit_line_row(state: &LineState, files: &[String], lines: &mut Vec<LineEntry>) {
    if lines.len() >= MAX_DEBUG_LINE_ENTRIES {
        return;
    }
    let file = usize::try_from(state.file)
        .ok()
        .and_then(|index| files.get(index))
        .cloned()
        .unwrap_or_default();
    lines.push(LineEntry {
        address: state.address,
        file,
        file_index: u32::try_from(state.file).unwrap_or(u32::MAX),
        line: u32::try_from(state.line).unwrap_or(u32::MAX),
        column: u32::try_from(state.column).unwrap_or(u32::MAX),
        discriminator: state.discriminator,
        is_stmt: state.is_stmt,
        end_sequence: state.end_sequence,
    });
}

/// Parse the line program at `stmt_list`, appending its rows to `lines` and
/// returning the file and directory tables.
#[allow(clippy::too_many_arguments)]
fn parse_line_table(
    sections: &DebugSections<'_>,
    endian: Endian,
    stmt_list: u64,
    unit_address_size: u8,
    unit_offset_size: u8,
    comp_dir: Option<&str>,
    str_offsets_base: u64,
    addr_base: u64,
    lines: &mut Vec<LineEntry>,
) -> (Vec<String>, Vec<String>) {
    let mut files: Vec<String> = Vec::new();
    let mut directories: Vec<String> = Vec::new();
    let Some(start) = to_usize(stmt_list) else {
        return (files, directories);
    };
    if start >= sections.line.len() {
        return (files, directories);
    }
    let Some(mut probe) = DwarfReader::at(sections.line, start, endian) else {
        return (files, directories);
    };
    let Some((unit_length, offset_size)) = read_initial_length(&mut probe) else {
        return (files, directories);
    };
    let Some(unit_end) = probe
        .offset
        .checked_add(to_usize(unit_length).unwrap_or(usize::MAX))
    else {
        return (files, directories);
    };
    if unit_end > sections.line.len() {
        return (files, directories);
    }
    let Some(mut reader) = DwarfReader::at(&sections.line[..unit_end], probe.offset, endian) else {
        return (files, directories);
    };
    let Some(version) = reader.u16() else {
        return (files, directories);
    };
    if !(2..=5).contains(&version) {
        return (files, directories);
    }
    let mut address_size = unit_address_size;
    if version >= 5 {
        let Some(size) = reader.u8() else {
            return (files, directories);
        };
        if size == 0 || size > 8 {
            return (files, directories);
        }
        address_size = size;
        if reader.u8().is_none() {
            return (files, directories);
        }
    }
    let Some(header_length) = reader.uint(offset_size as usize) else {
        return (files, directories);
    };
    let Some(program_start) = reader
        .offset
        .checked_add(to_usize(header_length).unwrap_or(usize::MAX))
    else {
        return (files, directories);
    };
    if program_start > unit_end {
        return (files, directories);
    }
    let Some(min_inst_length) = reader.u8() else {
        return (files, directories);
    };
    let max_ops = if version >= 4 {
        match reader.u8() {
            Some(value) => value.max(1),
            None => return (files, directories),
        }
    } else {
        1
    };
    let Some(default_is_stmt) = reader.u8() else {
        return (files, directories);
    };
    let Some(line_base) = reader.u8() else {
        return (files, directories);
    };
    let line_base = line_base as i8;
    let Some(line_range) = reader.u8() else {
        return (files, directories);
    };
    let Some(opcode_base) = reader.u8() else {
        return (files, directories);
    };
    if opcode_base == 0 || line_range == 0 {
        return (files, directories);
    }
    let mut standard_lengths = Vec::with_capacity(opcode_base as usize);
    for _ in 1..opcode_base {
        let Some(length) = reader.u8() else {
            return (files, directories);
        };
        standard_lengths.push(length);
    }

    let context = UnitContext {
        sections,
        endian,
        address_size,
        offset_size,
        version,
        unit_offset: 0,
    };
    let bases = DebugBases {
        sections,
        endian,
        offset_size: unit_offset_size,
        address_size,
        str_offsets_base,
        addr_base,
    };

    if version >= 5 {
        let Some(format_count) = reader.u8() else {
            return (files, directories);
        };
        let mut directory_formats = Vec::new();
        for _ in 0..format_count {
            let (Some(content), Some(form)) = (reader.uleb(), reader.uleb()) else {
                return (files, directories);
            };
            directory_formats.push((content, u16::try_from(form).ok().unwrap_or(0)));
        }
        let Some(count) = reader.uleb() else {
            return (files, directories);
        };
        if count > MAX_DEBUG_FILES as u64 {
            return (files, directories);
        }
        for _ in 0..count {
            let mut path = None;
            for &(content, form) in &directory_formats {
                let Some(value) = read_form(&mut reader, form, &context, 0) else {
                    return (files, directories);
                };
                let value = resolve_value(value, form, &bases);
                if content == DW_LNCT_PATH {
                    path = value.as_str().map(str::to_string);
                }
            }
            directories.push(path.unwrap_or_default());
        }

        let Some(format_count) = reader.u8() else {
            return (files, directories);
        };
        let mut file_formats = Vec::new();
        for _ in 0..format_count {
            let (Some(content), Some(form)) = (reader.uleb(), reader.uleb()) else {
                return (files, directories);
            };
            file_formats.push((content, u16::try_from(form).ok().unwrap_or(0)));
        }
        let Some(count) = reader.uleb() else {
            return (files, directories);
        };
        if count > MAX_DEBUG_FILES as u64 {
            return (files, directories);
        }
        for _ in 0..count {
            let mut path = None;
            let mut directory = 0u64;
            for &(content, form) in &file_formats {
                let Some(value) = read_form(&mut reader, form, &context, 0) else {
                    return (files, directories);
                };
                let value = resolve_value(value, form, &bases);
                match content {
                    DW_LNCT_PATH => path = value.as_str().map(str::to_string),
                    DW_LNCT_DIRECTORY_INDEX => directory = value.as_u64().unwrap_or(0),
                    _ => {}
                }
            }
            let name = path.unwrap_or_default();
            let directory = directories
                .get(usize::try_from(directory).unwrap_or(usize::MAX))
                .map(String::as_str)
                .unwrap_or("");
            files.push(join_path(directory, &name));
        }
    } else {
        directories.push(comp_dir.unwrap_or("").to_string());
        loop {
            let Some(directory) = reader.cstr(MAX_NAME) else {
                return (files, directories);
            };
            if directory.is_empty() {
                break;
            }
            if directories.len() >= MAX_DEBUG_FILES {
                return (files, directories);
            }
            directories.push(directory);
        }
        // DWARF 2-4 file indices start at 1.
        files.push(String::new());
        loop {
            let Some(name) = reader.cstr(MAX_NAME) else {
                return (files, directories);
            };
            if name.is_empty() {
                break;
            }
            let Some(directory_index) = reader.uleb() else {
                return (files, directories);
            };
            if reader.uleb().is_none() || reader.uleb().is_none() {
                return (files, directories);
            }
            if files.len() >= MAX_DEBUG_FILES {
                return (files, directories);
            }
            let directory = directories
                .get(usize::try_from(directory_index).unwrap_or(usize::MAX))
                .map(String::as_str)
                .unwrap_or("");
            files.push(join_path(directory, &name));
        }
    }

    if reader.seek(program_start).is_none() {
        return (files, directories);
    }
    let mut state = LineState::new(default_is_stmt != 0);
    while reader.offset < unit_end {
        if lines.len() >= MAX_DEBUG_LINE_ENTRIES {
            break;
        }
        let Some(opcode) = reader.u8() else { break };
        if opcode >= opcode_base {
            let adjusted = u32::from(opcode - opcode_base);
            let advance = u64::from(adjusted / u32::from(line_range));
            advance_address(&mut state, advance, min_inst_length, max_ops);
            let line_advance = i64::from(line_base) + i64::from(adjusted % u32::from(line_range));
            state.line = add_line(state.line, line_advance);
            emit_line_row(&state, &files, lines);
            state.discriminator = 0;
            state.basic_block = false;
            state.prologue_end = false;
            state.epilogue_begin = false;
            continue;
        }
        match opcode {
            0 => {
                let Some(length) = reader.uleb() else { break };
                if length == 0 {
                    break;
                }
                let Some(next) = reader
                    .offset
                    .checked_add(to_usize(length).unwrap_or(usize::MAX))
                else {
                    break;
                };
                if next > unit_end {
                    break;
                }
                let Some(sub_opcode) = reader.u8() else { break };
                match sub_opcode {
                    1 => {
                        state.end_sequence = true;
                        emit_line_row(&state, &files, lines);
                        state = LineState::new(default_is_stmt != 0);
                    }
                    2 => {
                        let Some(address) = reader.uint(address_size as usize) else {
                            break;
                        };
                        state.address = address;
                        state.op_index = 0;
                    }
                    3 => {
                        let Some(name) = reader.cstr(MAX_NAME) else {
                            break;
                        };
                        let Some(directory_index) = reader.uleb() else {
                            break;
                        };
                        if reader.uleb().is_none() || reader.uleb().is_none() {
                            break;
                        }
                        if files.len() < MAX_DEBUG_FILES {
                            let directory = directories
                                .get(usize::try_from(directory_index).unwrap_or(usize::MAX))
                                .map(String::as_str)
                                .unwrap_or("");
                            files.push(join_path(directory, &name));
                        }
                    }
                    4 => {
                        let Some(discriminator) = reader.uleb() else {
                            break;
                        };
                        state.discriminator = u32::try_from(discriminator).unwrap_or(u32::MAX);
                    }
                    _ => {}
                }
                if reader.offset > next || reader.seek(next).is_none() {
                    break;
                }
            }
            1 => {
                emit_line_row(&state, &files, lines);
                state.discriminator = 0;
                state.basic_block = false;
                state.prologue_end = false;
                state.epilogue_begin = false;
            }
            2 => {
                let Some(advance) = reader.uleb() else { break };
                advance_address(&mut state, advance, min_inst_length, max_ops);
            }
            3 => {
                let Some(delta) = reader.sleb() else { break };
                state.line = add_line(state.line, delta);
            }
            4 => {
                let Some(file) = reader.uleb() else { break };
                state.file = file;
            }
            5 => {
                let Some(column) = reader.uleb() else { break };
                state.column = column;
            }
            6 => state.is_stmt = !state.is_stmt,
            7 => state.basic_block = true,
            8 => {
                let advance = u64::from((255 - opcode_base) / line_range);
                advance_address(&mut state, advance, min_inst_length, max_ops);
            }
            9 => {
                let Some(advance) = reader.u16() else { break };
                state.address = state.address.wrapping_add(u64::from(advance));
                state.op_index = 0;
            }
            10 => state.prologue_end = true,
            11 => state.epilogue_begin = true,
            12 => {
                let Some(isa) = reader.uleb() else { break };
                state.isa = isa;
            }
            other => {
                let count = standard_lengths
                    .get(other as usize - 1)
                    .copied()
                    .unwrap_or(0);
                for _ in 0..count {
                    if reader.uleb().is_none() {
                        break;
                    }
                }
            }
        }
    }
    (files, directories)
}

fn find_rnglists_contribution(data: &[u8], endian: Endian, base: u64) -> Option<usize> {
    let mut offset = 0usize;
    while offset < data.len() {
        let mut reader = DwarfReader::at(data, offset, endian)?;
        let (length, offset_size) = read_initial_length(&mut reader)?;
        let end = reader.offset.checked_add(to_usize(length)?)?;
        if end > data.len() {
            return None;
        }
        let _version = reader.u16()?;
        let _address_size = reader.u8()?;
        let _segment_selector_size = reader.u8()?;
        let count = reader.u32()?;
        let offsets_start = reader.offset as u64;
        let offsets_end =
            offsets_start.checked_add(u64::from(count).checked_mul(u64::from(offset_size))?)?;
        if base >= offsets_start && base < offsets_end {
            return Some(offset);
        }
        offset = end;
    }
    None
}

/// The contribution start and offset table start for a DWARF 5 range list.
fn rnglists_offset_table(data: &[u8], endian: Endian, base: Option<u64>) -> Option<(usize, u64)> {
    if let Some(base) = base
        && let Some(contribution) = find_rnglists_contribution(data, endian, base)
    {
        return Some((contribution, base));
    }
    let mut reader = DwarfReader::at(data, 0, endian)?;
    let _length = read_initial_length(&mut reader)?;
    let _version = reader.u16()?;
    let _address_size = reader.u8()?;
    let _segment_selector_size = reader.u8()?;
    let _count = reader.u32()?;
    Some((0, reader.offset as u64))
}

#[allow(clippy::too_many_arguments)]
fn parse_ranges(
    sections: &DebugSections<'_>,
    endian: Endian,
    version: u16,
    address_size: u8,
    offset_size: u8,
    form: u16,
    value: u64,
    base_address: u64,
    rnglists_base: Option<u64>,
    addr_base: u64,
) -> Vec<(u64, u64)> {
    let mut ranges = Vec::new();
    let use_rnglists = form == 0x23 || (form == 0x17 && version >= 5);
    if use_rnglists {
        let data = sections.rnglists;
        let list_offset = if form == 0x23 {
            let Some((contribution, table)) = rnglists_offset_table(data, endian, rnglists_base)
            else {
                return ranges;
            };
            let Some(entry) = table.checked_add(value.saturating_mul(u64::from(offset_size)))
            else {
                return ranges;
            };
            let Some(stored) = read_uint_at(data, entry, offset_size, endian) else {
                return ranges;
            };
            (contribution as u64).saturating_add(stored)
        } else {
            value
        };
        let Some(start) = to_usize(list_offset) else {
            return ranges;
        };
        let Some(mut reader) = DwarfReader::at(data, start, endian) else {
            return ranges;
        };
        let bases = DebugBases {
            sections,
            endian,
            offset_size,
            address_size,
            str_offsets_base: 0,
            addr_base,
        };
        let mut base = base_address;
        while ranges.len() < MAX_DEBUG_RANGES {
            let Some(kind) = reader.u8() else { break };
            match kind {
                0 => break,
                1 => {
                    let Some(index) = reader.uleb() else { break };
                    if let Some(address) = resolve_address_index(index, &bases) {
                        base = address;
                    }
                }
                2 => {
                    let (Some(start), Some(end)) = (reader.uleb(), reader.uleb()) else {
                        break;
                    };
                    let (Some(start), Some(end)) = (
                        resolve_address_index(start, &bases),
                        resolve_address_index(end, &bases),
                    ) else {
                        break;
                    };
                    ranges.push((start, end));
                }
                3 => {
                    let (Some(start), Some(length)) = (reader.uleb(), reader.uleb()) else {
                        break;
                    };
                    let Some(start) = resolve_address_index(start, &bases) else {
                        break;
                    };
                    ranges.push((start, start.wrapping_add(length)));
                }
                4 => {
                    let (Some(begin), Some(end)) = (reader.uleb(), reader.uleb()) else {
                        break;
                    };
                    ranges.push((base.wrapping_add(begin), base.wrapping_add(end)));
                }
                5 => {
                    let Some(address) = reader.uint(address_size as usize) else {
                        break;
                    };
                    base = address;
                }
                6 => {
                    let (Some(start), Some(end)) = (
                        reader.uint(address_size as usize),
                        reader.uint(address_size as usize),
                    ) else {
                        break;
                    };
                    ranges.push((start, end));
                }
                7 => {
                    let Some(start) = reader.uint(address_size as usize) else {
                        break;
                    };
                    let Some(length) = reader.uleb() else { break };
                    ranges.push((start, start.wrapping_add(length)));
                }
                _ => break,
            }
        }
    } else {
        let data = sections.ranges;
        let Some(start) = to_usize(value) else {
            return ranges;
        };
        let Some(mut reader) = DwarfReader::at(data, start, endian) else {
            return ranges;
        };
        let max = if address_size >= 8 {
            u64::MAX
        } else {
            (1u64 << (u32::from(address_size) * 8)) - 1
        };
        let mut base = base_address;
        while ranges.len() < MAX_DEBUG_RANGES {
            let (Some(begin), Some(end)) = (
                reader.uint(address_size as usize),
                reader.uint(address_size as usize),
            ) else {
                break;
            };
            if begin == 0 && end == 0 {
                break;
            }
            if begin == max {
                base = end;
                continue;
            }
            ranges.push((base.wrapping_add(begin), base.wrapping_add(end)));
        }
    }
    ranges
}

fn resolve_die_name(
    units: &[CompileUnit],
    index: &HashMap<u64, (usize, usize)>,
    offset: u64,
    depth: u32,
) -> Option<String> {
    if depth > MAX_DEBUG_ORIGIN_DEPTH {
        return None;
    }
    let &(unit_index, die_index) = index.get(&offset)?;
    let die = units.get(unit_index)?.dies.get(die_index)?;
    for name in [DW_AT_NAME, DW_AT_LINKAGE_NAME, DW_AT_MIPS_LINKAGE_NAME] {
        if let Some(text) = die.attribute_value(name).and_then(DebugValue::as_str)
            && !text.is_empty()
        {
            return Some(text.to_string());
        }
    }
    for link in [DW_AT_ABSTRACT_ORIGIN, DW_AT_SPECIFICATION] {
        if let Some(target) = die.reference(link)
            && let Some(name) = resolve_die_name(units, index, target, depth + 1)
        {
            return Some(name);
        }
    }
    None
}

fn resolve_attribute(
    units: &[CompileUnit],
    index: &HashMap<u64, (usize, usize)>,
    offset: u64,
    name: u16,
    depth: u32,
) -> Option<(usize, DebugValue)> {
    if depth > MAX_DEBUG_ORIGIN_DEPTH {
        return None;
    }
    let &(unit_index, die_index) = index.get(&offset)?;
    let die = units.get(unit_index)?.dies.get(die_index)?;
    if let Some(attribute) = die.attribute(name) {
        return Some((unit_index, attribute.value.clone()));
    }
    for link in [DW_AT_ABSTRACT_ORIGIN, DW_AT_SPECIFICATION] {
        if let Some(target) = die.reference(link)
            && let Some(found) = resolve_attribute(units, index, target, name, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

#[derive(Clone, Copy, Default)]
struct UnitBases {
    addr_base: u64,
    rnglists_base: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
fn extract_function(
    unit: &CompileUnit,
    unit_index: usize,
    unit_bases: UnitBases,
    die: &DebugDie,
    die_index: usize,
    units: &[CompileUnit],
    index: &HashMap<u64, (usize, usize)>,
    params: &HashMap<usize, Vec<String>>,
    sections: &DebugSections<'_>,
    endian: Endian,
    functions: &mut Vec<DebugFunction>,
) {
    let name = resolve_die_name(units, index, die.offset, 0).unwrap_or_default();
    let mut ranges = Vec::new();
    if let Some((low, high)) = die.pc_range()
        && high > low
    {
        ranges.push((low, high));
    }
    if ranges.is_empty()
        && let Some(attribute) = die.attribute(DW_AT_RANGES)
    {
        let value = attribute.value.as_u64().unwrap_or(0);
        ranges = parse_ranges(
            sections,
            endian,
            unit.version,
            unit.address_size,
            unit.offset_size,
            attribute.form,
            value,
            unit.low_pc.unwrap_or(0),
            unit_bases.rnglists_base,
            unit_bases.addr_base,
        );
    }
    if ranges.is_empty() {
        return;
    }
    let direct = |name: u16| {
        die.attribute(name)
            .map(|attribute| (unit_index, attribute.value.clone()))
    };
    // The instance's own declaration wins, then its call site, then the
    // declaration inherited through an abstract origin or specification.
    let decl_file = direct(DW_AT_DECL_FILE)
        .or_else(|| direct(DW_AT_CALL_FILE))
        .or_else(|| resolve_attribute(units, index, die.offset, DW_AT_DECL_FILE, 0))
        .and_then(|(owner, value)| {
            value
                .as_u64()
                .and_then(|file| units.get(owner)?.file(file).map(str::to_string))
        });
    let decl_line = direct(DW_AT_DECL_LINE)
        .or_else(|| direct(DW_AT_CALL_LINE))
        .or_else(|| resolve_attribute(units, index, die.offset, DW_AT_DECL_LINE, 0))
        .and_then(|(_, value)| value.as_u64())
        .map(|line| u32::try_from(line).unwrap_or(u32::MAX))
        .unwrap_or(0);
    let params = params.get(&die_index).cloned().unwrap_or_default();
    for (low_pc, high_pc) in ranges {
        if functions.len() >= MAX_DEBUG_FUNCTIONS {
            break;
        }
        functions.push(DebugFunction {
            name: name.clone(),
            low_pc,
            high_pc,
            decl_file: decl_file.clone(),
            decl_line,
            params: params.clone(),
        });
    }
}

fn parse_debug_sections(sections: &DebugSections<'_>, endian: Endian) -> DebugInfo {
    let mut units: Vec<CompileUnit> = Vec::new();
    let mut unit_bases_list: Vec<UnitBases> = Vec::new();
    let mut lines: Vec<LineEntry> = Vec::new();
    let mut counters = DebugCounters::default();
    let mut abbrev_cache: HashMap<u64, HashMap<u64, Abbrev>> = HashMap::new();
    let mut abbrev_budget = MAX_DEBUG_ABBREVIATIONS;

    let info = sections.info;
    let mut offset = 0usize;
    while offset < info.len() && units.len() < MAX_DEBUG_UNITS {
        if counters.dies >= MAX_DEBUG_DIES {
            break;
        }
        let Some(mut probe) = DwarfReader::at(info, offset, endian) else {
            break;
        };
        let Some((unit_length, offset_size)) = read_initial_length(&mut probe) else {
            break;
        };
        if unit_length == 0 {
            offset = probe.offset;
            continue;
        }
        let Some(unit_end) = probe
            .offset
            .checked_add(to_usize(unit_length).unwrap_or(usize::MAX))
        else {
            break;
        };
        if unit_end > info.len() {
            break;
        }
        let unit_start = offset;
        offset = unit_end;
        let Some(mut reader) = DwarfReader::at(&info[..unit_end], probe.offset, endian) else {
            continue;
        };
        let Some(version) = reader.u16() else {
            continue;
        };
        if !(2..=5).contains(&version) {
            continue;
        }
        let unit_type;
        let address_size;
        let abbrev_offset;
        if version >= 5 {
            let Some(kind) = reader.u8() else { continue };
            unit_type = kind;
            let Some(size) = reader.u8() else { continue };
            address_size = size;
            let Some(abbrev) = reader.uint(offset_size as usize) else {
                continue;
            };
            abbrev_offset = abbrev;
            let extra_header = match unit_type {
                DW_UT_TYPE | DW_UT_SPLIT_TYPE => Some(8 + offset_size as usize),
                DW_UT_SKELETON | DW_UT_SPLIT_COMPILE => Some(8),
                _ => None,
            };
            if let Some(size) = extra_header
                && reader.skip(size).is_none()
            {
                continue;
            }
        } else {
            unit_type = 0;
            let Some(abbrev) = reader.uint(offset_size as usize) else {
                continue;
            };
            abbrev_offset = abbrev;
            let Some(size) = reader.u8() else { continue };
            address_size = size;
        }
        if address_size == 0 || address_size > 8 {
            continue;
        }
        let header_end = reader.offset;
        let abbrevs = abbrev_cache.entry(abbrev_offset).or_insert_with(|| {
            parse_abbrev_table(sections.abbrev, abbrev_offset, endian, &mut abbrev_budget)
        });
        if abbrevs.is_empty() {
            continue;
        }
        let context = UnitContext {
            sections,
            endian,
            address_size,
            offset_size,
            version,
            unit_offset: unit_start as u64,
        };
        let dies = parse_die_stream(
            &info[..unit_end],
            header_end,
            &context,
            abbrevs,
            &mut counters,
        );
        if dies.is_empty() {
            continue;
        }
        let mut unit = CompileUnit {
            offset: unit_start as u64,
            length: unit_length,
            version,
            unit_type,
            address_size,
            offset_size,
            abbrev_offset,
            dies,
            ..CompileUnit::default()
        };
        let (str_offsets_base, addr_base, rnglists_base) = {
            let root = &unit.dies[0];
            (
                root.attribute_value(DW_AT_STR_OFFSETS_BASE)
                    .and_then(DebugValue::as_u64)
                    .unwrap_or(0),
                root.attribute_value(DW_AT_ADDR_BASE)
                    .and_then(DebugValue::as_u64)
                    .unwrap_or(0),
                root.attribute_value(DW_AT_RNGLISTS_BASE)
                    .and_then(DebugValue::as_u64),
            )
        };
        let bases = DebugBases {
            sections,
            endian,
            offset_size,
            address_size,
            str_offsets_base,
            addr_base,
        };
        for die in &mut unit.dies {
            for attribute in &mut die.attributes {
                let DebugValue::Index(index) = &attribute.value else {
                    continue;
                };
                let index = *index;
                if is_string_index_form(attribute.form)
                    && let Some(text) = resolve_string_index(index, &bases)
                {
                    attribute.value = DebugValue::String(text);
                } else if is_address_index_form(attribute.form)
                    && let Some(address) = resolve_address_index(index, &bases)
                {
                    attribute.value = DebugValue::Address(address);
                }
            }
        }
        let (name, producer, comp_dir, low_pc, stmt_list) = {
            let root = &unit.dies[0];
            (
                root.attribute_value(DW_AT_NAME)
                    .and_then(DebugValue::as_str)
                    .map(str::to_string),
                root.attribute_value(DW_AT_PRODUCER)
                    .and_then(DebugValue::as_str)
                    .map(str::to_string),
                root.attribute_value(DW_AT_COMP_DIR)
                    .and_then(DebugValue::as_str)
                    .map(str::to_string),
                root.low_pc(),
                root.attribute_value(DW_AT_STMT_LIST)
                    .and_then(DebugValue::as_u64),
            )
        };
        unit.name = name;
        unit.producer = producer;
        unit.comp_dir = comp_dir;
        unit.low_pc = low_pc;
        unit.stmt_list = stmt_list;
        if let Some(stmt_list) = stmt_list {
            let (files, directories) = parse_line_table(
                sections,
                endian,
                stmt_list,
                address_size,
                offset_size,
                unit.comp_dir.as_deref(),
                str_offsets_base,
                addr_base,
                &mut lines,
            );
            unit.files = files;
            unit.directories = directories;
        }
        units.push(unit);
        unit_bases_list.push(UnitBases {
            addr_base,
            rnglists_base,
        });
    }

    let mut index: HashMap<u64, (usize, usize)> = HashMap::new();
    for (unit_index, unit) in units.iter().enumerate() {
        for (die_index, die) in unit.dies.iter().enumerate() {
            index.entry(die.offset).or_insert((unit_index, die_index));
        }
    }
    let mut functions: Vec<DebugFunction> = Vec::new();
    for (unit_index, unit) in units.iter().enumerate() {
        let mut params: HashMap<usize, Vec<String>> = HashMap::new();
        for die in &unit.dies {
            if die.tag != DW_TAG_FORMAL_PARAMETER {
                continue;
            }
            let Some(parent) = die.parent else { continue };
            let Some(name) = resolve_die_name(&units, &index, die.offset, 0) else {
                continue;
            };
            let names = params.entry(parent).or_default();
            if names.len() < MAX_DEBUG_PARAMS {
                names.push(name);
            }
        }
        let unit_bases = unit_bases_list.get(unit_index).copied().unwrap_or_default();
        for (die_index, die) in unit.dies.iter().enumerate() {
            if functions.len() >= MAX_DEBUG_FUNCTIONS {
                break;
            }
            if die.tag != DW_TAG_SUBPROGRAM && die.tag != DW_TAG_INLINED_SUBROUTINE {
                continue;
            }
            extract_function(
                unit,
                unit_index,
                unit_bases,
                die,
                die_index,
                &units,
                &index,
                &params,
                sections,
                endian,
                &mut functions,
            );
        }
    }

    DebugInfo {
        units,
        functions,
        lines,
    }
}
