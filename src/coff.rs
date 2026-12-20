//! COFF object files and executables: System V COFF (which includes Windows
//! `.obj` files), MIPS and Alpha ECOFF, and AIX XCOFF.
//!
//! Layouts follow binutils' `include/coff/` headers. Every offset and count is
//! checked against the input, so a truncated or hostile file returns a
//! [`CoffError`] instead of panicking.

use std::fmt;

use crate::disasm::{self, Arch, Decoder, Endian, Instruction};

/// Largest section count accepted.
pub const MAX_SECTIONS: usize = 4096;
/// Symbols kept from one file; the rest of a larger table is not listed.
pub const MAX_SYMBOLS: usize = 200_000;
/// Longest symbol or section name read from a string table.
const MAX_NAME_BYTES: usize = 4096;

/// Size of a COFF or XCOFF symbol table entry.
const SYMBOL_BYTES: usize = 18;

const FLAG_EXECUTABLE: u16 = 0x0002;
const SECTION_TEXT: u32 = 0x20;

const CLASS_EXTERNAL: u8 = 2;
const CLASS_FILE: u8 = 103;
const CLASS_AIX_WEAK_EXTERNAL: u8 = 111;
const CLASS_WEAK_EXTERNAL: u8 = 127;
/// XCOFF storage classes with this bit keep their names in `.debug`.
const CLASS_DEBUG_BIT: u8 = 0x80;

/// Which branch of the COFF family a file belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    Coff,
    Ecoff,
    Xcoff,
}

impl Flavor {
    pub fn name(self) -> &'static str {
        match self {
            Flavor::Coff => "COFF",
            Flavor::Ecoff => "ECOFF",
            Flavor::Xcoff => "XCOFF",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    I386,
    X86_64,
    Arm,
    ArmThumb,
    Arm64,
    M68k,
    Mips,
    Alpha,
    Rs6000,
    PowerPc64,
}

impl Machine {
    pub fn name(self) -> &'static str {
        match self {
            Machine::I386 => "x86",
            Machine::X86_64 => "x86-64",
            Machine::Arm => "ARM",
            Machine::ArmThumb => "ARM Thumb-2",
            Machine::Arm64 => "AArch64",
            Machine::M68k => "Motorola 68000",
            Machine::Mips => "MIPS",
            Machine::Alpha => "Alpha",
            Machine::Rs6000 => "PowerPC (RS/6000)",
            Machine::PowerPc64 => "PowerPC 64-bit",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub address: u64,
    pub size: u64,
    /// Where the contents start in the file; 0 when the file holds none.
    pub file_offset: u64,
    pub relocations: u32,
    pub flags: u32,
    pub is_code: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    /// The section it belongs to, or `*UND*`, `*ABS*`, `*COM*`, `*DEBUG*`.
    pub section: String,
    pub global: bool,
    /// What it names, such as `function` or `file`; empty when unsaid.
    pub kind: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coff {
    pub flavor: Flavor,
    pub machine: Machine,
    pub endian: Endian,
    /// 64-bit headers: Alpha ECOFF and 64-bit XCOFF.
    pub wide: bool,
    pub magic: u16,
    /// Seconds since the Unix epoch; 0 when the linker did not set it.
    pub timestamp: u32,
    pub flags: u16,
    /// Start address of an executable. In XCOFF it is the address of the
    /// entry function's descriptor.
    pub entry: Option<u64>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoffError {
    /// The magic number is none of the known ones.
    NotCoff,
    /// An Alpha ECOFF file in Digital's compressed form.
    Compressed,
    /// A structure reaches past the end of the file.
    Truncated(&'static str),
    /// A header field holds a value no real file has.
    Invalid(&'static str),
}

impl fmt::Display for CoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoffError::NotCoff => f.write_str("not a COFF, ECOFF or XCOFF file"),
            CoffError::Compressed => f.write_str("compressed Alpha ECOFF is not supported"),
            CoffError::Truncated(what) => write!(f, "truncated {what}"),
            CoffError::Invalid(what) => write!(f, "invalid {what}"),
        }
    }
}

impl std::error::Error for CoffError {}

/// Bounds-checked reads in the file's byte order.
#[derive(Clone, Copy)]
struct Input<'a> {
    bytes: &'a [u8],
    endian: Endian,
}

impl<'a> Input<'a> {
    fn slice(
        self,
        offset: usize,
        length: usize,
        what: &'static str,
    ) -> Result<&'a [u8], CoffError> {
        offset
            .checked_add(length)
            .and_then(|end| self.bytes.get(offset..end))
            .ok_or(CoffError::Truncated(what))
    }

    fn number(self, offset: usize, length: usize, what: &'static str) -> Result<u64, CoffError> {
        let field = self.slice(offset, length, what)?;
        let add = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
        Ok(match self.endian {
            Endian::Big => field.iter().fold(0, add),
            Endian::Little => field.iter().rev().fold(0, add),
        })
    }

    fn u8(self, offset: usize, what: &'static str) -> Result<u8, CoffError> {
        Ok(self.slice(offset, 1, what)?[0])
    }

    fn u16(self, offset: usize, what: &'static str) -> Result<u16, CoffError> {
        Ok(self.number(offset, 2, what)? as u16)
    }

    fn u32(self, offset: usize, what: &'static str) -> Result<u32, CoffError> {
        Ok(self.number(offset, 4, what)? as u32)
    }

    /// A 4-byte field in 32-bit layouts, 8 bytes in 64-bit ones.
    fn word(self, offset: usize, wide: bool, what: &'static str) -> Result<u64, CoffError> {
        self.number(offset, if wide { 8 } else { 4 }, what)
    }

    fn offset(self, offset: usize, wide: bool, what: &'static str) -> Result<usize, CoffError> {
        usize::try_from(self.word(offset, wide, what)?).map_err(|_| CoffError::Truncated(what))
    }

    fn count(self, offset: usize, what: &'static str) -> Result<usize, CoffError> {
        Ok(self.u32(offset, what)? as usize)
    }

    /// A table of `count` entries of `size` bytes, all inside the file.
    fn table(
        self,
        offset: usize,
        count: usize,
        size: usize,
        what: &'static str,
    ) -> Result<&'a [u8], CoffError> {
        let length = count.checked_mul(size).ok_or(CoffError::Truncated(what))?;
        if length == 0 {
            return Ok(&[]);
        }
        self.slice(offset, length, what)
    }
}

/// The name of a symbol that keeps it in the string table. Offsets count from
/// the table's length field, so 0 stands for no name.
fn long_name(strings: &[u8], offset: usize) -> String {
    match offset {
        0 => String::new(),
        _ => name_at(strings, offset),
    }
}

/// The NUL-terminated name at `offset` of a string table.
fn name_at(strings: &[u8], offset: usize) -> String {
    let rest = strings.get(offset..).unwrap_or_default();
    let rest = &rest[..rest.len().min(MAX_NAME_BYTES)];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

/// Recognise the magic number, which also tells the byte order.
fn detect(bytes: &[u8]) -> Result<(Flavor, Machine, Endian, bool), CoffError> {
    let &[first, second, ..] = bytes else {
        return Err(CoffError::NotCoff);
    };
    let big = match u16::from_be_bytes([first, second]) {
        0x0140 | 0x0160 | 0x0163 | 0x0180 => Some((Flavor::Ecoff, Machine::Mips, false)),
        0x01D8 | 0x01DD | 0x01DF => Some((Flavor::Xcoff, Machine::Rs6000, false)),
        0x01EF | 0x01F7 => Some((Flavor::Xcoff, Machine::PowerPc64, true)),
        0x0150..=0x0152 => Some((Flavor::Coff, Machine::M68k, false)),
        _ => None,
    };
    if let Some((flavor, machine, wide)) = big {
        return Ok((flavor, machine, Endian::Big, wide));
    }
    let (flavor, machine, wide) = match u16::from_le_bytes([first, second]) {
        0x0142 | 0x0162 | 0x0166 | 0x0180 => (Flavor::Ecoff, Machine::Mips, false),
        0x0183 | 0x0185 => (Flavor::Ecoff, Machine::Alpha, true),
        0x0188 => return Err(CoffError::Compressed),
        0x014C => (Flavor::Coff, Machine::I386, false),
        0x8664 => (Flavor::Coff, Machine::X86_64, false),
        0x01C0 => (Flavor::Coff, Machine::Arm, false),
        0x01C4 => (Flavor::Coff, Machine::ArmThumb, false),
        0xAA64 => (Flavor::Coff, Machine::Arm64, false),
        _ => return Err(CoffError::NotCoff),
    };
    Ok((flavor, machine, Endian::Little, wide))
}

impl Coff {
    pub fn parse(bytes: &[u8]) -> Result<Self, CoffError> {
        let (flavor, machine, endian, wide) = detect(bytes)?;
        let input = Input { bytes, endian };
        let header = "file header";
        let section_count = usize::from(input.u16(2, header)?);
        let timestamp = input.u32(4, header)?;
        let symbol_table = input.offset(8, wide, header)?;
        // 64-bit XCOFF moved the symbol count behind the flags.
        let (count_at, optional_at, header_bytes) = match (flavor, wide) {
            (Flavor::Xcoff, true) => (20, 16, 24),
            (_, true) => (16, 20, 24),
            (_, false) => (12, 16, 20),
        };
        let symbol_count = input.count(count_at, header)?;
        let optional_bytes = usize::from(input.u16(optional_at, header)?);
        let flags = input.u16(optional_at + 2, header)?;
        if section_count == 0 || section_count > MAX_SECTIONS {
            return Err(CoffError::Invalid("section count"));
        }
        let optional = input.slice(header_bytes, optional_bytes, "optional header")?;

        let mut coff = Coff {
            flavor,
            machine,
            endian,
            wide,
            magic: input.u16(0, header)?,
            timestamp,
            flags,
            entry: None,
            sections: Vec::new(),
            symbols: Vec::new(),
        };
        if coff.is_executable() {
            let entry_at = match (flavor, wide) {
                (Flavor::Xcoff, true) => 80,
                (_, true) => 32,
                (_, false) => 16,
            };
            let optional = Input {
                bytes: optional,
                endian,
            };
            coff.entry = optional.word(entry_at, wide, "optional header").ok();
        }

        // The string table follows the symbols; ECOFF has its own tables.
        let strings = match flavor {
            Flavor::Ecoff => &[],
            _ => coff.string_table(input, symbol_table, symbol_count),
        };
        coff.parse_sections(input, header_bytes + optional_bytes, section_count, strings)?;
        if symbol_table != 0 && symbol_count != 0 {
            match flavor {
                Flavor::Ecoff => coff.parse_ecoff_symbols(input, symbol_table)?,
                _ => coff.parse_symbols(input, symbol_table, symbol_count, strings)?,
            }
        }
        Ok(coff)
    }

    fn string_table<'a>(&self, input: Input<'a>, symbols: usize, count: usize) -> &'a [u8] {
        let found = count
            .checked_mul(SYMBOL_BYTES)
            .and_then(|length| symbols.checked_add(length))
            .filter(|_| symbols != 0)
            .and_then(|start| {
                let length = input.u32(start, "string table").ok()? as usize;
                input.slice(start, length, "string table").ok()
            });
        found.unwrap_or_default()
    }

    fn parse_sections(
        &mut self,
        input: Input<'_>,
        start: usize,
        count: usize,
        strings: &[u8],
    ) -> Result<(), CoffError> {
        let what = "section header";
        let (entry_bytes, address_at, size_at, data_at, relocations_at, flags_at) =
            match (self.flavor, self.wide) {
                (Flavor::Xcoff, true) => (72, 16, 24, 32, 56, 64),
                (_, true) => (64, 16, 24, 32, 56, 60),
                (_, false) => (40, 12, 16, 20, 32, 36),
            };
        input.table(start, count, entry_bytes, what)?;
        for index in 0..count {
            let at = start + index * entry_bytes;
            let raw = input.slice(at, 8, what)?;
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            if end == 0 || !raw[..end].iter().all(|b| b.is_ascii_graphic()) {
                return Err(CoffError::Invalid("section name"));
            }
            let mut name = String::from_utf8_lossy(&raw[..end]).into_owned();
            // Windows objects write a long name as `/offset` into the strings.
            if let Some(offset) = name.strip_prefix('/').and_then(|n| n.parse().ok())
                && self.flavor == Flavor::Coff
            {
                name = name_at(strings, offset);
            }
            let size = input.word(at + size_at, self.wide, what)?;
            let file_offset = input.word(at + data_at, self.wide, what)?;
            let relocations = match (self.flavor, self.wide) {
                (Flavor::Xcoff, true) => input.u32(at + relocations_at, what)?,
                _ => u32::from(input.u16(at + relocations_at, what)?),
            };
            let flags = input.u32(at + flags_at, what)?;
            if file_offset != 0
                && file_offset
                    .checked_add(size)
                    .is_none_or(|end| end > input.bytes.len() as u64)
            {
                return Err(CoffError::Truncated("section contents"));
            }
            let is_code = flags & SECTION_TEXT != 0
                || (self.flavor == Flavor::Ecoff && (name == ".init" || name == ".fini"));
            self.sections.push(Section {
                address: input.word(at + address_at, self.wide, what)?,
                name,
                size,
                file_offset,
                relocations,
                flags,
                is_code,
            });
        }
        Ok(())
    }

    fn section_name(&self, number: i16) -> String {
        match number {
            0 => "*UND*".to_string(),
            -1 => "*ABS*".to_string(),
            -2 => "*DEBUG*".to_string(),
            // Numbers count from 1; other negative ones have no section.
            _ => usize::try_from(number)
                .ok()
                .and_then(|number| self.sections.get(number - 1))
                .map_or_else(|| format!("#{number}"), |section| section.name.clone()),
        }
    }

    /// The System V symbol table, shared by COFF and XCOFF.
    fn parse_symbols(
        &mut self,
        input: Input<'_>,
        start: usize,
        count: usize,
        strings: &[u8],
    ) -> Result<(), CoffError> {
        let what = "symbol table";
        input.table(start, count, SYMBOL_BYTES, what)?;
        let debug = self
            .sections
            .iter()
            .find(|section| self.flavor == Flavor::Xcoff && section.name == ".debug")
            .and_then(|section| {
                let offset = usize::try_from(section.file_offset).ok()?;
                let size = usize::try_from(section.size).ok()?;
                input.slice(offset, size, what).ok()
            })
            .unwrap_or_default();
        let mut index = 0;
        while index < count && self.symbols.len() < MAX_SYMBOLS {
            let at = start + index * SYMBOL_BYTES;
            let class = input.u8(at + 16, what)?;
            let aux = usize::from(input.u8(at + 17, what)?);
            let number = input.u16(at + 12, what)? as i16;
            let symbol_type = input.u16(at + 14, what)?;
            // 64-bit XCOFF has no room for a short name in the entry.
            let (value, string_at) = if self.wide {
                (
                    input.word(at, true, what)?,
                    Some(input.count(at + 8, what)?),
                )
            } else {
                let value = u64::from(input.u32(at + 8, what)?);
                let long = input.u32(at, what)? == 0;
                let string_at = long.then(|| input.count(at + 4, what)).transpose()?;
                (value, string_at)
            };
            let name = match string_at {
                Some(offset) if class & CLASS_DEBUG_BIT != 0 && self.flavor == Flavor::Xcoff => {
                    name_at(debug, offset)
                }
                Some(offset) => long_name(strings, offset),
                None => name_at(input.slice(at, 8, what)?, 0),
            };
            let global = matches!(
                class,
                CLASS_EXTERNAL | CLASS_WEAK_EXTERNAL | CLASS_AIX_WEAK_EXTERNAL
            );
            // An undefined global with a size is a common block.
            let section = if number == 0 && global && value != 0 {
                "*COM*".to_string()
            } else {
                self.section_name(number)
            };
            let kind = if class == CLASS_FILE {
                "file"
            } else if symbol_type & 0x30 == 0x20 {
                "function"
            } else if aux != 0 && name == section {
                "section"
            } else {
                ""
            };
            self.symbols.push(Symbol {
                name,
                value,
                section,
                global,
                kind,
            });
            index += 1 + aux;
        }
        Ok(())
    }

    /// ECOFF keeps its symbols behind a symbolic header: external ones in one
    /// table, the rest grouped by source file.
    fn parse_ecoff_symbols(&mut self, input: Input<'_>, header: usize) -> Result<(), CoffError> {
        let what = "symbolic header";
        let wide = self.wide;
        let expected = if wide { 0x1992 } else { 0x7009 };
        if input.u16(header, what)? != expected {
            return Err(CoffError::Invalid("symbolic header magic"));
        }
        // Field positions in the symbolic header, MIPS then Alpha.
        let at = |narrow: usize, alpha: usize| header + if wide { alpha } else { narrow };
        let count = |narrow, alpha| input.count(at(narrow, alpha), what);
        let offset = |narrow, alpha| input.offset(at(narrow, alpha), wide, what);

        let strings_of = |length: usize, start: usize| input.table(start, length, 1, "strings");
        let external_strings = strings_of(count(64, 32)?, offset(68, 112)?)?;
        let local_strings = strings_of(count(56, 28)?, offset(60, 104)?)?;
        let externals = count(88, 44)?;
        let externals_at = offset(92, 136)?;
        let locals = count(32, 16)?;
        let locals_at = offset(36, 80)?;
        let files = count(72, 36)?;
        let files_at = offset(76, 120)?;

        let external_bytes = if wide { 24 } else { 16 };
        let local_bytes = if wide { 16 } else { 12 };
        let file_bytes = if wide { 96 } else { 72 };
        input.table(externals_at, externals, external_bytes, "external symbols")?;
        input.table(locals_at, locals, local_bytes, "local symbols")?;
        input.table(files_at, files, file_bytes, "file descriptors")?;

        for index in 0..externals.min(MAX_SYMBOLS) {
            // MIPS puts the symbol after its file index, Alpha before it.
            let symbol = externals_at + index * external_bytes + if wide { 0 } else { 4 };
            self.push_ecoff_symbol(input, symbol, external_strings, true)?;
        }
        for file in 0..files {
            let descriptor = files_at + file * file_bytes;
            let (strings_at, first_at) = if wide { (36, 40) } else { (8, 16) };
            let strings_base = input.count(descriptor + strings_at, what)?;
            let first = input.count(descriptor + first_at, what)?;
            let number = input.count(descriptor + first_at + 4, what)?;
            if first.checked_add(number).is_none_or(|end| end > locals) {
                return Err(CoffError::Invalid("file descriptor"));
            }
            let strings = local_strings.get(strings_base..).unwrap_or_default();
            for index in first..first + number {
                if self.symbols.len() >= MAX_SYMBOLS {
                    return Ok(());
                }
                let symbol = locals_at + index * local_bytes;
                self.push_ecoff_symbol(input, symbol, strings, false)?;
            }
        }
        Ok(())
    }

    fn push_ecoff_symbol(
        &mut self,
        input: Input<'_>,
        at: usize,
        strings: &[u8],
        global: bool,
    ) -> Result<(), CoffError> {
        let what = "symbol";
        let (name_field, value_field) = if self.wide { (8, 0) } else { (0, 4) };
        let name = input.u32(at + name_field, what)?;
        let value = input.word(at + value_field, self.wide, what)?;
        let bits = input.slice(at + if self.wide { 12 } else { 8 }, 4, what)?;
        // Six bits of type and five of storage class, packed from the top of
        // the word on big-endian machines and from the bottom on the others.
        let (symbol_type, class) = match input.endian {
            Endian::Big => (bits[0] >> 2, (bits[0] & 0x03) << 3 | bits[1] >> 5),
            Endian::Little => (bits[0] & 0x3F, bits[0] >> 6 | (bits[1] & 0x07) << 2),
        };
        let section = match class {
            1 => ".text",
            2 => ".data",
            3 => ".bss",
            4 => "register",
            5 => "*ABS*",
            6 | 21 => "*UND*",
            13 => ".sdata",
            14 => ".sbss",
            15 => ".rdata",
            17 => "*COM*",
            18 => ".scommon",
            22 => ".init",
            24 => ".xdata",
            25 => ".pdata",
            26 => ".fini",
            27 => ".rconst",
            _ => "*DEBUG*",
        };
        let kind = match symbol_type {
            3 => "parameter",
            4 => "local",
            5 => "label",
            6 | 14 => "function",
            7 => "block",
            8 => "end",
            10 => "typedef",
            11 => "file",
            _ => "",
        };
        // An index of all ones means the symbol has no name.
        let name = match name {
            u32::MAX => String::new(),
            offset => name_at(strings, offset as usize),
        };
        self.symbols.push(Symbol {
            name,
            value,
            section: section.to_string(),
            global,
            kind,
        });
        Ok(())
    }

    pub fn is_executable(&self) -> bool {
        self.flags & FLAG_EXECUTABLE != 0
    }

    /// One line naming the format, such as `MIPS ECOFF 32-bit MSB object`.
    pub fn description(&self) -> String {
        format!(
            "{} {} {}-bit {} {}",
            self.machine.name(),
            self.flavor.name(),
            if self.wide || matches!(self.machine, Machine::X86_64 | Machine::Arm64) {
                64
            } else {
                32
            },
            match self.endian {
                Endian::Little => "LSB",
                Endian::Big => "MSB",
            },
            if self.is_executable() {
                "executable"
            } else {
                "object"
            }
        )
    }

    /// The disassembler for this file's code, if there is one.
    pub fn decoder(&self) -> Option<&'static dyn Decoder> {
        let arch = match self.machine {
            Machine::I386 => Arch::I386,
            Machine::X86_64 => Arch::X86_64,
            Machine::Arm | Machine::ArmThumb => {
                if self.endian == Endian::Little {
                    Arch::AArch32
                } else {
                    Arch::AArch32BigEndian
                }
            }
            Machine::Arm64 => {
                if self.endian == Endian::Little {
                    Arch::AArch64
                } else {
                    Arch::AArch64BigEndian
                }
            }
            Machine::Mips if self.endian == Endian::Little => Arch::MipsLittleEndian,
            Machine::Mips => Arch::Mips,
            Machine::Alpha => Arch::Alpha,
            Machine::Rs6000 => {
                if self.endian == Endian::Little {
                    Arch::Ppc32LittleEndian
                } else {
                    Arch::Ppc32
                }
            }
            Machine::PowerPc64 => {
                if self.endian == Endian::Little {
                    Arch::Ppc64LittleEndian
                } else {
                    Arch::Ppc64
                }
            }
            Machine::M68k => return None,
        };
        disasm::decoder_for(arch)
    }

    /// Disassemble at most `limit` instructions of a section of `bytes`.
    ///
    /// A word the decoder does not know is listed as `.word` where all
    /// instructions are four bytes; elsewhere the listing ends there.
    pub fn disassemble(&self, bytes: &[u8], section: &Section, limit: usize) -> Vec<Instruction> {
        let Some(decoder) = self.decoder() else {
            return Vec::new();
        };
        let code = usize::try_from(section.file_offset)
            .ok()
            .filter(|&start| start != 0)
            .and_then(|start| {
                let size = usize::try_from(section.size).ok()?;
                bytes.get(start..start.checked_add(size)?)
            })
            .unwrap_or_default();
        let word: Option<fn([u8; 4]) -> u32> = match (self.machine, self.endian) {
            (Machine::I386 | Machine::X86_64 | Machine::Arm | Machine::ArmThumb, _) => None,
            (_, Endian::Little) => Some(u32::from_le_bytes),
            (_, Endian::Big) => Some(u32::from_be_bytes),
        };
        // An odd address selects Thumb in the AArch32 decoder.
        let thumb = u64::from(self.machine == Machine::ArmThumb);
        disasm::listing(decoder, code, section.address | thumb, word, limit)
    }
}
