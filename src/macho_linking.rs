//! What the dynamic linker reads from a Mach-O image: the export trie, the
//! bindings (chained fixups or the older opcodes), relocations of object files
//! and the images of a kernel collection.
//!
//! Layouts follow Apple's `mach-o/loader.h`, `fixup-chains.h` and `reloc.h`.
//! Every offset is checked against the image.

use std::collections::HashSet;

use crate::macho::{LoadCommand, MachHeader, MachOError, Section, ThinMachO};

/// Entries kept from any one table.
pub const MAX_ENTRIES: usize = 200_000;
const MAX_NAME_BYTES: usize = 4096;
/// Bytes of names kept from any one table: a few opcodes can repeat a long one.
const MAX_TABLE_NAME_BYTES: usize = 64 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub name: String,
    /// Address in the image; 0 for a symbol re-exported from another library.
    pub address: u64,
    pub flags: u64,
}

/// A pointer the dynamic linker fills with the address of a symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub address: u64,
    pub symbol: String,
    /// The library expected to provide it, or a lookup rule such as
    /// `flat-namespace`.
    pub library: String,
    pub addend: i64,
    pub weak: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// Offset in the section.
    pub address: u32,
    pub kind: &'static str,
    pub pc_relative: bool,
    /// The symbol, or `section N` for a relocation against a section.
    pub target: String,
}

/// One image inside a kernel collection (`MH_FILESET`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesetEntry {
    pub name: String,
    pub address: u64,
    pub offset: u64,
}

const TRUNCATED: MachOError = MachOError::DataBeyondFile {
    context: "linking data",
};

/// Reads in the image's byte order.
#[derive(Clone, Copy)]
struct Input<'a> {
    bytes: &'a [u8],
    big_endian: bool,
}

impl<'a> Input<'a> {
    fn of(image: &ThinMachO<'a>) -> Self {
        Self {
            bytes: image.bytes(),
            big_endian: image.is_big_endian(),
        }
    }

    fn slice(self, offset: usize, length: usize) -> Result<&'a [u8], MachOError> {
        offset
            .checked_add(length)
            .and_then(|end| self.bytes.get(offset..end))
            .ok_or(TRUNCATED)
    }

    fn number(self, offset: usize, length: usize) -> Result<u64, MachOError> {
        let field = self.slice(offset, length)?;
        let add = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
        Ok(if self.big_endian {
            field.iter().fold(0, add)
        } else {
            field.iter().rev().fold(0, add)
        })
    }

    fn u16(self, offset: usize) -> Result<u16, MachOError> {
        Ok(self.number(offset, 2)? as u16)
    }

    fn u32(self, offset: usize) -> Result<u32, MachOError> {
        Ok(self.number(offset, 4)? as u32)
    }

    fn u64(self, offset: usize) -> Result<u64, MachOError> {
        self.number(offset, 8)
    }
}

/// The bytes and a position, for the variable-length encodings.
struct Stream<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Stream<'a> {
    fn byte(&mut self) -> Result<u8, MachOError> {
        let byte = *self.bytes.get(self.at).ok_or(TRUNCATED)?;
        self.at += 1;
        Ok(byte)
    }

    fn uleb(&mut self) -> Result<u64, MachOError> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(MachOError::BadLinkingData("number too long"))
    }

    fn sleb(&mut self) -> Result<i64, MachOError> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= i64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                let unused = 64u32.saturating_sub(shift + 7);
                return Ok(value << unused >> unused);
            }
        }
        Err(MachOError::BadLinkingData("number too long"))
    }

    fn name(&mut self) -> Result<String, MachOError> {
        let rest = self.bytes.get(self.at..).ok_or(TRUNCATED)?;
        let end = rest
            .iter()
            .take(MAX_NAME_BYTES)
            .position(|&b| b == 0)
            .ok_or(TRUNCATED)?;
        self.at += end + 1;
        Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
    }
}

fn command<'a>(image: &'a ThinMachO<'_>, kind: u32) -> Option<&'a LoadCommand> {
    image.commands().iter().find(|command| command.cmd == kind)
}

/// The `__LINKEDIT` range a `linkedit_data_command` points at.
fn linkedit<'a>(image: &ThinMachO<'a>, kind: u32) -> Result<Option<&'a [u8]>, MachOError> {
    let Some(command) = command(image, kind) else {
        return Ok(None);
    };
    let input = Input::of(image);
    let offset = input.u32(command.offset + 8)? as usize;
    let size = input.u32(command.offset + 12)? as usize;
    input.slice(offset, size).map(Some)
}

/// The names exported through the export trie.
pub fn exports(image: &ThinMachO<'_>) -> Result<Vec<Export>, MachOError> {
    let trie = match linkedit(image, LoadCommand::LC_DYLD_EXPORTS_TRIE)? {
        Some(trie) => trie,
        None => match image.dyld_info() {
            Some(info) => {
                Input::of(image).slice(info.export_off as usize, info.export_size as usize)?
            }
            None => return Ok(Vec::new()),
        },
    };
    let base = image.segment("__TEXT").map_or(0, |segment| segment.vmaddr);
    let mut found = Vec::new();
    let mut visited = HashSet::new();
    let mut pending = vec![(0usize, String::new())];
    let mut name_bytes = 0;
    while let Some((node, prefix)) = pending.pop() {
        if trie.is_empty() || found.len() >= MAX_ENTRIES {
            break;
        }
        // A node seen before means the trie loops.
        if !visited.insert(node) {
            return Err(MachOError::BadLinkingData("the export trie loops"));
        }
        let mut stream = Stream {
            bytes: trie,
            at: node,
        };
        let terminal = usize::try_from(stream.uleb()?).map_err(|_| TRUNCATED)?;
        let children = stream.at.checked_add(terminal).ok_or(TRUNCATED)?;
        if terminal != 0 {
            let flags = stream.uleb()?;
            // A re-export names another library instead of an address.
            let address = if flags & 0x08 != 0 {
                0
            } else {
                base.wrapping_add(stream.uleb()?)
            };
            found.push(Export {
                name: prefix.clone(),
                address,
                flags,
            });
        }
        stream.at = children;
        for _ in 0..stream.byte()? {
            let edge = stream.name()?;
            let child = usize::try_from(stream.uleb()?).map_err(|_| TRUNCATED)?;
            if prefix.len() + edge.len() > MAX_NAME_BYTES {
                return Err(MachOError::BadLinkingData("export name too long"));
            }
            name_bytes += prefix.len() + edge.len();
            if pending.len() >= MAX_ENTRIES || name_bytes > MAX_TABLE_NAME_BYTES {
                return Err(MachOError::BadLinkingData("the export trie is too wide"));
            }
            pending.push((child, format!("{prefix}{edge}")));
        }
    }
    Ok(found)
}

/// The library an ordinal in a binding stands for.
fn library_name(image: &ThinMachO<'_>, ordinal: i64) -> String {
    match ordinal {
        0 => "this-image".to_string(),
        -1 => "main-executable".to_string(),
        -2 => "flat-namespace".to_string(),
        -3 => "weak-lookup".to_string(),
        _ => usize::try_from(ordinal - 1)
            .ok()
            .and_then(|index| {
                image
                    .dylibs()
                    .iter()
                    .filter(|dylib| !dylib.is_id())
                    .nth(index)
            })
            .map_or_else(|| format!("library {ordinal}"), |dylib| dylib.name.clone()),
    }
}

/// The bindings read so far, bounded by the size of their names.
#[derive(Default)]
struct Found {
    bindings: Vec<Binding>,
    name_bytes: usize,
}

impl Found {
    fn push(&mut self, binding: Binding) -> Result<(), MachOError> {
        self.name_bytes += binding.symbol.len() + binding.library.len();
        if self.name_bytes > MAX_TABLE_NAME_BYTES {
            return Err(MachOError::BadLinkingData("too many bindings"));
        }
        self.bindings.push(binding);
        Ok(())
    }
}

/// Every pointer bound at load time, whichever way the image describes it.
pub fn bindings(image: &ThinMachO<'_>) -> Result<Vec<Binding>, MachOError> {
    if let Some(fixups) = linkedit(image, LoadCommand::LC_DYLD_CHAINED_FIXUPS)? {
        return chained_bindings(image, fixups);
    }
    let Some(info) = image.dyld_info() else {
        return Ok(Vec::new());
    };
    let mut found = Found::default();
    for (offset, size, lazy, weak) in [
        (info.bind_off, info.bind_size, false, false),
        (info.weak_bind_off, info.weak_bind_size, false, true),
        (info.lazy_bind_off, info.lazy_bind_size, true, false),
    ] {
        let opcodes = Input::of(image).slice(offset as usize, size as usize)?;
        opcode_bindings(image, opcodes, lazy, weak, &mut found)?;
    }
    Ok(found.bindings)
}

/// Run one stream of `BIND_OPCODE_*` instructions.
fn opcode_bindings(
    image: &ThinMachO<'_>,
    opcodes: &[u8],
    lazy: bool,
    weak: bool,
    found: &mut Found,
) -> Result<(), MachOError> {
    let pointer = if image.is_64() { 8 } else { 4 };
    let mut stream = Stream {
        bytes: opcodes,
        at: 0,
    };
    let (mut ordinal, mut addend, mut address, mut weak_import) = (0i64, 0i64, 0u64, false);
    let mut symbol = String::new();
    while stream.at < opcodes.len() {
        let byte = stream.byte()?;
        let immediate = byte & 0x0F;
        let (times, skip) = match byte & 0xF0 {
            // Lazy bindings end each entry with it.
            0x00 if lazy => continue,
            0x00 => break,
            0x10 => {
                ordinal = i64::from(immediate);
                continue;
            }
            0x20 => {
                ordinal = i64::try_from(stream.uleb()?).map_err(|_| TRUNCATED)?;
                continue;
            }
            0x30 => {
                // Special ordinals are negative, packed in four bits.
                ordinal = match immediate {
                    0 => 0,
                    value => i64::from((value | 0xF0) as i8),
                };
                continue;
            }
            0x40 => {
                weak_import = immediate & 1 != 0;
                symbol = stream.name()?;
                continue;
            }
            0x50 => continue,
            0x60 => {
                addend = stream.sleb()?;
                continue;
            }
            0x70 => {
                let segment = image
                    .segments()
                    .get(usize::from(immediate))
                    .ok_or(TRUNCATED)?;
                address = segment.vmaddr.wrapping_add(stream.uleb()?);
                continue;
            }
            0x80 => {
                address = address.wrapping_add(stream.uleb()?);
                continue;
            }
            0x90 => (1, 0),
            0xA0 => (1, stream.uleb()?),
            0xB0 => (1, u64::from(immediate) * pointer),
            0xC0 => (stream.uleb()?, stream.uleb()?),
            _ => return Err(MachOError::BadLinkingData("unknown bind opcode")),
        };
        if times > MAX_ENTRIES.saturating_sub(found.bindings.len()) as u64 {
            return Err(MachOError::BadLinkingData("too many bindings"));
        }
        for _ in 0..times {
            found.push(Binding {
                address,
                symbol: symbol.clone(),
                library: library_name(image, ordinal),
                addend,
                weak: weak || weak_import,
            })?;
            address = address.wrapping_add(pointer).wrapping_add(skip);
        }
    }
    Ok(())
}

/// The import a chained bind refers to by number.
struct Import {
    ordinal: i64,
    weak: bool,
    name: String,
    addend: i64,
}

fn imports(fixups: Input<'_>) -> Result<Vec<Import>, MachOError> {
    let table = fixups.u32(8)? as usize;
    let names = fixups.u32(12)? as usize;
    let count = fixups.u32(16)? as usize;
    let format = fixups.u32(20)?;
    let entry_bytes = match format {
        1 => 4,
        2 => 8,
        3 => 16,
        _ => return Err(MachOError::BadLinkingData("unknown import format")),
    };
    if count > MAX_ENTRIES {
        return Err(MachOError::BadLinkingData("too many imports"));
    }
    let mut found = Vec::new();
    for index in 0..count {
        let at = table + index * entry_bytes;
        let (ordinal, weak, name_at, addend) = if format == 3 {
            let value = fixups.u64(at)?;
            (
                i64::from(value as u16 as i16),
                value >> 16 & 1 != 0,
                (value >> 32) as usize,
                fixups.u64(at + 8)? as i64,
            )
        } else {
            let value = fixups.u32(at)?;
            let addend = if format == 2 {
                i64::from(fixups.u32(at + 4)? as i32)
            } else {
                0
            };
            (
                i64::from(value as u8 as i8),
                value >> 8 & 1 != 0,
                (value >> 9) as usize,
                addend,
            )
        };
        let name = Stream {
            bytes: fixups.bytes,
            at: names.checked_add(name_at).ok_or(TRUNCATED)?,
        }
        .name()?;
        found.push(Import {
            ordinal,
            weak,
            name,
            addend,
        });
    }
    Ok(found)
}

fn chained_bindings(image: &ThinMachO<'_>, data: &[u8]) -> Result<Vec<Binding>, MachOError> {
    let file = Input::of(image);
    let fixups = Input {
        bytes: data,
        big_endian: file.big_endian,
    };
    let imports = imports(fixups)?;
    let starts = fixups.u32(4)? as usize;
    let segments = fixups.u32(starts)? as usize;
    let mut found = Found::default();
    // Each pointer of a sound image is on one chain only.
    let mut steps = 0;
    for (index, segment) in image.segments().iter().enumerate().take(segments) {
        let offset = fixups.u32(starts + 4 + 4 * index)? as usize;
        if offset == 0 {
            continue;
        }
        let at = starts + offset;
        let page_size = u64::from(fixups.u16(at + 4)?);
        let format = fixups.u16(at + 6)?;
        let pages = usize::from(fixups.u16(at + 20)?);
        // `(stride, bind bit, next width, ordinal width)` per pointer format.
        let (stride, bind_bit, next_bits, ordinal_bits) = match format {
            2 | 6 => (4, 63, 12, 24),
            1 | 9 => (8, 62, 11, 16),
            12 => (8, 62, 11, 24),
            _ => return Err(MachOError::BadLinkingData("unsupported pointer format")),
        };
        for page in 0..pages {
            let start = fixups.u16(at + 22 + 2 * page)?;
            if start == 0xFFFF {
                continue;
            }
            let mut position = page as u64 * page_size + u64::from(start);
            loop {
                steps += 1;
                if steps > file.bytes.len() / 4 || position >= segment.filesize {
                    return Err(MachOError::BadLinkingData(
                        "a fixup chain leaves its segment",
                    ));
                }
                let location = segment.fileoff.checked_add(position).ok_or(TRUNCATED)?;
                let value = file.u64(usize::try_from(location).map_err(|_| TRUNCATED)?)?;
                // ARM64E marks signed pointers with the top bit, so its bind
                // flag sits one below.
                if value >> bind_bit & 1 != 0 {
                    let ordinal = (value & ((1 << ordinal_bits) - 1)) as usize;
                    let import = imports.get(ordinal).ok_or(TRUNCATED)?;
                    // Unsigned pointers carry a small addend of their own: 8
                    // bits, or 19 signed ones in the ARM64E formats.
                    let inline = match format {
                        2 | 6 => (value >> 24 & 0xFF) as i64,
                        _ if value >> 63 == 0 => (value << 13) as i64 >> 45,
                        _ => 0,
                    };
                    found.push(Binding {
                        address: segment.vmaddr.wrapping_add(position),
                        symbol: import.name.clone(),
                        library: library_name(image, import.ordinal),
                        addend: import.addend.wrapping_add(inline),
                        weak: import.weak,
                    })?;
                }
                let next = value >> 51 & ((1 << next_bits) - 1);
                if next == 0 || found.bindings.len() >= MAX_ENTRIES {
                    break;
                }
                position += next * stride;
            }
        }
    }
    Ok(found.bindings)
}

fn relocation_kind(cpu: u32, kind: u32) -> &'static str {
    const ARM64: [&str; 11] = [
        "UNSIGNED",
        "SUBTRACTOR",
        "BRANCH26",
        "PAGE21",
        "PAGEOFF12",
        "GOT_LOAD_PAGE21",
        "GOT_LOAD_PAGEOFF12",
        "POINTER_TO_GOT",
        "TLVP_LOAD_PAGE21",
        "TLVP_LOAD_PAGEOFF12",
        "ADDEND",
    ];
    const X86_64: [&str; 10] = [
        "UNSIGNED",
        "SIGNED",
        "BRANCH",
        "GOT_LOAD",
        "GOT",
        "SUBTRACTOR",
        "SIGNED_1",
        "SIGNED_2",
        "SIGNED_4",
        "TLV",
    ];
    const GENERIC: [&str; 6] = [
        "VANILLA",
        "PAIR",
        "SECTDIFF",
        "PB_LA_PTR",
        "LOCAL_SECTDIFF",
        "TLV",
    ];
    let names: &[&str] = match cpu {
        MachHeader::CPU_TYPE_ARM64 | MachHeader::CPU_TYPE_ARM64_32 => &ARM64,
        MachHeader::CPU_TYPE_X86_64 => &X86_64,
        _ => &GENERIC,
    };
    names.get(kind as usize).copied().unwrap_or("?")
}

/// The relocation entries of a section of an object file. Entries past the end
/// of the file are left out.
pub fn relocations(image: &ThinMachO<'_>, section: &Section) -> Vec<Relocation> {
    let input = Input::of(image);
    let count = (section.nreloc as usize).min(MAX_ENTRIES);
    let mut found = Vec::new();
    for index in 0..count {
        let at = (section.reloff as usize).saturating_add(index * 8);
        let (Ok(address), Ok(info)) = (input.u32(at), input.u32(at.saturating_add(4))) else {
            break;
        };
        // A scattered entry holds a value instead of a symbol (32-bit only).
        if !image.is_64() && address >> 31 != 0 {
            found.push(Relocation {
                address: address & 0x00FF_FFFF,
                kind: relocation_kind(image.cpu_type(), address >> 24 & 0xF),
                pc_relative: address >> 30 & 1 != 0,
                target: format!("value {info:#x}"),
            });
            continue;
        }
        // The bit fields run the other way round in a big-endian image.
        let (number, pc_relative, external, kind) = if input.big_endian {
            (info >> 8, info >> 7 & 1, info >> 4 & 1, info & 0xF)
        } else {
            (
                info & 0x00FF_FFFF,
                info >> 24 & 1,
                info >> 27 & 1,
                info >> 28,
            )
        };
        let target = if external != 0 {
            image
                .symbols()
                .get(number as usize)
                .map_or_else(|| format!("symbol {number}"), |symbol| symbol.name.clone())
        } else {
            format!("section {number}")
        };
        found.push(Relocation {
            address,
            kind: relocation_kind(image.cpu_type(), kind),
            pc_relative: pc_relative != 0,
            target,
        });
    }
    found
}

/// The images a kernel collection holds.
pub fn fileset_entries(image: &ThinMachO<'_>) -> Result<Vec<FilesetEntry>, MachOError> {
    let input = Input::of(image);
    let mut found = Vec::new();
    for command in image
        .commands()
        .iter()
        .filter(|command| command.cmd == LoadCommand::LC_FILESET_ENTRY)
    {
        let name_at = input.u32(command.offset + 24)? as usize;
        if name_at >= command.cmdsize as usize {
            return Err(TRUNCATED);
        }
        let name = Stream {
            bytes: input.slice(command.offset, command.cmdsize as usize)?,
            at: name_at,
        }
        .name()?;
        found.push(FilesetEntry {
            name,
            address: input.u64(command.offset + 8)?,
            offset: input.u64(command.offset + 16)?,
        });
    }
    Ok(found)
}
