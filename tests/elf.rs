//! Tests for the ELF parser.
//!
//! The fixtures are hand-built images: an ELF64 little-endian executable with
//! program headers, symbols, a dynamic section and notes, and an ELF32
//! big-endian relocatable object. Every field is written at a fixed offset, so
//! a parser change that shifts a field shows up as a failed assertion.

use hexcraft::elf::{
    DynamicEntry, Elf, ElfError, Note, Section, Segment, Symbol, machine_name,
    relocation_type_name, section_type_name, segment_type_name,
};

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

fn put_u16(data: &mut [u8], offset: usize, value: u16, order: Order) {
    let bytes = match order {
        Order::Little => value.to_le_bytes(),
        Order::Big => value.to_be_bytes(),
    };
    data[offset..offset + 2].copy_from_slice(&bytes);
}

fn put_u32(data: &mut [u8], offset: usize, value: u32, order: Order) {
    let bytes = match order {
        Order::Little => value.to_le_bytes(),
        Order::Big => value.to_be_bytes(),
    };
    data[offset..offset + 4].copy_from_slice(&bytes);
}

fn put_u64(data: &mut [u8], offset: usize, value: u64, order: Order) {
    let bytes = match order {
        Order::Little => value.to_le_bytes(),
        Order::Big => value.to_be_bytes(),
    };
    data[offset..offset + 8].copy_from_slice(&bytes);
}

/// A NUL-terminated string table that hands out offsets as strings are added.
struct StringTable {
    data: Vec<u8>,
}

impl StringTable {
    fn new() -> Self {
        Self { data: vec![0] }
    }

    fn add(&mut self, text: &str) -> u32 {
        let offset = self.data.len() as u32;
        self.data.extend_from_slice(text.as_bytes());
        self.data.push(0);
        offset
    }
}

// ---------------------------------------------------------------- ELF64 LE

const PHOFF: usize = 0x40;
const PHENT: usize = 56;
const PHNUM: usize = 6;
const INTERP_OFFSET: usize = 0x190;
const INTERP: &[u8] = b"/lib64/ld-linux-x86-64.so.2\0";
const TEXT_OFFSET: usize = 0x200;
const DYNSTR_OFFSET: usize = 0x208;
const DYNSYM_OFFSET: usize = 0x300;
const DYNAMIC_OFFSET: usize = 0x340;
const NOTE_BUILD_ID_OFFSET: usize = 0x3F0;
const NOTE_ABI_OFFSET: usize = 0x408;
const SYMTAB_OFFSET: usize = 0x430;
const STRTAB_OFFSET: usize = 0x460;
const SHSTRTAB_OFFSET: usize = 0x468;
const RELA_OFFSET: usize = 0x4E0;
const COMMENT_OFFSET: usize = 0x510;
const RANDOM_OFFSET: usize = 0x880;
const RANDOM_SIZE: usize = 256;
const SHOFF: usize = 0x540;
const SHENT: usize = 64;
const SHNUM: usize = 13;
const FILE_SIZE: usize = RANDOM_OFFSET + RANDOM_SIZE;
const LOAD_BASE: u64 = 0x400000;

const SH_TEXT: usize = 1;
const SH_DYNSTR: usize = 2;
const SH_DYNSYM: usize = 3;
const SH_DYNAMIC: usize = 4;
const SH_NOTE_BUILD_ID: usize = 5;
const SH_NOTE_ABI: usize = 6;
const SH_SYMTAB: usize = 7;
const SH_STRTAB: usize = 8;
const SH_RELA: usize = 9;
const SH_SHSTRTAB: usize = 10;
const SH_COMMENT: usize = 11;
const SH_RANDOM: usize = 12;

const COMMENT: &[u8] = b"GCC: (GNU) 13.2.0\0clang version 18.1.0\0";

const BUILD_ID: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];

fn put_phdr64(
    data: &mut [u8],
    index: usize,
    p_type: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) {
    let order = Order::Little;
    let base = PHOFF + index * PHENT;
    put_u32(data, base, p_type, order);
    put_u32(data, base + 4, flags, order);
    put_u64(data, base + 8, offset, order);
    put_u64(data, base + 16, vaddr, order);
    put_u64(data, base + 24, vaddr, order);
    put_u64(data, base + 32, filesz, order);
    put_u64(data, base + 40, memsz, order);
    put_u64(data, base + 48, align, order);
}

#[allow(clippy::too_many_arguments)]
fn put_shdr64(
    data: &mut [u8],
    index: usize,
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
) {
    let order = Order::Little;
    let base = SHOFF + index * SHENT;
    put_u32(data, base, name, order);
    put_u32(data, base + 4, sh_type, order);
    put_u64(data, base + 8, flags, order);
    put_u64(data, base + 16, addr, order);
    put_u64(data, base + 24, offset, order);
    put_u64(data, base + 32, size, order);
    put_u32(data, base + 40, link, order);
    put_u32(data, base + 44, info, order);
    put_u64(data, base + 48, addralign, order);
    put_u64(data, base + 56, entsize, order);
}

fn build_elf64() -> Vec<u8> {
    let mut data = vec![0u8; FILE_SIZE];
    let order = Order::Little;

    // ELF identification.
    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // ELFCLASS64
    data[5] = 1; // ELFDATA2LSB
    data[6] = 1; // EV_CURRENT
    data[7] = 0; // ELFOSABI_SYSV
    data[8] = 0; // ABI version

    // ELF header.
    put_u16(&mut data, 16, 2, order); // ET_EXEC
    put_u16(&mut data, 18, 62, order); // EM_X86_64
    put_u32(&mut data, 20, 1, order); // e_version
    put_u64(&mut data, 24, LOAD_BASE + TEXT_OFFSET as u64, order);
    put_u64(&mut data, 32, PHOFF as u64, order);
    put_u64(&mut data, 40, SHOFF as u64, order);
    put_u32(&mut data, 48, 0, order); // e_flags
    put_u16(&mut data, 52, 64, order);
    put_u16(&mut data, 54, PHENT as u16, order);
    put_u16(&mut data, 56, PHNUM as u16, order);
    put_u16(&mut data, 58, SHENT as u16, order);
    put_u16(&mut data, 60, SHNUM as u16, order);
    put_u16(&mut data, 62, SH_SHSTRTAB as u16, order);

    // Program headers: an RX load, a W+X load, DYNAMIC, INTERP, NOTE and an
    // executable GNU stack.
    put_phdr64(&mut data, 0, 1, 5, 0, LOAD_BASE, 0x500, 0x500, 0x1000);
    put_phdr64(&mut data, 1, 1, 7, 0x300, 0x401000, 0x200, 0x300, 0x1000);
    put_phdr64(
        &mut data,
        2,
        2,
        4,
        DYNAMIC_OFFSET as u64,
        LOAD_BASE + DYNAMIC_OFFSET as u64,
        176,
        176,
        8,
    );
    put_phdr64(
        &mut data,
        3,
        3,
        4,
        INTERP_OFFSET as u64,
        LOAD_BASE + INTERP_OFFSET as u64,
        INTERP.len() as u64,
        INTERP.len() as u64,
        1,
    );
    put_phdr64(
        &mut data,
        4,
        4,
        4,
        NOTE_BUILD_ID_OFFSET as u64,
        LOAD_BASE + NOTE_BUILD_ID_OFFSET as u64,
        0x38,
        0x38,
        4,
    );
    put_phdr64(&mut data, 5, 0x6474_e551, 7, 0, 0, 0, 0, 16);

    // Interpreter.
    data[INTERP_OFFSET..INTERP_OFFSET + INTERP.len()].copy_from_slice(INTERP);

    // .text
    data[TEXT_OFFSET..TEXT_OFFSET + 8]
        .copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xc3, 0x90, 0x90, 0x90]);

    // .dynstr
    let mut dynstr = StringTable::new();
    let libc = dynstr.add("libc.so.6");
    let libm = dynstr.add("libm.so.6");
    let soname = dynstr.add("libtest.so");
    let rpath = dynstr.add("/opt/lib:/usr/lib");
    let runpath = dynstr.add("/usr/local/lib");
    let foo_name = dynstr.add("foo");
    data[DYNSTR_OFFSET..DYNSTR_OFFSET + dynstr.data.len()].copy_from_slice(&dynstr.data);

    // .dynsym: the null symbol, then `foo`.
    let symbol = DYNSYM_OFFSET + 24;
    put_u32(&mut data, symbol, foo_name, order);
    data[symbol + 4] = 0x12; // GLOBAL | FUNC
    data[symbol + 5] = 0;
    put_u16(&mut data, symbol + 6, SH_TEXT as u16, order);
    put_u64(&mut data, symbol + 8, LOAD_BASE + TEXT_OFFSET as u64, order);
    put_u64(&mut data, symbol + 16, 8, order);

    // .dynamic
    let entries: [(i64, u64); 11] = [
        (DynamicEntry::DT_NEEDED, u64::from(libc)),
        (DynamicEntry::DT_NEEDED, u64::from(libm)),
        (DynamicEntry::DT_SONAME, u64::from(soname)),
        (DynamicEntry::DT_RPATH, u64::from(rpath)),
        (DynamicEntry::DT_RUNPATH, u64::from(runpath)),
        (DynamicEntry::DT_STRTAB, LOAD_BASE + DYNSTR_OFFSET as u64),
        (DynamicEntry::DT_STRSZ, dynstr.data.len() as u64),
        (DynamicEntry::DT_SYMTAB, LOAD_BASE + DYNSYM_OFFSET as u64),
        (DynamicEntry::DT_SYMENT, 24),
        (DynamicEntry::DT_FLAGS, DynamicEntry::DF_BIND_NOW),
        (DynamicEntry::DT_NULL, 0),
    ];
    for (index, (tag, value)) in entries.iter().enumerate() {
        put_u64(&mut data, DYNAMIC_OFFSET + index * 16, *tag as u64, order);
        put_u64(&mut data, DYNAMIC_OFFSET + index * 16 + 8, *value, order);
    }

    // .note.gnu.build-id
    put_u32(&mut data, NOTE_BUILD_ID_OFFSET, 4, order);
    put_u32(&mut data, NOTE_BUILD_ID_OFFSET + 4, 8, order);
    put_u32(&mut data, NOTE_BUILD_ID_OFFSET + 8, 3, order);
    data[NOTE_BUILD_ID_OFFSET + 12..NOTE_BUILD_ID_OFFSET + 16].copy_from_slice(b"GNU\0");
    data[NOTE_BUILD_ID_OFFSET + 16..NOTE_BUILD_ID_OFFSET + 24].copy_from_slice(&BUILD_ID);

    // .note.ABI-tag
    put_u32(&mut data, NOTE_ABI_OFFSET, 4, order);
    put_u32(&mut data, NOTE_ABI_OFFSET + 4, 16, order);
    put_u32(&mut data, NOTE_ABI_OFFSET + 8, 1, order);
    data[NOTE_ABI_OFFSET + 12..NOTE_ABI_OFFSET + 16].copy_from_slice(b"GNU\0");
    put_u32(&mut data, NOTE_ABI_OFFSET + 16, 0, order); // Linux
    put_u32(&mut data, NOTE_ABI_OFFSET + 20, 3, order);
    put_u32(&mut data, NOTE_ABI_OFFSET + 24, 2, order);
    put_u32(&mut data, NOTE_ABI_OFFSET + 28, 0, order);

    // .strtab and .symtab: the null symbol, then `main`.
    let mut strtab = StringTable::new();
    let main = strtab.add("main");
    data[STRTAB_OFFSET..STRTAB_OFFSET + strtab.data.len()].copy_from_slice(&strtab.data);
    let symbol = SYMTAB_OFFSET + 24;
    put_u32(&mut data, symbol, main, order);
    data[symbol + 4] = 0x12;
    put_u16(&mut data, symbol + 6, SH_TEXT as u16, order);
    put_u64(&mut data, symbol + 8, LOAD_BASE + TEXT_OFFSET as u64, order);
    put_u64(&mut data, symbol + 16, 8, order);

    // .rela.text: R_X86_64_64 and R_X86_64_PC32 against symbol 1.
    put_u64(
        &mut data,
        RELA_OFFSET,
        LOAD_BASE + TEXT_OFFSET as u64,
        order,
    );
    put_u64(&mut data, RELA_OFFSET + 8, (1 << 32) | 1, order);
    put_u64(&mut data, RELA_OFFSET + 16, 0, order);
    put_u64(
        &mut data,
        RELA_OFFSET + 24,
        LOAD_BASE + TEXT_OFFSET as u64 + 4,
        order,
    );
    put_u64(&mut data, RELA_OFFSET + 32, (1 << 32) | 2, order);
    put_u64(&mut data, RELA_OFFSET + 40, (-4i64) as u64, order);

    // .comment compiler strings and a section of uniform random bytes.
    data[COMMENT_OFFSET..COMMENT_OFFSET + COMMENT.len()].copy_from_slice(COMMENT);
    for (index, byte) in data[RANDOM_OFFSET..RANDOM_OFFSET + RANDOM_SIZE]
        .iter_mut()
        .enumerate()
    {
        *byte = (index * 37) as u8;
    }

    // .shstrtab
    let mut shstr = StringTable::new();
    let name_text = shstr.add(".text");
    let name_dynstr = shstr.add(".dynstr");
    let name_dynsym = shstr.add(".dynsym");
    let name_dynamic = shstr.add(".dynamic");
    let name_note_build = shstr.add(".note.gnu.build-id");
    let name_note_abi = shstr.add(".note.ABI-tag");
    let name_symtab = shstr.add(".symtab");
    let name_strtab = shstr.add(".strtab");
    let name_rela = shstr.add(".rela.text");
    let name_shstrtab = shstr.add(".shstrtab");
    let name_comment = shstr.add(".comment");
    let name_random = shstr.add(".random");
    assert!(SHSTRTAB_OFFSET + shstr.data.len() <= RELA_OFFSET);
    data[SHSTRTAB_OFFSET..SHSTRTAB_OFFSET + shstr.data.len()].copy_from_slice(&shstr.data);

    // Section headers.
    put_shdr64(&mut data, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    put_shdr64(
        &mut data,
        SH_TEXT,
        name_text,
        1,
        6,
        LOAD_BASE + TEXT_OFFSET as u64,
        TEXT_OFFSET as u64,
        8,
        0,
        0,
        16,
        0,
    );
    put_shdr64(
        &mut data,
        SH_DYNSTR,
        name_dynstr,
        3,
        2,
        LOAD_BASE + DYNSTR_OFFSET as u64,
        DYNSTR_OFFSET as u64,
        dynstr.data.len() as u64,
        0,
        0,
        1,
        0,
    );
    put_shdr64(
        &mut data,
        SH_DYNSYM,
        name_dynsym,
        11,
        2,
        LOAD_BASE + DYNSYM_OFFSET as u64,
        DYNSYM_OFFSET as u64,
        48,
        SH_DYNSTR as u32,
        1,
        8,
        24,
    );
    put_shdr64(
        &mut data,
        SH_DYNAMIC,
        name_dynamic,
        6,
        3,
        LOAD_BASE + DYNAMIC_OFFSET as u64,
        DYNAMIC_OFFSET as u64,
        176,
        SH_DYNSTR as u32,
        0,
        8,
        16,
    );
    put_shdr64(
        &mut data,
        SH_NOTE_BUILD_ID,
        name_note_build,
        7,
        2,
        LOAD_BASE + NOTE_BUILD_ID_OFFSET as u64,
        NOTE_BUILD_ID_OFFSET as u64,
        24,
        0,
        0,
        4,
        0,
    );
    put_shdr64(
        &mut data,
        SH_NOTE_ABI,
        name_note_abi,
        7,
        2,
        LOAD_BASE + NOTE_ABI_OFFSET as u64,
        NOTE_ABI_OFFSET as u64,
        32,
        0,
        0,
        4,
        0,
    );
    put_shdr64(
        &mut data,
        SH_SYMTAB,
        name_symtab,
        2,
        0,
        0,
        SYMTAB_OFFSET as u64,
        48,
        SH_STRTAB as u32,
        1,
        8,
        24,
    );
    put_shdr64(
        &mut data,
        SH_STRTAB,
        name_strtab,
        3,
        0,
        0,
        STRTAB_OFFSET as u64,
        strtab.data.len() as u64,
        0,
        0,
        1,
        0,
    );
    put_shdr64(
        &mut data,
        SH_RELA,
        name_rela,
        4,
        0,
        0,
        RELA_OFFSET as u64,
        48,
        SH_SYMTAB as u32,
        SH_TEXT as u32,
        8,
        24,
    );
    put_shdr64(
        &mut data,
        SH_SHSTRTAB,
        name_shstrtab,
        3,
        0,
        0,
        SHSTRTAB_OFFSET as u64,
        shstr.data.len() as u64,
        0,
        0,
        1,
        0,
    );
    put_shdr64(
        &mut data,
        SH_COMMENT,
        name_comment,
        1,
        0x30,
        0,
        COMMENT_OFFSET as u64,
        COMMENT.len() as u64,
        0,
        0,
        1,
        0,
    );
    put_shdr64(
        &mut data,
        SH_RANDOM,
        name_random,
        1,
        2,
        LOAD_BASE + RANDOM_OFFSET as u64,
        RANDOM_OFFSET as u64,
        RANDOM_SIZE as u64,
        0,
        0,
        16,
        0,
    );

    data
}

#[test]
fn parses_elf64_executable() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");

    assert!(elf.is_64());
    assert!(elf.is_little_endian());
    assert_eq!(elf.class(), 2);
    assert_eq!(elf.class_name(), "ELF64");
    assert_eq!(elf.data_encoding(), 1);
    assert_eq!(elf.ident_version(), 1);
    assert_eq!(elf.osabi(), Elf::OSABI_SYSV);
    assert_eq!(elf.abiversion(), 0);

    assert_eq!(elf.file_type(), Elf::ET_EXEC);
    assert_eq!(elf.file_type_name(), "executable");
    assert_eq!(elf.machine(), Elf::EM_X86_64);
    assert_eq!(elf.machine_name(), "x86-64");
    assert_eq!(elf.version(), 1);
    assert_eq!(elf.entry(), 0x400200);
    assert_eq!(elf.flags(), 0);

    assert_eq!(elf.header_size(), 64);
    assert_eq!(elf.program_header_offset(), PHOFF as u64);
    assert_eq!(elf.program_header_entry_size(), PHENT as u16);
    assert_eq!(elf.program_header_count(), PHNUM as u32);
    assert_eq!(elf.section_header_offset(), SHOFF as u64);
    assert_eq!(elf.section_header_entry_size(), SHENT as u16);
    assert_eq!(elf.section_header_count(), SHNUM as u32);
    assert_eq!(elf.section_name_table_index(), SH_SHSTRTAB as u32);

    assert_eq!(elf.interpreter(), Some("/lib64/ld-linux-x86-64.so.2"));
    let needed: Vec<&str> = elf.needed_libraries().iter().map(String::as_str).collect();
    assert_eq!(needed, ["libc.so.6", "libm.so.6"]);
    assert_eq!(elf.soname(), Some("libtest.so"));
    assert_eq!(elf.rpath(), Some("/opt/lib:/usr/lib"));
    assert_eq!(elf.runpath(), Some("/usr/local/lib"));
    assert_eq!(elf.build_id().as_deref(), Some("deadbeef01020304"));
}

#[test]
fn parses_elf64_segments() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    assert_eq!(elf.segments().len(), PHNUM);

    let load = &elf.segments()[0];
    assert_eq!(load.p_type, Segment::PT_LOAD);
    assert_eq!(load.type_name(), "LOAD");
    assert!(load.is_load());
    assert!(load.is_readable());
    assert!(load.is_executable());
    assert!(!load.is_writable());
    assert_eq!(load.offset, 0);
    assert_eq!(load.vaddr, LOAD_BASE);
    assert_eq!(load.paddr, LOAD_BASE);
    assert_eq!(load.filesz, 0x500);
    assert_eq!(load.memsz, 0x500);
    assert_eq!(load.align, 0x1000);
    assert!(load.contains_vaddr(LOAD_BASE + 0x100));
    assert!(!load.contains_vaddr(LOAD_BASE + 0x600));

    assert_eq!(elf.segments()[2].type_name(), "DYNAMIC");
    assert_eq!(elf.segments()[3].type_name(), "INTERP");
    assert_eq!(elf.segments()[4].type_name(), "NOTE");
    assert_eq!(elf.segments()[5].type_name(), "GNU_STACK");

    let wx = elf.wx_segments();
    assert_eq!(wx.len(), 1);
    assert_eq!(wx[0].vaddr, 0x401000);
    assert!(wx[0].is_writable() && wx[0].is_executable());
    assert!(elf.has_executable_stack());
}

#[test]
fn parses_elf64_sections() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    assert_eq!(elf.sections().len(), SHNUM);

    assert_eq!(elf.sections()[0].name, "");
    assert_eq!(elf.sections()[0].sh_type, Section::SHT_NULL);

    let text = &elf.sections()[SH_TEXT];
    assert_eq!(text.name, ".text");
    assert_eq!(text.sh_type, Section::SHT_PROGBITS);
    assert_eq!(text.type_name(), "PROGBITS");
    assert!(text.is_alloc());
    assert!(text.is_executable());
    assert!(!text.is_writable());
    assert!(!text.is_nobits());
    assert_eq!(text.addr, LOAD_BASE + TEXT_OFFSET as u64);
    assert_eq!(text.offset, TEXT_OFFSET as u64);
    assert_eq!(text.size, 8);
    assert_eq!(text.addralign, 16);
    assert_eq!(text.data(&bytes).expect("section data").len(), 8);
    assert_eq!(text.data(&bytes).expect("section data")[0], 0xf3);

    let dynsym = &elf.sections()[SH_DYNSYM];
    assert_eq!(dynsym.name, ".dynsym");
    assert_eq!(dynsym.sh_type, Section::SHT_DYNSYM);
    assert_eq!(dynsym.link, SH_DYNSTR as u32);
    assert_eq!(dynsym.entsize, 24);

    let dynamic = &elf.sections()[SH_DYNAMIC];
    assert_eq!(dynamic.name, ".dynamic");
    assert_eq!(dynamic.sh_type, Section::SHT_DYNAMIC);
    assert_eq!(dynamic.data(&bytes).expect("dynamic data").len(), 176);

    assert_eq!(elf.sections()[SH_NOTE_BUILD_ID].name, ".note.gnu.build-id");
    assert_eq!(elf.sections()[SH_NOTE_BUILD_ID].sh_type, Section::SHT_NOTE);
    assert_eq!(elf.sections()[SH_NOTE_ABI].name, ".note.ABI-tag");

    let rela = &elf.sections()[SH_RELA];
    assert_eq!(rela.name, ".rela.text");
    assert_eq!(rela.sh_type, Section::SHT_RELA);
    assert_eq!(rela.type_name(), "RELA");
    assert_eq!(rela.link, SH_SYMTAB as u32);
    assert_eq!(rela.info, SH_TEXT as u32);
    assert_eq!(rela.entsize, 24);

    assert_eq!(elf.sections()[SH_SHSTRTAB].name, ".shstrtab");
    assert_eq!(elf.sections()[SH_SHSTRTAB].sh_type, Section::SHT_STRTAB);
}

#[test]
fn parses_elf64_symbols() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    // The null symbol and `foo` from .dynsym, the null symbol and `main` from
    // .symtab.
    assert_eq!(elf.symbols().len(), 4);

    let null = &elf.symbols()[0];
    assert_eq!(null.name, "");
    assert!(null.is_undefined());
    assert!(!null.is_defined());
    assert_eq!(null.shndx_name(), Some("UNDEF"));

    let foo = &elf.symbols()[1];
    assert_eq!(foo.name, "foo");
    assert_eq!(foo.bind, Symbol::STB_GLOBAL);
    assert_eq!(foo.sym_type, Symbol::STT_FUNC);
    assert_eq!(foo.visibility, Symbol::STV_DEFAULT);
    assert_eq!(foo.bind_name(), "GLOBAL");
    assert_eq!(foo.type_name(), "FUNC");
    assert_eq!(foo.visibility_name(), "DEFAULT");
    assert_eq!(foo.value, LOAD_BASE + TEXT_OFFSET as u64);
    assert_eq!(foo.size, 8);
    assert_eq!(foo.shndx, SH_TEXT as u16);
    assert!(foo.is_defined());
    assert_eq!(foo.shndx_name(), None);

    let main = &elf.symbols()[3];
    assert_eq!(main.name, "main");
    assert_eq!(main.bind_name(), "GLOBAL");
    assert_eq!(main.type_name(), "FUNC");
}

#[test]
fn parses_elf64_dynamic_section() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    // DT_NULL terminates the array and is not kept.
    assert_eq!(elf.dynamic_entries().len(), 10);

    let needed = elf
        .dynamic_entries()
        .iter()
        .filter(|entry| entry.tag == DynamicEntry::DT_NEEDED)
        .count();
    assert_eq!(needed, 2);

    let first = &elf.dynamic_entries()[0];
    assert_eq!(first.tag, DynamicEntry::DT_NEEDED);
    assert_eq!(first.tag_name(), "NEEDED");

    assert_eq!(elf.dynamic_value(DynamicEntry::DT_STRTAB), Some(0x400208));
    assert_eq!(elf.dynamic_value(DynamicEntry::DT_SONAME), Some(21));
    assert_eq!(elf.dynamic_strtab(), Some(0x400208));
    assert_eq!(elf.dynamic_strsz(), Some(69));
    assert_eq!(elf.dynamic_symtab(), Some(0x400300));
    assert_eq!(elf.dynamic_syment(), Some(24));
    assert_eq!(elf.dynamic_flags(), Some(DynamicEntry::DF_BIND_NOW));
    assert_eq!(elf.dynamic_value(0x1234), None);

    // The string table address maps back through the first PT_LOAD segment.
    assert_eq!(elf.vaddr_to_offset(0x400208), Some(DYNSTR_OFFSET));
}

#[test]
fn parses_elf64_notes() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    // The PT_NOTE segment covers both note sections; each note is kept once.
    assert_eq!(elf.notes().len(), 2);

    let build_id = &elf.notes()[0];
    assert_eq!(build_id.name, "GNU");
    assert_eq!(build_id.note_type, Note::NT_GNU_BUILD_ID);
    assert_eq!(build_id.type_name(), "build ID");
    assert_eq!(build_id.build_id().as_deref(), Some("deadbeef01020304"));
    assert_eq!(build_id.description_hex(), "deadbeef01020304");
    assert_eq!(build_id.desc, BUILD_ID);

    let abi = &elf.notes()[1];
    assert_eq!(abi.name, "GNU");
    assert_eq!(abi.note_type, Note::NT_GNU_ABI_TAG);
    assert_eq!(abi.type_name(), "ABI tag");
    assert_eq!(abi.build_id(), None);
    let tag = abi.abi_tag.expect("ABI tag decoded");
    assert_eq!(tag.os, 0);
    assert_eq!(tag.os_name(), "Linux");
    assert_eq!((tag.major, tag.minor, tag.subminor), (3, 2, 0));
}

#[test]
fn parses_elf64_relocations() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    assert_eq!(elf.relocations().len(), 1);
    let rela = &elf.relocations()[0];
    assert_eq!(rela.section_index, SH_RELA);
    assert_eq!(rela.name, ".rela.text");
    assert!(rela.is_rela);
    assert_eq!(rela.symbol_table, Some(SH_SYMTAB));
    assert_eq!(rela.entries.len(), 2);

    assert_eq!(rela.entries[0].offset, LOAD_BASE + TEXT_OFFSET as u64);
    assert_eq!(rela.entries[0].r_type, 1);
    assert_eq!(rela.entries[0].symbol, 1);
    assert_eq!(rela.entries[0].addend, Some(0));
    assert_eq!(rela.entries[0].type_name(Elf::EM_X86_64), "R_X86_64_64");

    assert_eq!(rela.entries[1].offset, LOAD_BASE + TEXT_OFFSET as u64 + 4);
    assert_eq!(rela.entries[1].r_type, 2);
    assert_eq!(rela.entries[1].symbol, 1);
    assert_eq!(rela.entries[1].addend, Some(-4));
    assert_eq!(rela.entries[1].type_name(Elf::EM_X86_64), "R_X86_64_PC32");
}

#[test]
fn parses_elf64_symbol_tables() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    let tables = elf.symbol_tables();
    assert_eq!(tables.len(), 2);

    let dynsym = &tables[0];
    assert_eq!(dynsym.section_index, SH_DYNSYM);
    assert_eq!(dynsym.name, ".dynsym");
    assert!(dynsym.is_dynamic);
    assert_eq!(dynsym.first_symbol, 0);
    assert_eq!(dynsym.symbol_count, 2);
    assert_eq!(elf.table_symbols(dynsym).len(), 2);
    assert_eq!(elf.table_symbols(dynsym)[1].name, "foo");

    let symtab = &tables[1];
    assert_eq!(symtab.section_index, SH_SYMTAB);
    assert_eq!(symtab.name, ".symtab");
    assert!(!symtab.is_dynamic);
    assert_eq!(symtab.first_symbol, 2);
    assert_eq!(symtab.symbol_count, 2);
    assert_eq!(elf.table_symbols(symtab)[1].name, "main");

    assert_eq!(elf.dynamic_symbols().len(), 2);
    assert_eq!(elf.dynamic_symbols()[1].name, "foo");
    assert_eq!(elf.static_symbols().len(), 2);
    assert_eq!(elf.static_symbols()[1].name, "main");
}

#[test]
fn parses_elf64_comments() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    let comments: Vec<&str> = elf.comments().iter().map(String::as_str).collect();
    assert_eq!(comments, ["GCC: (GNU) 13.2.0", "clang version 18.1.0"]);
    assert_eq!(elf.compiler_comment(), Some("GCC: (GNU) 13.2.0"));

    let bytes = build_elf32_be();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    assert!(elf.comments().is_empty());
    assert_eq!(elf.compiler_comment(), None);
}

#[test]
fn section_entropy_hints() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    let hints = elf.section_entropy_hints();
    // Every section with file-backed data; the NULL section is skipped.
    assert_eq!(hints.len(), SHNUM - 1);

    let text = hints.iter().find(|hint| hint.name == ".text").unwrap();
    assert_eq!(text.section_index, SH_TEXT);
    assert!(text.alloc);
    assert!(text.executable);
    assert!(!text.writable);
    assert!(!text.compressed);
    assert!(!text.is_high_entropy());

    let random = hints.iter().find(|hint| hint.name == ".random").unwrap();
    assert_eq!(random.section_index, SH_RANDOM);
    assert!((random.entropy - 8.0).abs() < 1e-9);
    assert!(random.is_high_entropy());
    assert!(random.looks_compressed_or_encrypted());

    // A section that declares itself compressed is not hinted as suspicious.
    let mut compressed = random.clone();
    compressed.compressed = true;
    assert!(compressed.is_high_entropy());
    assert!(!compressed.looks_compressed_or_encrypted());

    let comment = hints.iter().find(|hint| hint.name == ".comment").unwrap();
    assert!(!comment.alloc);
    assert!(!comment.is_high_entropy());
}

#[test]
fn extended_numbering_uses_section_zero() {
    let mut data = build_elf64();
    let order = Order::Little;
    put_u16(&mut data, 56, 0xffff, order); // e_phnum = PN_XNUM
    put_u16(&mut data, 60, 0, order); // e_shnum = 0
    put_u16(&mut data, 62, 0xffff, order); // e_shstrndx = SHN_XINDEX
    put_u64(&mut data, SHOFF + 32, SHNUM as u64, order); // sh_size
    put_u32(&mut data, SHOFF + 40, SH_SHSTRTAB as u32, order); // sh_link
    put_u32(&mut data, SHOFF + 44, PHNUM as u32, order); // sh_info

    let elf = Elf::parse(&data).expect("extended numbering parses");
    assert_eq!(elf.program_header_count(), PHNUM as u32);
    assert_eq!(elf.section_header_count(), SHNUM as u32);
    assert_eq!(elf.section_name_table_index(), SH_SHSTRTAB as u32);
    assert_eq!(elf.segments().len(), PHNUM);
    assert_eq!(elf.sections().len(), SHNUM);
    assert_eq!(elf.sections()[SH_SHSTRTAB].name, ".shstrtab");
}

// ---------------------------------------------------------------- ELF32 BE

const TEXT32_OFFSET: usize = 0x40;
const SYMTAB32_OFFSET: usize = 0x48;
const STRTAB32_OFFSET: usize = 0x78;
const REL32_OFFSET: usize = 0x84;
const SHSTRTAB32_OFFSET: usize = 0x94;
const SHOFF32: usize = 0xC0;
const SHENT32: usize = 40;
const SHNUM32: usize = 6;
const FILE_SIZE32: usize = SHOFF32 + SHNUM32 * SHENT32;

const SH32_TEXT: usize = 1;
const SH32_SYMTAB: usize = 2;
const SH32_STRTAB: usize = 3;
const SH32_REL: usize = 4;
const SH32_SHSTRTAB: usize = 5;

#[allow(clippy::too_many_arguments)]
fn put_shdr32(
    data: &mut [u8],
    index: usize,
    name: u32,
    sh_type: u32,
    flags: u32,
    addr: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: u32,
    addralign: u32,
    entsize: u32,
) {
    let order = Order::Big;
    let base = SHOFF32 + index * SHENT32;
    put_u32(data, base, name, order);
    put_u32(data, base + 4, sh_type, order);
    put_u32(data, base + 8, flags, order);
    put_u32(data, base + 12, addr, order);
    put_u32(data, base + 16, offset, order);
    put_u32(data, base + 20, size, order);
    put_u32(data, base + 24, link, order);
    put_u32(data, base + 28, info, order);
    put_u32(data, base + 32, addralign, order);
    put_u32(data, base + 36, entsize, order);
}

fn build_elf32_be() -> Vec<u8> {
    let mut data = vec![0u8; FILE_SIZE32];
    let order = Order::Big;

    // ELF identification.
    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 1; // ELFCLASS32
    data[5] = 2; // ELFDATA2MSB
    data[6] = 1; // EV_CURRENT
    data[7] = 3; // ELFOSABI_LINUX
    data[8] = 0;

    // ELF header.
    put_u16(&mut data, 16, 1, order); // ET_REL
    put_u16(&mut data, 18, 20, order); // EM_PPC
    put_u32(&mut data, 20, 1, order); // e_version
    put_u32(&mut data, 24, 0, order); // e_entry
    put_u32(&mut data, 28, 0, order); // e_phoff
    put_u32(&mut data, 32, SHOFF32 as u32, order);
    put_u32(&mut data, 36, 0x1234, order); // e_flags
    put_u16(&mut data, 40, 52, order);
    put_u16(&mut data, 42, 0, order); // e_phentsize
    put_u16(&mut data, 44, 0, order); // e_phnum
    put_u16(&mut data, 46, SHENT32 as u16, order);
    put_u16(&mut data, 48, SHNUM32 as u16, order);
    put_u16(&mut data, 50, SH32_SHSTRTAB as u16, order);

    // .text
    data[TEXT32_OFFSET..TEXT32_OFFSET + 8]
        .copy_from_slice(&[0x7c, 0x08, 0x02, 0xa6, 0x4e, 0x80, 0x00, 0x20]);

    // .strtab: "\0func\0obj\0"
    let mut strtab = StringTable::new();
    let func = strtab.add("func");
    let obj = strtab.add("obj");
    data[STRTAB32_OFFSET..STRTAB32_OFFSET + strtab.data.len()].copy_from_slice(&strtab.data);

    // .symtab: null, `func` (global function), `obj` (hidden local object).
    let symbol = SYMTAB32_OFFSET + 16;
    put_u32(&mut data, symbol, func, order);
    put_u32(&mut data, symbol + 4, 0, order);
    put_u32(&mut data, symbol + 8, 4, order);
    data[symbol + 12] = 0x12; // GLOBAL | FUNC
    data[symbol + 13] = 0;
    put_u16(&mut data, symbol + 14, SH32_TEXT as u16, order);
    let symbol = SYMTAB32_OFFSET + 32;
    put_u32(&mut data, symbol, obj, order);
    put_u32(&mut data, symbol + 4, 4, order);
    put_u32(&mut data, symbol + 8, 4, order);
    data[symbol + 12] = 0x01; // LOCAL | OBJECT
    data[symbol + 13] = 2; // STV_HIDDEN
    put_u16(&mut data, symbol + 14, SH32_TEXT as u16, order);

    // .rel.text: two REL entries against symbol 1.
    put_u32(&mut data, REL32_OFFSET, 0, order);
    put_u32(&mut data, REL32_OFFSET + 4, (1 << 8) | 1, order);
    put_u32(&mut data, REL32_OFFSET + 8, 4, order);
    put_u32(&mut data, REL32_OFFSET + 12, (1 << 8) | 26, order);

    // .shstrtab
    let mut shstr = StringTable::new();
    let name_text = shstr.add(".text");
    let name_symtab = shstr.add(".symtab");
    let name_strtab = shstr.add(".strtab");
    let name_rel = shstr.add(".rel.text");
    let name_shstrtab = shstr.add(".shstrtab");
    assert!(SHSTRTAB32_OFFSET + shstr.data.len() <= SHOFF32);
    data[SHSTRTAB32_OFFSET..SHSTRTAB32_OFFSET + shstr.data.len()].copy_from_slice(&shstr.data);

    // Section headers.
    put_shdr32(&mut data, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    put_shdr32(
        &mut data,
        SH32_TEXT,
        name_text,
        1,
        6,
        0,
        TEXT32_OFFSET as u32,
        8,
        0,
        0,
        4,
        0,
    );
    put_shdr32(
        &mut data,
        SH32_SYMTAB,
        name_symtab,
        2,
        0,
        0,
        SYMTAB32_OFFSET as u32,
        48,
        SH32_STRTAB as u32,
        2,
        4,
        16,
    );
    put_shdr32(
        &mut data,
        SH32_STRTAB,
        name_strtab,
        3,
        0,
        0,
        STRTAB32_OFFSET as u32,
        strtab.data.len() as u32,
        0,
        0,
        1,
        0,
    );
    put_shdr32(
        &mut data,
        SH32_REL,
        name_rel,
        9,
        0,
        0,
        REL32_OFFSET as u32,
        16,
        SH32_SYMTAB as u32,
        SH32_TEXT as u32,
        4,
        8,
    );
    put_shdr32(
        &mut data,
        SH32_SHSTRTAB,
        name_shstrtab,
        3,
        0,
        0,
        SHSTRTAB32_OFFSET as u32,
        shstr.data.len() as u32,
        0,
        0,
        1,
        0,
    );

    data
}

#[test]
fn parses_elf32_big_endian_object() {
    let bytes = build_elf32_be();
    let elf = Elf::parse(&bytes).expect("fixture parses");

    assert!(!elf.is_64());
    assert!(!elf.is_little_endian());
    assert_eq!(elf.class(), 1);
    assert_eq!(elf.class_name(), "ELF32");
    assert_eq!(elf.data_encoding(), 2);
    assert_eq!(elf.osabi(), Elf::OSABI_LINUX);
    assert_eq!(elf.abiversion(), 0);

    assert_eq!(elf.file_type(), Elf::ET_REL);
    assert_eq!(elf.file_type_name(), "relocatable");
    assert_eq!(elf.machine(), Elf::EM_PPC);
    assert_eq!(elf.machine_name(), "PowerPC");
    assert_eq!(elf.version(), 1);
    assert_eq!(elf.entry(), 0);
    assert_eq!(elf.flags(), 0x1234);
    assert_eq!(elf.header_size(), 52);

    assert_eq!(elf.program_header_count(), 0);
    assert_eq!(elf.program_header_entry_size(), 0);
    assert!(elf.segments().is_empty());
    assert!(elf.wx_segments().is_empty());
    assert!(!elf.has_executable_stack());
    assert_eq!(elf.interpreter(), None);

    assert_eq!(elf.section_header_offset(), SHOFF32 as u64);
    assert_eq!(elf.section_header_entry_size(), SHENT32 as u16);
    assert_eq!(elf.section_header_count(), SHNUM32 as u32);
    assert_eq!(elf.section_name_table_index(), SH32_SHSTRTAB as u32);
    assert_eq!(elf.sections().len(), SHNUM32);

    let text = &elf.sections()[SH32_TEXT];
    assert_eq!(text.name, ".text");
    assert_eq!(text.sh_type, Section::SHT_PROGBITS);
    assert!(text.is_alloc() && text.is_executable());
    assert_eq!(text.offset, TEXT32_OFFSET as u64);
    assert_eq!(text.size, 8);
    assert_eq!(text.data(&bytes).expect("text data").len(), 8);

    let symtab = &elf.sections()[SH32_SYMTAB];
    assert_eq!(symtab.name, ".symtab");
    assert_eq!(symtab.sh_type, Section::SHT_SYMTAB);
    assert_eq!(symtab.link, SH32_STRTAB as u32);
    assert_eq!(symtab.entsize, 16);

    assert_eq!(elf.sections()[SH32_REL].name, ".rel.text");
    assert_eq!(elf.sections()[SH32_REL].sh_type, Section::SHT_REL);
    assert_eq!(elf.sections()[SH32_REL].type_name(), "REL");
    assert_eq!(elf.sections()[SH32_SHSTRTAB].name, ".shstrtab");

    assert_eq!(elf.symbols().len(), 3);
    assert_eq!(elf.symbols()[0].name, "");
    assert!(elf.symbols()[0].is_undefined());

    let func = &elf.symbols()[1];
    assert_eq!(func.name, "func");
    assert_eq!(func.bind_name(), "GLOBAL");
    assert_eq!(func.type_name(), "FUNC");
    assert_eq!(func.visibility_name(), "DEFAULT");
    assert_eq!(func.value, 0);
    assert_eq!(func.size, 4);
    assert_eq!(func.shndx, SH32_TEXT as u16);

    let object = &elf.symbols()[2];
    assert_eq!(object.name, "obj");
    assert_eq!(object.bind_name(), "LOCAL");
    assert_eq!(object.type_name(), "OBJECT");
    assert_eq!(object.visibility, Symbol::STV_HIDDEN);
    assert_eq!(object.visibility_name(), "HIDDEN");
    assert_eq!(object.value, 4);
    assert_eq!(object.size, 4);

    assert!(elf.dynamic_entries().is_empty());
    assert_eq!(elf.soname(), None);
    assert_eq!(elf.rpath(), None);
    assert_eq!(elf.runpath(), None);
    assert!(elf.build_id().is_none());

    assert_eq!(elf.relocations().len(), 1);
    let rel = &elf.relocations()[0];
    assert_eq!(rel.name, ".rel.text");
    assert!(!rel.is_rela);
    assert_eq!(rel.symbol_table, Some(SH32_SYMTAB));
    assert_eq!(rel.entries.len(), 2);
    assert_eq!(rel.entries[0].offset, 0);
    assert_eq!(rel.entries[0].r_type, 1);
    assert_eq!(rel.entries[0].symbol, 1);
    assert_eq!(rel.entries[0].addend, None);
    assert_eq!(rel.entries[1].offset, 4);
    assert_eq!(rel.entries[1].r_type, 26);
    assert_eq!(rel.entries[1].symbol, 1);
}

// ------------------------------------------------- minimal class/order grid

fn build_minimal_elf64_be() -> Vec<u8> {
    let mut data = vec![0u8; 64];
    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // ELFCLASS64
    data[5] = 2; // ELFDATA2MSB
    data[6] = 1;
    let order = Order::Big;
    put_u16(&mut data, 16, 3, order); // ET_DYN
    put_u16(&mut data, 18, 183, order); // EM_AARCH64
    put_u32(&mut data, 20, 1, order);
    put_u64(&mut data, 24, 0x1234_5678, order);
    put_u16(&mut data, 52, 64, order);
    data
}

fn build_minimal_elf32_le() -> Vec<u8> {
    let mut data = vec![0u8; 52];
    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 1; // ELFCLASS32
    data[5] = 1; // ELFDATA2LSB
    data[6] = 1;
    let order = Order::Little;
    put_u16(&mut data, 16, 4, order); // ET_CORE
    put_u16(&mut data, 18, 8, order); // EM_MIPS
    put_u32(&mut data, 20, 1, order);
    put_u32(&mut data, 24, 0x1000, order);
    put_u16(&mut data, 40, 52, order);
    data
}

#[test]
fn parses_every_class_and_byte_order() {
    let elf = Elf::parse(&build_minimal_elf64_be()).expect("ELF64 BE parses");
    assert!(elf.is_64());
    assert!(!elf.is_little_endian());
    assert_eq!(elf.class_name(), "ELF64");
    assert_eq!(elf.machine_name(), "AArch64");
    assert_eq!(elf.file_type_name(), "shared object");
    assert_eq!(elf.entry(), 0x1234_5678);
    assert_eq!(elf.header_size(), 64);
    assert!(elf.segments().is_empty());
    assert!(elf.sections().is_empty());
    assert_eq!(elf.program_header_count(), 0);
    assert_eq!(elf.section_header_count(), 0);

    let elf = Elf::parse(&build_minimal_elf32_le()).expect("ELF32 LE parses");
    assert!(!elf.is_64());
    assert!(elf.is_little_endian());
    assert_eq!(elf.class_name(), "ELF32");
    assert_eq!(elf.machine_name(), "MIPS");
    assert_eq!(elf.file_type_name(), "core");
    assert_eq!(elf.entry(), 0x1000);
    assert_eq!(elf.header_size(), 52);
    assert!(elf.segments().is_empty());
    assert!(elf.sections().is_empty());
}

#[test]
fn names_common_machines() {
    assert_eq!(machine_name(3), "x86");
    assert_eq!(machine_name(62), "x86-64");
    assert_eq!(machine_name(40), "ARM");
    assert_eq!(machine_name(183), "AArch64");
    assert_eq!(machine_name(243), "RISC-V");
    assert_eq!(machine_name(8), "MIPS");
    assert_eq!(machine_name(20), "PowerPC");
    assert_eq!(machine_name(21), "PowerPC64");
    assert_eq!(machine_name(22), "s390");
    assert_eq!(machine_name(258), "LoongArch");
    assert_eq!(machine_name(0xffff), "unknown");
}

#[test]
fn names_segment_section_and_relocation_types() {
    assert_eq!(segment_type_name(Segment::PT_LOAD), "LOAD");
    assert_eq!(segment_type_name(Segment::PT_DYNAMIC), "DYNAMIC");
    assert_eq!(segment_type_name(Segment::PT_INTERP), "INTERP");
    assert_eq!(segment_type_name(Segment::PT_NOTE), "NOTE");
    assert_eq!(segment_type_name(Segment::PT_PHDR), "PHDR");
    assert_eq!(segment_type_name(Segment::PT_TLS), "TLS");
    assert_eq!(segment_type_name(Segment::PT_GNU_STACK), "GNU_STACK");
    assert_eq!(segment_type_name(Segment::PT_GNU_RELRO), "GNU_RELRO");
    assert_eq!(segment_type_name(Segment::PT_GNU_EH_FRAME), "GNU_EH_FRAME");
    assert_eq!(segment_type_name(0x1234), "unknown");

    assert_eq!(section_type_name(Section::SHT_PROGBITS), "PROGBITS");
    assert_eq!(section_type_name(Section::SHT_SYMTAB), "SYMTAB");
    assert_eq!(section_type_name(Section::SHT_STRTAB), "STRTAB");
    assert_eq!(section_type_name(Section::SHT_RELA), "RELA");
    assert_eq!(section_type_name(Section::SHT_NOTE), "NOTE");
    assert_eq!(section_type_name(Section::SHT_NOBITS), "NOBITS");
    assert_eq!(section_type_name(Section::SHT_DYNAMIC), "DYNAMIC");
    assert_eq!(section_type_name(Section::SHT_DYNSYM), "DYNSYM");
    assert_eq!(section_type_name(Section::SHT_GNU_HASH), "GNU_HASH");
    assert_eq!(section_type_name(0x1234), "unknown");

    assert_eq!(relocation_type_name(Elf::EM_X86_64, 1), "R_X86_64_64");
    assert_eq!(relocation_type_name(Elf::EM_X86_64, 8), "R_X86_64_RELATIVE");
    assert_eq!(relocation_type_name(Elf::EM_386, 2), "R_386_PC32");
    assert_eq!(
        relocation_type_name(Elf::EM_AARCH64, 257),
        "R_AARCH64_ABS64"
    );
    assert_eq!(
        relocation_type_name(Elf::EM_AARCH64, 1027),
        "R_AARCH64_RELATIVE"
    );
    assert_eq!(relocation_type_name(Elf::EM_RISCV, 1), "relocation");
}

// ------------------------------------------------------------- error cases

#[test]
fn rejects_malformed_input() {
    assert!(matches!(Elf::parse(&[]), Err(ElfError::Truncated { .. })));
    assert!(matches!(Elf::parse(&[0u8; 16]), Err(ElfError::BadMagic)));

    let valid = build_elf64();

    let mut data = valid.clone();
    data[4] = 3;
    assert!(matches!(
        Elf::parse(&data),
        Err(ElfError::UnsupportedClass(3))
    ));

    let mut data = valid.clone();
    data[5] = 0;
    assert!(matches!(
        Elf::parse(&data),
        Err(ElfError::UnsupportedData(0))
    ));

    // A truncated ELF header.
    assert!(matches!(
        Elf::parse(&valid[..40]),
        Err(ElfError::Truncated { .. })
    ));

    // A section whose data lies beyond the file.
    let mut data = valid.clone();
    put_u64(
        &mut data,
        SHOFF + SH_TEXT * SHENT + 24,
        FILE_SIZE as u64,
        Order::Little,
    );
    assert!(matches!(
        Elf::parse(&data),
        Err(ElfError::SectionBeyondFile(SH_TEXT))
    ));

    // Absurd counts.
    let mut data = valid.clone();
    put_u16(&mut data, 60, 0xffff, Order::Little);
    assert!(matches!(
        Elf::parse(&data),
        Err(ElfError::TooManyEntries { .. })
    ));

    let mut data = valid.clone();
    put_u16(&mut data, 56, 1025, Order::Little);
    assert!(matches!(
        Elf::parse(&data),
        Err(ElfError::TooManyEntries { .. })
    ));

    // Tables that do not fit.
    let mut data = valid.clone();
    put_u64(&mut data, 32, (FILE_SIZE - 8) as u64, Order::Little);
    assert!(matches!(
        Elf::parse(&data),
        Err(ElfError::ProgramHeadersBeyondFile)
    ));

    let mut data = valid.clone();
    put_u64(&mut data, 40, (FILE_SIZE - 8) as u64, Order::Little);
    assert!(matches!(
        Elf::parse(&data),
        Err(ElfError::SectionTableBeyondFile)
    ));

    // An out-of-range section name table index.
    let mut data = valid.clone();
    put_u16(&mut data, 62, 99, Order::Little);
    assert!(matches!(Elf::parse(&data), Err(ElfError::BadTable { .. })));
}

#[test]
fn truncated_inputs_never_panic() {
    for data in [build_elf64(), build_elf32_be()] {
        for length in 0..data.len() {
            let _ = Elf::parse(&data[..length]);
        }
    }
}

#[test]
fn mutated_inputs_never_panic() {
    for data in [build_elf64(), build_elf32_be()] {
        for offset in 0..data.len() {
            let mut copy = data.clone();
            copy[offset] ^= 0xff;
            let _ = Elf::parse(&copy);
        }
    }
}

// ---------------------------------------------------------------- DWARF

struct DebugSection {
    name: &'static str,
    data: Vec<u8>,
    sh_type: u32,
}

fn debug_section(name: &'static str, data: Vec<u8>) -> DebugSection {
    DebugSection {
        name,
        data,
        sh_type: 1,
    }
}

/// An ELF64 object with the given sections and no program headers.
fn build_debug_elf(order: Order, sections: &[DebugSection]) -> Vec<u8> {
    let mut shstr = StringTable::new();
    let mut names = Vec::new();
    for section in sections {
        names.push(shstr.add(section.name));
    }
    let shstr_name = shstr.add(".shstrtab");
    let shstr_index = sections.len() + 1;

    let mut data = vec![0u8; 64];
    let mut offsets = Vec::new();
    for section in sections {
        while !data.len().is_multiple_of(8) {
            data.push(0);
        }
        offsets.push(data.len());
        data.extend_from_slice(&section.data);
    }
    while !data.len().is_multiple_of(8) {
        data.push(0);
    }
    let shstr_offset = data.len();
    data.extend_from_slice(&shstr.data);
    while !data.len().is_multiple_of(8) {
        data.push(0);
    }
    let shoff = data.len();
    let shnum = sections.len() + 2;
    data.resize(shoff + shnum * 64, 0);

    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // ELFCLASS64
    data[5] = match order {
        Order::Little => 1,
        Order::Big => 2,
    };
    data[6] = 1;
    put_u16(&mut data, 16, 1, order); // ET_REL
    put_u16(&mut data, 18, 62, order); // EM_X86_64
    put_u32(&mut data, 20, 1, order);
    put_u64(&mut data, 40, shoff as u64, order);
    put_u16(&mut data, 52, 64, order);
    put_u16(&mut data, 58, 64, order);
    put_u16(&mut data, 60, shnum as u16, order);
    put_u16(&mut data, 62, shstr_index as u16, order);

    for (index, section) in sections.iter().enumerate() {
        let base = shoff + (index + 1) * 64;
        put_u32(&mut data, base, names[index], order);
        put_u32(&mut data, base + 4, section.sh_type, order);
        put_u64(&mut data, base + 24, offsets[index] as u64, order);
        put_u64(&mut data, base + 32, section.data.len() as u64, order);
        put_u64(&mut data, base + 48, 1, order);
    }
    let base = shoff + shstr_index * 64;
    put_u32(&mut data, base, shstr_name, order);
    put_u32(&mut data, base + 4, 3, order);
    put_u64(&mut data, base + 24, shstr_offset as u64, order);
    put_u64(&mut data, base + 32, shstr.data.len() as u64, order);
    put_u64(&mut data, base + 48, 1, order);
    data
}

/// A byte builder for hand-assembled DWARF.
struct DwarfWriter {
    data: Vec<u8>,
    order: Order,
}

impl DwarfWriter {
    fn new(order: Order) -> Self {
        Self {
            data: Vec::new(),
            order,
        }
    }

    fn offset(&self) -> usize {
        self.data.len()
    }

    fn u8(&mut self, value: u8) {
        self.data.push(value);
    }

    fn u16(&mut self, value: u16) {
        let at = self.data.len();
        self.data.resize(at + 2, 0);
        put_u16(&mut self.data, at, value, self.order);
    }

    fn u32(&mut self, value: u32) {
        let at = self.data.len();
        self.data.resize(at + 4, 0);
        put_u32(&mut self.data, at, value, self.order);
    }

    fn u64(&mut self, value: u64) {
        let at = self.data.len();
        self.data.resize(at + 8, 0);
        put_u64(&mut self.data, at, value, self.order);
    }

    fn patch_u32(&mut self, at: usize, value: u32) {
        put_u32(&mut self.data, at, value, self.order);
    }

    fn patch_u64(&mut self, at: usize, value: u64) {
        put_u64(&mut self.data, at, value, self.order);
    }

    fn uleb(&mut self, mut value: u64) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            self.data.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn sleb(&mut self, mut value: i64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            let sign = byte & 0x40 != 0;
            if (value == 0 && !sign) || (value == -1 && sign) {
                self.data.push(byte);
                break;
            }
            self.data.push(byte | 0x80);
        }
    }

    fn str(&mut self, text: &str) {
        self.data.extend_from_slice(text.as_bytes());
        self.data.push(0);
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }
}

/// A DWARF 4 object: a compile unit with `main`, an inlined `twice` instance
/// referring to an abstract subprogram, a ranges-only subprogram and a line
/// table.
fn dwarf4_sections(order: Order) -> Vec<DebugSection> {
    let mut strings = DwarfWriter::new(order);
    strings.u8(0);
    let unit_c = strings.offset();
    strings.str("unit.c");
    let cc = strings.offset();
    strings.str("cc");

    let mut abbrev = DwarfWriter::new(order);
    // 1: compile_unit with children.
    abbrev.uleb(1);
    abbrev.uleb(0x11);
    abbrev.u8(1);
    abbrev.uleb(0x03);
    abbrev.uleb(0x0e); // name, strp
    abbrev.uleb(0x10);
    abbrev.uleb(0x17); // stmt_list, sec_offset
    abbrev.uleb(0x11);
    abbrev.uleb(0x01); // low_pc, addr
    abbrev.uleb(0x12);
    abbrev.uleb(0x01); // high_pc, addr
    abbrev.uleb(0x1b);
    abbrev.uleb(0x08); // comp_dir, string
    abbrev.uleb(0x25);
    abbrev.uleb(0x0e); // producer, strp
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 2: subprogram with children.
    abbrev.uleb(2);
    abbrev.uleb(0x2e);
    abbrev.u8(1);
    abbrev.uleb(0x03);
    abbrev.uleb(0x08); // name, string
    abbrev.uleb(0x11);
    abbrev.uleb(0x01); // low_pc, addr
    abbrev.uleb(0x12);
    abbrev.uleb(0x06); // high_pc, data4
    abbrev.uleb(0x3a);
    abbrev.uleb(0x0b); // decl_file, data1
    abbrev.uleb(0x3b);
    abbrev.uleb(0x05); // decl_line, data2
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 3: formal_parameter.
    abbrev.uleb(3);
    abbrev.uleb(0x05);
    abbrev.u8(0);
    abbrev.uleb(0x03);
    abbrev.uleb(0x08);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 4: inlined_subroutine with children.
    abbrev.uleb(4);
    abbrev.uleb(0x1d);
    abbrev.u8(1);
    abbrev.uleb(0x31);
    abbrev.uleb(0x13); // abstract_origin, ref4
    abbrev.uleb(0x11);
    abbrev.uleb(0x01); // low_pc, addr
    abbrev.uleb(0x12);
    abbrev.uleb(0x0b); // high_pc, data1
    abbrev.uleb(0x58);
    abbrev.uleb(0x0b); // call_file, data1
    abbrev.uleb(0x59);
    abbrev.uleb(0x05); // call_line, data2
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 5: abstract subprogram with children.
    abbrev.uleb(5);
    abbrev.uleb(0x2e);
    abbrev.u8(1);
    abbrev.uleb(0x03);
    abbrev.uleb(0x08);
    abbrev.uleb(0x3a);
    abbrev.uleb(0x0b);
    abbrev.uleb(0x3b);
    abbrev.uleb(0x05);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 6: formal_parameter with an abstract origin.
    abbrev.uleb(6);
    abbrev.uleb(0x05);
    abbrev.u8(0);
    abbrev.uleb(0x31);
    abbrev.uleb(0x13);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 7: subprogram with a range list.
    abbrev.uleb(7);
    abbrev.uleb(0x2e);
    abbrev.u8(0);
    abbrev.uleb(0x03);
    abbrev.uleb(0x08);
    abbrev.uleb(0x55);
    abbrev.uleb(0x17); // ranges, sec_offset
    abbrev.uleb(0x3a);
    abbrev.uleb(0x0b);
    abbrev.uleb(0x3b);
    abbrev.uleb(0x05);
    abbrev.uleb(0);
    abbrev.uleb(0);
    abbrev.u8(0);

    let mut info = DwarfWriter::new(order);
    let length_at = info.offset();
    info.u32(0);
    info.u16(4);
    info.u32(0); // abbrev offset
    info.u8(8); // address size
    info.uleb(1);
    info.u32(unit_c as u32);
    info.u32(0); // stmt_list
    info.u64(0x1000);
    info.u64(0x2000);
    info.str("/src");
    info.u32(cc as u32);
    info.uleb(2);
    info.str("main");
    info.u64(0x1000);
    info.u32(0x80);
    info.u8(1);
    info.u16(10);
    info.uleb(3);
    info.str("argc");
    info.uleb(3);
    info.str("argv");
    info.uleb(4);
    let inline_origin = info.offset();
    info.u32(0);
    info.u64(0x1010);
    info.u8(0x20);
    info.u8(1);
    info.u16(20);
    info.uleb(6);
    let inline_param_origin = info.offset();
    info.u32(0);
    info.uleb(0); // end inline children
    info.uleb(0); // end main children
    let twice = info.offset();
    info.uleb(5);
    info.str("twice");
    info.u8(1);
    info.u16(5);
    let twice_param = info.offset();
    info.uleb(3);
    info.str("value");
    info.uleb(0); // end twice children
    info.uleb(7);
    info.str("ranged");
    info.u32(0); // ranges offset
    info.u8(1);
    info.u16(30);
    info.uleb(0); // end root children
    let length = (info.offset() - length_at - 4) as u32;
    info.patch_u32(length_at, length);
    info.patch_u32(inline_origin, twice as u32);
    info.patch_u32(inline_param_origin, twice_param as u32);

    let mut ranges = DwarfWriter::new(order);
    ranges.u64(0x100);
    ranges.u64(0x110);
    ranges.u64(0x120);
    ranges.u64(0x130);
    ranges.u64(0);
    ranges.u64(0);

    let mut line = DwarfWriter::new(order);
    let line_length_at = line.offset();
    line.u32(0);
    line.u16(4);
    let header_length_at = line.offset();
    line.u32(0);
    let header_start = line.offset();
    line.u8(1); // minimum instruction length
    line.u8(1); // maximum operations per instruction
    line.u8(1); // default is_stmt
    line.u8(0xfb); // line base -5
    line.u8(14); // line range
    line.u8(13); // opcode base
    for length in [0u8, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1] {
        line.u8(length);
    }
    line.str("/src/include");
    line.u8(0); // end include directories
    line.str("unit.c");
    line.uleb(1);
    line.uleb(0);
    line.uleb(0);
    line.str("other.h");
    line.uleb(1);
    line.uleb(0);
    line.uleb(0);
    line.u8(0); // end file names
    let header_length = line.offset() - header_start;
    line.patch_u32(header_length_at, header_length as u32);
    // set_address 0x1000
    line.u8(0);
    line.uleb(9);
    line.u8(2);
    line.u64(0x1000);
    // advance_line +9 (line 10), copy
    line.u8(3);
    line.sleb(9);
    line.u8(1);
    // advance_pc 0x10, advance_line +10 (line 20), set_column 7, copy
    line.u8(2);
    line.uleb(0x10);
    line.u8(3);
    line.sleb(10);
    line.u8(5);
    line.uleb(7);
    line.u8(1);
    // advance_pc 0x30 (0x1040), advance_line +5 (line 25), copy
    line.u8(2);
    line.uleb(0x30);
    line.u8(3);
    line.sleb(5);
    line.u8(1);
    // advance_pc 0x40 (0x1080), end_sequence
    line.u8(2);
    line.uleb(0x40);
    line.u8(0);
    line.uleb(1);
    line.u8(1);
    let line_length = line.offset() - line_length_at - 4;
    line.patch_u32(line_length_at, line_length as u32);

    vec![
        debug_section(".debug_info", info.data),
        debug_section(".debug_abbrev", abbrev.data),
        debug_section(".debug_str", strings.data),
        debug_section(".debug_line", line.data),
        debug_section(".debug_ranges", ranges.data),
    ]
}

/// A DWARF64, version 2 object: the 8-byte offset size must not make
/// `DW_FORM_ref_addr` read more than the address size.
fn dwarf64_sections(order: Order) -> Vec<DebugSection> {
    let mut abbrev = DwarfWriter::new(order);
    // 1: compile_unit with children: name, low_pc.
    abbrev.uleb(1);
    abbrev.uleb(0x11);
    abbrev.u8(1);
    abbrev.uleb(0x03);
    abbrev.uleb(0x08);
    abbrev.uleb(0x11);
    abbrev.uleb(0x01);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 2: subprogram: name, abstract_origin ref_addr.
    abbrev.uleb(2);
    abbrev.uleb(0x2e);
    abbrev.u8(0);
    abbrev.uleb(0x03);
    abbrev.uleb(0x08);
    abbrev.uleb(0x31);
    abbrev.uleb(0x10);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 3: subprogram: name.
    abbrev.uleb(3);
    abbrev.uleb(0x2e);
    abbrev.u8(0);
    abbrev.uleb(0x03);
    abbrev.uleb(0x08);
    abbrev.uleb(0);
    abbrev.uleb(0);
    abbrev.u8(0);

    let mut info = DwarfWriter::new(order);
    info.u32(0xffff_ffff);
    let length_at = info.offset();
    info.u64(0);
    info.u16(2);
    info.u64(0); // abbrev offset
    info.u8(4); // address size
    let root = info.offset();
    info.uleb(1);
    info.str("d64.c");
    info.u32(0x5000);
    info.uleb(2);
    info.str("child");
    info.u32(root as u32); // ref_addr: address size in DWARF 2
    info.uleb(3);
    info.str("sibling");
    info.uleb(0);
    let length = (info.offset() - length_at - 8) as u64;
    info.patch_u64(length_at, length);

    vec![
        debug_section(".debug_info", info.data),
        debug_section(".debug_abbrev", abbrev.data),
    ]
}

/// A DWARF 5 object using `DW_FORM_strx*`, `DW_FORM_addrx*`,
/// `.debug_str_offsets`, `.debug_addr`, `.debug_rnglists` and a DWARF 5 line
/// table with `DW_FORM_line_strp` entries.
fn dwarf5_sections(order: Order) -> Vec<DebugSection> {
    let mut strings = DwarfWriter::new(order);
    strings.u8(0);
    let mut string_offsets = Vec::new();
    for text in ["unit5.c", "main5", "twice5", "value5", "cc5", "ranged5"] {
        string_offsets.push(strings.offset() as u32);
        strings.str(text);
    }

    let mut str_offsets = DwarfWriter::new(order);
    let str_offsets_length_at = str_offsets.offset();
    str_offsets.u32(0);
    str_offsets.u16(5);
    str_offsets.u16(0);
    let str_offsets_base = str_offsets.offset();
    for offset in &string_offsets {
        str_offsets.u32(*offset);
    }
    let length = (str_offsets.offset() - str_offsets_length_at - 4) as u32;
    str_offsets.patch_u32(str_offsets_length_at, length);

    let mut addr = DwarfWriter::new(order);
    let addr_length_at = addr.offset();
    addr.u32(0);
    addr.u16(5);
    addr.u8(8);
    addr.u8(0);
    let addr_base = addr.offset();
    for address in [0x3000u64, 0x3010, 0x3020, 0x3030] {
        addr.u64(address);
    }
    let length = (addr.offset() - addr_length_at - 4) as u32;
    addr.patch_u32(addr_length_at, length);

    let mut lists = DwarfWriter::new(order);
    let list0 = lists.offset();
    lists.u8(5); // DW_RLE_base_address
    lists.u64(0x3000);
    lists.u8(4); // DW_RLE_offset_pair
    lists.uleb(0x10);
    lists.uleb(0x20);
    lists.u8(1); // DW_RLE_base_addressx
    lists.uleb(1);
    lists.u8(4); // DW_RLE_offset_pair
    lists.uleb(0x10);
    lists.uleb(0x20);
    lists.u8(7); // DW_RLE_start_length
    lists.u64(0x6000);
    lists.uleb(0x10);
    lists.u8(0);
    let list1 = lists.offset();
    lists.u8(6); // DW_RLE_start_end
    lists.u64(0x4000);
    lists.u64(0x4100);
    lists.u8(0);
    let mut rnglists = DwarfWriter::new(order);
    let rnglists_length_at = rnglists.offset();
    rnglists.u32(0);
    rnglists.u16(5);
    rnglists.u8(8);
    rnglists.u8(0);
    rnglists.u32(2); // offset entry count
    let rnglists_base = rnglists.offset();
    rnglists.u32(0);
    rnglists.u32(0);
    let lists_start = rnglists.offset();
    rnglists.patch_u32(rnglists_base, (lists_start + list0) as u32);
    rnglists.patch_u32(rnglists_base + 4, (lists_start + list1) as u32);
    rnglists.bytes(&lists.data);
    let length = (rnglists.offset() - rnglists_length_at - 4) as u32;
    rnglists.patch_u32(rnglists_length_at, length);

    let mut line_strings = DwarfWriter::new(order);
    line_strings.u8(0);
    let src5 = line_strings.offset();
    line_strings.str("/src5");
    let unit5 = line_strings.offset();
    line_strings.str("unit5.c");

    let mut line = DwarfWriter::new(order);
    let line_length_at = line.offset();
    line.u32(0);
    line.u16(5);
    line.u8(8); // address size
    line.u8(0); // segment selector size
    let header_length_at = line.offset();
    line.u32(0);
    let header_start = line.offset();
    line.u8(1);
    line.u8(1);
    line.u8(1);
    line.u8(0xfb);
    line.u8(14);
    line.u8(13);
    for length in [0u8, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1] {
        line.u8(length);
    }
    line.u8(1); // one directory format
    line.uleb(1);
    line.uleb(0x1f); // DW_LNCT_path, line_strp
    line.uleb(1); // one directory
    line.u32(src5 as u32);
    line.u8(2); // two file formats
    line.uleb(1);
    line.uleb(0x1f); // path, line_strp
    line.uleb(2);
    line.uleb(0x0f); // directory index, udata
    line.uleb(1); // one file
    line.u32(unit5 as u32);
    line.uleb(0);
    let header_length = line.offset() - header_start;
    line.patch_u32(header_length_at, header_length as u32);
    // set_address 0x3000
    line.u8(0);
    line.uleb(9);
    line.u8(2);
    line.u64(0x3000);
    // set_file 0
    line.u8(4);
    line.uleb(0);
    // advance_line +99 (line 100), copy
    line.u8(3);
    line.sleb(99);
    line.u8(1);
    // advance_pc 0x20, advance_line +10 (line 110), copy
    line.u8(2);
    line.uleb(0x20);
    line.u8(3);
    line.sleb(10);
    line.u8(1);
    // advance_pc 0xe0 (0x3100), end_sequence
    line.u8(2);
    line.uleb(0xe0);
    line.u8(0);
    line.uleb(1);
    line.u8(1);
    let length = (line.offset() - line_length_at - 4) as u32;
    line.patch_u32(line_length_at, length);

    let mut abbrev = DwarfWriter::new(order);
    // 1: compile_unit with children.
    abbrev.uleb(1);
    abbrev.uleb(0x11);
    abbrev.u8(1);
    abbrev.uleb(0x03);
    abbrev.uleb(0x25); // name, strx1
    abbrev.uleb(0x1b);
    abbrev.uleb(0x1f); // comp_dir, line_strp
    abbrev.uleb(0x25);
    abbrev.uleb(0x1a); // producer, strx
    abbrev.uleb(0x11);
    abbrev.uleb(0x01); // low_pc, addr
    abbrev.uleb(0x72);
    abbrev.uleb(0x17); // str_offsets_base, sec_offset
    abbrev.uleb(0x73);
    abbrev.uleb(0x17); // addr_base, sec_offset
    abbrev.uleb(0x74);
    abbrev.uleb(0x17); // rnglists_base, sec_offset
    abbrev.uleb(0x10);
    abbrev.uleb(0x17); // stmt_list, sec_offset
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 2: subprogram with children.
    abbrev.uleb(2);
    abbrev.uleb(0x2e);
    abbrev.u8(1);
    abbrev.uleb(0x03);
    abbrev.uleb(0x25); // name, strx1
    abbrev.uleb(0x11);
    abbrev.uleb(0x29); // low_pc, addrx1
    abbrev.uleb(0x12);
    abbrev.uleb(0x06); // high_pc, data4
    abbrev.uleb(0x3a);
    abbrev.uleb(0x0b); // decl_file, data1
    abbrev.uleb(0x3b);
    abbrev.uleb(0x05); // decl_line, data2
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 3: formal_parameter.
    abbrev.uleb(3);
    abbrev.uleb(0x05);
    abbrev.u8(0);
    abbrev.uleb(0x03);
    abbrev.uleb(0x25); // name, strx1
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 4: subprogram with a rnglistx range list.
    abbrev.uleb(4);
    abbrev.uleb(0x2e);
    abbrev.u8(0);
    abbrev.uleb(0x03);
    abbrev.uleb(0x25);
    abbrev.uleb(0x55);
    abbrev.uleb(0x23); // ranges, rnglistx
    abbrev.uleb(0x3a);
    abbrev.uleb(0x0b);
    abbrev.uleb(0x3b);
    abbrev.uleb(0x05);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 5: inlined_subroutine with children.
    abbrev.uleb(5);
    abbrev.uleb(0x1d);
    abbrev.u8(1);
    abbrev.uleb(0x31);
    abbrev.uleb(0x13); // abstract_origin, ref4
    abbrev.uleb(0x11);
    abbrev.uleb(0x29); // low_pc, addrx1
    abbrev.uleb(0x12);
    abbrev.uleb(0x0b); // high_pc, data1
    abbrev.uleb(0x58);
    abbrev.uleb(0x0b);
    abbrev.uleb(0x59);
    abbrev.uleb(0x05);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 6: abstract subprogram with children.
    abbrev.uleb(6);
    abbrev.uleb(0x2e);
    abbrev.u8(1);
    abbrev.uleb(0x03);
    abbrev.uleb(0x25);
    abbrev.uleb(0x3a);
    abbrev.uleb(0x0b);
    abbrev.uleb(0x3b);
    abbrev.uleb(0x05);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 7: formal_parameter with an abstract origin.
    abbrev.uleb(7);
    abbrev.uleb(0x05);
    abbrev.u8(0);
    abbrev.uleb(0x31);
    abbrev.uleb(0x13);
    abbrev.uleb(0);
    abbrev.uleb(0);
    // 8: subprogram with a sec_offset range list.
    abbrev.uleb(8);
    abbrev.uleb(0x2e);
    abbrev.u8(0);
    abbrev.uleb(0x03);
    abbrev.uleb(0x25);
    abbrev.uleb(0x55);
    abbrev.uleb(0x17);
    abbrev.uleb(0x3a);
    abbrev.uleb(0x0b);
    abbrev.uleb(0x3b);
    abbrev.uleb(0x05);
    abbrev.uleb(0);
    abbrev.uleb(0);
    abbrev.u8(0);

    let mut info = DwarfWriter::new(order);
    let length_at = info.offset();
    info.u32(0);
    info.u16(5);
    info.u8(1); // DW_UT_compile
    info.u8(8); // address size
    info.u32(0); // abbrev offset
    info.uleb(1);
    info.u8(0); // name, strx1 -> "unit5.c"
    info.u32(src5 as u32); // comp_dir, line_strp
    info.uleb(4); // producer, strx -> "cc5"
    info.u64(0x3000); // low_pc
    info.u32(str_offsets_base as u32);
    info.u32(addr_base as u32);
    info.u32(rnglists_base as u32);
    info.u32(0); // stmt_list
    info.uleb(2);
    info.u8(1); // name -> "main5"
    info.u8(0); // low_pc, addrx1 -> 0x3000
    info.u32(0x100); // high_pc
    info.u8(0); // decl_file
    info.u16(100);
    info.uleb(3);
    info.u8(3); // parameter "value5"
    info.uleb(5);
    let inline_origin = info.offset();
    info.u32(0);
    info.u8(1); // low_pc, addrx1 -> 0x3010
    info.u8(0x10); // high_pc
    info.u8(0); // call_file
    info.u16(120);
    info.uleb(7);
    let inline_param_origin = info.offset();
    info.u32(0);
    info.uleb(0); // end inline children
    info.uleb(0); // end main children
    let twice = info.offset();
    info.uleb(6);
    info.u8(2); // name -> "twice5"
    info.u8(0);
    info.u16(110);
    let twice_param = info.offset();
    info.uleb(3);
    info.u8(3);
    info.uleb(0); // end twice children
    info.uleb(4);
    info.u8(5); // name -> "ranged5"
    info.uleb(0); // ranges, rnglistx 0
    info.u8(0);
    info.u16(130);
    info.uleb(8);
    info.u8(5);
    info.u32((lists_start + list1) as u32); // ranges, sec_offset
    info.u8(0);
    info.u16(140);
    info.uleb(0); // end root children
    let length = (info.offset() - length_at - 4) as u32;
    info.patch_u32(length_at, length);
    info.patch_u32(inline_origin, twice as u32);
    info.patch_u32(inline_param_origin, twice_param as u32);

    vec![
        debug_section(".debug_info", info.data),
        debug_section(".debug_abbrev", abbrev.data),
        debug_section(".debug_str", strings.data),
        debug_section(".debug_str_offsets", str_offsets.data),
        debug_section(".debug_addr", addr.data),
        debug_section(".debug_rnglists", rnglists.data),
        debug_section(".debug_line", line.data),
        debug_section(".debug_line_str", line_strings.data),
    ]
}

#[test]
fn no_debug_sections_gives_empty_debug_info() {
    let bytes = build_elf64();
    let elf = Elf::parse(&bytes).expect("fixture parses");
    let debug = elf.debug_info();
    assert!(debug.is_empty());
    assert!(debug.units.is_empty());
    assert!(debug.functions.is_empty());
    assert!(debug.lines.is_empty());
}

#[test]
fn parses_dwarf4_units_functions_and_lines() {
    let bytes = build_debug_elf(Order::Little, &dwarf4_sections(Order::Little));
    let elf = Elf::parse(&bytes).expect("fixture parses");
    let debug = elf.debug_info();

    assert_eq!(debug.units.len(), 1);
    let unit = &debug.units[0];
    assert_eq!(unit.version, 4);
    assert_eq!(unit.unit_type, 0);
    assert_eq!(unit.address_size, 8);
    assert_eq!(unit.offset_size, 4);
    assert_eq!(unit.abbrev_offset, 0);
    assert_eq!(unit.name.as_deref(), Some("unit.c"));
    assert_eq!(unit.producer.as_deref(), Some("cc"));
    assert_eq!(unit.comp_dir.as_deref(), Some("/src"));
    assert_eq!(unit.low_pc, Some(0x1000));
    assert_eq!(unit.stmt_list, Some(0));
    assert_eq!(unit.files[1], "/src/include/unit.c");
    assert_eq!(unit.files[2], "/src/include/other.h");
    assert_eq!(unit.directories[0], "/src");

    let root = unit.root().expect("root DIE");
    assert_eq!(root.tag, 0x11);
    assert_eq!(root.tag_name(), "compile_unit");
    assert_eq!(root.depth, 0);
    assert!(root.has_children);
    assert_eq!(root.parent, None);
    // root, main, argc, argv, inline, inline param, abstract twice, its
    // param, ranged.
    assert_eq!(unit.dies.len(), 9);

    let main = unit
        .dies
        .iter()
        .find(|die| die.name() == Some("main"))
        .expect("main DIE");
    assert!(main.is_subprogram());
    assert_eq!(main.tag_name(), "subprogram");
    assert_eq!(main.depth, 1);
    assert_eq!(main.pc_range(), Some((0x1000, 0x1080)));

    let inline = unit
        .dies
        .iter()
        .find(|die| die.is_inlined_subroutine())
        .expect("inlined DIE");
    assert_eq!(inline.tag_name(), "inlined_subroutine");
    assert!(inline.parent.is_some());
    assert!(inline.attribute_value(0x31).is_some());

    // main has two parameters; the inlined instance resolves its
    // parameter through the abstract origin.
    let main_entry = debug.function_by_name("main").expect("main function");
    assert_eq!((main_entry.low_pc, main_entry.high_pc), (0x1000, 0x1080));
    assert_eq!(main_entry.decl_file.as_deref(), Some("/src/include/unit.c"));
    assert_eq!(main_entry.decl_line, 10);
    assert_eq!(main_entry.params, ["argc", "argv"]);

    let inline_entry = debug.function_by_name("twice").expect("inlined function");
    assert_eq!(
        (inline_entry.low_pc, inline_entry.high_pc),
        (0x1010, 0x1030)
    );
    assert_eq!(inline_entry.decl_line, 20);
    assert_eq!(inline_entry.params, ["value"]);

    // function_at returns the narrowest range, the inlined instance.
    assert_eq!(
        debug
            .function_at(0x1015)
            .map(|function| function.name.as_str()),
        Some("twice")
    );
    assert_eq!(
        debug
            .function_at(0x1050)
            .map(|function| function.name.as_str()),
        Some("main")
    );
    assert_eq!(debug.function_at(0x2000), None);

    // The ranges-only subprogram yields one function per range.
    let ranged: Vec<(u64, u64)> = debug
        .functions_named("ranged")
        .map(|function| (function.low_pc, function.high_pc))
        .collect();
    assert_eq!(ranged, [(0x1100, 0x1110), (0x1120, 0x1130)]);
    assert_eq!(debug.functions.len(), 4);

    assert_eq!(debug.lines.len(), 4);
    let first = &debug.lines[0];
    assert_eq!(first.address, 0x1000);
    assert_eq!(first.line, 10);
    assert_eq!(first.column, 0);
    assert_eq!(first.file, "/src/include/unit.c");
    assert_eq!(first.file_index, 1);
    assert!(!first.end_sequence);
    let second = &debug.lines[1];
    assert_eq!(
        (second.address, second.line, second.column),
        (0x1010, 20, 7)
    );
    let third = &debug.lines[2];
    assert_eq!((third.address, third.line), (0x1040, 25));
    let end = &debug.lines[3];
    assert_eq!(end.address, 0x1080);
    assert!(end.end_sequence);

    assert_eq!(debug.line_at(0x1005).map(|row| row.line), Some(10));
    assert_eq!(debug.line_at(0x1015).map(|row| row.line), Some(20));
    assert_eq!(debug.line_at(0x1045).map(|row| row.line), Some(25));
    assert_eq!(debug.line_at(0x2000), None);
}

#[test]
fn parses_dwarf_big_endian() {
    let bytes = build_debug_elf(Order::Big, &dwarf4_sections(Order::Big));
    let elf = Elf::parse(&bytes).expect("fixture parses");
    assert!(!elf.is_little_endian());
    let debug = elf.debug_info();
    assert_eq!(debug.units.len(), 1);
    assert_eq!(debug.units[0].version, 4);
    assert_eq!(debug.units[0].name.as_deref(), Some("unit.c"));
    assert_eq!(debug.units[0].low_pc, Some(0x1000));
    let main = debug.function_by_name("main").expect("main function");
    assert_eq!((main.low_pc, main.high_pc), (0x1000, 0x1080));
    assert_eq!(debug.lines[0].address, 0x1000);
    assert_eq!(debug.lines[0].line, 10);
}

#[test]
fn parses_dwarf64_version2_unit() {
    let bytes = build_debug_elf(Order::Little, &dwarf64_sections(Order::Little));
    let elf = Elf::parse(&bytes).expect("fixture parses");
    let debug = elf.debug_info();
    assert_eq!(debug.units.len(), 1);
    let unit = &debug.units[0];
    assert_eq!(unit.version, 2);
    assert_eq!(unit.offset_size, 8);
    assert_eq!(unit.address_size, 4);
    assert_eq!(unit.name.as_deref(), Some("d64.c"));
    assert_eq!(unit.low_pc, Some(0x5000));
    // A ref_addr read with the wrong size would swallow the next DIE.
    assert_eq!(unit.dies.len(), 3);
    assert_eq!(unit.dies[1].name(), Some("child"));
    assert_eq!(unit.dies[1].reference(0x31), Some(unit.dies[0].offset));
    assert_eq!(unit.dies[2].name(), Some("sibling"));
    assert!(unit.dies[0].pc_range().is_none());
}

#[test]
fn parses_dwarf5_index_forms_and_rnglists() {
    let bytes = build_debug_elf(Order::Little, &dwarf5_sections(Order::Little));
    let elf = Elf::parse(&bytes).expect("fixture parses");
    let debug = elf.debug_info();

    assert_eq!(debug.units.len(), 1);
    let unit = &debug.units[0];
    assert_eq!(unit.version, 5);
    assert_eq!(unit.unit_type, 1);
    assert_eq!(unit.offset_size, 4);
    // DW_FORM_strx1 and DW_FORM_strx resolved through .debug_str_offsets.
    assert_eq!(unit.name.as_deref(), Some("unit5.c"));
    assert_eq!(unit.producer.as_deref(), Some("cc5"));
    assert_eq!(unit.comp_dir.as_deref(), Some("/src5"));

    // DW_FORM_addrx1 resolved through .debug_addr.
    let main = debug.function_by_name("main5").expect("main5");
    assert_eq!((main.low_pc, main.high_pc), (0x3000, 0x3100));
    assert_eq!(main.decl_file.as_deref(), Some("/src5/unit5.c"));
    assert_eq!(main.decl_line, 100);
    assert_eq!(main.params, ["value5"]);

    // The inlined instance takes its name, parameter and call site from the
    // abstract subprogram and the inline attributes.
    let inline = debug.function_by_name("twice5").expect("inlined twice5");
    assert_eq!((inline.low_pc, inline.high_pc), (0x3010, 0x3020));
    assert_eq!(inline.decl_line, 120);
    assert_eq!(inline.params, ["value5"]);

    // rnglistx: base_address, offset_pair, base_addressx and start_length.
    let ranged: Vec<(u64, u64)> = debug
        .functions_named("ranged5")
        .map(|function| (function.low_pc, function.high_pc))
        .collect();
    assert_eq!(
        ranged,
        [
            (0x3010, 0x3020),
            (0x3020, 0x3030),
            (0x6000, 0x6010),
            (0x4000, 0x4100)
        ]
    );

    assert_eq!(debug.lines.len(), 3);
    assert_eq!(debug.lines[0].address, 0x3000);
    assert_eq!(debug.lines[0].line, 100);
    assert_eq!(debug.lines[0].file, "/src5/unit5.c");
    assert_eq!(debug.lines[1].address, 0x3020);
    assert_eq!(debug.lines[1].line, 110);
    assert!(debug.lines[2].end_sequence);
    assert_eq!(debug.line_at(0x3005).map(|row| row.line), Some(100));
    assert_eq!(debug.line_at(0x3025).map(|row| row.line), Some(110));
}

#[test]
fn debug_info_without_string_tables_is_graceful() {
    let sections = dwarf4_sections(Order::Little);
    let info = sections
        .iter()
        .find(|section| section.name == ".debug_info")
        .expect(".debug_info")
        .data
        .clone();
    let abbrev = sections
        .iter()
        .find(|section| section.name == ".debug_abbrev")
        .expect(".debug_abbrev")
        .data
        .clone();
    let bytes = build_debug_elf(
        Order::Little,
        &[
            debug_section(".debug_info", info),
            debug_section(".debug_abbrev", abbrev),
        ],
    );
    let elf = Elf::parse(&bytes).expect("fixture parses");
    let debug = elf.debug_info();
    assert_eq!(debug.units.len(), 1);
    // The unit name is a strp and cannot be resolved without .debug_str.
    assert_eq!(debug.units[0].name, None);
    // Inline strings still parse, so `main` keeps its name.
    assert!(debug.function_by_name("main").is_some());
    assert!(debug.lines.is_empty());
}

#[test]
fn hostile_debug_sections_never_panic() {
    for order in [Order::Little, Order::Big] {
        let bytes = build_debug_elf(order, &dwarf4_sections(order));
        assert!(
            !Elf::parse(&bytes)
                .expect("fixture parses")
                .debug_info()
                .units
                .is_empty()
        );
        for length in 0..bytes.len() {
            let _ = Elf::parse(&bytes[..length]);
        }
        for offset in 0..bytes.len() {
            let mut copy = bytes.clone();
            copy[offset] ^= 0xff;
            let _ = Elf::parse(&copy);
        }
    }
}
