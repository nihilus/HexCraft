//! COFF, ECOFF and XCOFF object files. The samples and how they were made are
//! described in `tests/data/coff/README.md`.

use hexcraft::app::parser_tree;
use hexcraft::coff::{Coff, Flavor, Machine};
use hexcraft::disasm::Endian;
use hexcraft::filetype::identify;

const MIPS_EXE: &[u8] = include_bytes!("data/coff/mips.exe.ecoff");
const MIPS_EB: &[u8] = include_bytes!("data/coff/mipseb.ecoff");
const MIPS_EL: &[u8] = include_bytes!("data/coff/mipsel.ecoff");
const ALPHA_EXE: &[u8] = include_bytes!("data/coff/alpha.exe.ecoff");
const ALPHA_OBJ: &[u8] = include_bytes!("data/coff/alpha.ecoff");
const XCOFF32: &[u8] = include_bytes!("data/coff/xcoff32.o");
const XCOFF64: &[u8] = include_bytes!("data/coff/xcoff64.o");
const I386: &[u8] = include_bytes!("data/coff/i386.coff");
const LOCALS_MIPS: &[u8] = include_bytes!("data/coff/locals-mips.ecoff");
const LOCALS_ALPHA: &[u8] = include_bytes!("data/coff/locals-alpha.ecoff");
const SAMPLES: [&[u8]; 10] = [
    LOCALS_MIPS,
    LOCALS_ALPHA,
    MIPS_EXE,
    MIPS_EB,
    MIPS_EL,
    ALPHA_EXE,
    ALPHA_OBJ,
    XCOFF32,
    XCOFF64,
    I386,
];

/// `(name, address, size, file offset)` of one section.
fn section(coff: &Coff, name: &str) -> (u64, u64, u64) {
    let section = coff
        .sections
        .iter()
        .find(|section| section.name == name)
        .unwrap_or_else(|| panic!("no section {name}"));
    (section.address, section.size, section.file_offset)
}

/// `(value, section, global)` of one symbol.
fn symbol<'a>(coff: &'a Coff, name: &str) -> (u64, &'a str, bool) {
    let symbol = coff
        .symbols
        .iter()
        .find(|symbol| symbol.name == name)
        .unwrap_or_else(|| panic!("no symbol {name}: {:?}", coff.symbols));
    (symbol.value, symbol.section.as_str(), symbol.global)
}

#[test]
fn mips_ecoff_executable() {
    let coff = Coff::parse(MIPS_EXE).unwrap();
    assert_eq!(
        (coff.flavor, coff.machine, coff.endian, coff.wide),
        (Flavor::Ecoff, Machine::Mips, Endian::Big, false)
    );
    assert!(coff.is_executable());
    assert_eq!(coff.entry, Some(0x0040_00f0));
    assert_eq!(section(&coff, ".text"), (0x0040_00f0, 0x40, 0x10f0));
    assert_eq!(section(&coff, ".data"), (0x0041_0130, 0x10, 0x1130));
    assert_eq!(coff.symbols.len(), 8, "{:?}", coff.symbols);
    assert_eq!(symbol(&coff, "start").0, 0x0040_00f0);
    assert_eq!(symbol(&coff, "counter"), (0x0041_0130, "*ABS*", true));
}

#[test]
fn mips_ecoff_objects_in_both_byte_orders() {
    for (bytes, endian) in [(MIPS_EB, Endian::Big), (MIPS_EL, Endian::Little)] {
        let coff = Coff::parse(bytes).unwrap();
        assert_eq!((coff.machine, coff.endian), (Machine::Mips, endian));
        assert!(!coff.is_executable());
        let text = coff.sections.iter().find(|s| s.name == ".text").unwrap();
        assert!(text.is_code);
        assert!(coff.symbols.iter().any(|s| s.name == "start"), "{endian:?}");
        assert!(coff.symbols.iter().any(|s| s.name == "counter"));
    }
}

#[test]
fn alpha_ecoff_executable_and_object() {
    let coff = Coff::parse(ALPHA_EXE).unwrap();
    assert_eq!(
        (coff.flavor, coff.machine, coff.endian, coff.wide),
        (Flavor::Ecoff, Machine::Alpha, Endian::Little, true)
    );
    assert_eq!(coff.entry, Some(0x1_2000_00b0));
    assert_eq!(section(&coff, ".text"), (0x1_2000_00b0, 0x28, 0x20b0));
    assert_eq!(section(&coff, ".data"), (0x1_2001_00d8, 8, 0x20d8));
    assert_eq!(coff.symbols.len(), 5);
    assert_eq!(symbol(&coff, "start").0, 0x1_2000_00b0);

    let object = Coff::parse(ALPHA_OBJ).unwrap();
    assert!(!object.is_executable());
    assert_eq!(section(&object, ".text"), (0, 0x28, 0x130));
    assert_eq!(object.symbols.len(), 2);
}

/// Symbols grouped by source file, in the files `make_locals.py` builds.
#[test]
fn ecoff_local_symbols() {
    for bytes in [LOCALS_MIPS, LOCALS_ALPHA] {
        let coff = Coff::parse(bytes).unwrap();
        assert_eq!(symbol(&coff, "start"), (0, ".text", true));
        assert_eq!(symbol(&coff, "helper"), (4, ".text", false));
        assert_eq!(symbol(&coff, "tally"), (8, ".data", false));
        assert_eq!(coff.symbols.len(), 3);
    }
}

#[test]
fn xcoff_in_both_widths() {
    for (bytes, machine, wide, text_offset) in [
        (XCOFF32, Machine::Rs6000, false, 0xa8),
        (XCOFF64, Machine::PowerPc64, true, 0xf0),
    ] {
        let coff = Coff::parse(bytes).unwrap();
        assert_eq!(
            (coff.flavor, coff.machine, coff.endian, coff.wide),
            (Flavor::Xcoff, machine, Endian::Big, wide)
        );
        assert_eq!(section(&coff, ".text"), (0, 0xc, text_offset));
        assert_eq!(symbol(&coff, "start"), (0, ".text", true));
        assert_eq!(symbol(&coff, "counter"), (0, ".data", true));
    }
}

#[test]
fn x86_coff_object() {
    let coff = Coff::parse(I386).unwrap();
    assert_eq!(
        (coff.flavor, coff.machine, coff.endian),
        (Flavor::Coff, Machine::I386, Endian::Little)
    );
    assert_eq!(section(&coff, ".text"), (0, 3, 0x8c));
    assert_eq!(symbol(&coff, "start"), (0, ".text", true));
}

#[test]
fn code_sections_disassemble_with_the_right_decoder() {
    let text = |bytes: &[u8]| -> Vec<String> {
        let coff = Coff::parse(bytes).unwrap();
        let section = coff.sections.iter().find(|s| s.name == ".text").unwrap();
        coff.disassemble(bytes, section, 64)
            .iter()
            .map(|i| format!("{} {}", i.mnemonic, i.operands).trim().to_string())
            .collect()
    };
    assert_eq!(text(MIPS_EB)[0], "addiu $sp, $sp, -0x18");
    // Both byte orders are the same program.
    assert_eq!(text(MIPS_EL), text(MIPS_EB));
    assert_eq!(text(ALPHA_OBJ)[0], "lda sp, -0x10(sp)");
    assert_eq!(text(XCOFF32).last().unwrap(), "blr");
    assert_eq!(text(I386).last().unwrap(), "ret");
}

#[test]
fn identified_by_content() {
    for (bytes, words) in [
        (MIPS_EXE, &["ECOFF", "MIPS", "MSB", "executable"][..]),
        (MIPS_EL, &["ECOFF", "MIPS", "LSB", "object"]),
        (ALPHA_EXE, &["ECOFF", "Alpha", "executable"]),
        (XCOFF32, &["XCOFF", "32-bit", "object"]),
        (XCOFF64, &["XCOFF", "64-bit"]),
        (I386, &["COFF", "x86", "object"]),
    ] {
        let description = identify(bytes).description;
        for word in words {
            assert!(description.contains(word), "{word}: {description}");
        }
    }
    // A magic number alone is not enough.
    for magic in [[0x01, 0x60], [0x4c, 0x01], [0x01, 0xdf], [0x83, 0x01]] {
        let mut noise = vec![0xa5u8; 512];
        noise[..2].copy_from_slice(&magic);
        let description = identify(&noise).description;
        assert!(!description.contains("COFF"), "{magic:02x?}: {description}");
    }
}

#[test]
fn parser_tree_lists_sections_with_offsets() {
    let tree = parser_tree(MIPS_EXE);
    let object = tree
        .iter()
        .find(|node| node.label.contains("ECOFF"))
        .expect("an object node");
    let sections = object
        .children
        .iter()
        .find(|node| node.label.starts_with("Sections"))
        .expect("a sections node");
    let text = sections
        .children
        .iter()
        .find(|node| node.label == ".text")
        .expect("a .text node");
    assert_eq!(text.offset, Some(0x10f0));
}

#[test]
fn damaged_files_never_panic() {
    for sample in SAMPLES {
        for length in 0..sample.len().min(1024) {
            let _ = Coff::parse(&sample[..length]);
        }
        let mut state = 0x9e37_79b9_u64;
        for _ in 0..4000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let mut damaged = sample.to_vec();
            // Damage the headers and tables, where the offsets and counts are.
            let at = (state >> 33) as usize % damaged.len().min(1024);
            damaged[at] ^= (state >> 7) as u8 | 1;
            if let Ok(coff) = Coff::parse(&damaged) {
                for section in &coff.sections {
                    let _ = coff.disassemble(&damaged, section, 16);
                }
            }
            let _ = identify(&damaged);
        }
    }
}

#[test]
fn a_symbol_without_a_name_is_listed_without_one() {
    let mut object = I386.to_vec();
    let table = u32::from_le_bytes(object[8..12].try_into().unwrap()) as usize;
    object[table..table + 8].fill(0);
    let coff = Coff::parse(&object).unwrap();
    assert_eq!(coff.symbols[0].name, "");
}
