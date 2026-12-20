//! Tests for the structure template language.

use std::sync::atomic::{AtomicUsize, Ordering};

use hexcraft::filetype::{Confidence, Signature};
use hexcraft::template::{
    BUILTINS, CTemplate, FieldKind, MAX_CTEMPLATE_SOURCE, MAX_SNIFF_BYTES, MAX_TEMPLATE_SOURCE,
    Template, TemplateNode, TemplateRegistration, TemplateRepository, TemplateRepositoryCaps,
    TemplateRepositoryError,
};

#[test]
fn parses_fields_names_and_offsets() {
    let template = Template::parse("@0 hex[4] magic\nu16le version\nu8 flags").unwrap();
    assert_eq!(template.fields.len(), 3);
    assert_eq!(template.fields[0].offset, Some(0));
    assert_eq!(template.fields[0].kind, FieldKind::Hex(4));
    assert_eq!(template.fields[0].name, "magic");
    assert_eq!(template.fields[1].offset, None);
    assert_eq!(template.fields[1].kind, FieldKind::U16Le);
    assert_eq!(template.fields[2].name, "flags");
}

#[test]
fn comments_and_blank_lines_are_ignored() {
    let template = Template::parse("# header\n\n  u8 a  # trailing\n\t\nu8 b\n").unwrap();
    assert_eq!(template.fields.len(), 2);
    assert_eq!(template.fields[0].name, "a");
}

#[test]
fn unnamed_field_takes_the_type_as_name() {
    let template = Template::parse("u32be").unwrap();
    assert_eq!(template.fields[0].name, "u32be");
}

#[test]
fn evaluates_integer_and_text_fields() {
    let data = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
        b'R', 0, 0, 0, 1, 0, 0, 0, 2,
    ];
    let template = Template::parse(
        "@0 hex[8] signature\n@8 u32be length\n@12 char[4] type\nu32be width\nu32be height",
    )
    .unwrap();
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(evaluation.fields[0].value, "89 50 4E 47 0D 0A 1A 0A");
    assert_eq!(evaluation.fields[1].value, "13 (0xD)");
    assert_eq!(evaluation.fields[2].value, "\"IHDR\"");
    assert_eq!(evaluation.fields[3].value, "1 (0x1)");
    assert_eq!(evaluation.fields[4].offset, 20);
    assert_eq!(evaluation.fields[4].value, "2 (0x2)");
}

#[test]
fn signed_and_float_fields() {
    let template = Template::parse("i8 a\ni16le b\nf32le c").unwrap();
    let mut data = vec![0xFF];
    data.extend_from_slice(&(-2i16).to_le_bytes());
    data.extend_from_slice(&1.5f32.to_le_bytes());
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty());
    assert_eq!(evaluation.fields[0].value, "-1");
    assert_eq!(evaluation.fields[1].value, "-2");
    assert_eq!(evaluation.fields[2].value, "1.5");
}

#[test]
fn truncated_field_is_reported_not_shown() {
    let template = Template::parse("u64le value\nu8 tail").unwrap();
    let evaluation = template.evaluate(&[1, 2, 3]);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 2);
    assert!(evaluation.errors[0].contains("needs 8 bytes"));
    assert!(evaluation.errors[1].contains("needs 1 bytes"));
}

#[test]
fn pad_advances_the_cursor() {
    let template = Template::parse("u8 a\npad 3\nu8 b").unwrap();
    let evaluation = template.evaluate(&[1, 0, 0, 0, 2]);
    assert!(evaluation.errors.is_empty());
    assert_eq!(evaluation.fields[0].offset, 0);
    assert_eq!(evaluation.fields[1].offset, 4);
    assert_eq!(evaluation.fields[1].value, "2 (0x2)");
}

#[test]
fn errors_carry_the_line_number() {
    let error = Template::parse("u8 ok\nnonsense x\n").unwrap_err();
    assert_eq!(error.line, 2);
    assert!(error.message.contains("unknown type"));

    let error = Template::parse("@zz u8 x").unwrap_err();
    assert_eq!(error.line, 1);
    assert!(error.message.contains("invalid offset"));

    let error = Template::parse("char[0] x").unwrap_err();
    assert!(error.message.contains("unknown type"));
}

#[test]
fn all_builtin_templates_parse() {
    assert!(!BUILTINS.is_empty());
    for (name, source) in BUILTINS {
        Template::parse(source).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

#[test]
fn builtin_png_template_reads_a_real_header() {
    let png: [u8; 29] = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // signature
        0, 0, 0, 0x0D, // chunk length
        b'I', b'H', b'D', b'R', // chunk type
        0, 0, 0, 8, // width
        0, 0, 0, 4, // height
        8, 6, 0, 0, 0, // bit depth, colour type, compression, filter, interlace
    ];
    let template = Template::parse(BUILTINS[0].1).unwrap();
    let evaluation = template.evaluate(&png);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    let width = evaluation
        .fields
        .iter()
        .find(|field| field.name == "width")
        .unwrap();
    assert_eq!(width.value, "8 (0x8)");
}

#[test]
fn bitfield_guid_and_zstring_fields() {
    let template =
        Template::parse("@0 bits[12] flags\n@2 guid id\n@0x12 zstring name\n@0x15 u8 tail")
            .unwrap();
    let mut data = vec![0x34, 0x12];
    data.extend_from_slice(&[
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ]);
    data.extend_from_slice(b"hi\0");
    data.push(9);
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    // 0x1234 masked to 12 bits is 0x234.
    assert_eq!(evaluation.fields[0].value, "0b001000110100");
    assert_eq!(
        evaluation.fields[1].value,
        "44332211-6655-8877-99AA-BBCCDDEEFF00"
    );
    assert_eq!(evaluation.fields[2].value, "\"hi\"");
    assert_eq!(evaluation.fields[3].offset, 0x15);
    assert_eq!(evaluation.fields[3].value, "9 (0x9)");
}

#[test]
fn unterminated_zstring_is_reported() {
    let template = Template::parse("zstring name").unwrap();
    let evaluation = template.evaluate(b"no nul");
    assert!(evaluation.fields.is_empty());
    assert!(
        evaluation.errors[0].contains("unterminated zstring"),
        "{:?}",
        evaluation.errors
    );
}

#[test]
fn bitfield_widths_are_validated() {
    assert!(Template::parse("bits[0] x").is_err());
    assert!(Template::parse("bits[65] x").is_err());
    assert!(Template::parse("bits[64] x").is_ok());
}

#[test]
fn evaluation_renders_as_aligned_rows() {
    let template = Template::parse("u8 a\npad 1\n@3 char[2] b").unwrap();
    let evaluation = template.evaluate(&[1, 0, 0, b'h', b'i']);
    let text = evaluation.render();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("0x00000000"), "{text}");
    assert!(lines[0].ends_with("1 (0x1)"), "{text}");
    assert!(lines[1].starts_with("0x00000003"), "{text}");
    assert!(lines[1].contains("char[2]"), "{text}");
    assert!(lines[1].contains("\"hi\""), "{text}");

    let evaluation = Template::parse("u64le x").unwrap().evaluate(&[1]);
    assert!(evaluation.render().starts_with("error: "));
}

// ---------------------------------------------------------------------------
// C-like binary templates
// ---------------------------------------------------------------------------

fn cnode<'a>(nodes: &'a [TemplateNode], name: &str) -> &'a TemplateNode {
    for node in nodes {
        if let Some(found) = node.find(name) {
            return found;
        }
    }
    panic!("node {name:?} missing");
}

const HEADER_TEMPLATE: &str = r#"
typedef u32le DWORD;

struct Header {
    char magic[4];
    u16le version;
    DWORD length;
    u8 flags;
    if (flags & 1) {
        u32le extra;
    } else {
        u16le small;
    }
};

Header header;
u8 tail[];
"#;

fn header_data() -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(b"TEST");
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    data.push(1);
    data.extend_from_slice(&7u32.to_le_bytes());
    data.extend_from_slice(&[9, 8, 7]);
    data
}

#[test]
fn c_template_reads_structs_arrays_and_conditionals() {
    let template = CTemplate::parse(HEADER_TEMPLATE).expect("template parses");
    let result = template.evaluate(&header_data());
    assert!(result.is_ok(), "{:?}", result.errors);

    let header = cnode(&result.nodes, "header");
    assert_eq!(header.offset, 0);
    assert_eq!(header.length, 15);

    let magic = header.find("magic").unwrap();
    assert_eq!(magic.length, 4);
    assert_eq!(magic.children.len(), 4);
    assert_eq!(magic.children[0].name, "magic[0]");
    assert_eq!(magic.children[0].offset, 0);
    assert_eq!(magic.children[0].value, "\"T\"");

    assert_eq!(header.find("version").unwrap().value, "2 (0x2)");
    assert_eq!(
        header.find("length").unwrap().value,
        "287454020 (0x11223344)"
    );
    assert_eq!(header.find("extra").unwrap().value, "7 (0x7)");
    assert!(header.find("small").is_none());

    let tail = cnode(&result.nodes, "tail");
    assert_eq!(tail.offset, 15);
    assert_eq!(tail.length, 3);
    assert_eq!(tail.children.len(), 3);
    assert_eq!(tail.children[2].value, "7 (0x7)");

    // With the flag clear, the else branch is read instead.
    let mut data = Vec::new();
    data.extend_from_slice(b"TEST");
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    data.push(0);
    data.extend_from_slice(&3u16.to_le_bytes());
    data.extend_from_slice(&[5, 6]);
    let result = template.evaluate(&data);
    assert!(result.is_ok(), "{:?}", result.errors);
    let header = cnode(&result.nodes, "header");
    assert_eq!(header.find("small").unwrap().value, "3 (0x3)");
    assert!(header.find("extra").is_none());
}

#[test]
fn c_template_endianness_and_primitives() {
    let source = r#"
u16le le;
u16be be;
i16be signed;
f32le ratio;
f64be precise;
char letter;
wcharle wide;
"#;
    let mut data = Vec::new();
    data.extend_from_slice(&0x1234u16.to_le_bytes());
    data.extend_from_slice(&0x1234u16.to_be_bytes());
    data.extend_from_slice(&(-2i16).to_be_bytes());
    data.extend_from_slice(&1.5f32.to_le_bytes());
    data.extend_from_slice(&(-2.25f64).to_be_bytes());
    data.push(b'A');
    data.extend_from_slice(&0x00E9u16.to_le_bytes());
    let result = CTemplate::parse(source).unwrap().evaluate(&data);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(cnode(&result.nodes, "le").value, "4660 (0x1234)");
    assert_eq!(cnode(&result.nodes, "be").value, "4660 (0x1234)");
    assert_eq!(cnode(&result.nodes, "signed").value, "-2");
    assert_eq!(cnode(&result.nodes, "ratio").value, "1.5");
    assert_eq!(cnode(&result.nodes, "precise").value, "-2.25");
    assert_eq!(cnode(&result.nodes, "letter").value, "\"A\"");
    assert_eq!(cnode(&result.nodes, "wide").value, "\"é\"");
}

#[test]
fn c_template_typedef_and_union_overlay() {
    let source = r#"
typedef u32le DWORD;
typedef struct {
    u16le kind;
    u16le flags;
} Pair;
union Overlay {
    DWORD whole;
    Pair halves;
};
Overlay overlay;
u8 after;
"#;
    let data = [0x34, 0x12, 0x78, 0x56, 0xAA];
    let result = CTemplate::parse(source).unwrap().evaluate(&data);
    assert!(result.is_ok(), "{:?}", result.errors);
    let overlay = cnode(&result.nodes, "overlay");
    assert_eq!(overlay.offset, 0);
    assert_eq!(overlay.length, 4);
    assert_eq!(
        overlay.find("whole").unwrap().value,
        "1450709556 (0x56781234)"
    );
    let halves = overlay.find("halves").unwrap();
    assert_eq!(halves.offset, 0);
    assert_eq!(halves.find("kind").unwrap().value, "4660 (0x1234)");
    assert_eq!(halves.find("flags").unwrap().value, "22136 (0x5678)");
    assert_eq!(cnode(&result.nodes, "after").offset, 4);
}

#[test]
fn c_template_struct_arrays() {
    let source = r#"
struct Point { u8 x; u8 y; };
Point points[2];
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[1, 2, 3, 4]);
    assert!(result.is_ok(), "{:?}", result.errors);
    let points = cnode(&result.nodes, "points");
    assert_eq!(points.length, 4);
    assert_eq!(points.children.len(), 2);
    assert_eq!(points.children[0].name, "points[0]");
    assert_eq!(points.children[0].find("x").unwrap().value, "1 (0x1)");
    assert_eq!(points.children[1].find("y").unwrap().value, "4 (0x4)");
}

#[test]
fn c_template_loops_locals_and_expressions() {
    let source = r#"
local int i = 0;
local int total = 0;
while (i < 3) {
    u8 value;
    total = total + value;
    i = i + 1;
}
for (i = 0; i < 2; i++) {
    u8 again;
}
u8 shift;
local int bits = (0xF0 >> 4) | (1 << 8);
print(total, " ", bits, " ", (3 > 2) && (1 != 0));
"#;
    let data = [1, 2, 3, 4, 5, 6];
    let result = CTemplate::parse(source).unwrap().evaluate(&data);
    assert!(result.is_ok(), "{:?}", result.errors);

    let mut values = Vec::new();
    let mut again = Vec::new();
    for node in &result.nodes {
        node.find_all("value", &mut values);
        node.find_all("again", &mut again);
    }
    let values: Vec<&str> = values.iter().map(|node| node.value.as_str()).collect();
    assert_eq!(values, ["1 (0x1)", "2 (0x2)", "3 (0x3)"]);
    let again: Vec<&str> = again.iter().map(|node| node.value.as_str()).collect();
    assert_eq!(again, ["4 (0x4)", "5 (0x5)"]);
    assert_eq!(cnode(&result.nodes, "shift").value, "6 (0x6)");
    assert_eq!(result.output, "6 271 1\n");
}

#[test]
fn c_template_print_and_assert() {
    let source = "u8 a;\nprint(\"a=\", a);\nassert(a == 1, \"a must be one\");\nprint(\"ok\");\n";
    let result = CTemplate::parse(source).unwrap().evaluate(&[1]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "a=1\nok\n");

    let result = CTemplate::parse(source).unwrap().evaluate(&[2]);
    assert!(!result.is_ok());
    assert!(
        result.errors[0].message.contains("a must be one"),
        "{:?}",
        result.errors
    );
    assert!(result.output.contains("a=2"), "{:?}", result.output);
    assert!(result.output.contains("assertion failed"));
}

#[test]
fn c_template_reads_are_bounds_checked() {
    let source = "u8 ok;\nu32le missing;\nu8 never;\n";
    let result = CTemplate::parse(source).unwrap().evaluate(&[1, 2]);
    assert!(!result.is_ok());
    assert!(
        result.errors[0].message.contains("needs 4 bytes"),
        "{:?}",
        result.errors
    );
    assert_eq!(result.nodes.len(), 1);
    assert!(result.find("never").is_none());
}

#[test]
fn c_template_loops_are_bounded() {
    let started = std::time::Instant::now();
    let result = CTemplate::parse("while (1) { }").unwrap().evaluate(&[]);
    assert!(!result.is_ok());
    assert!(
        result.errors[0].message.contains("progress"),
        "{:?}",
        result.errors
    );
    let result = CTemplate::parse("for (;;) { }").unwrap().evaluate(&[]);
    assert!(
        result.errors[0].message.contains("progress"),
        "{:?}",
        result.errors
    );
    // A loop that breaks is fine.
    let result = CTemplate::parse("for (;;) { break; }")
        .unwrap()
        .evaluate(&[]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn c_template_depth_is_capped() {
    let mut source = String::new();
    for _ in 0..200 {
        source.push_str("if (1) { ");
    }
    source.push_str("u8 x;");
    for _ in 0..200 {
        source.push_str(" }");
    }
    let error = CTemplate::parse(&source).unwrap_err();
    assert!(error.message.contains("nesting"), "{error}");
}

#[test]
fn c_template_parse_errors_carry_lines() {
    let error = CTemplate::parse("u8 a\n").unwrap_err();
    assert_eq!(error.line, 1, "{error}");

    let error = CTemplate::parse("u8 a;\n/* unterminated\n").unwrap_err();
    assert!(error.message.contains("unterminated"), "{error}");

    let error = CTemplate::parse("u8 a;\nunknown x;\n").unwrap_err();
    assert_eq!(error.line, 2, "{error}");

    let error = CTemplate::parse("#include <x>\n").unwrap_err();
    assert!(error.message.contains("preprocessor"), "{error}");

    let error = CTemplate::parse("struct Missing x;\n").unwrap_err();
    assert!(error.message.contains("unknown"), "{error}");
}

#[test]
fn c_template_source_size_is_capped() {
    let source = "u8 a;".repeat(MAX_CTEMPLATE_SOURCE / 5 + 10);
    let error = CTemplate::parse(&source).unwrap_err();
    assert!(error.message.contains("exceeds"), "{error}");
}

#[test]
fn c_template_until_end_stops_at_the_document_end() {
    let result = CTemplate::parse("u8 tail[];").unwrap().evaluate(&[]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.nodes[0].length, 0);
    assert!(result.nodes[0].children.is_empty());
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }
}

#[test]
fn c_template_random_garbage_never_panics() {
    const CHARS: &[u8] = b"struct union typedef local if else while for print assert break continue u8 u16le u32be char until_end \"[]{}();,=<>!+-*/%&|^~ 0123456789abcXYZ\n\t";
    let mut rng = SplitMix64(0xC0DE_1234_5678_9ABC);
    for _ in 0..300 {
        let mut source = String::new();
        for _ in 0..rng.below(120) {
            source.push(CHARS[rng.below(CHARS.len())] as char);
        }
        let Ok(template) = CTemplate::parse(&source) else {
            continue;
        };
        let data: Vec<u8> = (0..rng.below(32)).map(|_| rng.next_u64() as u8).collect();
        let result = template.evaluate(&data);
        for node in &result.nodes {
            assert!(
                node.offset <= data.len(),
                "node {} at {} in {} bytes",
                node.name,
                node.offset,
                data.len()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Template repository and auto-loading
// ---------------------------------------------------------------------------

fn repository() -> TemplateRepository {
    TemplateRepository::with_builtins().expect("built-in templates register")
}

fn png_bytes() -> Vec<u8> {
    let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    bytes.extend_from_slice(&13u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&8u32.to_be_bytes());
    bytes.extend_from_slice(&4u32.to_be_bytes());
    bytes.extend_from_slice(&[8, 6, 0, 0, 0]);
    bytes
}

fn jpeg_bytes() -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    bytes.extend_from_slice(b"JFIF\0");
    bytes.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
    bytes.extend_from_slice(&[0xFF, 0xD9]);
    bytes
}

fn zip_bytes() -> Vec<u8> {
    let mut bytes = b"PK\x03\x04".to_vec();
    bytes.extend_from_slice(&[0u8; 26]);
    bytes
}

fn elf_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    bytes[..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // little-endian
    bytes[6] = 1;
    bytes
}

fn pe_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x40];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    bytes
}

fn fat_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bytes[3..11].copy_from_slice(b"MSWIN4.1");
    bytes[11..13].copy_from_slice(&512u16.to_le_bytes());
    bytes[13] = 1; // sectors per cluster
    bytes[14..16].copy_from_slice(&32u16.to_le_bytes());
    bytes[16] = 2; // FATs
    bytes[21] = 0xF8;
    bytes[32..36].copy_from_slice(&70_000u32.to_le_bytes());
    bytes[36..40].copy_from_slice(&512u32.to_le_bytes());
    bytes[71..78].copy_from_slice(b"TESTVOL");
    bytes[82..90].copy_from_slice(b"FAT32   ");
    bytes[510..512].copy_from_slice(&[0x55, 0xAA]);
    bytes
}

fn ntfs_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    bytes[3..11].copy_from_slice(b"NTFS    ");
    bytes[11..13].copy_from_slice(&512u16.to_le_bytes());
    bytes[13] = 8; // sectors per cluster
    bytes[40..48].copy_from_slice(&2048u64.to_le_bytes());
    bytes[48..56].copy_from_slice(&4u64.to_le_bytes());
    bytes[510..512].copy_from_slice(&[0x55, 0xAA]);
    bytes
}

fn mbr_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 1024];
    let entry = 446;
    bytes[entry + 4] = 0x83; // Linux
    bytes[entry + 8..entry + 12].copy_from_slice(&1u32.to_le_bytes());
    bytes[entry + 12..entry + 16].copy_from_slice(&1u32.to_le_bytes());
    bytes[510..512].copy_from_slice(&[0x55, 0xAA]);
    bytes
}

fn gpt_bytes() -> Vec<u8> {
    let mut bytes = mbr_bytes();
    let entry = 446;
    bytes[entry + 4] = 0xEE; // GPT protective
    bytes[512..520].copy_from_slice(b"EFI PART");
    bytes
}

#[test]
fn repository_builtins_are_indexed_by_name() {
    let repository = repository();
    let names: Vec<&str> = repository.names().collect();
    for expected in [
        "PE header",
        "ELF header",
        "ZIP local file header",
        "PNG image",
        "JPEG image",
        "FAT boot sector",
        "NTFS boot sector",
        "MBR partition table",
        "GPT header",
    ] {
        assert!(names.contains(&expected), "missing {expected}: {names:?}");
        let entry = repository.find_by_name(expected).expect("registered");
        assert!(!entry.source.is_empty());
        assert!(!entry.template.fields.is_empty());
    }
    assert_eq!(repository.len(), names.len());
    assert_eq!(repository.entries().len(), repository.len());
    assert!(repository.len() <= repository.caps().max_templates);
    assert!(!repository.is_empty());
}

#[test]
fn find_for_selects_by_magic() {
    let repository = repository();
    for (bytes, expected) in [
        (png_bytes(), "PNG image"),
        (jpeg_bytes(), "JPEG image"),
        (zip_bytes(), "ZIP local file header"),
        (elf_bytes(), "ELF header"),
        (pe_bytes(), "PE header"),
        (fat_bytes(), "FAT boot sector"),
        (ntfs_bytes(), "NTFS boot sector"),
        (mbr_bytes(), "MBR partition table"),
        (gpt_bytes(), "GPT header"),
    ] {
        let matched = repository
            .find_for(&bytes)
            .unwrap_or_else(|| panic!("no template for {expected}"));
        assert_eq!(matched.name, expected);
        assert!(
            matched.confidence >= Confidence::Medium,
            "{}: {:?}",
            matched.name,
            matched.confidence
        );
    }
}

#[test]
fn find_by_extension_normalises_case_and_dot() {
    let repository = repository();
    let png = repository.find_by_extension(".PNG").expect("png");
    assert_eq!(png.name, "PNG image");
    assert_eq!(png.confidence, Confidence::Low);
    assert!(repository.find_by_extension("").is_none());
    assert!(repository.find_by_extension("nope").is_none());
    // A shared extension keeps the first registration.
    assert_eq!(
        repository.find_by_extension("img").unwrap().name,
        "FAT boot sector"
    );
}

#[test]
fn evaluate_for_selects_and_evaluates() {
    let repository = repository();
    let evaluation = repository.evaluate_for(&png_bytes()).expect("png template");
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    let width = evaluation
        .fields
        .iter()
        .find(|field| field.name == "width")
        .expect("width field");
    assert_eq!(width.value, "8 (0x8)");

    assert!(repository.evaluate_for(b"").is_none());
    let mut noise = vec![0u8; 64];
    noise[0] = 0x01;
    assert!(repository.evaluate_for(&noise).is_none());
}

#[test]
fn register_indexes_magic_extension_and_mime() {
    let mut repository = TemplateRepository::new();
    let registration = TemplateRegistration::new("custom", "@0 hex[2] magic\n@2 u8 version")
        .signature(Signature::prefix(b"\xCA\xFE").unwrap())
        .extension(".FOO")
        .mime("APPLICATION/X-FOO");
    repository.register(registration).unwrap();
    let entry = repository.find_by_name("custom").unwrap();
    assert_eq!(entry.extensions, vec!["foo".to_string()]);
    assert_eq!(entry.mimes, vec!["application/x-foo".to_string()]);

    let matched = repository.find_for(&[0xCA, 0xFE, 7]).unwrap();
    assert_eq!(matched.name, "custom");
    assert!(matched.confidence >= Confidence::Medium);
    assert_eq!(repository.find_by_extension("foo").unwrap().name, "custom");

    // A MIME-only template still matches an identified input.
    let mut mime_only = TemplateRepository::new();
    mime_only
        .register(TemplateRegistration::new("png by mime", "u8 a").mime("image/png"))
        .unwrap();
    let matched = mime_only.find_for(&png_bytes()).unwrap();
    assert_eq!(matched.name, "png by mime");
    assert_eq!(matched.confidence, Confidence::Medium);
}

#[test]
fn register_rejects_bad_input() {
    let mut repository = TemplateRepository::new();
    repository
        .register(TemplateRegistration::new("one", "u8 a"))
        .unwrap();

    let error = repository
        .register(TemplateRegistration::new("one", "u8 b"))
        .unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::DuplicateName { .. }),
        "{error}"
    );

    let error = repository
        .register(TemplateRegistration::new("", "u8 a"))
        .unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::InvalidName),
        "{error}"
    );

    let error = repository
        .register(TemplateRegistration::new("bad", "nonsense x"))
        .unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::Parse { .. }),
        "{error}"
    );

    // A failed registration leaves the repository unchanged.
    assert_eq!(repository.len(), 1);
}

#[test]
fn repository_caps_are_enforced() {
    let caps = TemplateRepositoryCaps {
        max_templates: 1,
        ..Default::default()
    };
    let mut repository = TemplateRepository::with_caps(caps);
    repository
        .register(TemplateRegistration::new("one", "u8 a"))
        .unwrap();
    let error = repository
        .register(TemplateRegistration::new("two", "u8 b"))
        .unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::TooManyTemplates { .. }),
        "{error}"
    );

    let mut repository = TemplateRepository::new();
    let oversized = "u8 a\n".repeat(MAX_TEMPLATE_SOURCE / 5 + 1);
    let error = repository
        .register(TemplateRegistration::new("big", oversized))
        .unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::SourceTooLarge { .. }),
        "{error}"
    );

    let caps = TemplateRepositoryCaps {
        max_fields: 1,
        ..Default::default()
    };
    let mut repository = TemplateRepository::with_caps(caps);
    let error = repository
        .register(TemplateRegistration::new("wide", "u8 a\nu8 b"))
        .unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::TooManyFields { .. }),
        "{error}"
    );
}

#[test]
fn find_for_inspects_a_bounded_prefix() {
    let mut repository = TemplateRepository::new();
    repository
        .register(
            TemplateRegistration::new("late", "u8 a")
                .signature(Signature::at(MAX_SNIFF_BYTES + 4, b"LATE").unwrap()),
        )
        .unwrap();
    let mut bytes = vec![0u8; MAX_SNIFF_BYTES + 16];
    bytes[MAX_SNIFF_BYTES + 4..MAX_SNIFF_BYTES + 8].copy_from_slice(b"LATE");
    assert!(repository.find_for(&bytes).is_none());
}

#[test]
fn find_for_never_panics_on_hostile_prefixes() {
    let repository = repository();
    let samples = [png_bytes(), jpeg_bytes(), ntfs_bytes(), gpt_bytes()];
    for sample in &samples {
        let step = (sample.len() / 64).max(1);
        for length in (0..=sample.len()).step_by(step).chain([sample.len()]) {
            let prefix = &sample[..length];
            let _ = repository.find_for(prefix);
            let _ = repository.evaluate_for(prefix);
        }
    }
}

struct TempDir {
    path: std::path::PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "hexcraft-template-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn load_dir_reads_template_files_with_directives() {
    let dir = TempDir::new("load");
    std::fs::write(
        dir.path.join("png.tpl"),
        "# @magic 0 89 50 4E 47\n# @extension png\n# @mime image/png\n@0 hex[4] signature\n",
    )
    .unwrap();
    std::fs::write(
        dir.path.join("custom.hexcraft"),
        "# @magic 16 CA FE\n# @extension foo\nu8 a\n",
    )
    .unwrap();
    std::fs::write(dir.path.join("notes.txt"), "not a template").unwrap();
    std::fs::create_dir(dir.path.join("nested.tpl")).unwrap();

    let mut repository = TemplateRepository::new();
    let loaded = repository.load_dir(&dir.path).unwrap();
    assert_eq!(loaded, 2);
    assert_eq!(repository.len(), 2);

    let matched = repository
        .find_for(&[0x89, b'P', b'N', b'G', 0, 0])
        .expect("png template");
    assert_eq!(matched.name, "png");
    assert_eq!(repository.find_by_extension("foo").unwrap().name, "custom");

    let mut deep = vec![0u8; 18];
    deep[16] = 0xCA;
    deep[17] = 0xFE;
    assert_eq!(repository.find_for(&deep).unwrap().name, "custom");
}

#[test]
fn load_dir_is_bounded_and_typed() {
    let dir = TempDir::new("huge");
    std::fs::write(dir.path.join("huge.tpl"), "u8 a\n").unwrap();
    let caps = TemplateRepositoryCaps {
        max_file_bytes: 2,
        ..Default::default()
    };
    let mut repository = TemplateRepository::with_caps(caps);
    let error = repository.load_dir(&dir.path).unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::FileTooLarge { .. }),
        "{error}"
    );

    let dir = TempDir::new("directive");
    std::fs::write(dir.path.join("bad.tpl"), "# @magic 0 GG\nnonsense\n").unwrap();
    let mut repository = TemplateRepository::new();
    let error = repository.load_dir(&dir.path).unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::InvalidDirective { .. }),
        "{error}"
    );

    // A bad file rolls back the files loaded before it.
    let dir = TempDir::new("parse");
    std::fs::write(dir.path.join("a.tpl"), "u8 a\n").unwrap();
    std::fs::write(dir.path.join("b.hexcraft"), "nonsense x\n").unwrap();
    let mut repository = TemplateRepository::new();
    let error = repository.load_dir(&dir.path).unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::Parse { .. }),
        "{error}"
    );
    assert_eq!(repository.len(), 0);

    let mut repository = TemplateRepository::new();
    let error = repository
        .load_dir(std::env::temp_dir().join("hexcraft-no-such-directory"))
        .unwrap_err();
    assert!(
        matches!(error, TemplateRepositoryError::Io { .. }),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// Functions, pointers, member access, preprocessor and struct arrays
// ---------------------------------------------------------------------------

#[test]
fn c_template_user_functions_and_recursion() {
    let source = r#"
int add(int a, int b) { return a + b; }
int factorial(int n) {
    if (n <= 1) { return 1; }
    return n * factorial(n - 1);
}
u8 value;
print(add(value, 2), " ", factorial(5));
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[3]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "5 120\n");
}

#[test]
fn c_template_function_scopes_shadow_and_restore() {
    let source = r#"
local int x = 1;
int f(int x) { local int y = x + 1; return y; }
print(f(10), " ", x);
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "11 1\n");
}

#[test]
fn c_template_recursion_is_capped() {
    let source = "int forever(int n) { return forever(n + 1); }\nlocal int x = forever(0);\n";
    let result = CTemplate::parse(source).unwrap().evaluate(&[]);
    assert!(!result.is_ok());
    assert!(
        result.errors[0].message.contains("recursion"),
        "{:?}",
        result.errors
    );
}

#[test]
fn c_template_pointer_reads_the_document_scaled_by_pointee() {
    let source = r#"
u32le first;
u32le second;
u32le *p = &first;
print(*(p + 1), " ", p[1], " ", *(1 + p));
"#;
    let data = [1u8, 0, 0, 0, 2, 0, 0, 0];
    let result = CTemplate::parse(source).unwrap().evaluate(&data);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "2 2 2\n");
}

#[test]
fn c_template_pointer_to_variable_assigns() {
    let source = r#"
local int x = 5;
int *q = &x;
*q = 9;
print(x, " ", *q);
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "9 9\n");
}

#[test]
fn c_template_pointer_reads_are_bounds_checked() {
    let source = "u32le a;\nu32le *p = &a;\nprint(*(p + 100));\n";
    let result = CTemplate::parse(source).unwrap().evaluate(&[1, 0, 0, 0]);
    assert!(!result.is_ok());
    assert!(
        result.errors[0].message.contains("needs 4 bytes"),
        "{:?}",
        result.errors
    );

    let result = CTemplate::parse("int *p;\nprint(*p);\n")
        .unwrap()
        .evaluate(&[]);
    assert!(!result.is_ok());
    assert!(
        result.errors[0].message.contains("null"),
        "{:?}",
        result.errors
    );
}

#[test]
fn c_template_member_access_nests() {
    let source = r#"
struct Inner { u8 x; u8 y; };
struct Outer { Inner inner; u16le count; };
Outer outer;
print(outer.inner.x, " ", outer.inner.y, " ", outer.count);
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[1, 2, 3, 0]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "1 2 3\n");
    // The field tree keeps the nested names.
    let outer = cnode(&result.nodes, "outer");
    assert!(outer.find("inner").unwrap().find("x").is_some());
    assert!(outer.find("inner").unwrap().find("y").is_some());
}

#[test]
fn c_template_member_access_on_union() {
    let source = r#"
union U {
    u16le whole;
    struct { u8 lo; u8 hi; } halves;
};
U u;
print(u.halves.hi, " ", u.whole);
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[0x34, 0x12]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "18 4660\n");
}

#[test]
fn c_template_function_takes_struct_by_value() {
    let source = r#"
struct Point { u8 x; u8 y; };
int sum(Point p) { return p.x + p.y; }
Point q;
print(sum(q));
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[3, 4]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "7\n");
}

#[test]
fn c_template_member_access_through_pointer() {
    let source = r#"
struct Inner { u8 x; u8 y; };
struct Outer { Inner inner; u16le count; };
Outer outer;
Inner *p = &outer.inner;
print(p->x, " ", p->y);
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[7, 8, 0, 0]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "7 8\n");
}

#[test]
fn c_template_struct_arrays_index_with_expressions() {
    let source = r#"
struct Point { u8 x; u8 y; };
Point points[3];
local int i = 2;
print(points[i].x, " ", points[0].y, " ", points[i - 1].y);
"#;
    let result = CTemplate::parse(source)
        .unwrap()
        .evaluate(&[1, 2, 3, 4, 5, 6]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "5 2 4\n");
}

#[test]
fn c_template_struct_array_member_assignment() {
    let source = r#"
struct Point { u8 x; u8 y; };
Point points[2];
local int i = 1;
points[i].x = 9;
print(points[1].x, " ", points[0].x);
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[1, 2, 3, 4]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "9 1\n");
}

#[test]
fn c_template_preprocessor_defines_and_conditionals() {
    let source = r#"
#define COUNT 3
#define MAGIC 0xCA
#ifdef COUNT
u8 counted[COUNT];
#else
u8 not_counted;
#endif
#ifndef MISSING
u8 present;
#endif
#if COUNT > 2 && defined(MAGIC)
u8 big;
#else
u8 small;
#endif
#if MAGIC == 0xCB
u8 wrong;
#endif
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[1, 2, 3, 4, 5]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert!(cnode(&result.nodes, "counted").children.len() == 3);
    assert!(result.find("present").is_some());
    assert!(result.find("big").is_some());
    assert!(result.find("not_counted").is_none());
    assert!(result.find("small").is_none());
    assert!(result.find("wrong").is_none());
}

#[test]
fn c_template_preprocessor_includes_files() {
    let dir = TempDir::new("includes");
    std::fs::write(
        dir.path.join("common.h"),
        "#define SIZE 2\nstruct Pair { u8 a; u8 b; };\n",
    )
    .unwrap();
    std::fs::write(dir.path.join("nested.h"), "#include \"common.h\"\n").unwrap();
    let source = "#include \"nested.h\"\nPair pair[SIZE];\n";
    let template = CTemplate::parse_with_includes(source, std::slice::from_ref(&dir.path)).unwrap();
    let result = template.evaluate(&[1, 2, 3, 4]);
    assert!(result.is_ok(), "{:?}", result.errors);
    let pair = cnode(&result.nodes, "pair");
    assert_eq!(pair.children.len(), 2);
    assert_eq!(pair.find("b").unwrap().value, "2 (0x2)");
    assert_eq!(pair.children[1].find("a").unwrap().value, "3 (0x3)");
}

#[test]
fn c_template_preprocessor_rejects_cycles_traversal_and_missing_dirs() {
    let dir = TempDir::new("cycle");
    std::fs::write(dir.path.join("a.h"), "#include \"b.h\"\n").unwrap();
    std::fs::write(dir.path.join("b.h"), "#include \"a.h\"\n").unwrap();
    let error =
        CTemplate::parse_with_includes("#include \"a.h\"\n", std::slice::from_ref(&dir.path))
            .unwrap_err();
    assert!(error.message.contains("cycle"), "{error}");

    let error = CTemplate::parse_with_includes(
        "#include \"../escape.h\"\n",
        std::slice::from_ref(&dir.path),
    )
    .unwrap_err();
    assert!(
        error.message.contains("inside the include directory"),
        "{error}"
    );

    let error = CTemplate::parse_with_includes(
        "#include \"/etc/passwd\"\n",
        std::slice::from_ref(&dir.path),
    )
    .unwrap_err();
    assert!(
        error.message.contains("inside the include directory"),
        "{error}"
    );

    let error = CTemplate::parse("#include \"a.h\"\n").unwrap_err();
    assert!(error.message.contains("preprocessor"), "{error}");
}

#[test]
fn c_template_preprocessor_keeps_line_numbers() {
    let error = CTemplate::parse("#define X 1\n#if X\n#endif\nnonsense\n").unwrap_err();
    assert_eq!(error.line, 4, "{error}");
}

#[test]
fn c_template_call_as_statement_and_pointer_parameter() {
    let source = r#"
int bump(int *p) { *p = *p + 1; return *p; }
local int x = 1;
bump(&x);
print(x);
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "2\n");
}

#[test]
fn c_template_pointer_to_struct_array_element() {
    let source = r#"
struct Point { u8 x; u8 y; };
Point points[2];
Point *p = &points[1];
print(p->x, " ", p->y);
"#;
    let result = CTemplate::parse(source).unwrap().evaluate(&[1, 2, 3, 4]);
    assert!(result.is_ok(), "{:?}", result.errors);
    assert_eq!(result.output, "3 4\n");
}
