//! WinHex `.tpl` interpreter: real-shaped templates, field values, and
//! hostile input that must never panic.

use std::time::{Duration, Instant};

fn test_fixture_path(relative: &str) -> std::path::PathBuf {
    let base = std::env::var_os("HEXCRAFT_TEST_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-test-fixtures"));
    base.join(relative)
}

use hexcraft::document::Document;
use hexcraft::winhex_template::{
    AppliesTo, EvaluatedField, Evaluation, SUPPORTED_FEATURES, ScriptEdit, TemplateDiagnostic,
    WinHexTemplate,
};

fn field<'a>(evaluation: &'a Evaluation, name: &str) -> &'a EvaluatedField {
    evaluation
        .fields
        .iter()
        .find(|field| field.name == name)
        .unwrap_or_else(|| {
            panic!(
                "field {name:?} missing; got {:?}",
                evaluation
                    .fields
                    .iter()
                    .map(|field| &field.name)
                    .collect::<Vec<_>>()
            )
        })
}

fn fields_named<'a>(evaluation: &'a Evaluation, name: &str) -> Vec<&'a EvaluatedField> {
    evaluation
        .fields
        .iter()
        .filter(|field| field.name == name)
        .collect()
}

fn put_u32_le(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u16_le(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

// ---------------------------------------------------------------------------
// BMP
// ---------------------------------------------------------------------------

const BMP_TEMPLATE: &str = r#"
template "BMP File Format (with Palette)"
description "Structure of a BMP image file"
appliesto file

requires 0x00 "42 4D" // 'BM'

begin
    section "BMP File Header"
        read-only char[2] "BMP_ID"
        uint32 "File size"
        uint32 "Reserved"
        uint32 "ImageDataOffset"
    endsection

    section "BMP Info Header"
        uint32 "HeaderSize"
        uint32 "Width"
        uint32 "Height"
        uint16 "Planes"
        uint16 "BPP"
        uint32 "CompressionMethod"
        uint32 "ImageSize"
        uint32 "XPixelsPerMeter"
        uint32 "YPixelsPerMeter"
        uint32 "PaletteSize"
        uint32 "ColorsImportant"
    endsection

    section "Palette (none if PaletteSize = 0)"
        numbering 0
        {
            byte "B[~]"
            byte "G[~]"
            byte "R[~]"
            byte "A[~]"
        } [PaletteSize]
    endsection
end
"#;

fn bmp_data() -> Vec<u8> {
    // 14-byte file header + 40-byte info header + two 4-byte palette entries.
    let mut data = vec![0u8; 54 + 8];
    let file_size = data.len() as u32;
    data[0..2].copy_from_slice(b"BM");
    put_u32_le(&mut data, 2, file_size);
    put_u32_le(&mut data, 10, 54);
    put_u32_le(&mut data, 14, 40);
    put_u32_le(&mut data, 18, 3); // width
    put_u32_le(&mut data, 22, 2); // height
    put_u16_le(&mut data, 26, 1); // planes
    put_u16_le(&mut data, 28, 24); // bits per pixel
    put_u32_le(&mut data, 38, 2835);
    put_u32_le(&mut data, 42, 2835);
    put_u32_le(&mut data, 46, 2); // palette size
    data[54..58].copy_from_slice(&[0x10, 0x20, 0x30, 0x00]);
    data[58..62].copy_from_slice(&[0x40, 0x50, 0x60, 0x80]);
    data
}

#[test]
fn bmp_template_parses_and_reads_the_header() {
    let template = WinHexTemplate::parse(BMP_TEMPLATE).expect("BMP template parses");
    assert_eq!(template.name, "BMP File Format (with Palette)");
    assert_eq!(template.applies_to, Some(AppliesTo::File));
    assert_eq!(template.requires.len(), 1);
    assert_eq!(template.requires[0].offset, 0);
    assert_eq!(template.requires[0].bytes, b"BM");

    let evaluation = template.evaluate(&bmp_data());
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);

    let id = field(&evaluation, "BMP_ID");
    assert_eq!(id.offset, 0);
    assert_eq!(id.value, "BM");
    assert_eq!(id.section, "BMP File Header");

    let size = field(&evaluation, "File size");
    assert_eq!(size.offset, 2);
    assert_eq!(size.value, "62");
    assert_eq!(size.type_name, "uint32");

    let width = field(&evaluation, "Width");
    assert_eq!(width.offset, 18);
    assert_eq!(width.value, "3");
    assert_eq!(field(&evaluation, "Height").value, "2");
    assert_eq!(field(&evaluation, "BPP").value, "24");
    assert_eq!(field(&evaluation, "PaletteSize").value, "2");

    // Two palette entries, numbered from 0.
    let b0 = field(&evaluation, "B[0]");
    assert_eq!(b0.offset, 54);
    assert_eq!(b0.value, "16");
    assert_eq!(b0.section, "Palette (none if PaletteSize = 0)");
    assert_eq!(field(&evaluation, "G[1]").value, "80");
    assert_eq!(field(&evaluation, "A[1]").offset, 61);
    assert_eq!(fields_named(&evaluation, "B[0]").len(), 1);
}

#[test]
fn bmp_requires_mismatch_stops_evaluation() {
    let template = WinHexTemplate::parse(BMP_TEMPLATE).unwrap();
    let evaluation = template.evaluate(b"XX not a bitmap");
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);
    assert!(
        evaluation.errors[0].contains("requires"),
        "{:?}",
        evaluation.errors
    );
    assert!(
        evaluation.errors[0].contains("0x0"),
        "{:?}",
        evaluation.errors
    );
}

// ---------------------------------------------------------------------------
// MBR
// ---------------------------------------------------------------------------

const MBR_TEMPLATE: &str = r#"
template "MBR Partition Table"
description "MBR Partition Table"
applies_to disk
sector-aligned
requires 510 "55 AA"
read-only

begin
    goto 440
    section "MBR - Disk Signature"
        hex 4 "Disk Signature (hex)"
        move -4
        hexadecimal uint32 "Same reversed (hex)"
    endSection
    move 2

    numbering 1
    {
        section "MBR - Partition Entry #~"
            hex 1 "Boot Indicator (0x80=Bootable)"
            uint8 "Start head"
            uint_flex "5,4,3,2,1,0" "Start sector"
            move -4
            uint_flex "7,6,15,14,13,12,11,10,9,8" "Start cylinder"
            move -2
            hex 1 "Partition type indicator (hex)"
            ifEqual "Partition type indicator (hex)" 0xEE
                move -1
                hex 1 " => Protective MBR (GPT part. follows)"
            else
            ifEqual "Partition type indicator (hex)" 0x07
                move -1
                hex 1 " => IFS partition"
            else
                move -1
                hex 1 " => Other partition type"
            EndIf
            uint8 "End head"
            uint_flex "5,4,3,2,1,0" "End sector"
            move -4
            uint_flex "7,6,15,14,13,12,11,10,9,8" "End cylinder"
            move -2
            uint32 "Sectors preceding partition ~"
            uint32 "Sectors in partition ~"
        endsection
    } [4]

    hex 2 "MBR Boot Signature"
end
"#;

struct Entry {
    boot: u8,
    head: u8,
    sector: u8,
    cylinder: u16,
    kind: u8,
    end_head: u8,
    end_sector: u8,
    end_cylinder: u16,
    lba: u32,
    sectors: u32,
}

fn mbr_data(entries: [Entry; 4]) -> Vec<u8> {
    let mut data = vec![0u8; 512];
    data[440..444].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    for (index, entry) in entries.iter().enumerate() {
        let start = 446 + index * 16;
        data[start] = entry.boot;
        data[start + 1] = entry.head;
        data[start + 2] = entry.sector | (((entry.cylinder >> 2) & 0xC0) as u8);
        data[start + 3] = (entry.cylinder & 0xFF) as u8;
        data[start + 4] = entry.kind;
        data[start + 5] = entry.end_head;
        data[start + 6] = entry.end_sector | (((entry.end_cylinder >> 2) & 0xC0) as u8);
        data[start + 7] = (entry.end_cylinder & 0xFF) as u8;
        put_u32_le(&mut data, start + 8, entry.lba);
        put_u32_le(&mut data, start + 12, entry.sectors);
    }
    data[510] = 0x55;
    data[511] = 0xAA;
    data
}

fn sample_entries() -> [Entry; 4] {
    [
        Entry {
            boot: 0x80,
            head: 0x02,
            sector: 33,
            cylinder: 0x123,
            kind: 0x07,
            end_head: 0x0A,
            end_sector: 17,
            end_cylinder: 0x45,
            lba: 2048,
            sectors: 4096,
        },
        Entry {
            boot: 0,
            head: 0,
            sector: 1,
            cylinder: 0,
            kind: 0xEE,
            end_head: 0,
            end_sector: 1,
            end_cylinder: 0,
            lba: 1,
            sectors: 1,
        },
        Entry {
            boot: 0,
            head: 0,
            sector: 1,
            cylinder: 0,
            kind: 0x83,
            end_head: 0,
            end_sector: 1,
            end_cylinder: 0,
            lba: 100,
            sectors: 200,
        },
        Entry {
            boot: 0,
            head: 0,
            sector: 1,
            cylinder: 0,
            kind: 0x07,
            end_head: 0,
            end_sector: 1,
            end_cylinder: 0,
            lba: 300,
            sectors: 400,
        },
    ]
}

#[test]
fn mbr_template_reads_signature_partitions_and_chain() {
    let template = WinHexTemplate::parse(MBR_TEMPLATE).expect("MBR template parses");
    assert_eq!(template.applies_to, Some(AppliesTo::Disk));
    assert!(template.sector_aligned);
    assert!(template.read_only);

    let evaluation = template.evaluate(&mbr_data(sample_entries()));
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);

    assert_eq!(field(&evaluation, "Disk Signature (hex)").offset, 440);
    assert_eq!(
        field(&evaluation, "Disk Signature (hex)").value,
        "11 22 33 44"
    );
    assert_eq!(
        field(&evaluation, "Same reversed (hex)").value,
        "0x44332211"
    );
    assert_eq!(field(&evaluation, "MBR Boot Signature").offset, 510);

    // CHS decoding through uint_flex.
    assert_eq!(field(&evaluation, "Start head").value, "2");
    assert_eq!(field(&evaluation, "Start sector").value, "33");
    assert_eq!(field(&evaluation, "Start cylinder").value, "291");
    assert_eq!(field(&evaluation, "End cylinder").value, "69");

    // The ifEqual chain picks exactly one branch per entry.
    assert_eq!(fields_named(&evaluation, " => IFS partition").len(), 2);
    assert_eq!(
        fields_named(&evaluation, " => Protective MBR (GPT part. follows)").len(),
        1
    );
    assert_eq!(
        fields_named(&evaluation, " => Other partition type").len(),
        1
    );
    assert!(
        fields_named(&evaluation, " => IFS partition")[0]
            .section
            .contains("#1")
    );

    // Repetition numbering and per-entry fields.
    assert_eq!(
        field(&evaluation, "Sectors preceding partition 1").value,
        "2048"
    );
    assert_eq!(field(&evaluation, "Sectors in partition 1").value, "4096");
    assert_eq!(
        field(&evaluation, "Sectors preceding partition 4").value,
        "300"
    );
    assert_eq!(
        field(&evaluation, "Sectors in partition 1").section,
        "MBR - Partition Entry #1"
    );
}

#[test]
fn mbr_requires_rejects_a_sector_without_boot_signature() {
    let template = WinHexTemplate::parse(MBR_TEMPLATE).unwrap();
    let mut data = mbr_data(sample_entries());
    data[510] = 0;
    let evaluation = template.evaluate(&data);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);
    assert!(
        evaluation.errors[0].contains("0x1FE"),
        "{:?}",
        evaluation.errors
    );
}

// ---------------------------------------------------------------------------
// Core language behaviour
// ---------------------------------------------------------------------------

#[test]
fn if_equal_chain_runs_only_the_matching_branch() {
    let source = r#"
template "chain"
begin
    byte "kind"
    ifEqual "kind" 1
        byte "one"
    else
    ifEqual "kind" 2
        byte "two"
    else
        byte "other"
    EndIf
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();

    let evaluation = template.evaluate(&[2, 0xAA, 0xBB]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "two").offset, 1);
    assert_eq!(field(&evaluation, "two").value, "170");
    assert!(fields_named(&evaluation, "one").is_empty());
    assert!(fields_named(&evaluation, "other").is_empty());

    let evaluation = template.evaluate(&[1, 0xAA, 0xBB]);
    assert_eq!(field(&evaluation, "one").value, "170");
    assert!(fields_named(&evaluation, "two").is_empty());

    let evaluation = template.evaluate(&[9, 0xAA, 0xBB]);
    assert_eq!(field(&evaluation, "other").value, "170");
    assert!(fields_named(&evaluation, "one").is_empty());
    assert!(fields_named(&evaluation, "two").is_empty());
}

#[test]
fn nested_conditionals_keep_their_own_end_if() {
    // Shipped templates (e.g. NTFS MFT) nest ifEqual blocks with one EndIf
    // each even though the documentation forbids nesting.
    let source = r#"
template "nested"
begin
    byte "outer"
    ifEqual "outer" 1
        byte "a"
        ifEqual "a" 2
            byte "inner"
        EndIf
        byte "after inner"
    EndIf
    byte "tail"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[1, 2, 9, 7, 5]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "inner").value, "9");
    assert_eq!(field(&evaluation, "after inner").offset, 3);
    assert_eq!(field(&evaluation, "tail").offset, 4);

    // Outer condition false: neither the inner branch nor its trailing read.
    let evaluation = template.evaluate(&[0, 2, 9, 7, 5]);
    assert!(fields_named(&evaluation, "inner").is_empty());
    assert!(fields_named(&evaluation, "after inner").is_empty());
    assert_eq!(field(&evaluation, "tail").offset, 1);
}

#[test]
fn big_endian_header_and_little_endian_modifier() {
    let source = r#"
template "endian"
big-endian
begin
    uint16 "be16"
    little-endian uint16 "le16"
    int32 "be32"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    assert!(template.big_endian);
    let data = [0x12, 0x34, 0x12, 0x34, 0xFF, 0xFF, 0xFF, 0xFE];
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "be16").value, "4660");
    assert_eq!(field(&evaluation, "le16").value, "13330");
    assert_eq!(field(&evaluation, "be32").value, "-2");
}

#[test]
fn numbering_sets_the_tilde_counter() {
    let source = r#"
template "numbering"
begin
    numbering 5
    {
        section "s[~]"
        byte "b[~]"
        endsection
    } [3]
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[1, 2, 3]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    for (index, expected) in ["b[5]", "b[6]", "b[7]"].iter().enumerate() {
        let field = field(&evaluation, expected);
        assert_eq!(field.offset, index);
        assert_eq!(field.section, format!("s[{}]", index + 5));
    }
}

#[test]
fn uint_flex_composes_bits_in_the_documented_order() {
    // Example from the WinHex manual: bits 7,15,23,31 of F0 A0 0F 0A = 1100.
    let source = r#"
template "flex"
begin
    uint_flex "7,15,23,31" "unusual"
    move -4
    uint_flex "15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0" "standard16"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[0xF0, 0xA0, 0x0F, 0x0A]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "unusual").value, "12");
    assert_eq!(field(&evaluation, "standard16").value, "41200");
}

#[test]
fn counts_can_come_from_earlier_fields_or_formulas() {
    let source = r#"
template "dynamic"
begin
    uint8 "len"
    char[len] "text"
    hex len "raw"
    move (len*2-1)
    byte "skipped"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let data = [3, b'a', b'b', b'c', 1, 2, 3, 0, 0, 0, 0x2A];
    let evaluation = template.evaluate(&data);
    assert_eq!(field(&evaluation, "text").value, "abc");
    assert_eq!(field(&evaluation, "raw").value, "01 02 03");
    // len*2-1 = 5 from offset 7 -> 12, past the buffer: reported, not shown.
    assert!(fields_named(&evaluation, "skipped").is_empty());
    assert_eq!(evaluation.errors.len(), 1);
}

#[test]
fn goto_is_relative_to_the_interpretation_start_and_gotoex_is_absolute() {
    let source = r#"
template "goto"
fixed_start 4
begin
    goto 2
    byte "a"
    gotoex 0
    byte "b"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    assert_eq!(template.fixed_start, Some(4));
    let evaluation = template.evaluate(&[0, 1, 2, 3, 4, 5, 6]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "a").offset, 6);
    assert_eq!(field(&evaluation, "b").offset, 0);
}

#[test]
fn sections_nest_and_restore_the_outer_name() {
    let source = r#"
template "sections"
begin
    section "outer"
    byte "a"
    section "inner"
    byte "b"
    endsection
    byte "c"
    endsection
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[1, 2, 3]);
    assert_eq!(field(&evaluation, "a").section, "outer");
    assert_eq!(field(&evaluation, "b").section, "inner");
    assert_eq!(field(&evaluation, "c").section, "outer");
}

#[test]
fn exit_loop_exit_and_end_stop_execution() {
    let source = r#"
template "control"
begin
    numbering 1
    {
        byte "b[~]"
        ifEqual "b[~]" 0
            ExitLoop
        EndIf
    } [10]
    byte "after"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[5, 0, 7, 8]);
    assert_eq!(field(&evaluation, "b[1]").value, "5");
    assert_eq!(field(&evaluation, "b[2]").value, "0");
    assert_eq!(field(&evaluation, "after").offset, 2);
    assert_eq!(field(&evaluation, "after").value, "7");

    let source = r#"
template "exit"
begin
    byte "a"
    exit
    byte "b"
end
"#;
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[1, 2]);
    assert_eq!(field(&evaluation, "a").value, "1");
    assert!(fields_named(&evaluation, "b").is_empty());

    // "end" inside a conditional terminates the whole template.
    let source = r#"
template "end inside"
begin
    byte "kind"
    ifEqual "kind" 0
        end
    EndIf
    byte "after"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[0, 9]);
    assert!(fields_named(&evaluation, "after").is_empty());
    let evaluation = template.evaluate(&[1, 9]);
    assert_eq!(field(&evaluation, "after").value, "9");
}

#[test]
fn text_and_hex_operands_compare_byte_wise() {
    let source = r#"
template "text"
begin
    char[8] "sig"
    ifEqual "sig" "EFI PART"
        byte "gpt"
    else
        byte "other"
    EndIf
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let mut data = b"EFI PART".to_vec();
    data.push(1);
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "gpt").value, "1");

    let mut data = b"NOT GPT!".to_vec();
    data.push(2);
    let evaluation = template.evaluate(&data);
    assert_eq!(field(&evaluation, "other").value, "2");
}

#[test]
fn header_metadata_is_recorded() {
    let source = r#"
template "meta"
description "everything"
applies_to file/disk
sector-aligned
fixed_start 0x10
multiple 1024
big-endian
hexadecimal
read-only
begin
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    assert_eq!(template.name, "meta");
    assert_eq!(template.description.as_deref(), Some("everything"));
    assert_eq!(template.applies_to, Some(AppliesTo::Any));
    assert!(template.sector_aligned);
    assert_eq!(template.fixed_start, Some(16));
    assert!(template.multiple);
    assert!(template.big_endian);
    assert!(template.hexadecimal);
    assert!(template.read_only);
}

// ---------------------------------------------------------------------------
// Diagnostics and robustness
// ---------------------------------------------------------------------------

#[test]
fn unknown_directives_are_diagnostics() {
    let error = WinHexTemplate::parse("template \"x\"\nfrobnicate 3\nbegin\nend").unwrap_err();
    assert_eq!(error.line, 2);
    assert!(error.message.contains("unknown header directive"));

    // Unknown body commands parse into a diagnostic statement and are
    // reported when evaluated, so the rest of the template still runs.
    let source = "template \"x\"\nbegin\nfrobnicate 3\nbyte \"ok\"\nend";
    let template = WinHexTemplate::parse(source).expect("unknown body command is not fatal");
    let evaluation = template.evaluate(&[7]);
    assert_eq!(field(&evaluation, "ok").value, "7");
    assert_eq!(evaluation.errors.len(), 1);
    assert!(
        evaluation.errors[0].contains("unsupported"),
        "{:?}",
        evaluation.errors
    );
}

#[test]
fn unsupported_types_are_reported_not_panicked() {
    let source = "template \"x\"\nbegin\nfrobnicate8 \"when\"\nbyte \"ok\"\nend";
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[1]);
    assert_eq!(field(&evaluation, "ok").value, "1");
    assert!(
        evaluation.errors[0].contains("frobnicate8"),
        "{:?}",
        evaluation.errors
    );
}

#[test]
fn parse_errors_carry_line_numbers() {
    let error = WinHexTemplate::parse("template \"x\"\nbegin\nchar[\nend").unwrap_err();
    assert_eq!(error.line, 3, "{error}");

    let error = WinHexTemplate::parse("template \"unterminated\nbegin\nend").unwrap_err();
    assert_eq!(error.line, 1);
    assert!(error.message.contains("unterminated"));

    let error = WinHexTemplate::parse("template \"x\"\nbegin\nbyte \"x\"\n").unwrap_err();
    assert!(error.message.contains("end of template"), "{error}");

    let error = WinHexTemplate::parse("template \"x\"\nrequires 0 \"ZZ\"\nbegin\nend").unwrap_err();
    assert!(error.message.contains("invalid hex"), "{error}");

    let error =
        WinHexTemplate::parse("template \"x\"\nbegin\nuint_flex \"32\" \"x\"\nend").unwrap_err();
    assert!(error.message.contains("32-bit"), "{error}");
}

#[test]
fn truncated_data_is_reported_not_shown() {
    let source = "template \"x\"\nbegin\nchar[4] \"sig\"\nuint32 \"number\"\nend";
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(b"AB");
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);
    assert!(
        evaluation.errors[0].contains("needs 4 bytes"),
        "{:?}",
        evaluation.errors
    );
}

#[test]
fn huge_counts_and_offsets_are_fast_errors() {
    let started = Instant::now();

    let source = format!(
        "template \"huge\"\nbegin\ngoto {}\nuint32 \"way out\"\nend",
        usize::MAX
    );
    let evaluation = WinHexTemplate::parse(&source).unwrap().evaluate(&[0u8; 8]);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);

    let source = "template \"huge\"\nbegin\nhex 999999999 \"blob\"\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[0u8; 8]);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);

    let source = format!(
        "template \"huge\"\nbegin\nchar[{}] \"chars\"\nend",
        usize::MAX
    );
    let evaluation = WinHexTemplate::parse(&source).unwrap().evaluate(&[0u8; 8]);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);

    let source = format!(
        "template \"huge\"\nbegin\n{{ uint32 \"x\" }} [{}]\nend",
        usize::MAX
    );
    let evaluation = WinHexTemplate::parse(&source).unwrap().evaluate(&[0u8; 8]);
    // Two records fit, then the loop stops at the end of the data.
    assert_eq!(evaluation.fields.len(), 2);
    assert!(
        evaluation
            .errors
            .iter()
            .any(|error| error.contains("limit"))
    );

    let source = "template \"huge\"\nbegin\n{ move 0 } [unlimited]\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[0u8; 8]);
    assert!(
        evaluation.errors[0].contains("does not advance"),
        "{:?}",
        evaluation.errors
    );

    // Nested loops cannot multiply the per-loop cap into unbounded work.
    let source = "template \"huge\"\nbegin\n{ { move 1 } [unlimited] } [unlimited]\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[0u8; 8]);
    assert!(
        evaluation
            .errors
            .iter()
            .any(|error| error.contains("budget")),
        "{:?}",
        evaluation.errors
    );

    let source = "template \"huge\"\nbegin\nmove -1000\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[0u8; 8]);
    assert!(
        evaluation.errors[0].contains("before the start"),
        "{:?}",
        evaluation.errors
    );

    let source = "template \"huge\"\nbegin\ngoto (99999999999999999999999999999999999*999999999999999999999999999999)\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[0u8; 8]);
    assert!(
        evaluation.errors[0].contains("overflow"),
        "{:?}",
        evaluation.errors
    );

    assert!(
        started.elapsed() < Duration::from_secs(5),
        "hostile templates took {:?}",
        started.elapsed()
    );
}

#[test]
fn empty_and_header_only_sources() {
    for source in ["", "   ", "// nothing\n", "template \"x\"\nbegin\nend"] {
        match WinHexTemplate::parse(source) {
            Ok(template) => {
                let evaluation = template.evaluate(&[]);
                assert!(evaluation.fields.is_empty());
                assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
            }
            Err(error) => assert_eq!(error, TemplateDiagnostic::new(1, "missing begin")),
        }
    }
}

/// Deterministic SplitMix64, so a failing case is reproducible without a
/// dependency.
struct Rng(u64);

impl Rng {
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
fn random_garbage_never_panics() {
    const CHARS: &[u8] = b"template begin end goto move section endif else ifEqual \"[]{}()0123456789xABCDEF \n\t~_-*/";
    let mut rng = Rng(0xC0FF_EE00_1234_5678);
    for _ in 0..300 {
        let mut source = String::new();
        for _ in 0..rng.below(80) {
            source.push(CHARS[rng.below(CHARS.len())] as char);
        }
        let Ok(template) = WinHexTemplate::parse(&source) else {
            continue;
        };
        let data: Vec<u8> = (0..rng.below(24)).map(|_| rng.next_u64() as u8).collect();
        let evaluation = template.evaluate(&data);
        for field in &evaluation.fields {
            assert!(
                field.offset <= data.len(),
                "field {} at {} in {} bytes",
                field.name,
                field.offset,
                data.len()
            );
        }
    }
}

#[test]
fn deeply_nested_expressions_are_diagnosed() {
    let source = format!(
        "template \"x\"\nbegin\nmove {}1{}\nend\n",
        "(".repeat(10_000),
        ")".repeat(10_000)
    );
    let error = WinHexTemplate::parse(&source).unwrap_err();
    assert!(
        error.message.contains("nesting"),
        "unexpected error: {error}"
    );
}

#[test]
fn retained_bytes_are_bounded() {
    let source = "template \"x\"\nbegin\n{ goto 0\nhex 4096 \"h[~]\" } [unlimited]\nend";
    let template = WinHexTemplate::parse(source).unwrap();
    let data = vec![0u8; 4096];
    let evaluation = template.evaluate(&data);
    assert!(
        evaluation
            .errors
            .iter()
            .any(|error| error.contains("retained more than")),
        "no retained-bytes error: {:?}",
        evaluation.errors
    );
    assert!(evaluation.fields.len() < 100_000);
}

#[test]
fn a_bare_char_reads_one_byte() {
    let template =
        WinHexTemplate::parse("template \"x\"\nbegin\nchar \"c\"\nbyte \"d\"\nend").unwrap();
    let evaluation = template.evaluate(b"AB");
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(evaluation.fields.len(), 2);
    assert_eq!(evaluation.fields[0].name, "c");
    assert_eq!(evaluation.fields[0].offset, 0);
    assert_eq!(evaluation.fields[1].offset, 1);
}

#[test]
fn exit_loop_outside_a_loop_is_diagnosed() {
    let template =
        WinHexTemplate::parse("template \"x\"\nbegin\nexitLoop\nbyte \"b\"\nend").unwrap();
    let evaluation = template.evaluate(&[1]);
    assert!(
        evaluation
            .errors
            .iter()
            .any(|error| error.contains("exitLoop outside a loop")),
        "{:?}",
        evaluation.errors
    );
    // Evaluation continues after the ignored exitLoop.
    assert_eq!(evaluation.fields.len(), 1);
}

#[test]
fn exit_loop_stops_a_repetition() {
    let template =
        WinHexTemplate::parse("template \"x\"\nbegin\n{ byte \"b[~]\"\nexitLoop } [10]\nend")
            .unwrap();
    let evaluation = template.evaluate(&[1, 2, 3]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(evaluation.fields.len(), 1);
}

// ---------------------------------------------------------------------------
// Extended types, arrays and script statements
// ---------------------------------------------------------------------------

#[test]
fn integer_arrays_name_their_elements() {
    let source = r#"
template "array"
begin
    uint16[3] "values"
    byte "tail"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let mut data = Vec::new();
    for value in [0x0102u16, 0x0304, 0x0506] {
        data.extend_from_slice(&value.to_le_bytes());
    }
    data.push(0xAA);
    let evaluation = template.evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "values[0]").offset, 0);
    assert_eq!(field(&evaluation, "values[0]").value, "258");
    assert_eq!(field(&evaluation, "values[1]").offset, 2);
    assert_eq!(field(&evaluation, "values[2]").value, "1286");
    assert_eq!(field(&evaluation, "tail").offset, 6);
}

#[test]
fn arrays_accept_unlimited_and_tilde_names() {
    let source = "template \"x\"\nbegin\nbyte \"row~\" [unlimited]\nend";
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[10, 20, 30]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "row0").value, "10");
    assert_eq!(field(&evaluation, "row2").value, "30");
    assert_eq!(evaluation.fields.len(), 3);

    // Without a tilde, elements are indexed.
    let source = "template \"x\"\nbegin\nbyte \"item\" [2]\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[7, 8]);
    assert_eq!(field(&evaluation, "item[0]").value, "7");
    assert_eq!(field(&evaluation, "item[1]").value, "8");
}

#[test]
fn char_arrays_stay_one_string() {
    let source = "template \"x\"\nbegin\nchar[4] \"sig\"\nstring 4 \"name\"\nend";
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(b"ABCDEFGH");
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(evaluation.fields.len(), 2);
    assert_eq!(field(&evaluation, "sig").value, "ABCD");
    assert_eq!(field(&evaluation, "name").value, "EFGH");
}

#[test]
fn zstrings_stop_at_the_terminator() {
    let source = "template \"x\"\nbegin\nzstring \"text\"\nbyte \"after\"\nend";
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(b"hello\0\x2A");
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "text").value, "hello");
    assert_eq!(field(&evaluation, "text").offset, 0);
    assert_eq!(field(&evaluation, "after").offset, 6);
    assert_eq!(field(&evaluation, "after").value, "42");

    let evaluation = template.evaluate(b"no terminator");
    assert!(
        evaluation
            .errors
            .iter()
            .any(|error| error.contains("unterminated zstring")),
        "{:?}",
        evaluation.errors
    );

    let source = "template \"x\"\nbegin\nzstring16 \"wide\"\nend";
    let evaluation = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate(b"h\0i\0\0\0");
    assert_eq!(field(&evaluation, "wide").value, "hi");
}

#[test]
fn code_page_modifiers_decode_text() {
    let source = "template \"x\"\nbegin\ncp1252 char[3] \"ansi\"\nutf8 string[2] \"utf\"\nend";
    // 0x80 is the euro sign in CP1252; C3 A9 is 'é' in UTF-8.
    let evaluation = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate(&[0x80, b'A', b'B', 0xC3, 0xA9]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "ansi").value, "€AB");
    assert_eq!(field(&evaluation, "utf").value, "é");
}

#[test]
fn bitfield_binary_and_float_types() {
    let source = r#"
template "x"
begin
    bitfield "7:4" "high"
    bitfield "3" "bit3"
    move -4
    binary[8] "bits"
    float "single"
    double "wide"
end
"#;
    let mut data = vec![0xAB, 0xCD, 0, 0];
    data.push(0x0F);
    data.extend_from_slice(&1.5f32.to_le_bytes());
    data.extend_from_slice(&(-2.25f64).to_le_bytes());
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    // 0x0000CDAB: bits 7..4 = 0xA, bit 3 = 1.
    assert_eq!(field(&evaluation, "high").value, "10");
    assert_eq!(field(&evaluation, "bit3").value, "1");
    assert_eq!(field(&evaluation, "bits").value, "00001111");
    assert_eq!(field(&evaluation, "single").value, "1.5");
    assert_eq!(field(&evaluation, "wide").value, "-2.25");
}

#[test]
fn extended_precision_float_decodes() {
    let source = "template \"x\"\nbegin\nlongdouble \"ld\"\nend";
    // x87 80-bit 1.0: mantissa 0x8000000000000000, exponent 0x3FFF.
    let data = [0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F];
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "ld").value, "1");
}

#[test]
fn date_types_format_as_timestamps() {
    let source = r#"
template "x"
begin
    DOSDateTime "dos"
    UNIXDateTime "unix"
    FileTime "file"
    JavaDateTime "java"
    SQLDateTime "sql"
    OLEDateTime "ole"
end
"#;
    let mut data = vec![0x83, 0x18, 0x22, 0x58]; // 2024-01-02 03:04:06
    data.extend_from_slice(&0i32.to_le_bytes()); // 1970-01-01
    data.extend_from_slice(&116_444_736_000_000_000u64.to_le_bytes()); // FILETIME epoch
    data.extend_from_slice(&0i64.to_le_bytes());
    let sql_days: i32 = 25_567;
    data.extend_from_slice(&sql_days.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&25_569.0f64.to_le_bytes()); // OLE epoch
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&data);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "dos").value, "2024-01-02 03:04:06");
    assert_eq!(field(&evaluation, "unix").value, "1970-01-01 00:00:00");
    assert_eq!(field(&evaluation, "file").value, "1970-01-01 00:00:00");
    assert_eq!(field(&evaluation, "java").value, "1970-01-01 00:00:00");
    assert_eq!(field(&evaluation, "sql").value, "1970-01-01 00:00:00");
    assert_eq!(field(&evaluation, "ole").value, "1970-01-01 00:00:00");
}

#[test]
fn hidden_fields_are_variables_only() {
    let source = r#"
template "x"
begin
    hidden byte "magic"
    ifEqual "magic" 7
        byte "seven"
    EndIf
    byte "shown"
end
"#;
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[7, 8, 9]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(evaluation.fields.len(), 2);
    assert_eq!(field(&evaluation, "seven").offset, 1);
    assert_eq!(field(&evaluation, "shown").offset, 2);
}

#[test]
fn color_and_comment_hints_are_kept() {
    let source =
        "template \"x\"\nbegin\nbyte \"flag\" color=red comment=\"boot flag\"\nbyte \"plain\"\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[1, 2]);
    assert_eq!(field(&evaluation, "flag").color.as_deref(), Some("red"));
    assert_eq!(
        field(&evaluation, "flag").comment.as_deref(),
        Some("boot flag")
    );
    assert_eq!(field(&evaluation, "plain").color, None);
    assert_eq!(field(&evaluation, "plain").comment, None);
}

#[test]
fn struct_and_union_nest() {
    let source = r#"
template "x"
begin
    struct "header" {
        byte "a"
        byte "b"
    }
    union "overlay" {
        uint16 "as16"
        byte "as8"
    }
    byte "tail"
end
"#;
    let evaluation = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate(&[1, 2, 0x34, 0x12, 9]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "a").section, "header");
    assert_eq!(field(&evaluation, "b").section, "header");
    assert_eq!(field(&evaluation, "as16").offset, 2);
    assert_eq!(field(&evaluation, "as16").value, "4660");
    assert_eq!(field(&evaluation, "as8").offset, 2);
    assert_eq!(field(&evaluation, "as8").value, "52");
    assert_eq!(field(&evaluation, "as8").section, "overlay");
    // The union continues after its longest member.
    assert_eq!(field(&evaluation, "tail").offset, 4);
}

#[test]
fn struct_blocks_repeat() {
    let source = r#"
template "x"
begin
    struct "entry" {
        byte "x[~]"
    } [2]
end
"#;
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[5, 6]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "x[0]").value, "5");
    assert_eq!(field(&evaluation, "x[1]").value, "6");
    assert_eq!(field(&evaluation, "x[1]").section, "entry");
}

#[test]
fn while_loops_are_bounded() {
    let source = r#"
template "x"
begin
    set i = 0
    while i < 3 {
        numbering i
        byte "b[~]"
        set i = i + 1
    }
    byte "after"
end
"#;
    let evaluation = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate(&[10, 20, 30, 40]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "b[0]").value, "10");
    assert_eq!(field(&evaluation, "b[1]").value, "20");
    assert_eq!(field(&evaluation, "b[2]").value, "30");
    assert_eq!(field(&evaluation, "after").offset, 3);

    let started = Instant::now();
    let source = "template \"x\"\nbegin\nwhile 1 { }\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[]);
    assert!(
        evaluation
            .errors
            .iter()
            .any(|error| error.contains("while loop stopped")
                || error.contains("loop iteration budget")
                || error.contains("does not make progress")),
        "{:?}",
        evaluation.errors
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "runaway while took {:?}",
        started.elapsed()
    );
}

#[test]
fn expression_if_else_uses_comparisons() {
    let source = r#"
template "x"
begin
    byte "kind"
    if kind == 7 {
        byte "seven"
    } else {
        byte "other"
    }
    if "kind" >= 8 {
        byte "large"
    }
    byte "tail"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&[7, 0xAA, 0xBB]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "seven").value, "170");
    assert!(fields_named(&evaluation, "other").is_empty());
    assert!(fields_named(&evaluation, "large").is_empty());
    assert_eq!(field(&evaluation, "tail").offset, 2);

    let evaluation = template.evaluate(&[9, 0xAA, 0xBB]);
    assert_eq!(field(&evaluation, "other").value, "170");
    assert_eq!(field(&evaluation, "large").value, "187");
}

#[test]
fn script_assignments_and_output_render_as_fields() {
    let source = r#"
template "x"
begin
    byte "a"
    set total = (a + 1) * 2
    output total "computed"
    set "text" = "AB"
    output "text"
end
"#;
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[3]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "computed").value, "8");
    assert_eq!(field(&evaluation, "computed").type_name, "output");
    assert_eq!(field(&evaluation, "output").value, "AB");
}

#[test]
fn array_counts_can_be_expressions() {
    let source = "template \"x\"\nbegin\nbyte \"n\"\nbyte \"v\" [(n*2)]\nend";
    let evaluation = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate(&[1, 10, 20, 30]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "v[0]").value, "10");
    assert_eq!(field(&evaluation, "v[1]").value, "20");
    assert!(fields_named(&evaluation, "v[2]").is_empty());
}

#[test]
fn exit_loop_leaves_a_while() {
    let source = r#"
template "x"
begin
    set i = 0
    while 1 {
        byte "b"
        set i = i + 1
        if i >= 2 { exitLoop }
    }
    byte "after"
end
"#;
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[1, 2, 3]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(fields_named(&evaluation, "b").len(), 2);
    assert_eq!(field(&evaluation, "after").offset, 2);
}

#[test]
fn multi_dimensional_arrays_are_reported() {
    let source = "template \"x\"\nbegin\nuint32[2] \"x\" [3]\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[0u8; 64]);
    assert!(
        evaluation
            .errors
            .iter()
            .any(|error| error.contains("multi-dimensional")),
        "{:?}",
        evaluation.errors
    );
}

#[test]
fn runaway_arrays_and_unions_are_bounded() {
    // A zero-sized element never advances.
    let source = "template \"x\"\nbegin\nhex 0 \"z\" [unlimited]\nend";
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[0u8; 8]);
    assert!(
        evaluation
            .errors
            .iter()
            .any(|error| error.contains("does not advance")),
        "{:?}",
        evaluation.errors
    );

    // A union inside a union nests only up to the parser's depth limit.
    let mut source = String::from("template \"x\"\nbegin\n");
    for _ in 0..200 {
        source.push_str("union \"u\" {\n");
    }
    source.push_str("byte \"b\"\n");
    for _ in 0..200 {
        source.push_str("}\n");
    }
    source.push_str("end\n");
    let error = WinHexTemplate::parse(&source).unwrap_err();
    assert!(error.message.contains("nesting"), "{error}");
}

#[test]
fn apple_datetime_uses_the_1904_epoch() {
    let source = "template \"x\"\nbegin\nAppleDateTime \"when\"\nend";
    let evaluation = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate(&2_082_844_800u32.to_le_bytes());
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "when").value, "1970-01-01 00:00:00");
}

#[test]
fn binary_fields_accept_a_bit_count() {
    let source = "template \"x\"\nbegin\nbinary[4] \"nibble\"\nbyte \"next\"\nend";
    let evaluation = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate(&[0xAB, 0xCD]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    // The first four bits of 0xAB, most significant first.
    assert_eq!(field(&evaluation, "nibble").value, "1010");
    assert_eq!(field(&evaluation, "next").offset, 1);
}

#[test]
fn real_template_quirks_are_tolerated() {
    // A whole header line in quotes (shipped exFAT templates).
    let source = r#"
template "quoted header"
"requires 0 424D"
begin
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    assert_eq!(template.requires.len(), 1);
    assert_eq!(template.requires[0].bytes, b"BM");

    // A title in parentheses, a bare { } block and a stray EndIf (shipped
    // FAT32, exFAT and VHDX templates).
    let source = r#"
template "quirks"
begin
    read-only uint8 (Unused)
    { byte "a" }
    EndIf
    byte "b"
end
"#;
    let evaluation = WinHexTemplate::parse(source).unwrap().evaluate(&[1, 2, 3]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "Unused").value, "1");
    assert_eq!(field(&evaluation, "a").value, "2");
    assert_eq!(field(&evaluation, "b").value, "3");
}

#[test]
fn random_garbage_never_panics_with_script_syntax() {
    const CHARS: &[u8] = b"template begin end goto move section endif else ifEqual if while set output struct union read write find replace block copy delete insert message checksum break continue endwhile \"[]{}()=<>!,0123456789xABCDEF \n\t~_-*/";
    let mut rng = Rng(0x5EED_1234_ABCD_0001);
    for _ in 0..300 {
        let mut source = String::new();
        for _ in 0..rng.below(80) {
            source.push(CHARS[rng.below(CHARS.len())] as char);
        }
        let Ok(template) = WinHexTemplate::parse(&source) else {
            continue;
        };
        let data: Vec<u8> = (0..rng.below(24)).map(|_| rng.next_u64() as u8).collect();
        let evaluation = template.evaluate(&data);
        for field in &evaluation.fields {
            assert!(
                field.offset <= data.len(),
                "field {} at {} in {} bytes",
                field.name,
                field.offset,
                data.len()
            );
        }
        let _ = template.evaluate_script(&data);
    }
}

// ---------------------------------------------------------------------------
// WinHex script statements
// ---------------------------------------------------------------------------

#[test]
fn script_records_output_messages_and_exit_code() {
    let source = r#"
template "script"
begin
    set name = "HexCraft"
    output concat("name=", name, "!") "greeting"
    output length(name) "length"
    message "hello " name
    exit 7
    byte "never"
end
"#;
    let run = WinHexTemplate::parse(source).unwrap().evaluate_script(&[]);
    assert!(
        run.evaluation.errors.is_empty(),
        "{:?}",
        run.evaluation.errors
    );
    assert_eq!(run.outcome.output, "name=HexCraft!\n8\n");
    assert_eq!(run.outcome.messages, ["hello HexCraft"]);
    assert_eq!(run.outcome.exit_code, 7);
    assert!(run.outcome.edits.is_empty());
    assert!(fields_named(&run.evaluation, "never").is_empty());
    assert_eq!(field(&run.evaluation, "greeting").value, "name=HexCraft!");
}

#[test]
fn script_edits_are_recorded_then_applied() {
    let source = r#"
template "editor"
begin
    goto 1
    write 0x4142
    goto 4
    insert "XYZ"
    block 0 2
    delete
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let data = b"0123456789";
    let run = template.evaluate_script(data);
    assert!(
        run.evaluation.errors.is_empty(),
        "{:?}",
        run.evaluation.errors
    );
    assert_eq!(run.outcome.edits.len(), 3);
    assert_eq!(
        run.outcome.edits[0],
        ScriptEdit {
            offset: 1,
            remove: 2,
            insert: b"AB".to_vec()
        }
    );
    assert_eq!(
        run.outcome.edits[1],
        ScriptEdit {
            offset: 4,
            remove: 0,
            insert: b"XYZ".to_vec()
        }
    );
    assert_eq!(
        run.outcome.edits[2],
        ScriptEdit {
            offset: 0,
            remove: 2,
            insert: Vec::new()
        }
    );
    // Recording never touches the input.
    assert_eq!(data, b"0123456789");

    let mut document = Document::from_bytes(data.to_vec());
    let run = template.run_script(&mut document);
    assert!(
        run.evaluation.errors.is_empty(),
        "{:?}",
        run.evaluation.errors
    );
    assert_eq!(document.bytes(), b"B3XYZ456789");

    let mut read_only = Document::from_bytes(data.to_vec());
    read_only.set_read_only(true);
    let run = template.run_script(&mut read_only);
    assert!(!run.evaluation.errors.is_empty());
    assert!(
        run.evaluation.errors[0].contains("read-only"),
        "{:?}",
        run.evaluation.errors
    );
    assert_eq!(read_only.bytes(), data);
}

#[test]
fn script_find_replace_and_block_functions() {
    let source = r#"
template "search"
begin
    find "CD"
    block 2 6
    message "start=" blockstart() " end=" blockend() " size=" blocklength()
    replace "CD" "XY"
    message "replaced " _replaced " found " _found
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let run = template.evaluate_script(b"ABCDCDEF");
    assert!(
        run.evaluation.errors.is_empty(),
        "{:?}",
        run.evaluation.errors
    );
    assert_eq!(run.outcome.messages[0], "start=2 end=6 size=4");
    assert_eq!(run.outcome.messages[1], "replaced 2 found 1");
    assert_eq!(run.outcome.edits.len(), 2);
    let mut document = Document::from_bytes(b"ABCDCDEF".to_vec());
    let run = template.run_script(&mut document);
    assert!(
        run.evaluation.errors.is_empty(),
        "{:?}",
        run.evaluation.errors
    );
    assert_eq!(document.bytes(), b"ABXYXYEF");

    // A miss leaves the cursor alone and records _found = 0.
    let run = WinHexTemplate::parse("template \"x\"\nbegin\nfind 0x5A5A\nmessage _found\nend")
        .unwrap()
        .evaluate_script(b"ABCD");
    assert_eq!(run.outcome.messages[0], "0");
}

#[test]
fn script_if_while_endwhile_and_flow() {
    let source = r#"
template "flow"
begin
    if 1 == 1
        byte "then"
    else
        byte "other"
    endif
    set i = 0
    while i < 2
        byte "loop"
        set i = i + 1
    endwhile
    set i = 0
    while 1
        set i = i + 1
        if i < 2 { continue }
        byte "after continue"
        break
    endwhile
end
"#;
    let evaluation = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate(&[1, 2, 3, 4, 5]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "then").value, "1");
    assert!(fields_named(&evaluation, "other").is_empty());
    assert_eq!(fields_named(&evaluation, "loop").len(), 2);
    assert_eq!(field(&evaluation, "after continue").value, "4");
}

#[test]
fn script_read_copy_insert() {
    let source = r#"
template "clipboard"
begin
    read 4 "header"
    block 0 4
    copy
    goto 0
    insert
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let mut document = Document::from_bytes(b"HEADtail".to_vec());
    let run = template.run_script(&mut document);
    assert!(
        run.evaluation.errors.is_empty(),
        "{:?}",
        run.evaluation.errors
    );
    assert_eq!(document.bytes(), b"HEADHEADtail");
}

#[test]
fn script_checksum_writes_output() {
    let source = "template \"sum\"\nbegin\nchecksum crc32\nblock 0 2\nchecksum sha256\nend";
    let run = WinHexTemplate::parse(source)
        .unwrap()
        .evaluate_script(b"ABCD");
    assert!(
        run.evaluation.errors.is_empty(),
        "{:?}",
        run.evaluation.errors
    );
    assert!(
        run.outcome.output.contains("CRC-32 (IEEE): "),
        "{:?}",
        run.outcome.output
    );
    assert!(
        run.outcome.output.contains("SHA-256: "),
        "{:?}",
        run.outcome.output
    );
}

#[test]
fn script_expressions_and_string_functions() {
    let source = r#"
template "expr"
begin
    set a = 1 + 2 * 3
    set b = (1 + 2) * 3
    set c = 0x0F & 0x3
    set d = 1 << 4
    set e = 0x10 >> 2
    set f = ~0
    set g = !0
    set h = 3 > 2 && 1 == 1
    set i = 0 || 5
    set j = 5 > 3 ? 10 : 20
    set text = "Hello"
    output concat(a, " ", b, " ", c, " ", d, " ", e, " ", f, " ", g, " ", h, " ", i, " ", j) "numbers"
    output concat(length(text), " ", hex(text), " ", substr(text, 1, 3), " ", concat(text, "!")) "strings"
end
"#;
    let run = WinHexTemplate::parse(source).unwrap().evaluate_script(&[]);
    assert!(
        run.evaluation.errors.is_empty(),
        "{:?}",
        run.evaluation.errors
    );
    assert_eq!(
        field(&run.evaluation, "numbers").value,
        "7 9 3 16 4 -1 1 1 1 10"
    );
    assert_eq!(
        field(&run.evaluation, "strings").value,
        "5 48 65 6C 6C 6F ell Hello!"
    );
}

#[test]
fn script_errors_are_typed_and_stop_the_script() {
    let source = "template \"x\"\nbegin\nwrite 0x41\nend";
    let run = WinHexTemplate::parse(source).unwrap().evaluate_script(&[]);
    assert!(
        run.evaluation.errors[0].contains("past the end"),
        "{:?}",
        run.evaluation.errors
    );

    let source = "template \"x\"\nbegin\nwrite 0x41\nmessage \"after\"\nend";
    let run = WinHexTemplate::parse(source).unwrap().evaluate_script(&[]);
    assert!(!run.evaluation.errors.is_empty());
    assert!(run.outcome.messages.is_empty());

    for statement in [
        "copy",
        "delete",
        "block 5 2",
        "replace \"\" \"x\"",
        "find \"\"",
    ] {
        let source = format!("template \"x\"\nbegin\n{statement}\nend");
        let run = WinHexTemplate::parse(&source)
            .unwrap()
            .evaluate_script(&[0u8; 4]);
        assert!(
            !run.evaluation.errors.is_empty(),
            "{statement:?} produced no error"
        );
    }
}

// ---------------------------------------------------------------------------
// The rest of the WinHex language: varint, constants, multiple, read forms
// ---------------------------------------------------------------------------

#[test]
fn varint_reads_sqlite_style_lengths() {
    let template = WinHexTemplate::parse("template \"v\"\nbegin\nvarint \"v\"\nend").unwrap();
    for (data, expected) in [
        (vec![0x7F], "127"),
        (vec![0x81, 0x00], "128"),
        (vec![0xFF, 0x7F], "16383"),
        (vec![0x81, 0x80, 0x80, 0x00], "2097152"),
        (vec![0x80, 0x80, 0x80, 0x01], "1"),
        (
            vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            "18446744073709551615",
        ),
    ] {
        let evaluation = template.evaluate(&data);
        assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
        assert_eq!(field(&evaluation, "v").value, expected, "data {data:02X?}");
    }
    // A varint cut off by the end of the data is reported, not read short.
    let evaluation = template.evaluate(&[0x80]);
    assert_eq!(evaluation.errors.len(), 1);
    assert!(evaluation.errors[0].contains("truncated varint"));
}

#[test]
fn const_and_predefined_constants_feed_formulas() {
    let source = r#"
template "consts"
begin
    const int16 100 "My constant"
    const int16 ("My constant"*10) "My other constant"
    goto ("My other constant"*5)
    byte "at constant"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&vec![0u8; 5001]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "My constant").value, "100");
    assert_eq!(field(&evaluation, "My other constant").value, "1000");
    assert_eq!(field(&evaluation, "at constant").offset, 5000);

    // The predefined constants exist even without a storage device.
    let source = "template \"p\"\nfixed_start 0x10\nbegin\ngoto Bytes_per_sector\nbyte \"sector\"\ngotoex Base_offset\nbyte \"base\"\nend";
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&vec![0u8; 1024]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    // goto is relative to the interpretation start (0x10 + 512), gotoex is not.
    assert_eq!(field(&evaluation, "sector").offset, 0x10 + 512);
    assert_eq!(field(&evaluation, "base").offset, 0x10);
}

#[test]
fn octal_display_and_multiple_record_size() {
    let template = WinHexTemplate::parse("template \"o\"\nbegin\noctal uint16 \"v\"\nend").unwrap();
    assert_eq!(field(&template.evaluate(&[8, 0]), "v").value, "0o10");

    let template =
        WinHexTemplate::parse("template \"m\"\nbegin\nbyte \"a\"\nmultiple 64\nend").unwrap();
    let evaluation = template.evaluate(&[1]);
    assert_eq!(evaluation.record_size, Some(64));

    let template = WinHexTemplate::parse("template \"m\"\nmultiple 1024\nbegin\nend").unwrap();
    assert_eq!(template.multiple_size, Some(1024));
    assert_eq!(template.evaluate(&[]).record_size, Some(1024));
}

#[test]
fn script_read_accepts_both_orders_and_readln() {
    let source = r#"
template "r"
begin
    read MyVariable 4
    readln Line
    output "MyVariable" "first"
    output "Line" "second"
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(b"ABCDEF\nGH");
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "first").value, "ABCD");
    assert_eq!(field(&evaluation, "second").value, "EF.");
}

#[test]
fn if_found_follows_find_and_replace() {
    let source = r#"
template "f"
begin
    find 0x42
    ifFound
        byte "found"
    else
        byte "missing"
    EndIf
    find 0x5A
    ifFound
        byte "wrong"
    else
        byte "absent"
    EndIf
end
"#;
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(b"ABC");
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "found").offset, 1);
    assert_eq!(field(&evaluation, "absent").offset, 2);
}

#[test]
fn tilde_is_the_repetition_counter_in_formulas() {
    let source = "template \"t\"\nbegin\nnumbering 1\n{\ngoto (126+~*4)\nbyte \"b[~]\"\n} [2]\nend";
    let template = WinHexTemplate::parse(source).unwrap();
    let evaluation = template.evaluate(&vec![0u8; 200]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "b[1]").offset, 130);
    assert_eq!(field(&evaluation, "b[2]").offset, 134);
}

#[test]
fn booleans_show_true_or_false() {
    let template = WinHexTemplate::parse(
        "template \"b\"\nbegin\nboole8 \"flag\"\nboole16 \"big\"\nboole32 \"wide\"\nend",
    )
    .unwrap();
    let evaluation = template.evaluate(&[1, 0, 0, 2, 0, 0, 0]);
    assert!(evaluation.errors.is_empty(), "{:?}", evaluation.errors);
    assert_eq!(field(&evaluation, "flag").value, "TRUE");
    assert_eq!(field(&evaluation, "big").value, "FALSE");
    assert_eq!(field(&evaluation, "wide").value, "TRUE");
}

#[test]
fn supported_features_are_all_supported() {
    assert!(SUPPORTED_FEATURES.len() >= 20);
    for (feature, supported, note) in SUPPORTED_FEATURES {
        assert!(supported, "{feature} is listed as unsupported: {note}");
        assert!(!feature.is_empty());
        assert!(!note.is_empty(), "{feature} has no note");
    }
}

// ---------------------------------------------------------------------------
// Real-world corpus
// ---------------------------------------------------------------------------

fn collect_templates(directory: &std::path::Path, depth: usize, out: &mut Vec<std::path::PathBuf>) {
    if depth > 8 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_templates(&path, depth + 1, out);
        } else if path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("tpl"))
        {
            out.push(path);
        }
    }
}

#[test]
fn real_world_corpus_parses_without_unsupported_constructs() {
    // The corpus is fetched by the developer; the test skips without it.
    let root = test_fixture_path("tpl-corpus");
    if !root.is_dir() {
        eprintln!("no template corpus at {}, skipping", root.display());
        return;
    }
    let mut files = Vec::new();
    collect_templates(&root, 0, &mut files);
    files.sort();
    assert!(
        !files.is_empty(),
        "the corpus directory holds no .tpl files"
    );
    let mut parsed = 0;
    for path in files {
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let source = String::from_utf8_lossy(&bytes);
        let template = WinHexTemplate::parse(&source)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert!(
            template.unsupported.is_empty(),
            "{}: {:?}",
            path.display(),
            template.unsupported
        );
        parsed += 1;
    }
    eprintln!("parsed {parsed} corpus templates");
}
