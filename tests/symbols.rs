//! Tests for the symbol framework.
//!
//! The ISF documents are synthetic JSON, and the memory images are
//! hand-built byte buffers: page tables, pool headers, process lists and
//! object data are written at their documented offsets, so a change that
//! shifts one shows up as a failed assertion. The hostile cases feed
//! malformed JSON, cyclic types and lists, truncated tables and absurd
//! counts, which must return errors rather than panic.

use hexcraft::symbols::{
    JsonNumber, JsonValue, LayeredSource, MAX_JSON_DEPTH, MAX_READ, Object, PageTableKind,
    PhysicalLayer, PoolHeader, PoolScanner, ProcessList, Scanner, SymbolError, SymbolPlatform,
    SymbolicLayer, TypeRef, VirtualLayer, WalkStop, parse_isf, parse_json,
};

fn put_u16(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

const TEST_ISF: &str = r#"
{
  "metadata": {
    "format": "6.2.0",
    "producer": {"name": "hexcraft-test", "version": "1.0"},
    "windows": {"pdb": {"GUID": "ABCDEF", "age": 3, "database": "ntkrnlmp.pdb", "machine_type": "x64"}}
  },
  "base_types": {
    "char": {"kind": "char", "size": 1, "signed": true, "endian": "little"},
    "wchar_t": {"kind": "char", "size": 2, "signed": false, "endian": "little"},
    "int": {"kind": "int", "size": 4, "signed": true, "endian": "little"},
    "unsigned int": {"kind": "int", "size": 4, "signed": false, "endian": "little"},
    "long": {"kind": "int", "size": 8, "signed": true, "endian": "little"},
    "pointer": {"kind": "int", "size": 8, "signed": false, "endian": "little"},
    "void": {"kind": "void", "size": 0}
  },
  "user_types": {
    "_LIST_ENTRY": {"kind": "struct", "size": 16, "fields": {
      "Flink": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_LIST_ENTRY"}}, "offset": 0},
      "Blink": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_LIST_ENTRY"}}, "offset": 64}
    }},
    "_KPROCESS": {"kind": "struct", "size": 256, "fields": {
      "DirectoryTableBase": {"type": {"kind": "base", "name": "pointer"}, "offset": 64}
    }},
    "_EPROCESS": {"kind": "struct", "size": 640, "fields": {
      "Pcb": {"type": {"kind": "struct", "name": "_KPROCESS"}, "offset": 0},
      "UniqueProcessId": {"type": {"kind": "pointer", "subtype": {"kind": "base", "name": "void"}}, "offset": 256},
      "ActiveProcessLinks": {"type": {"kind": "struct", "name": "_LIST_ENTRY"}, "offset": 384},
      "ImageFileName": {"type": {"kind": "array", "subtype": {"kind": "base", "name": "char"}, "count": 15}, "offset": 512}
    }},
    "_POOL_HEADER": {"kind": "struct", "size": 16, "fields": {
      "PreviousSize": {"type": {"kind": "base", "name": "unsigned int"}, "offset": 0},
      "PoolTag": {"type": {"kind": "base", "name": "unsigned int"}, "offset": 32}
    }},
    "_OBJECT_HEADER": {"kind": "struct", "size": 48, "fields": {
      "PointerCount": {"type": {"kind": "base", "name": "long"}, "offset": 0}
    }},
    "_INNER": {"kind": "struct", "size": 8, "fields": {
      "x": {"type": {"kind": "base", "name": "int"}, "offset": 0}
    }},
    "_TEST": {"kind": "struct", "size": 128, "fields": {
      "a": {"type": {"kind": "base", "name": "int"}, "offset": 0},
      "b": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_INNER"}}, "offset": 64},
      "name": {"type": {"kind": "array", "subtype": {"kind": "base", "name": "char"}, "count": 8}, "offset": 128},
      "arr": {"type": {"kind": "array", "subtype": {"kind": "base", "name": "int"}, "count": 4}, "offset": 192},
      "inner": {"type": {"kind": "struct", "name": "_INNER"}, "offset": 320},
      "u": {"type": {"kind": "base", "name": "unsigned int"}, "offset": 384},
      "cptr": {"type": {"kind": "pointer", "subtype": {"kind": "base", "name": "char"}}, "offset": 448},
      "wtext": {"type": {"kind": "array", "subtype": {"kind": "base", "name": "wchar_t"}, "count": 4}, "offset": 512}
    }},
    "list_head": {"kind": "struct", "size": 16, "fields": {
      "next": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}, "offset": 0},
      "prev": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}, "offset": 64}
    }},
    "task_struct": {"kind": "struct", "size": 64, "fields": {
      "tasks": {"type": {"kind": "struct", "name": "list_head"}, "offset": 128},
      "pid": {"type": {"kind": "base", "name": "int"}, "offset": 256},
      "comm": {"type": {"kind": "array", "subtype": {"kind": "base", "name": "char"}, "count": 16}, "offset": 320}
    }},
    "enum_test": {"kind": "enum", "size": 4, "base": "int", "constants": {"One": 1, "Two": 2}}
  },
  "enums": {
    "pool_type": {"base": "unsigned int", "size": 4, "constants": {"Free": 0, "Allocated": 1, "Bad": -1}}
  },
  "symbols": {
    "PsActiveProcessHead": {"address": 4096, "type": "_LIST_ENTRY"},
    "init_task": {"address": 8192, "type": "task_struct"},
    "kernel_base": {"address": "0xfffff80000000000", "type": "void"},
    "typed": {"address": 16, "type": {"kind": "pointer", "subtype": {"kind": "base", "name": "int"}}}
  },
  "types": {
    "int (*)(void)": {"kind": "function"}
  }
}
"#;

// ------------------------------------------------------------------- ISF

#[test]
fn parses_isf_metadata_and_tables() {
    let table = parse_isf(TEST_ISF).unwrap();
    assert_eq!(table.platform(), Some(SymbolPlatform::Windows));
    assert_eq!(table.platform().unwrap().name(), "windows");
    assert_eq!(table.metadata().format.as_deref(), Some("6.2.0"));
    let producer = table.metadata().producer.as_ref().unwrap();
    assert_eq!(producer.name, "hexcraft-test");
    assert_eq!(producer.version.as_deref(), Some("1.0"));
    let windows = table.windows_symbols().unwrap();
    let pdb = windows.pdb.as_ref().unwrap();
    assert_eq!(pdb.guid.as_deref(), Some("ABCDEF"));
    assert_eq!(pdb.age, Some(3));
    assert_eq!(pdb.database.as_deref(), Some("ntkrnlmp.pdb"));
    assert_eq!(windows.architecture(), Some("x64"));
    assert_eq!(table.architecture(), Some("x64"));
    assert_eq!(table.pointer_size(), 8);
    assert!(table.linux_symbols().is_none());
    assert!(table.mac_symbols().is_none());
}

#[test]
fn metadata_platform_and_pointer_size() {
    let linux = r#"{"metadata":{"linux":{"banner":"Linux version 6","dwarf":{"arch":"arm64"}}},"base_types":{},"symbols":{}}"#;
    let table = parse_isf(linux).unwrap();
    assert_eq!(table.platform(), Some(SymbolPlatform::Linux));
    assert_eq!(table.architecture(), Some("arm64"));
    assert_eq!(table.pointer_size(), 8);
    assert_eq!(
        table.linux_symbols().unwrap().banner.as_deref(),
        Some("Linux version 6")
    );

    let mac = r#"{"metadata":{"mac":{"banner":"Darwin 24","architecture":"x86"}},"base_types":{}}"#;
    let table = parse_isf(mac).unwrap();
    assert_eq!(table.platform(), Some(SymbolPlatform::Mac));
    assert_eq!(table.pointer_size(), 4);

    let none = r#"{"metadata":{},"base_types":{}}"#;
    let table = parse_isf(none).unwrap();
    assert_eq!(table.platform(), None);
    assert_eq!(table.pointer_size(), 8);
}

#[test]
fn symbol_lookup() {
    let table = parse_isf(TEST_ISF).unwrap();
    assert_eq!(table.symbol_address("PsActiveProcessHead"), Some(4096));
    assert_eq!(
        table.symbol_address("kernel_base"),
        Some(0xFFFF_F800_0000_0000)
    );
    assert_eq!(table.symbol_address("missing"), None);
    assert_eq!(table.symbols().len(), 4);
    let init = table.symbol("init_task").unwrap();
    assert_eq!(init.address, 8192);
    assert_eq!(init.type_ref, TypeRef::Named("task_struct".to_string()));
    let typed = table.symbol("typed").unwrap();
    assert!(matches!(typed.type_ref, TypeRef::Pointer(_)));
}

#[test]
fn struct_member_offsets() {
    let table = parse_isf(TEST_ISF).unwrap();
    assert_eq!(table.member_offset("_EPROCESS", "Pcb"), Some(0));
    assert_eq!(
        table.member_offset("_EPROCESS", "UniqueProcessId"),
        Some(32)
    );
    assert_eq!(
        table.member_offset("_EPROCESS", "ActiveProcessLinks"),
        Some(48)
    );
    assert_eq!(table.member_offset("_EPROCESS", "ImageFileName"), Some(64));
    assert_eq!(table.member_offset("_EPROCESS", "Nope"), None);
    assert_eq!(table.member_offset("_missing", "Pcb"), None);
    assert_eq!(table.member_offset("_LIST_ENTRY", "Blink"), Some(8));
    assert_eq!(table.member("_LIST_ENTRY", "Flink").unwrap().offset_bits, 0);
    assert_eq!(
        table.member_offset_in(&TypeRef::Named("_EPROCESS".to_string()), "Pcb"),
        Some(0)
    );
    assert_eq!(
        table.member_offset_in(&TypeRef::Base("int".to_string()), "Pcb"),
        None
    );
}

#[test]
fn enum_values() {
    let table = parse_isf(TEST_ISF).unwrap();
    assert_eq!(table.enum_value("pool_type", "Free"), Some(0));
    assert_eq!(table.enum_value("pool_type", "Allocated"), Some(1));
    assert_eq!(table.enum_value("pool_type", "Bad"), Some(-1));
    assert_eq!(table.enum_value("pool_type", "Missing"), None);
    assert_eq!(table.enum_value("missing", "Free"), None);
    // An enum defined among the user types is moved to the enum table.
    assert_eq!(table.enum_value("enum_test", "Two"), Some(2));
    assert!(table.user_type("enum_test").is_none());
    assert_eq!(table.enum_type("enum_test").unwrap().size, Some(4));
}

#[test]
fn type_sizes_and_named_types() {
    let table = parse_isf(TEST_ISF).unwrap();
    assert_eq!(table.type_size(&TypeRef::Base("int".to_string())), Some(4));
    assert_eq!(table.type_size(&TypeRef::Named("int".to_string())), Some(4));
    assert_eq!(
        table.type_size(&TypeRef::Struct("_EPROCESS".to_string())),
        Some(640)
    );
    assert_eq!(
        table.type_size(&TypeRef::Enum("pool_type".to_string())),
        Some(4)
    );
    assert_eq!(
        table.type_size(&TypeRef::Pointer(Box::new(TypeRef::Void))),
        Some(8)
    );
    assert_eq!(
        table.type_size(&TypeRef::Array {
            element: Box::new(TypeRef::Base("int".to_string())),
            count: 4
        }),
        Some(16)
    );
    assert_eq!(table.type_size(&TypeRef::Void), Some(0));
    assert_eq!(table.type_size(&TypeRef::Function), None);
    assert_eq!(table.type_size(&TypeRef::Unknown), None);
    let huge = TypeRef::Array {
        element: Box::new(TypeRef::Base("long".to_string())),
        count: u64::MAX,
    };
    assert_eq!(table.type_size(&huge), None);
    assert_eq!(
        table.named_type("_LIST_ENTRY"),
        Some(TypeRef::Struct("_LIST_ENTRY".to_string()))
    );
    assert_eq!(table.named_type("int (*)(void)"), Some(TypeRef::Function));
    assert!(table.has_type("_EPROCESS"));
    assert!(table.has_type("pool_type"));
    assert!(!table.has_type("nope"));
}

// ------------------------------------------------------------------ JSON

#[test]
fn json_parses_nested_values() {
    let value = parse_json(r#"{"a":[1,-2,3.5e2,true,false,null,"x\u0041\ud83d\ude00"]}"#).unwrap();
    let array = value.get("a").unwrap().as_array().unwrap();
    assert_eq!(array.len(), 7);
    assert_eq!(array[0].as_i128(), Some(1));
    assert_eq!(array[1].as_i128(), Some(-2));
    assert_eq!(array[2].as_u64(), Some(350));
    assert_eq!(array[3].as_bool(), Some(true));
    assert_eq!(array[4].as_bool(), Some(false));
    assert!(matches!(array[5], JsonValue::Null));
    assert_eq!(array[6].as_str(), Some("xA\u{1F600}"));
}

#[test]
fn json_numbers_keep_integers_exact() {
    let value = parse_json("18446744073709551615").unwrap();
    assert_eq!(value.as_u64(), Some(u64::MAX));
    match parse_json("12").unwrap() {
        JsonValue::Number(JsonNumber::Integer(12)) => {}
        other => panic!("expected an exact integer, got {other:?}"),
    }
    assert_eq!(parse_json("-1").unwrap().as_u64(), None);
    assert_eq!(parse_json("1.5").unwrap().as_u64(), None);
    assert_eq!(parse_json("1e2").unwrap().as_u64(), Some(100));
}

#[test]
fn json_rejects_malformed_documents() {
    let cases = [
        "",
        "[",
        "{",
        "{\"a\":}",
        "{\"a\" 1}",
        "{\"a\":1,}",
        "[1,]",
        "\"a",
        "\"\\q\"",
        "\"\\u12\"",
        "\"\\ud800\"",
        "\"\\udc00\"",
        "\"a\nb\"",
        "01",
        "1 2",
        "tru",
        "1e999",
        "-",
        "{\"a\":1} trailing",
    ];
    for case in cases {
        assert!(parse_json(case).is_err(), "{case:?} should not parse");
    }
    // Object keys must be strings, and values must exist.
    assert!(parse_json("{a:1}").is_err());
    assert!(parse_json("[1 2]").is_err());
}

#[test]
fn json_depth_is_capped() {
    let deep = format!(
        "{}0{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert!(parse_json(&deep).is_err());
    let ok = format!("{}0{}", "[".repeat(10), "]".repeat(10));
    assert!(parse_json(&ok).is_ok());
}

#[test]
fn json_prefixes_never_panic() {
    let document = r#"{"a":[1,2,{"b":"\u0041"}],"c":null}"#;
    for end in 0..=document.len() {
        let _ = parse_json(&document[..end]);
    }
}

// ------------------------------------------------------------ hostile ISF

#[test]
fn isf_rejects_bad_documents() {
    assert!(matches!(
        parse_isf("{}"),
        Err(SymbolError::MissingField("metadata"))
    ));
    assert!(matches!(parse_isf("[]"), Err(SymbolError::BadField { .. })));
    assert!(matches!(
        parse_isf("not json"),
        Err(SymbolError::Json { .. })
    ));
    assert!(matches!(
        parse_isf(r#"{"metadata":[],"base_types":{}}"#),
        Err(SymbolError::BadField { .. })
    ));
    assert!(matches!(
        parse_isf(r#"{"metadata":{},"base_types":{"int":{}}}"#),
        Err(SymbolError::MissingField(_))
    ));
    assert!(matches!(
        parse_isf(
            r#"{"metadata":{},"user_types":{"s":{"kind":"struct","size":4,"fields":{"m":{"type":"int","offset":-8}}}}}"#
        ),
        Err(SymbolError::BadField { .. })
    ));
    assert!(matches!(
        parse_isf(
            r#"{"metadata":{},"user_types":{"s":{"kind":"struct","size":4,"fields":{"m":{"offset":0}}}}}"#
        ),
        Err(SymbolError::MissingField(_))
    ));
    assert!(matches!(
        parse_isf(r#"{"metadata":{},"symbols":{"s":{"address":-1}}}"#),
        Err(SymbolError::BadField { .. })
    ));
    assert!(matches!(
        parse_isf(r#"{"metadata":{},"symbols":{"s":[]}}"#),
        Err(SymbolError::BadField { .. })
    ));
    assert!(matches!(
        parse_isf(r#"{"metadata":{},"enums":{"e":{"constants":{"a":"nope"}}}}"#),
        Err(SymbolError::BadField { .. })
    ));
}

#[test]
fn isf_type_cycles_are_bounded() {
    let table = parse_isf(r#"{"metadata":{},"types":{"a":"b","b":"a"}}"#).unwrap();
    assert_eq!(table.expand(&TypeRef::Named("a".to_string())), None);
    assert_eq!(table.type_size(&TypeRef::Named("a".to_string())), None);
    assert!(matches!(
        Object::new(
            0,
            TypeRef::Named("a".to_string()),
            &table,
            &PhysicalLayer::new(&[])
        )
        .read_int(),
        Err(SymbolError::UnknownType(_))
    ));

    let node = r#"{"metadata":{},"user_types":{"node":{"kind":"struct","size":16,"fields":{"next":{"type":{"kind":"pointer","subtype":{"kind":"struct","name":"node"}},"offset":0}}}}}"#;
    let table = parse_isf(node).unwrap();
    assert_eq!(
        table.type_size(&TypeRef::Named("node".to_string())),
        Some(16)
    );
    assert_eq!(table.member_offset("node", "next"), Some(0));
}

#[test]
fn isf_prefixes_never_panic() {
    for end in 0..=TEST_ISF.len() {
        if let Some(prefix) = TEST_ISF.get(..end) {
            let _ = parse_isf(prefix);
        }
    }
}

// ----------------------------------------------------------------- layers

#[test]
fn physical_layer_reads_and_maps() {
    let layer = PhysicalLayer::new(b"0123456789");
    assert_eq!(layer.len(), Some(10));
    assert!(!layer.is_empty());
    assert_eq!(layer.read(2, 3).unwrap(), b"234");
    assert_eq!(layer.read(10, 0).unwrap(), Vec::<u8>::new());
    assert!(matches!(
        layer.read(8, 5),
        Err(SymbolError::OutOfBounds { .. })
    ));
    assert!(matches!(
        layer.read(u64::MAX, 4),
        Err(SymbolError::OutOfBounds { .. })
    ));
    assert_eq!(layer.translate(9), Some(9));
    assert_eq!(layer.translate(10), None);
    let mapping = layer.mapping(4).unwrap();
    assert_eq!(mapping.offset, 4);
    assert_eq!(mapping.size, 6);
    assert!(layer.mapping(10).is_none());
}

#[test]
fn symbolic_layer_translates_a_window() {
    let data: Vec<u8> = (0..100).collect();
    let physical = PhysicalLayer::new(&data);
    let layer = SymbolicLayer::new(&physical, 0x1000, 10, 50);
    assert_eq!(layer.virtual_base(), 0x1000);
    assert_eq!(layer.source_offset(), 10);
    assert_eq!(layer.size(), 50);
    assert_eq!(layer.len(), Some(50));
    assert_eq!(layer.translate(0x1000), Some(10));
    assert_eq!(layer.translate(0x1010), Some(26));
    assert_eq!(layer.translate(0x0FFF), None);
    assert_eq!(layer.translate(0x1032), None);
    assert_eq!(layer.read(0x1010, 4).unwrap(), vec![26, 27, 28, 29]);
    assert!(matches!(
        layer.read(0x1030, 4),
        Err(SymbolError::OutOfBounds { .. })
    ));
    assert!(matches!(
        layer.read(0x2000, 1),
        Err(SymbolError::Unmapped(_))
    ));
    let mapping = layer.mapping(0x1004).unwrap();
    assert_eq!(mapping.offset, 14);
    assert_eq!(mapping.size, 46);
}

fn x86_64_layer_data() -> Vec<u8> {
    let mut data = vec![0u8; 0x7000];
    put_u64(&mut data, 0x1000, 0x2000 | 0x3); // PML4[0] -> PDPT
    put_u64(&mut data, 0x2000, 0x3000 | 0x3); // PDPT[0] -> PD
    put_u64(&mut data, 0x2008, 0x4000_0000 | 0x83); // PDPT[1]: 1 GiB page
    put_u64(&mut data, 0x3000, 0x4000 | 0x3); // PD[0] -> PT
    put_u64(&mut data, 0x3008, 0x800000 | 0x83); // PD[1]: 2 MiB page
    put_u64(&mut data, 0x4000, 0x5000 | 0x3); // PT[0] -> page
    put_u64(&mut data, 0x4008, 0x6000 | 0x3); // PT[1] -> page
    data[0x5000..0x5005].copy_from_slice(b"HELLO");
    data[0x5FFE..0x6000].copy_from_slice(&[0x11, 0x22]);
    data[0x6000..0x6005].copy_from_slice(b"WORLD");
    data
}

#[test]
fn translates_x86_64_page_tables() {
    let data = x86_64_layer_data();
    let physical = PhysicalLayer::new(&data);
    let layer = VirtualLayer::x86_64(&physical, 0x1000);
    assert_eq!(layer.kind(), PageTableKind::X86_64);
    assert_eq!(layer.pointer_size(), 8);
    assert_eq!(layer.page_table_base(), 0x1000);
    assert_eq!(layer.translate(0x123), Some(0x5123));
    assert_eq!(layer.read(0, 5).unwrap(), b"HELLO");
    // A read that crosses a page boundary follows both mappings.
    assert_eq!(
        layer.read(0xFFE, 5).unwrap(),
        vec![0x11, 0x22, b'W', b'O', b'R']
    );
    let mapping = layer.mapping(0x123).unwrap();
    assert_eq!(mapping.address, 0x123);
    assert_eq!(mapping.offset, 0x5123);
    assert_eq!(mapping.size, 0x1000 - 0x123);
    assert!(mapping.writable);
    assert!(!mapping.huge);
    assert!(layer.mapping(0x2000).is_none());
    assert!(matches!(
        layer.read(0x2000, 1),
        Err(SymbolError::Unmapped(0x2000))
    ));

    // 2 MiB huge page.
    assert_eq!(layer.translate(0x20_0123), Some(0x80_0123));
    let huge = layer.mapping(0x20_0123).unwrap();
    assert!(huge.huge);
    assert_eq!(huge.size, 0x20_0000 - 0x123);
    assert!(matches!(
        layer.read(0x20_0123, 1),
        Err(SymbolError::OutOfBounds { .. })
    ));

    // 1 GiB huge page.
    assert_eq!(layer.translate(0x4000_0123), Some(0x4000_0123));
    assert!(layer.mapping(0x4000_0123).unwrap().huge);

    assert!(matches!(
        layer.read(0x123, MAX_READ + 1),
        Err(SymbolError::ReadTooLarge { .. })
    ));
}

fn x86_layer_data() -> Vec<u8> {
    let mut data = vec![0u8; 0x4000];
    put_u32(&mut data, 0x1000, 0x2000 | 0x3); // PDE[0] -> PT
    put_u32(&mut data, 0x1004, 0x0040_0000 | 0x83); // PDE[1]: 4 MiB page
    put_u32(&mut data, 0x2000, 0x3000 | 0x3); // PTE[0] -> page
    data[0x3000..0x3004].copy_from_slice(b"X86!");
    data
}

#[test]
fn translates_x86_page_tables() {
    let data = x86_layer_data();
    let physical = PhysicalLayer::new(&data);
    let layer = VirtualLayer::x86(&physical, 0x1000);
    assert_eq!(layer.kind(), PageTableKind::X86);
    assert_eq!(layer.pointer_size(), 4);
    assert_eq!(layer.translate(0x456), Some(0x3456));
    assert_eq!(layer.read(0, 4).unwrap(), b"X86!");
    assert_eq!(layer.translate(0x40_0123), Some(0x40_0123));
    let huge = layer.mapping(0x40_0123).unwrap();
    assert!(huge.huge);
    assert_eq!(huge.size, 0x40_0000 - 0x123);
    assert!(layer.translate(0x8000).is_none());
}

#[test]
fn hostile_page_tables_never_panic() {
    let empty = PhysicalLayer::new(&[]);
    let layer = VirtualLayer::x86_64(&empty, 0);
    assert_eq!(layer.translate(0x1000), None);
    assert!(layer.mapping(0x1000).is_none());
    assert!(matches!(
        layer.read(0x1000, 1),
        Err(SymbolError::Unmapped(0x1000))
    ));

    let mut data = vec![0u8; 0x3000];
    // A table entry that points at its own table, and one whose page lies
    // far outside the layer.
    put_u64(&mut data, 0x1000, 0x1000 | 0x3);
    put_u64(&mut data, 0x2000, !0xFFF | 0x3);
    let physical = PhysicalLayer::new(&data);
    for base in [0, 0x1000, 0x2000, u64::MAX] {
        let layer = VirtualLayer::x86_64(&physical, base);
        let _ = layer.translate(0x1234);
        let _ = layer.mapping(0x1234);
        let _ = layer.read(0x1234, 16);
    }
    let layer = VirtualLayer::x86(&physical, 0x1000);
    let _ = layer.translate(0x1234);
    let _ = layer.read(0x1234, 16);
}

#[test]
fn truncated_page_tables_never_panic() {
    let data = x86_64_layer_data();
    for end in 0..=data.len() {
        let physical = PhysicalLayer::new(&data[..end]);
        let layer = VirtualLayer::x86_64(&physical, 0x1000);
        let _ = layer.translate(0x123);
        let _ = layer.read(0x123, 8);
        let _ = layer.mapping(0x20_0123);
    }
}

// ---------------------------------------------------------------- objects

fn object_image() -> Vec<u8> {
    let mut data = vec![0u8; 0x200];
    put_u32(&mut data, 0x100, (-5i32) as u32);
    put_u64(&mut data, 0x108, 0x180);
    data[0x110..0x113].copy_from_slice(b"hi\0");
    for (index, value) in [1u32, 2, 3, 4].iter().enumerate() {
        put_u32(&mut data, 0x118 + index * 4, *value);
    }
    put_u32(&mut data, 0x128, 42);
    put_u32(&mut data, 0x130, 0xFFFF_FFFF);
    put_u64(&mut data, 0x138, 0x190);
    for (index, unit) in "AB".encode_utf16().enumerate() {
        put_u16(&mut data, 0x140 + index * 2, unit);
    }
    put_u32(&mut data, 0x180, 7);
    data[0x190..0x195].copy_from_slice(b"cstr\0");
    data
}

#[test]
fn object_reads_typed_values() {
    let table = parse_isf(TEST_ISF).unwrap();
    let data = object_image();
    let physical = PhysicalLayer::new(&data);
    let object = Object::new(
        0x100,
        TypeRef::Named("_TEST".to_string()),
        &table,
        &physical,
    );
    assert_eq!(object.size(), Some(128));
    assert_eq!(object.member("a").unwrap().read_int().unwrap(), -5);
    assert_eq!(object.member("u").unwrap().read_int().unwrap(), 0xFFFF_FFFF);
    assert_eq!(
        object.member("u").unwrap().read_uint().unwrap(),
        0xFFFF_FFFF
    );
    assert_eq!(object.member("b").unwrap().read_pointer().unwrap(), 0x180);
    assert_eq!(
        object
            .member("b")
            .unwrap()
            .member("x")
            .unwrap()
            .read_int()
            .unwrap(),
        7
    );
    assert_eq!(object.member("name").unwrap().read_string().unwrap(), "hi");
    assert_eq!(object.member("wtext").unwrap().read_string().unwrap(), "AB");
    assert_eq!(
        object.member("cptr").unwrap().read_string().unwrap(),
        "cstr"
    );
    assert_eq!(
        object
            .member("arr")
            .unwrap()
            .index(2)
            .unwrap()
            .read_int()
            .unwrap(),
        3
    );
    assert_eq!(
        object
            .member("inner")
            .unwrap()
            .member("x")
            .unwrap()
            .read_int()
            .unwrap(),
        42
    );
    assert_eq!(object.member("b").unwrap().index(1).unwrap().address, 0x188);
    assert_eq!(
        object.dereference().unwrap_err(),
        SymbolError::NotPointer("_TEST".to_string())
    );
}

#[test]
fn object_reports_typed_errors() {
    let table = parse_isf(TEST_ISF).unwrap();
    let data = object_image();
    let physical = PhysicalLayer::new(&data);
    let object = Object::new(
        0x100,
        TypeRef::Named("_TEST".to_string()),
        &table,
        &physical,
    );
    assert_eq!(
        object.member("arr").unwrap().index(4).unwrap_err(),
        SymbolError::IndexOutOfBounds { index: 4, count: 4 }
    );
    assert!(matches!(
        object.member("a").unwrap().member("x"),
        Err(SymbolError::NotAggregate(_))
    ));
    assert!(matches!(
        object.member("name").unwrap().read_int(),
        Err(SymbolError::NotInteger(_))
    ));
    assert!(matches!(object.index(0), Err(SymbolError::NotIndexable(_))));
    assert!(matches!(
        object.member("missing"),
        Err(SymbolError::UnknownMember { .. })
    ));
    assert!(matches!(
        object.member("a").unwrap().read_at(u64::MAX, 1),
        Err(SymbolError::Overflow(_))
    ));
}

#[test]
fn object_handles_hostile_shapes() {
    let table = parse_isf(TEST_ISF).unwrap();
    let data = [0u8; 8];
    let physical = PhysicalLayer::new(&data);
    let huge = TypeRef::Array {
        element: Box::new(TypeRef::Base("long".to_string())),
        count: u64::MAX,
    };
    let object = Object::new(u64::MAX - 2, huge, &table, &physical);
    assert!(matches!(
        object.index(u64::MAX - 1),
        Err(SymbolError::Overflow(_))
    ));
    assert!(matches!(object.read_int(), Err(SymbolError::NotInteger(_))));
    // A string with no terminator is capped at its array count.
    let unterminated = vec![b'A'; 16];
    let physical = PhysicalLayer::new(&unterminated);
    let object = Object::new(
        0,
        TypeRef::Array {
            element: Box::new(TypeRef::Base("char".to_string())),
            count: 16,
        },
        &table,
        &physical,
    );
    assert_eq!(object.read_string().unwrap(), "A".repeat(16));
    // A null pointer member is an error when dereferenced, but an empty
    // string when read as a string.
    let zeros = [0u8; 8];
    let physical = PhysicalLayer::new(&zeros);
    let pointer = Object::new(
        0,
        TypeRef::Pointer(Box::new(TypeRef::Struct("_INNER".to_string()))),
        &table,
        &physical,
    );
    assert_eq!(pointer.dereference().unwrap_err(), SymbolError::NullPointer);
    let text = Object::new(
        0,
        TypeRef::Pointer(Box::new(TypeRef::Base("char".to_string()))),
        &table,
        &physical,
    );
    assert_eq!(text.read_string().unwrap(), "");
}

// --------------------------------------------------------------- scanning

#[test]
fn pool_scanner_finds_tagged_allocations() {
    let mut data = vec![0u8; 0x4000];
    // A real allocation: block size 8, tag at 4.
    put_u32(&mut data, 0x1000, 8 << 16);
    data[0x1004..0x1008].copy_from_slice(b"Proc");
    // A tag at an address that is not pool-aligned.
    data[0x2005..0x2009].copy_from_slice(b"Proc");
    // A tag with a zero block size.
    put_u32(&mut data, 0x3000, 0);
    data[0x3004..0x3008].copy_from_slice(b"Proc");
    let physical = PhysicalLayer::new(&data);
    let header = PoolHeader::new(4, 0x40, 16);
    let hits = PoolScanner::new(&physical, *b"Proc", header).scan(0..data.len() as u64);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].pool_address, 0x1000);
    assert_eq!(hits[0].object_address, 0x1040);
    assert_eq!(&hits[0].tag, b"Proc");

    // The hit cap bounds a scan.
    put_u32(&mut data, 0x1100, 8 << 16);
    data[0x1104..0x1108].copy_from_slice(b"Proc");
    let physical = PhysicalLayer::new(&data);
    let hits = PoolScanner::new(&physical, *b"Proc", header)
        .with_max_hits(1)
        .scan(0..data.len() as u64);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].pool_address, 0x1000);
}

#[test]
fn pool_header_layout_from_symbols() {
    let table = parse_isf(TEST_ISF).unwrap();
    let header = PoolHeader::from_symbols(&table).unwrap();
    assert_eq!(header.tag_offset, 4);
    assert_eq!(header.object_offset, 16 + 48);
    assert_eq!(header.alignment, 16);
    let standard = PoolHeader::standard(8);
    assert_eq!(standard.tag_offset, 4);
    assert_eq!(standard.object_offset, 0x40);
    assert_eq!(PoolHeader::standard(4).alignment, 8);
}

#[test]
fn scanner_finds_objects_by_pool_tag() {
    let table = parse_isf(TEST_ISF).unwrap();
    let mut data = vec![0u8; 0x4000];
    put_u32(&mut data, 0x1000, 8 << 16);
    data[0x1004..0x1008].copy_from_slice(b"Proc");
    let physical = PhysicalLayer::new(&data);
    let scanner = Scanner::new(&physical, &table);
    let objects = scanner
        .by_pool_tag(*b"Proc", "_EPROCESS", 0..data.len() as u64)
        .unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].address, 0x1040);
    assert_eq!(objects[0].type_ref, TypeRef::Named("_EPROCESS".to_string()));
    assert!(matches!(
        scanner.by_pool_tag(*b"Proc", "nope", 0..data.len() as u64),
        Err(SymbolError::UnknownType(_))
    ));
    assert!(
        scanner
            .by_pool_tag(*b"File", "_EPROCESS", 0..data.len() as u64)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn scanner_finds_objects_near_a_symbol() {
    let table = parse_isf(TEST_ISF).unwrap();
    let mut data = vec![0u8; 0x2000];
    // A plausible list entry at the symbol and another one nearby.
    put_u64(&mut data, 0x1000, 0x1040);
    put_u64(&mut data, 0x1008, 0x1040);
    put_u64(&mut data, 0x1040, 0x1000);
    put_u64(&mut data, 0x1048, 0x1000);
    let physical = PhysicalLayer::new(&data);
    let scanner = Scanner::new(&physical, &table);
    let objects = scanner
        .near_symbol("PsActiveProcessHead", "_LIST_ENTRY", 0x100)
        .unwrap();
    let addresses: Vec<u64> = objects.iter().map(|object| object.address).collect();
    assert!(addresses.contains(&0x1000));
    assert!(addresses.contains(&0x1040));

    // A huge radius is capped, and the hit cap stops the scan.
    let capped = Scanner::new(&physical, &table)
        .with_max_hits(1)
        .near_symbol("PsActiveProcessHead", "_LIST_ENTRY", u64::MAX)
        .unwrap();
    assert_eq!(capped.len(), 1);

    assert!(matches!(
        scanner.near_symbol("missing", "_LIST_ENTRY", 0x10),
        Err(SymbolError::UnknownSymbol(_))
    ));
    assert!(matches!(
        scanner.near_symbol("PsActiveProcessHead", "nope", 0x10),
        Err(SymbolError::UnknownType(_))
    ));
}

// ----------------------------------------------------------- process list

fn windows_process_image() -> Vec<u8> {
    let mut data = vec![0u8; 0x3000];
    // List head at 0x1000.
    put_u64(&mut data, 0x1000, 0x2030);
    put_u64(&mut data, 0x1008, 0x2430);
    // First process at 0x2000.
    put_u64(&mut data, 0x2020, 4);
    put_u64(&mut data, 0x2030, 0x2430);
    put_u64(&mut data, 0x2038, 0x1000);
    data[0x2040..0x2049].copy_from_slice(b"test.exe\0");
    // Second process at 0x2400.
    put_u64(&mut data, 0x2420, 8);
    put_u64(&mut data, 0x2430, 0x1000);
    put_u64(&mut data, 0x2438, 0x2030);
    data[0x2440..0x2448].copy_from_slice(b"two.exe\0");
    data
}

#[test]
fn walks_the_windows_process_list() {
    let table = parse_isf(TEST_ISF).unwrap();
    let data = windows_process_image();
    let physical = PhysicalLayer::new(&data);
    let list = ProcessList::windows(&physical, &table).unwrap();
    assert_eq!(list.head(), 0x1000);
    let walk = list.walk();
    assert_eq!(walk.stop, WalkStop::HeadReached);
    assert_eq!(walk.entries.len(), 2);
    assert_eq!(walk.entries[0].address, 0x2000);
    assert_eq!(walk.entries[0].link, 0x2030);
    assert_eq!(walk.entries[0].next, 0x2430);
    assert_eq!(walk.entries[0].prev, 0x1000);
    assert_eq!(walk.entries[0].pid, Some(4));
    assert_eq!(walk.entries[0].name.as_deref(), Some("test.exe"));
    assert_eq!(walk.entries[1].address, 0x2400);
    assert_eq!(walk.entries[1].pid, Some(8));
    assert_eq!(walk.entries[1].name.as_deref(), Some("two.exe"));
}

#[test]
fn walks_the_linux_task_list() {
    let table = parse_isf(TEST_ISF).unwrap();
    let mut data = vec![0u8; 0x3000];
    // init_task at 0x2000, tasks at 0x2010.
    put_u64(&mut data, 0x2010, 0x2410);
    put_u64(&mut data, 0x2018, 0x2810);
    // First task at 0x2400.
    put_u64(&mut data, 0x2410, 0x2810);
    put_u64(&mut data, 0x2418, 0x2010);
    put_u32(&mut data, 0x2420, 1);
    data[0x2428..0x242D].copy_from_slice(b"init\0");
    // Second task at 0x2800.
    put_u64(&mut data, 0x2810, 0x2010);
    put_u64(&mut data, 0x2818, 0x2410);
    put_u32(&mut data, 0x2820, 2);
    data[0x2828..0x2831].copy_from_slice(b"kthreadd\0");
    let physical = PhysicalLayer::new(&data);
    let list = ProcessList::linux(&physical, &table).unwrap();
    assert_eq!(list.head(), 0x2010);
    let walk = list.walk();
    assert_eq!(walk.stop, WalkStop::HeadReached);
    assert_eq!(walk.entries.len(), 2);
    assert_eq!(walk.entries[0].pid, Some(1));
    assert_eq!(walk.entries[0].name.as_deref(), Some("init"));
    assert_eq!(walk.entries[1].pid, Some(2));
    assert_eq!(walk.entries[1].name.as_deref(), Some("kthreadd"));
}

#[test]
fn process_list_stops_on_cycles_and_caps() {
    let table = parse_isf(TEST_ISF).unwrap();
    let mut cycle_data = windows_process_image();
    // Second process points back at the first: a cycle.
    put_u64(&mut cycle_data, 0x2430, 0x2030);
    let cycle_layer = PhysicalLayer::new(&cycle_data);
    let walk = ProcessList::windows(&cycle_layer, &table).unwrap().walk();
    assert_eq!(walk.stop, WalkStop::Cycle(0x2030));
    assert_eq!(walk.entries.len(), 2);

    // The entry cap stops a longer walk.
    let cap_data = windows_process_image();
    let cap_layer = PhysicalLayer::new(&cap_data);
    let walk = ProcessList::windows(&cap_layer, &table)
        .unwrap()
        .with_max_entries(1)
        .walk();
    assert_eq!(walk.stop, WalkStop::LimitReached);
    assert_eq!(walk.entries.len(), 1);
}

#[test]
fn process_list_never_panics_on_hostile_links() {
    let table = parse_isf(TEST_ISF).unwrap();
    // Head points at itself: an empty list.
    let mut data = vec![0u8; 0x2000];
    put_u64(&mut data, 0x1000, 0x1000);
    put_u64(&mut data, 0x1008, 0x1000);
    let physical = PhysicalLayer::new(&data);
    let walk = ProcessList::windows(&physical, &table).unwrap().walk();
    assert_eq!(walk.stop, WalkStop::HeadReached);
    assert!(walk.entries.is_empty());

    // A link that cannot be read.
    let data = vec![0u8; 0x1000];
    let physical = PhysicalLayer::new(&data);
    let walk = ProcessList::windows(&physical, &table).unwrap().walk();
    assert_eq!(walk.stop, WalkStop::Unreadable(0x1000));

    // A link below the member offset is not a containing structure.
    let mut data = vec![0u8; 0x2000];
    put_u64(&mut data, 0x1000, 0x10);
    let physical = PhysicalLayer::new(&data);
    let walk = ProcessList::windows(&physical, &table).unwrap().walk();
    assert_eq!(walk.stop, WalkStop::Unreadable(0x10));

    assert!(matches!(
        ProcessList::new(
            &physical,
            &table,
            "missing",
            "_EPROCESS",
            "ActiveProcessLinks"
        ),
        Err(SymbolError::UnknownSymbol(_))
    ));
    assert!(matches!(
        ProcessList::new(
            &physical,
            &table,
            "PsActiveProcessHead",
            "_EPROCESS",
            "missing"
        ),
        Err(SymbolError::UnknownMember { .. })
    ));
}
