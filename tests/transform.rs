//! Tests for the WinHex-style byte transforms.

use hexcraft::transform::{
    Modification, c_source, concatenate, divide_words, editor_display, grep_hex,
    interleave_even_odd, modify, split_at_sizes, split_even_odd, swap_bytes, swap_words,
    unify_words,
};

#[test]
fn even_odd_split_roundtrips() {
    let data: Vec<u8> = (0..=10).collect();
    let (even, odd) = split_even_odd(&data);
    assert_eq!(even, vec![0, 2, 4, 6, 8, 10]);
    assert_eq!(odd, vec![1, 3, 5, 7, 9]);
    assert_eq!(interleave_even_odd(&even, &odd), data);

    let (even, odd) = split_even_odd(&[]);
    assert!(even.is_empty() && odd.is_empty());
    assert!(interleave_even_odd(&[], &[]).is_empty());
}

#[test]
fn word_division_roundtrips() {
    let data: Vec<u8> = (0..=20).collect();
    for words in 1..=5 {
        let streams = divide_words(&data, words);
        assert_eq!(streams.len(), words);
        assert_eq!(unify_words(&streams), data, "words {words}");
    }
    assert_eq!(divide_words(&[], 3), vec![Vec::<u8>::new(); 3]);
    assert_eq!(unify_words(&[]), Vec::<u8>::new());
    // Zero words is clamped to one stream.
    assert_eq!(divide_words(&[1, 2, 3], 0), vec![vec![1, 2, 3]]);
}

#[test]
fn byte_swapping() {
    assert_eq!(swap_bytes(&[1, 2, 3, 4], 2), vec![2, 1, 4, 3]);
    assert_eq!(swap_bytes(&[1, 2, 3, 4], 4), vec![4, 3, 2, 1]);
    assert_eq!(swap_bytes(&[1, 2, 3, 4, 5], 2), vec![2, 1, 4, 3, 5]);
    assert_eq!(swap_bytes(&[1, 2, 3], 1), vec![1, 2, 3]);
    assert_eq!(swap_words(&[0xAA, 0xBB, 0xCC]), vec![0xBB, 0xAA, 0xCC]);
    // Swapping twice restores the input.
    let data: Vec<u8> = (0..=15).collect();
    assert_eq!(swap_bytes(&swap_bytes(&data, 4), 4), data);
}

#[test]
fn concatenation() {
    assert_eq!(concatenate(&[b"ab", b"cd", b""]), b"abcd");
    assert_eq!(concatenate(&[]), Vec::<u8>::new());
}

#[test]
fn splitting_at_sizes() {
    let data: Vec<u8> = (1..=10).collect();
    assert_eq!(
        split_at_sizes(&data, &[3, 4]),
        vec![vec![1, 2, 3], vec![4, 5, 6, 7], vec![8, 9, 10]]
    );
    assert_eq!(split_at_sizes(&data, &[]), vec![data.clone()]);
    assert_eq!(
        split_at_sizes(&data, &[4, 100]),
        vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8, 9, 10]]
    );
    assert_eq!(split_at_sizes(&[], &[3]), vec![Vec::<u8>::new()]);
    // Splitting exactly at the end yields the parts and an empty remainder is omitted.
    assert_eq!(split_at_sizes(&data, &[5, 5]).len(), 2);
}

fn modified(data: &[u8], modification: Modification) -> Vec<u8> {
    modify(data, &modification).data
}

#[test]
fn bitwise_modifications_repeat_their_constant() {
    let data = [0x00, 0xFF, 0x0F, 0xF0, 0x55];
    assert_eq!(
        modified(&data, Modification::Invert),
        [0xFF, 0x00, 0xF0, 0x0F, 0xAA]
    );
    let key = vec![0x34, 0x12];
    assert_eq!(
        modified(&data, Modification::Xor(key.clone())),
        [0x34, 0xED, 0x3B, 0xE2, 0x61]
    );
    assert_eq!(
        modified(&data, Modification::Or(key.clone())),
        [0x34, 0xFF, 0x3F, 0xF2, 0x75]
    );
    assert_eq!(
        modified(&data, Modification::And(key)),
        [0x00, 0x12, 0x04, 0x10, 0x14]
    );
    // An empty constant leaves the data alone.
    assert_eq!(modified(&data, Modification::Xor(Vec::new())), data);
}

#[test]
fn addition_wraps_or_stops_at_the_limit_of_the_element() {
    let add = |value, width, signed, saturate| Modification::Add {
        value,
        width,
        signed,
        saturate,
    };
    // The range limit is kept and counted.
    let outcome = modify(&[0xFF, 0x01], &add(1, 1, false, true));
    assert_eq!((outcome.data, outcome.clipped), (vec![0xFF, 0x02], 1));
    // Without it the carry is dropped, so adding the negation undoes it.
    assert_eq!(modified(&[0xFF], add(1, 1, false, false)), [0x00]);
    assert_eq!(modified(&[0x80], add(-1, 1, true, true)), [0x80]);
    assert_eq!(modified(&[0x80], add(-1, 1, true, false)), [0x7F]);
    // 16-bit little-endian elements; an odd byte at the end is left.
    assert_eq!(
        modified(&[0xFF, 0x00, 0x07], add(1, 2, false, false)),
        [0x00, 0x01, 0x07]
    );
}

#[test]
fn rotation_shifting_and_byte_order() {
    // The first byte rotates by one bit, the second by two, and so on.
    assert_eq!(
        modified(&[0x80, 0x81, 0x01], Modification::RotateProgressive),
        [0x01, 0x06, 0x08]
    );
    assert_eq!(
        modified(&[0x01, 0x80], Modification::ShiftBits(1)),
        [0x03, 0x00]
    );
    assert_eq!(
        modified(&[0x01, 0x80], Modification::ShiftBits(-1)),
        [0x00, 0xC0]
    );
    assert_eq!(
        modified(&[1, 2, 3, 4, 5], Modification::ReverseOrder(4)),
        [4, 3, 2, 1, 5]
    );
}

#[test]
fn blocks_can_be_copied_as_source_text() {
    let data = [0x00, 0x41, 0xFF];
    assert_eq!(grep_hex(&data), "\\x00\\x41\\xFF");
    assert_eq!(
        c_source(&data),
        "unsigned char data[3] = {\n\t0x00, 0x41, 0xFF\n};\n"
    );
    assert_eq!(
        editor_display(&data, 0x10, 16),
        "00000010  00 41 FF                                         .A.\n"
    );
    assert_eq!(c_source(&[]), "unsigned char data[0] = {\n};\n");
}

// ---------------------------------------------------------------------------
// Processor graph
// ---------------------------------------------------------------------------

use hexcraft::checksums::Algorithm;
use hexcraft::encoding::{TextEncoding, base64_encode, parse_hex};
use hexcraft::transform::{
    Edge, MAX_EDGES, MAX_NODES, Operation, OperationKind, Processor, ProcessorGraph, TransformError,
};

/// Deflate, zlib and gzip streams of "hello, hexcraft", from the codec docs.
const DEFLATE: &[u8] = &[
    0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0xc8, 0x48, 0xad, 0x48, 0x2e, 0x4a, 0x4c, 0x2b, 0x01,
    0x00,
];
const ZLIB: &[u8] = &[
    0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0xc8, 0x48, 0xad, 0x48, 0x2e, 0x4a, 0x4c,
    0x2b, 0x01, 0x00, 0x2c, 0xc3, 0x05, 0xb6,
];
const GZIP: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7,
    0x51, 0xc8, 0x48, 0xad, 0x48, 0x2e, 0x4a, 0x4c, 0x2b, 0x01, 0x00, 0x91, 0xc0, 0x38, 0xf0, 0x0f,
    0x00, 0x00, 0x00,
];

fn single(operation: Operation) -> ProcessorGraph {
    ProcessorGraph::from_nodes(vec![Processor::new(1, operation)])
}

fn run(operation: Operation, input: &[u8]) -> Result<Vec<u8>, TransformError> {
    single(operation).run(input)
}

fn run_ok(operation: Operation, input: &[u8]) -> Vec<u8> {
    run(operation, input).expect("the operation succeeds")
}

#[test]
fn processor_text_and_hex_operations() {
    assert_eq!(run_ok(Operation::Base64Decode, b"aGVsbG8="), b"hello");
    assert_eq!(run_ok(Operation::Base64Encode, b"hello"), b"aGVsbG8=");
    assert_eq!(
        run_ok(Operation::HexDecode, b"de ad be ef"),
        [0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert_eq!(run_ok(Operation::HexEncode, &[0xDE, 0xAD]), b"dead");
    assert_eq!(
        run_ok(Operation::UrlDecode, b"%41%42+%C3%A9"),
        [0x41, 0x42, 0x20, 0xC3, 0xA9]
    );
    assert_eq!(
        run_ok(
            Operation::TextDecode(TextEncoding::Utf16Le),
            &[0x68, 0, 0x69, 0]
        ),
        b"hi"
    );
    assert_eq!(
        run_ok(Operation::TextDecode(TextEncoding::Latin1), &[0xE9]),
        "é".as_bytes()
    );
    // Text operations reject bytes that are not text.
    assert!(run(Operation::Base64Decode, &[0xFF, 0xFE]).is_err());
    assert!(run(Operation::HexDecode, b"zz").is_err());
}

#[test]
fn processor_byte_operations() {
    assert_eq!(
        run_ok(Operation::Xor(0xFF), &[0x00, 0xFF, 0x55]),
        [0xFF, 0x00, 0xAA]
    );
    assert_eq!(run_ok(Operation::Rotate(1), &[0x80, 0x01]), [0x01, 0x02]);
    // Shifts wrap modulo 8.
    assert_eq!(run_ok(Operation::Rotate(9), &[0x80]), [0x01]);
    assert_eq!(run_ok(Operation::BitReverse, &[0x01, 0x80]), [0x80, 0x01]);
    // Arithmetic wraps at the byte boundary.
    assert_eq!(run_ok(Operation::Add(1), &[0xFF]), [0x00]);
    assert_eq!(run_ok(Operation::Sub(1), &[0x00]), [0xFF]);
    assert_eq!(run_ok(Operation::Mul(2), &[0x80]), [0x00]);
    assert_eq!(run_ok(Operation::Div(2), &[0x80, 0x03]), [0x40, 0x01]);
    assert_eq!(
        run(Operation::Div(0), &[1]),
        Err(TransformError::DivisionByZero { node: 1 })
    );
    assert_eq!(run_ok(Operation::Reverse, &[1, 2, 3]), [3, 2, 1]);
    assert_eq!(run_ok(Operation::Rot13, b"Hello, World!"), b"Uryyb, Jbeyq!");
    assert_eq!(run_ok(Operation::ToUpper, b"aBc"), b"ABC");
    assert_eq!(run_ok(Operation::ToLower, b"aBc"), b"abc");
}

#[test]
fn processor_slice_and_replacements() {
    assert_eq!(
        run_ok(
            Operation::Slice {
                start: 1,
                end: Some(3)
            },
            &[10, 20, 30, 40]
        ),
        [20, 30]
    );
    assert_eq!(
        run_ok(
            Operation::Slice {
                start: 100,
                end: None
            },
            &[1, 2]
        ),
        Vec::<u8>::new()
    );
    // An end before the start is an empty result, not a panic.
    assert_eq!(
        run_ok(
            Operation::Slice {
                start: 2,
                end: Some(1)
            },
            &[1, 2, 3]
        ),
        Vec::<u8>::new()
    );
    assert_eq!(
        run_ok(
            Operation::Slice {
                start: 0,
                end: Some(usize::MAX)
            },
            &[1, 2]
        ),
        [1, 2]
    );

    let find_replace = |find: &str, replace: &str| Operation::FindReplace {
        find: find.to_string(),
        replace: replace.to_string(),
    };
    assert_eq!(run_ok(find_replace("aa", "b"), b"aaaaa"), b"bba");
    assert_eq!(run_ok(find_replace("x", "yz"), b"axb"), b"ayzb");
    assert!(run(find_replace("", "x"), b"a").is_err());

    let regex_replace = |pattern: &str, replace: &str| Operation::RegexReplace {
        pattern: pattern.to_string(),
        replace: replace.to_string(),
    };
    assert_eq!(
        run_ok(regex_replace("[0-9]+", "#"), b"a1b22c333"),
        b"a#b#c#"
    );
    assert!(run(regex_replace("(", "x"), b"a").is_err());
}

#[test]
fn processor_checksums_and_entropy() {
    assert_eq!(
        run_ok(Operation::Hash(Algorithm::Sha256), b"abc"),
        b"BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    assert_eq!(run_ok(Operation::Entropy, &[]), b"0.0000 bits/byte");
    assert_eq!(run_ok(Operation::Entropy, &[0u8; 16]), b"0.0000 bits/byte");
    assert_eq!(run_ok(Operation::Entropy, b"abcd"), b"2.0000 bits/byte");
    let every_byte: Vec<u8> = (0..=255).collect();
    assert_eq!(run_ok(Operation::Entropy, &every_byte), b"8.0000 bits/byte");
}

#[test]
fn processor_decompression() {
    assert_eq!(run_ok(Operation::Inflate, DEFLATE), b"hello, hexcraft");
    assert_eq!(run_ok(Operation::Zlib, ZLIB), b"hello, hexcraft");
    assert_eq!(run_ok(Operation::Gunzip, GZIP), b"hello, hexcraft");
    // Hostile streams are errors, not panics.
    assert!(run(Operation::Inflate, &[0xFF; 8]).is_err());
    assert!(run(Operation::Gunzip, b"not gzip").is_err());
    assert!(run(Operation::Zlib, &[0x78, 0x9c]).is_err());
}

#[test]
fn processor_aes_cbc_decrypt() {
    // NIST SP 800-38A F.2.1, CBC-AES128.Decrypt.
    let key = "2b7e151628aed2a6abf7158809cf4f3c";
    let iv = "000102030405060708090a0b0c0d0e0f";
    let ciphertext = parse_hex(concat!(
        "7649abac8119b246cee98e9b12e9197d",
        "5086cb9b507219ee95db113a917678b2",
        "73bed6b8e3c1743b7116e69e22229516",
        "3ff1caa1681fac09120eca307586e1a7",
    ))
    .unwrap();
    let plaintext = parse_hex(concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710",
    ))
    .unwrap();
    let graph =
        ProcessorGraph::from_text(&format!("node 1 aes_cbc_decrypt key={key} iv={iv}")).unwrap();
    assert_eq!(graph.run(&ciphertext).unwrap(), plaintext);
    // Short keys, wrong IV sizes and truncated blocks are clean errors.
    let graph = ProcessorGraph::from_text("node 1 aes_cbc_decrypt key=00 iv=00").unwrap();
    assert!(graph.run(&ciphertext).is_err());
    let graph =
        ProcessorGraph::from_text(&format!("node 1 aes_cbc_decrypt key={key} iv={iv}")).unwrap();
    assert!(graph.run(&ciphertext[..15]).is_err());
    assert!(graph.run(&[]).is_err());
}

#[test]
fn processor_chain_base64_gunzip_regex_replace() {
    let encoded = base64_encode(GZIP);
    let graph = ProcessorGraph::from_text(
        "node 1 base64_decode\nnode 2 gunzip input=1\n\
         node 3 regex_replace input=2 pattern=\"hexcraft\" replace=\"world\"",
    )
    .unwrap();
    assert_eq!(graph.run(encoded.as_bytes()).unwrap(), b"hello, world");
    // The source bytes are untouched.
    let source = encoded.into_bytes();
    let copy = source.clone();
    graph.run(&source).unwrap();
    assert_eq!(source, copy);
}

#[test]
fn processor_graph_rejects_cycles_and_unknown_operations() {
    let error = ProcessorGraph::from_text("node 1 xor input=2 value=1\nnode 2 xor input=1 value=1")
        .unwrap_err();
    assert!(matches!(error, TransformError::Text { .. }));
    assert!(error.to_string().contains("cycle"), "{error}");

    let error = ProcessorGraph::from_text("node 1 xor input=1 value=1").unwrap_err();
    assert!(error.to_string().contains("feeds itself"), "{error}");

    let error = ProcessorGraph::from_text("node 1 xor input=9 value=1").unwrap_err();
    assert!(
        error.to_string().contains("node 9 does not exist"),
        "{error}"
    );

    let error = ProcessorGraph::from_text("node 1 frobnicate").unwrap_err();
    match error {
        TransformError::Text { line, message } => {
            assert_eq!(line, 1);
            assert!(message.contains("unknown operation"), "{message}");
        }
        other => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn processor_caps_are_enforced() {
    // Default per-node cap, lowered for the run.
    let graph =
        ProcessorGraph::from_text("node 1 base64_encode\nnode 2 base64_encode input=1").unwrap();
    assert_eq!(
        graph.run_with_limits(b"hello", 4, 1024),
        Err(TransformError::OutputLimitExceeded { node: 1, limit: 4 })
    );

    // A per-node cap stored in the node's parameters.
    let graph = ProcessorGraph::from_text("node 1 base64_encode limit=4").unwrap();
    assert_eq!(
        graph.run(b"hello"),
        Err(TransformError::OutputLimitExceeded { node: 1, limit: 4 })
    );

    // The total cap counts everything the nodes produce.
    assert_eq!(
        graph_with_two_encodes().run_with_limits(b"hello", 64, 10),
        Err(TransformError::TotalLimitExceeded { limit: 10 })
    );

    // Node and edge count caps.
    let text: String = (0..=MAX_NODES as u32)
        .map(|id| format!("node {id} reverse\n"))
        .collect();
    let error = ProcessorGraph::from_text(&text).unwrap_err();
    assert!(error.to_string().contains("nodes"), "{error}");

    let mut graph = ProcessorGraph::from_nodes(vec![Processor::new(1, Operation::Reverse)]);
    graph.edges = vec![Edge { from: 1, to: 1 }; MAX_EDGES + 1];
    assert!(matches!(
        graph.validate(),
        Err(TransformError::TooManyEdges { .. })
    ));
}

fn graph_with_two_encodes() -> ProcessorGraph {
    ProcessorGraph::from_text("node 1 base64_encode\nnode 2 base64_encode input=1").unwrap()
}

#[test]
fn processor_graph_text_roundtrips() {
    let text = r##"# a saved graph
node 1 base64_decode
node 2 gunzip input=1
node 3 xor input=2 value=0x7F
node 4 text_decode input=3 encoding=utf-16le
node 5 slice input=4 start=2 end=9
node 6 find_replace input=5 find="a b" replace="c\nd"
node 7 regex_replace input=6 pattern="[0-9]+" replace="#"
node 8 hash input=7 algorithm=sha256
node 9 aes_cbc_decrypt input=8 key=00112233445566778899aabbccddeeff iv=000102030405060708090a0b0c0d0e0f limit=4096
"##;
    let graph = ProcessorGraph::from_text(text).unwrap();
    let saved = graph.to_text();
    assert!(
        saved.contains("node 6 find_replace input=5 find=\"a b\" replace=\"c\\nd\""),
        "{saved}"
    );
    assert_eq!(ProcessorGraph::from_text(&saved).unwrap(), graph);
    assert_eq!(graph.describe().lines().count(), 9);
}

#[test]
fn processor_malformed_graph_text_is_line_numbered() {
    let cases = [
        (
            "node 1 xor value=1\nnode 1 xor value=2",
            2,
            "duplicate node id",
        ),
        ("node 1 xor", 1, "missing parameter"),
        ("node 1 xor value=999", 1, "does not fit"),
        ("node 1 find_replace find=\"unterminated", 1, "unterminated"),
        ("node 1 hash algorithm=md6", 1, "unknown hash algorithm"),
        ("node 1 nope", 1, "unknown operation"),
        ("node 1 reverse extra", 1, "unexpected word"),
        ("edge 1 2", 1, "expected a node line"),
        ("node 1 xor value=1 wat=2", 1, "unknown parameter"),
        (
            "node 1 reverse\nnode 2 reverse input=1\nnode 3 reverse input=1",
            1,
            "outputs",
        ),
        ("node 1 aes_cbc_decrypt key=zzz iv=00", 1, "invalid hex"),
    ];
    for (text, expected_line, fragment) in cases {
        let error = ProcessorGraph::from_text(text).unwrap_err();
        match error {
            TransformError::Text { line, ref message } => {
                assert_eq!(line, expected_line, "{text:?}");
                assert!(message.contains(fragment), "{text:?}: {message}");
            }
            other => panic!("{text:?}: unexpected error {other:?}"),
        }
    }
}

#[test]
fn processor_graph_validation() {
    // Duplicated node ids.
    let graph = ProcessorGraph::from_nodes(vec![
        Processor::new(1, Operation::Reverse),
        Processor::new(1, Operation::Reverse),
    ]);
    assert_eq!(graph.validate(), Err(TransformError::DuplicateNode(1)));

    // An edge that the nodes' inputs do not describe.
    let mut graph = ProcessorGraph::from_nodes(vec![Processor::new(1, Operation::Reverse)]);
    graph.edges.push(Edge { from: 1, to: 1 });
    assert_eq!(
        graph.validate(),
        Err(TransformError::EdgeMismatch { node: 1 })
    );

    // A self loop built directly.
    let mut processor = Processor::new(1, Operation::Reverse);
    processor.input = Some(1);
    let graph = ProcessorGraph::from_nodes(vec![processor]);
    assert_eq!(graph.validate(), Err(TransformError::SelfLoop(1)));

    // A kind that disagrees with the operation.
    let mut processor = Processor::new(1, Operation::Reverse);
    processor.kind = OperationKind::Hash;
    let graph = ProcessorGraph::from_nodes(vec![processor]);
    assert!(matches!(
        graph.validate(),
        Err(TransformError::KindMismatch { node: 1, .. })
    ));

    // An input that is not in the graph.
    let graph =
        ProcessorGraph::from_nodes(vec![Processor::new(1, Operation::Reverse).with_input(9)]);
    assert_eq!(graph.validate(), Err(TransformError::UnknownNode(9)));
}

#[test]
fn processor_empty_graph_is_identity() {
    let graph = ProcessorGraph::new();
    assert_eq!(graph.run(b"abc").unwrap(), b"abc");
    assert_eq!(graph.to_text(), "# hexcraft processor graph v1\n");
    assert_eq!(ProcessorGraph::from_text("").unwrap(), graph);
    assert_eq!(ProcessorGraph::from_text(&graph.to_text()).unwrap(), graph);
}

#[test]
fn processor_describe_renders_the_chain() {
    let graph =
        ProcessorGraph::from_text("node 1 base64_decode\nnode 2 xor input=1 value=0xFF").unwrap();
    assert_eq!(
        graph.describe(),
        "[1] decode base64_decode\n[2] crypto xor value=0xFF <- [1]\n"
    );
}

fn all_operations() -> Vec<Operation> {
    vec![
        Operation::Base64Decode,
        Operation::Base64Encode,
        Operation::HexDecode,
        Operation::HexEncode,
        Operation::UrlDecode,
        Operation::TextDecode(TextEncoding::Utf8),
        Operation::Xor(0xA5),
        Operation::Rotate(3),
        Operation::BitReverse,
        Operation::Add(1),
        Operation::Sub(7),
        Operation::Mul(3),
        Operation::Div(2),
        Operation::Inflate,
        Operation::Gunzip,
        Operation::Zlib,
        Operation::Reverse,
        Operation::Slice {
            start: 3,
            end: Some(1),
        },
        Operation::FindReplace {
            find: "ab".to_string(),
            replace: "x".to_string(),
        },
        Operation::RegexReplace {
            pattern: "a+".to_string(),
            replace: "-".to_string(),
        },
        Operation::Hash(Algorithm::Sha256),
        Operation::Entropy,
        Operation::AesCbcDecrypt {
            key: vec![0; 16],
            iv: vec![0; 16],
        },
        Operation::Rot13,
        Operation::ToUpper,
        Operation::ToLower,
    ]
}

#[test]
fn processor_hostile_inputs_do_not_panic() {
    let mut state = 0x1234_5678u32;
    let mut data = Vec::new();
    for _ in 0..64 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.push((state >> 24) as u8);
        for operation in all_operations() {
            let _ = single(operation).run(&data);
        }
    }
    // Extreme parameters stay bounded.
    assert_eq!(
        run_ok(
            Operation::Slice {
                start: usize::MAX,
                end: Some(usize::MAX)
            },
            &[1, 2]
        ),
        Vec::<u8>::new()
    );
    assert!(run(Operation::Div(0), &[1]).is_err());
    assert!(
        run(
            Operation::FindReplace {
                find: String::new(),
                replace: String::new()
            },
            b"abc"
        )
        .is_err()
    );
}
