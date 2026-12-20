//! Robustness: hostile template input must never panic the parser or the
//! evaluator, and a field is only ever shown when it really fits.

use std::time::{Duration, Instant};

use hexcraft::template::{BUILTINS, Template};

/// Deterministic SplitMix64, so a failing case is reproducible without
/// pulling in a dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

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

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

const GARBAGE_CHARS: &[char] = &[
    '@', '#', '[', ']', ':', '0', '1', '9', 'x', 'u', '8', 'h', 'e', 'a', 'p', 'd', 'c', 's', 'r',
    't', 'n', 'g', ' ', '\t', '\r', '\n', '-', '+', '.', '_', '/', '\\', '"', '\'', 'é', '中', '€',
    '\u{3000}', '\u{0}',
];

fn random_garbage_source(rng: &mut Rng) -> String {
    let mut source = String::new();
    for _ in 0..rng.below(9) {
        for _ in 0..rng.below(48) {
            source.push(GARBAGE_CHARS[rng.below(GARBAGE_CHARS.len())]);
        }
        source.push('\n');
    }
    source
}

/// Whatever parses, evaluating it must stay in bounds or report an error.
fn check_evaluation(template: &Template, data: &[u8]) {
    let evaluation = template.evaluate(data);
    for field in &evaluation.fields {
        let end = field
            .offset
            .checked_add(field.len)
            .expect("a reported field overflowed usize");
        assert!(
            end <= data.len(),
            "reported field {} at {} with len {} in {} bytes",
            field.name,
            field.offset,
            field.len,
            data.len()
        );
    }
}

#[test]
fn random_garbage_lines_never_panic() {
    let mut rng = Rng::new(0x5EED_1234_ABCD_0001);
    for _ in 0..300 {
        let source = random_garbage_source(&mut rng);
        let data_len = rng.below(33);
        let data = rng.bytes(data_len);
        if let Ok(template) = Template::parse(&source) {
            check_evaluation(&template, &[]);
            check_evaluation(&template, &data);
        }
    }
}

#[test]
fn huge_counts_are_rejected_without_allocating() {
    let source = format!("char[999999999] chars\nhex[{}] blob\nu8 tail", usize::MAX);
    let template = Template::parse(&source).expect("huge counts are still parseable");

    let started = Instant::now();
    for data in [&[][..], &[0u8; 8][..]] {
        let evaluation = template.evaluate(data);
        assert!(evaluation.fields.is_empty());
        assert_eq!(evaluation.errors.len(), 3, "{:?}", evaluation.errors);
        assert!(evaluation.errors[0].contains("chars"));
        assert!(evaluation.errors[1].contains("blob"));
        assert!(evaluation.errors[2].contains("tail"));
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "evaluating huge counts took {:?}",
        started.elapsed()
    );
}

#[test]
fn offsets_near_usize_max_are_errors_not_overflows() {
    let template = Template::parse(&format!("@{} u8 x", usize::MAX)).unwrap();
    for data in [&[][..], &[1, 2, 3, 4, 5, 6, 7, 8][..]] {
        let evaluation = template.evaluate(data);
        assert!(evaluation.fields.is_empty());
        assert_eq!(evaluation.errors.len(), 1);
    }

    let template = Template::parse(&format!("@{} u16le y", usize::MAX - 1)).unwrap();
    let evaluation = template.evaluate(&[0u8; 8]);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);
}

#[test]
fn pad_edges() {
    let template = Template::parse("pad 0\nu8 x").unwrap();

    let evaluation = template.evaluate(&[]);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 1);
    assert!(evaluation.errors[0].contains('x'));

    let evaluation = template.evaluate(&[7]);
    assert!(evaluation.errors.is_empty());
    let x = evaluation
        .fields
        .iter()
        .find(|field| field.name == "x")
        .expect("x after pad 0");
    assert_eq!(x.offset, 0);
    assert_eq!(x.value, "7 (0x7)");

    let template = Template::parse("pad 999999999\nu8 x").unwrap();
    let started = Instant::now();
    let evaluation = template.evaluate(&[0u8; 8]);
    assert!(evaluation.fields.is_empty());
    assert_eq!(evaluation.errors.len(), 2);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "evaluating a huge pad took {:?}",
        started.elapsed()
    );
}

#[test]
fn empty_and_comment_only_sources() {
    for source in ["", "   \n\t\n", "#\n##\n# only a comment\n", "\r\n \r\n"] {
        let template = Template::parse(source).unwrap();
        assert!(template.fields.is_empty(), "{source:?}");
        for data in [&[][..], &[1u8; 8][..]] {
            let evaluation = template.evaluate(data);
            assert!(evaluation.fields.is_empty());
            assert!(evaluation.errors.is_empty());
        }
    }
}

#[test]
fn every_builtin_survives_empty_and_short_buffers() {
    let mut rng = Rng::new(0xB0B0_1234_5678_9ABC);
    let data = rng.bytes(8);
    for (_, source) in BUILTINS {
        // A builtin that fails to parse is a template bug, not a robustness
        // failure; only a panic would be one here.
        let Ok(template) = Template::parse(source) else {
            continue;
        };
        for buffer in [&[][..], &data[..]] {
            check_evaluation(&template, buffer);
        }
    }
}

#[test]
fn every_prefix_reports_fitting_fields_exactly() {
    let data: Vec<u8> = vec![
        0x01, 0x02, 0x03, 0x04, 0x41, 0x42, 0x00, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    ];
    let template = Template::parse("@0 u8 a\nu8 b\n@4 hex[2] c\nchar[3] d\nu16be e").unwrap();

    // name, offset, len, value once the field fits
    let expected = [
        ("a", 0usize, 1usize, "1 (0x1)".to_string()),
        ("b", 1, 1, "2 (0x2)".to_string()),
        ("c", 4, 2, "41 42".to_string()),
        ("d", 6, 3, "\"...\"".to_string()),
        ("e", 9, 2, "2314 (0x90A)".to_string()),
    ];

    for prefix in 0..=data.len() {
        let evaluation = template.evaluate(&data[..prefix]);
        assert_eq!(
            evaluation.fields.len() + evaluation.errors.len(),
            expected.len(),
            "a field went missing at prefix {prefix}"
        );
        for (name, offset, len, value) in &expected {
            let fits = offset + len <= prefix;
            let field = evaluation.fields.iter().find(|field| field.name == *name);
            if fits {
                let field = field.unwrap_or_else(|| panic!("{name} missing at prefix {prefix}"));
                assert_eq!(field.offset, *offset, "{name} at prefix {prefix}");
                assert_eq!(field.len, *len, "{name} at prefix {prefix}");
                assert_eq!(field.value, *value, "{name} at prefix {prefix}");
            } else {
                assert!(
                    field.is_none(),
                    "{name} shown at prefix {prefix} although it does not fit"
                );
                assert!(
                    evaluation.errors.iter().any(|error| error.contains(name)),
                    "{name} not reported at prefix {prefix}: {:?}",
                    evaluation.errors
                );
            }
        }
    }
}
