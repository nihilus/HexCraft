//! Tests for the regular expression engine.

// This test crate is named `regex`, so clippy checks our patterns as the `regex`
// crate's; several are invalid on purpose.
#![allow(clippy::invalid_regex)]

use hexcraft::regex::{MAX_PATTERN_LEN, Regex, RegexOptions};
use std::ops::Range;
use std::time::{Duration, Instant};

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|error| panic!("{pattern:?} did not compile: {error}"))
}

fn find(pattern: &str, haystack: &[u8]) -> Option<Range<usize>> {
    regex(pattern).find(haystack)
}

fn matches(pattern: &str, haystack: &[u8]) -> Vec<Range<usize>> {
    regex(pattern).find_iter(haystack)
}

#[test]
fn matches_literal_sequences() {
    assert_eq!(find("abc", b"xxabcxx"), Some(2..5));
    assert_eq!(find("abc", b"ab"), None);
    assert!(regex("abc").is_match(b"zzabc"));
    assert!(!regex("abc").is_match(b"abx"));
    assert_eq!(find("a a", b"xa a"), Some(1..4));
}

#[test]
fn dot_matches_any_byte_except_newline() {
    assert_eq!(find("a.c", b"a\0c"), Some(0..3));
    assert_eq!(find("a.c", b"a\nc"), None);
    assert_eq!(find("(?s)a.c", b"a\nc"), Some(0..3));
    let options = RegexOptions {
        dot_matches_newline: true,
        ..RegexOptions::default()
    };
    let dot_all = Regex::with_options("a.c", options).unwrap();
    assert_eq!(dot_all.find(b"a\nc"), Some(0..3));
}

#[test]
fn character_classes_and_ranges() {
    assert_eq!(find("[abc]+", b"xxcabz"), Some(2..5));
    assert_eq!(find("[^abc]+", b"abcxy"), Some(3..5));
    assert_eq!(find("[a-z]+", b"123abc456"), Some(3..6));
    assert_eq!(find("[a-cx-z]+", b"zabq"), Some(0..3));
    assert_eq!(find("[0-9a-fA-F]+", b"zzDEADbeef99zz"), Some(2..12));
}

#[test]
fn class_edge_cases() {
    assert_eq!(find("[]]", b"x]"), Some(1..2));
    assert_eq!(find("[^]]+", b"]abc"), Some(1..4));
    assert_eq!(find("[a-]+", b"a-a"), Some(0..3));
    assert_eq!(find("[-a]+", b"-a-"), Some(0..3));
    assert_eq!(find(r"[\-\]]", b"x-]"), Some(1..2));
    // Inside a class `\b` is a backspace, not a word boundary.
    assert_eq!(find(r"[\b]", b"x\x08"), Some(1..2));
}

#[test]
fn anchors() {
    assert_eq!(find("^abc", b"abcdef"), Some(0..3));
    assert_eq!(find("^abc", b"xabc"), None);
    assert_eq!(find("abc$", b"xxabc"), Some(2..5));
    assert_eq!(find("abc$", b"abcx"), None);
    assert_eq!(find("^abc$", b"abc"), Some(0..3));
    assert_eq!(find("^$", b""), Some(0..0));
    assert_eq!(find(r"\Aabc", b"abc"), Some(0..3));
    assert_eq!(find(r"abc\z", b"abc"), Some(0..3));
    assert_eq!(find(r"abc\z", b"abcx"), None);
}

#[test]
fn multiline_anchors() {
    let options = RegexOptions {
        multi_line: true,
        ..RegexOptions::default()
    };
    let at_line_start = Regex::with_options("^bc", options).unwrap();
    assert_eq!(at_line_start.find(b"ab\nbc"), Some(3..5));
    let at_line_end = Regex::with_options("ab$", options).unwrap();
    assert_eq!(at_line_end.find(b"ab\ncd"), Some(0..2));
    assert_eq!(find("(?m)^bc", b"ab\nbc"), Some(3..5));
    assert_eq!(find("(?m)ab$", b"ab\ncd"), Some(0..2));
}

#[test]
fn word_boundaries() {
    assert_eq!(find(r"\bword\b", b"a word here"), Some(2..6));
    assert_eq!(find(r"\bcat", b"concatenate"), None);
    assert_eq!(find(r"\bcat", b"a cat"), Some(2..5));
    assert_eq!(find(r"\Bcat", b"concatenate"), Some(3..6));
    assert_eq!(find(r"\Bcat", b"a cat"), None);
    assert_eq!(find(r"cat\b", b"cat"), Some(0..3));
    assert_eq!(find(r"cat\b", b"cats"), None);
    // Underscore and digits are word bytes.
    assert_eq!(find(r"\b_", b" _"), Some(1..2));
    assert_eq!(find(r"a\Bb", b"ab"), Some(0..2));
    assert_eq!(find(r"\b", b""), None);
    assert_eq!(find(r"\B", b""), Some(0..0));
    assert_eq!(matches(r"\b", b"ab cd"), vec![0..0, 2..2, 3..3, 5..5]);
}

#[test]
fn groups_and_alternation() {
    assert_eq!(find("(ab|cd)+", b"xxabcdab"), Some(2..8));
    assert_eq!(find("a(b|c)d", b"zzacd"), Some(2..5));
    assert_eq!(find("(a|ab)c", b"abc"), Some(0..3));
    // Leftmost-first: the left branch wins when it can.
    assert_eq!(find("a|ab", b"ab"), Some(0..1));
    assert_eq!(find("()", b"x"), Some(0..0));
    assert_eq!(find("(|a)", b"a"), Some(0..0));
    assert_eq!(find("(a|)", b"a"), Some(0..1));
    assert_eq!(find("(?:ab)+", b"abab"), Some(0..4));
}

#[test]
fn alternation_precedence() {
    // `|` binds loosest, so the whole pattern is an alternation.
    assert_eq!(find("ab|cd", b"xcd"), Some(1..3));
    assert_eq!(find("a|ab|abc", b"abc"), Some(0..1));
    assert_eq!(find("^a|b$", b"xb"), Some(1..2));
    assert_eq!(find("^a|b$", b"a"), Some(0..1));
    assert_eq!(matches("a|b", b"ab"), vec![0..1, 1..2]);
    // Concatenation binds tighter than alternation on both sides.
    assert_eq!(find("x(a|b)y", b"xby"), Some(0..3));
    assert_eq!(find("x(a|b)y", b"xy"), None);
}

#[test]
fn quantifiers() {
    assert_eq!(find("ab*", b"xabbby"), Some(1..5));
    assert_eq!(find("ab+", b"xabbby"), Some(1..5));
    assert_eq!(find("ab?", b"xabby"), Some(1..3));
    assert_eq!(find("ab{2,3}", b"abbbb"), Some(0..4));
    assert_eq!(find("(ab){2}", b"abab"), Some(0..4));
}

#[test]
fn non_greedy_quantifiers() {
    assert_eq!(find("a+?", b"aaa"), Some(0..1));
    assert_eq!(find("a*?", b"aaa"), Some(0..0));
    assert_eq!(find("a??", b"aaa"), Some(0..0));
    assert_eq!(find("a{2,4}?", b"aaaaa"), Some(0..2));
    assert_eq!(find("<.+?>", b"<a><b>"), Some(0..3));
    assert_eq!(find("<.+>", b"<a><b>"), Some(0..6));
}

#[test]
fn counted_repetition() {
    assert_eq!(find("a{2}", b"aaa"), Some(0..2));
    assert_eq!(find("a{2,}", b"xaaa"), Some(1..4));
    assert_eq!(find("a{2,3}", b"aaaaa"), Some(0..3));
    assert_eq!(find("a{0,2}b", b"aaab"), Some(1..4));
    assert_eq!(find("a{0}b", b"zb"), Some(1..2));
}

#[test]
fn escapes_and_shorthand_classes() {
    assert_eq!(find(r"\d+", b"abc123"), Some(3..6));
    assert_eq!(find(r"\w+", b"..ab_9!!"), Some(2..6));
    assert_eq!(find(r"\s+", b"a \t\nb"), Some(1..4));
    assert_eq!(find(r"\D+", b"123abc"), Some(3..6));
    assert_eq!(find(r"\W+", b"ab..cd"), Some(2..4));
    assert_eq!(find(r"\S+", b"  ab  "), Some(2..4));
    assert_eq!(find(r"a\nb", b"a\nb"), Some(0..3));
    assert_eq!(find(r"a\tb", b"a\tb"), Some(0..3));
    assert_eq!(find(r"a\rb", b"a\rb"), Some(0..3));
    assert_eq!(find(r"a\fb", b"a\x0Cb"), Some(0..3));
    assert_eq!(find(r"\x41\x42", b"xAB"), Some(1..3));
    assert_eq!(find(r"a\.b", b"a.b"), Some(0..3));
    assert_eq!(find(r"a\.b", b"axb"), None);
    assert_eq!(find(r"a\\b", b"a\\b"), Some(0..3));
    assert_eq!(find(r"[\d]+", b"x42"), Some(1..3));
    assert_eq!(find(r"[^\d]+", b"42ab"), Some(2..4));
}

#[test]
fn posix_classes() {
    assert_eq!(find("[[:digit:]]+", b"ab123"), Some(2..5));
    assert_eq!(find("[[:alpha:]]+", b"12ab34"), Some(2..4));
    assert_eq!(find("[[:^digit:]]+", b"123ab"), Some(3..5));
    assert_eq!(find("[[:xdigit:]]+", b"zzDEADbeef99"), Some(2..12));
    assert_eq!(find("[[:space:]]+", b"a \tb"), Some(1..3));
    assert_eq!(find("[[:word:]]+", b".. a_9"), Some(3..6));
    assert_eq!(find("[[:punct:]]+", b"ab!?."), Some(2..5));
    assert_eq!(find("[[:upper:]]+", b"abCD"), Some(2..4));
    assert_eq!(find("[[:lower:]]+", b"ABcd"), Some(2..4));
    assert_eq!(find("[[:cntrl:]]+", b"a\x01\x7Fb"), Some(1..3));
    assert_eq!(find("[[:blank:]]+", b"a \tb"), Some(1..3));
    // Combined with ranges and escapes.
    assert_eq!(find(r"[[:digit:]a-c]+", b"xx1b2a"), Some(2..6));
    assert!(Regex::new("[[:nope:]]").is_err());
    assert!(Regex::new("[[:digit:]").is_err());
}

#[test]
fn case_insensitive() {
    assert_eq!(find("(?i)abc", b"xxAbC"), Some(2..5));
    assert_eq!(find("(?i)abc", b"abd"), None);
    assert_eq!(find("(?i)[a-z]+", b"ABC"), Some(0..3));
    // Folding happens before negation: both cases are excluded.
    assert_eq!(find("(?i)[^a]+", b"bA"), Some(0..1));
    let options = RegexOptions {
        case_insensitive: true,
        ..RegexOptions::default()
    };
    let folded = Regex::with_options("HeLLo", options).unwrap();
    assert_eq!(folded.find(b"say hello"), Some(4..9));
}

#[test]
fn inline_flags() {
    // Mid-pattern flag settings apply to the rest of the enclosing group.
    assert_eq!(find("a(?i)b", b"aB"), Some(0..2));
    assert_eq!(find("a(?i)b", b"AB"), None);
    assert_eq!(find("(?i)ab(?-i)c", b"ABc"), Some(0..3));
    assert_eq!(find("(?i)ab(?-i)c", b"ABC"), None);
    assert_eq!(find("a(?i)b|c", b"aB"), Some(0..2));
    // Scoped groups.
    assert_eq!(find("(?i:ab)c", b"ABc"), Some(0..3));
    assert_eq!(find("(?i:ab)c", b"ABC"), None);
    assert_eq!(find("(?i:a(?-i:b))", b"Ab"), Some(0..2));
    assert_eq!(find("(?i:a(?-i:b))", b"AB"), None);
    assert_eq!(find("(?s:.)", b"\n"), Some(0..1));
    assert_eq!(find("(?m:^b)", b"a\nb"), Some(2..3));
    // A flag set inside a group is restored when the group closes.
    assert_eq!(find("(a(?i)b)c", b"aBc"), Some(0..3));
    assert_eq!(find("(a(?i)b)c", b"aBC"), None);
}

#[test]
fn capture_groups_numbered_and_named() {
    let re = regex(r"(a+)(b+)?");
    let caps = re.captures(b"xaabbb").expect("match");
    assert_eq!(caps.get(0), Some(1..6));
    assert_eq!(caps.get(1), Some(1..3));
    assert_eq!(caps.get(2), Some(3..6));
    assert_eq!(caps.get(3), None);
    assert_eq!(caps.len(), 3);
    assert_eq!(
        caps.iter().collect::<Vec<_>>(),
        vec![Some(1..6), Some(1..3), Some(3..6)]
    );

    let named = regex(r"(?P<key>\w+)=(?<value>\w+)");
    let caps = named.captures(b"key=value").expect("match");
    assert_eq!(caps.get(1), Some(0..3));
    assert_eq!(caps.name("key"), Some(0..3));
    assert_eq!(caps.name("value"), Some(4..9));
    assert_eq!(caps.name("missing"), None);
    let names: Vec<_> = named.capture_names().collect();
    assert_eq!(names, vec![None, Some("key"), Some("value")]);

    assert!(regex("x").captures(b"y").is_none());
    assert_eq!(regex("()").captures(b"").unwrap().get(1), Some(0..0));
}

#[test]
fn captures_with_alternation_and_repetition() {
    let re = regex(r"(a)|(b)");
    let caps = re.captures(b"b").expect("match");
    assert_eq!(caps.get(0), Some(0..1));
    assert_eq!(caps.get(1), None);
    assert_eq!(caps.get(2), Some(0..1));

    let repeated = regex(r"(ab)+");
    let caps = repeated.captures(b"abab").expect("match");
    assert_eq!(caps.get(0), Some(0..4));
    assert_eq!(caps.get(1), Some(2..4));

    // Nested groups report each level.
    let nested = regex(r"((a)(b))");
    let caps = nested.captures(b"ab").expect("match");
    assert_eq!(caps.get(1), Some(0..2));
    assert_eq!(caps.get(2), Some(0..1));
    assert_eq!(caps.get(3), Some(1..2));
}

#[test]
fn backreferences() {
    assert_eq!(find(r"(ab)\1", b"xababy"), Some(1..5));
    assert_eq!(find(r"(ab)\1", b"xabxy"), None);
    assert_eq!(find(r"(a+)\1", b"aa"), Some(0..2));
    assert_eq!(find(r"(a+)\1", b"aaaa"), Some(0..4));
    assert_eq!(find(r"(a*)\1", b"aa"), Some(0..2));
    assert_eq!(find(r"(a)(b)\2\1", b"xabba"), Some(1..5));
    assert_eq!(find(r"(?P<x>ab)\k<x>", b"abab"), Some(0..4));
    assert_eq!(find(r"(?P<x>ab)(?P=x)", b"abab"), Some(0..4));
    // A backreference to a group that did not participate fails.
    assert_eq!(find(r"(a)?b\1", b"b"), None);
    assert_eq!(find(r"(a)?b\1", b"aba"), Some(0..3));
    // An empty capture matches the empty string.
    assert_eq!(find(r"(a*)b\1", b"baa"), Some(0..1));
    // Multi-digit escapes prefer the longest existing group.
    assert_eq!(find(r"(a)(b)\1\2", b"abab"), Some(0..4));
    assert_eq!(find(r"(a)\10", b"aa0"), Some(0..3));
    assert!(Regex::new(r"\1").is_err());
    assert!(Regex::new(r"\2(a)").is_err());
    assert!(Regex::new(r"\k<nope>").is_err());
}

#[test]
fn lookahead() {
    assert_eq!(find(r"a(?=b)", b"ab ac"), Some(0..1));
    assert_eq!(find(r"a(?!b)", b"ab ac"), Some(3..4));
    assert_eq!(find(r"(?=ab)a", b"xab"), Some(1..2));
    assert_eq!(find(r"(?!x)a", b"xa a"), Some(1..2));
    assert_eq!(find(r"a(?=b+)", b"abbb"), Some(0..1));
    assert_eq!(find(r"a(?=b+)", b"ac"), None);
    // Nested lookarounds.
    assert_eq!(find(r"a(?=b(?=c))", b"abc"), Some(0..1));
    assert_eq!(find(r"a(?=b(?!c))", b"abc"), None);
    assert_eq!(find(r"a(?=b(?!c))", b"abd"), Some(0..1));
    // A lookahead is zero-width and can match empty.
    assert_eq!(find(r"a(?=)", b"a"), Some(0..1));
    assert_eq!(find(r"(?=a*)b", b"b"), Some(0..1));
    // A backreference can look at a capture made before the lookaround.
    assert_eq!(find(r"(a)(?=\1)", b"aa"), Some(0..1));
}

#[test]
fn lookbehind() {
    assert_eq!(find(r"(?<=a)b", b"ab cb"), Some(1..2));
    assert_eq!(find(r"(?<=a)b", b"cb ab"), Some(4..5));
    assert_eq!(find(r"(?<!a)b", b"ab cb"), Some(4..5));
    assert_eq!(find(r"(?<=ab)c", b"abc"), Some(2..3));
    assert_eq!(find(r"(?<!ab)c", b"abc"), None);
    // At the very start there is nothing behind, so the negative holds.
    assert_eq!(find(r"(?<!a)b", b"b"), Some(0..1));
    assert_eq!(find(r"(?<=a)b", b"b"), None);
    // Fixed-length alternation is allowed.
    assert_eq!(find(r"(?<=ab|cd)e", b"xxcde"), Some(4..5));
    assert_eq!(find(r"(?<=ab|cd)e", b"xxabe"), Some(4..5));
}

#[test]
fn variable_length_lookbehind_is_rejected() {
    for pattern in [r"(?<=a+)b", r"(?<=ab?)c", r"(?<!a*)b"] {
        let error = Regex::new(pattern).unwrap_err();
        assert!(
            error.message.contains("lookbehind"),
            "{pattern:?}: {}",
            error.message
        );
    }
}

#[test]
fn possessive_and_atomic_are_rejected() {
    for pattern in [r"a*+", r"a++", r"a?+", r"a{1,2}+", r"(?>a)"] {
        let error = Regex::new(pattern).unwrap_err();
        assert!(!error.message.is_empty(), "{pattern:?}");
        assert!(
            error.message.contains("not supported"),
            "{pattern:?}: {}",
            error.message
        );
    }
}

#[test]
fn binary_data_with_nuls() {
    let data = [0x00, 0x01, 0x00, 0xFF, 0x00];
    assert_eq!(find(r"\x00\x01", &data), Some(0..2));
    assert_eq!(find(r"\x00+", &data), Some(0..1));
    assert_eq!(find(r"[\x00-\x02]+", &data), Some(0..3));
    assert_eq!(find(r"[^\x00]", &data), Some(1..2));
    assert_eq!(find(r"\x00\xff", &data), Some(2..4));
    assert!(regex(r"\x00").is_match(&data));
}

#[test]
fn empty_pattern_and_empty_input() {
    let empty = regex("");
    assert_eq!(empty.find(b"abc"), Some(0..0));
    assert_eq!(empty.find(b""), Some(0..0));
    assert_eq!(empty.find_iter(b"ab"), vec![0..0, 1..1, 2..2]);
    assert!(empty.is_match(b""));
    assert_eq!(find("a*", b""), Some(0..0));
    assert_eq!(find("a", b""), None);
    assert_eq!(find("^$", b""), Some(0..0));
}

#[test]
fn iteration_is_non_overlapping_and_progresses() {
    assert_eq!(matches("a", b"aaa"), vec![0..1, 1..2, 2..3]);
    assert_eq!(matches("aa", b"aaa"), vec![0..2]);
    assert_eq!(matches("aba", b"ababa"), vec![0..3]);
    assert_eq!(matches("a*", b"aab"), vec![0..2, 2..2, 3..3]);
}

#[test]
fn bounded_search_stops_at_limit() {
    let one = regex("a");
    assert_eq!(one.find_all_bounded(b"aaaa", 2), vec![0..1, 1..2]);
    assert_eq!(one.find_all_bounded(b"aaaa", 0), Vec::new());
    assert_eq!(
        one.find_all_bounded(b"aaaa", 10),
        vec![0..1, 1..2, 2..3, 3..4]
    );
    assert_eq!(regex("a*").find_all_bounded(b"ba", 2), vec![0..0, 1..2]);
}

#[test]
fn find_from_resumes_the_search() {
    let re = regex("ab");
    assert_eq!(re.find_from(b"abab", 1), Some(2..4));
    assert_eq!(re.find_from(b"abab", 4), None);
    assert_eq!(re.find_from(b"abab", 99), None);
    // Anchors refer to the start of the whole input, not to `start`.
    let anchored = regex("^a");
    assert_eq!(anchored.find(b"ab"), Some(0..1));
    assert_eq!(anchored.find_from(b"ba", 1), None);
    // A lookbehind can see the bytes before `start`.
    let behind = regex(r"(?<=a)b");
    assert_eq!(behind.find_from(b"ab", 1), Some(1..2));
}

#[test]
fn malformed_patterns_are_errors_with_positions() {
    for pattern in [
        "(", "[", "a{3,2}", "\\", "a**", "*a", "(?x)a", "[z-a]", "a{", ")", "\\x4", "(?i", "[]",
        "[^]",
    ] {
        let error = Regex::new(pattern).unwrap_err();
        assert!(
            error.position <= pattern.len(),
            "{pattern:?}: position {} beyond the pattern",
            error.position
        );
        assert!(!error.message.is_empty(), "{pattern:?}: empty message");
    }
    assert_eq!(Regex::new("(").unwrap_err().position, 0);
    assert_eq!(Regex::new("ab\\").unwrap_err().position, 2);
}

#[test]
fn malformed_groups_are_errors_with_positions() {
    for pattern in [
        "(?<name",
        "(?<name>a",
        "(?P<name>a",
        "(?P=name)",
        "(?<>a)",
        "(?<1>a)",
        "(?P>a)",
        "(?P",
        "(?=a",
        "(?<=a",
        "(?i:a",
        "(?-a)",
        "(?)",
        "(?-)",
        "(?<name>a)(?<name>b)",
        r"\k<a",
        r"\k<>",
    ] {
        let error = Regex::new(pattern).unwrap_err();
        assert!(
            error.position <= pattern.len(),
            "{pattern:?}: position {} beyond the pattern",
            error.position
        );
        assert!(!error.message.is_empty(), "{pattern:?}: empty message");
    }
}

#[test]
fn error_display_mentions_position() {
    let error = Regex::new("a{3,2}").unwrap_err();
    let text = error.to_string();
    assert!(text.contains("byte"), "{text}");
    assert!(text.contains("1"), "{text}");
}

#[test]
fn huge_patterns_and_repetitions_are_rejected() {
    assert!(Regex::new("a{1000000}").is_err());
    assert!(Regex::new("a{999999999999999999999}").is_err());
    assert!(Regex::new("a{1001}").is_err());
    assert!(Regex::new("a{1000}").is_ok());
    // Each repetition is small, but the expansion is not.
    assert!(Regex::new("(a{1000}){1000}").is_err());
    let long = "a".repeat(MAX_PATTERN_LEN + 1);
    assert!(Regex::new(&long).is_err());
    // Deep nesting is rejected instead of overflowing the stack.
    let deep = format!("{}{}", "(".repeat(10_000), ")".repeat(10_000));
    assert!(Regex::new(&deep).is_err());
    let deep_look = format!("{}a{}", "(?=".repeat(100), ")".repeat(100));
    assert!(Regex::new(&deep_look).is_err());
}

#[test]
fn weird_patterns_never_panic() {
    for pattern in [
        "",
        "\\",
        "\\\\",
        "[",
        "[]",
        "[^]",
        "(",
        ")",
        "()",
        "(?",
        "(?i",
        "(?i)",
        "(?i)",
        "{",
        "}",
        "*",
        "+",
        "?",
        "|",
        "a|",
        "|a",
        "||",
        "a{",
        "a{,}",
        "a{1,",
        "a{1,2",
        "\\x",
        "\\xzz",
        "[\\",
        "[a-",
        "(a",
        "a**",
        "a{2}{3}",
        "((((",
        "[[[[",
        "\\q",
        "[\\q]",
        "(?ims)a",
        "a$^b",
        "(?:)",
        "(?i:",
        "(?<",
        "(?P",
        "\\1",
        "\\k",
        "(?P=)",
        "[[:",
        "[[:]]",
        "[[:alpha]",
        "(?=)",
        "(?!)",
        "(?<=)",
        "(?<!)",
        "(?P<x>)",
        "(?<x>)",
        "a(?i)*",
        "(?i)*",
        "\\b\\B",
        "[\\b]",
    ] {
        let _ = Regex::new(pattern);
    }
}

#[test]
fn pathological_patterns_finish_quickly() {
    let data = vec![b'a'; 100_000];
    let start = Instant::now();
    assert_eq!(regex("(a*)*").find(&data), Some(0..data.len()));
    assert_eq!(regex("(a|aa)*b").find(&data), None);
    assert_eq!(regex("(a+)+$").find(&data), Some(0..data.len()));
    assert_eq!(regex("(a?){100}").find(&data), Some(0..100));
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "pathological patterns took {:?}",
        start.elapsed()
    );
}

#[test]
fn pathological_captures_and_backrefs_finish_quickly() {
    let data = vec![b'a'; 20_000];
    let start = Instant::now();
    // Empty-width loops through captures and backreferences.
    let _ = regex(r"(\1?)*").find(&data);
    let _ = regex(r"(a*)*\1").find(&data);
    let _ = regex(r"((a)|b)*\2\1").find(&data);
    let _ = regex(r"(a?){100}\1").find(&data);
    // Lookaround loops.
    let _ = regex(r"(?=(a+)+$)a").find(&data);
    let _ = regex(r"(?<=(a)|b)c").find(&data);
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "pathological patterns took {:?}",
        start.elapsed()
    );
}

#[test]
fn capture_limits_are_enforced() {
    // A bounded number of groups is accepted...
    assert!(Regex::new(&"()".repeat(100)).is_ok());
    // ...too many are rejected.
    assert!(Regex::new(&"()".repeat(2000)).is_err());
    // Program size times capture slots is capped as well.
    assert!(Regex::new(&"(a)".repeat(1024)).is_err());
}

#[test]
fn match_count_is_capped() {
    use hexcraft::regex::MAX_MATCHES;
    // The cap is applied by find_all_bounded even when a larger limit is
    // requested.
    let haystack = vec![b'a'; MAX_MATCHES + 10];
    let found = regex("").find_all_bounded(&haystack, MAX_MATCHES * 2);
    assert_eq!(found.len(), MAX_MATCHES);
    assert_eq!(regex("").find_iter(&haystack).len(), MAX_MATCHES);
}
