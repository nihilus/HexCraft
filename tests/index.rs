//! Tests for the full-text index and boolean query evaluation.

use hexcraft::encoding::TextEncoding;
use hexcraft::index::{
    Bound, DocumentOptions, Hit, Index, IndexConfig, Query, QueryError, Ranking, SearchOptions,
    SortBy, Tokenizer, parse_query, snippet,
};
use std::path::PathBuf;

fn index_of(docs: &[(&str, &str)]) -> Index {
    let mut index = Index::new();
    for (name, text) in docs {
        index
            .add_document(*name, *name, text)
            .expect("document added");
    }
    index
}

fn names(hits: &[Hit]) -> Vec<String> {
    hits.iter().map(|hit| hit.name.clone()).collect()
}

fn sorted_names(hits: &[Hit]) -> Vec<String> {
    let mut names = names(hits);
    names.sort();
    names
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-index-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, data).expect("write temp file");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn documents_are_indexed_with_positions_and_lengths() {
    let mut index = Index::new();
    let first = index
        .add_document("a", "first", "The quick brown fox")
        .unwrap();
    let second = index
        .add_document("b", "second", "The quick fox jumps")
        .unwrap();

    assert_eq!(index.len(), 2);
    assert_eq!(index.documents().count(), 2);
    assert_eq!(index.document(first).unwrap().name, "first");
    assert_eq!(index.document(first).unwrap().length, 4);

    let quick = index.postings("quick");
    assert_eq!(quick.len(), 2);
    assert_eq!(quick[0].document, first);
    assert_eq!(quick[0].positions, vec![1]);
    assert_eq!(quick[1].document, second);
    assert_eq!(quick[1].positions, vec![1]);

    let fox = index.postings("fox");
    assert_eq!(fox[0].document, first);
    assert_eq!(fox[0].positions, vec![3]);

    // Terms are listed once, in sorted order.
    let terms: Vec<&str> = index.terms().collect();
    assert_eq!(terms, vec!["brown", "fox", "jumps", "quick", "the"]);
}

#[test]
fn case_folding_and_minimum_length() {
    let mut index = Index::with_tokenizer(Tokenizer {
        min_length: 3,
        ..Tokenizer::default()
    });
    index
        .add_document("d", "d", "Café CAFÉ Straße ÉLAN a ab abc")
        .unwrap();

    // Latin-1 letters fold to lower case.
    assert_eq!(index.postings("café")[0].positions, vec![0, 1]);
    assert_eq!(index.postings("straße")[0].positions, vec![2]);
    assert_eq!(index.postings("élan")[0].positions, vec![3]);
    // Too short to be indexed, but still occupies a position.
    assert!(index.postings("a").is_empty());
    assert!(index.postings("ab").is_empty());
    assert_eq!(index.postings("abc")[0].positions, vec![6]);

    let hits = index.query("CAFÉ").unwrap();
    assert_eq!(hits.len(), 1);
}

#[test]
fn positions_skip_short_words_so_phrases_do_not_cross_them() {
    let mut index = Index::with_tokenizer(Tokenizer {
        min_length: 3,
        ..Tokenizer::default()
    });
    index
        .add_document("gapped", "gapped", "quick a brown")
        .unwrap();
    index.add_document("plain", "plain", "quick brown").unwrap();

    let hits = index.query("\"quick brown\"").unwrap();
    assert_eq!(names(&hits), vec!["plain"]);
}

#[test]
fn and_or_not_queries() {
    let index = index_of(&[
        ("a", "alpha beta gamma"),
        ("b", "alpha delta"),
        ("c", "beta delta epsilon"),
    ]);

    assert_eq!(names(&index.query("alpha AND beta").unwrap()), ["a"]);
    // Implicit AND.
    assert_eq!(names(&index.query("alpha beta").unwrap()), ["a"]);
    assert_eq!(
        sorted_names(&index.query("alpha OR epsilon").unwrap()),
        ["a", "b", "c"]
    );
    // OR wins over AND.
    assert_eq!(
        sorted_names(&index.query("delta OR alpha AND beta").unwrap()),
        ["a", "b", "c"]
    );
    assert_eq!(
        sorted_names(&index.query("delta NOT alpha").unwrap()),
        ["c"]
    );
    assert_eq!(sorted_names(&index.query("delta -alpha").unwrap()), ["c"]);
    assert_eq!(sorted_names(&index.query("NOT alpha").unwrap()), ["c"]);
    assert!(index.query("NOT (alpha OR beta)").unwrap().is_empty());
    assert_eq!(
        sorted_names(&index.query("alpha | epsilon").unwrap()),
        ["a", "b", "c"]
    );
}

#[test]
fn phrase_queries_require_adjacent_positions() {
    let index = index_of(&[
        ("a", "the quick brown fox"),
        ("b", "the quick fox"),
        ("c", "quick the brown"),
    ]);

    assert_eq!(names(&index.query("\"quick brown\"").unwrap()), ["a"]);
    assert_eq!(names(&index.query("\"quick fox\"").unwrap()), ["b"]);
    assert_eq!(
        sorted_names(&index.query("\"the quick\"").unwrap()),
        ["a", "b"]
    );
    assert!(index.query("\"brown quick\"").unwrap().is_empty());
    // Case folding applies inside phrases.
    assert_eq!(names(&index.query("\"Quick BROWN\"").unwrap()), ["a"]);
}

#[test]
fn near_matches_within_distance() {
    let index = index_of(&[("doc", "one two three four five six")]);

    assert_eq!(index.query("two NEAR/1 three").unwrap().len(), 1);
    assert_eq!(index.query("two NEAR/2 five").unwrap().len(), 0);
    assert_eq!(index.query("two NEAR/3 five").unwrap().len(), 1);
    // Order does not matter.
    assert_eq!(index.query("five NEAR/3 two").unwrap().len(), 1);
    assert_eq!(index.query("one NEAR/1 two").unwrap().len(), 1);
    // Phrase operands use the span of the phrase.
    assert_eq!(index.query("\"one two\" NEAR/1 three").unwrap().len(), 1);
    assert_eq!(index.query("\"one two\" NEAR/1 four").unwrap().len(), 0);
    assert_eq!(index.query("\"one two\" NEAR/2 four").unwrap().len(), 1);
}

#[test]
fn near_over_grouped_expressions() {
    let index = index_of(&[("doc", "one two three four five")]);
    // Spans merged from OR are not in document order; NEAR must still find them.
    assert_eq!(index.query("(five OR one) NEAR/1 two").unwrap().len(), 1);
    assert_eq!(
        index.query("(four AND five) NEAR/1 three").unwrap().len(),
        1
    );
    assert_eq!(index.query("(four AND five) NEAR/2 one").unwrap().len(), 0);
}

#[test]
fn near_with_the_same_term_needs_two_occurrences() {
    let index = index_of(&[("single", "the"), ("double", "the the")]);
    let hits = index.query("the NEAR/1 the").unwrap();
    assert_eq!(names(&hits), ["double"]);
}

#[test]
fn parentheses_change_precedence() {
    let index = index_of(&[("a", "red blue"), ("b", "red green"), ("c", "blue green")]);

    assert_eq!(
        sorted_names(&index.query("red OR blue AND green").unwrap()),
        ["a", "b", "c"]
    );
    assert_eq!(
        sorted_names(&index.query("(red OR blue) AND green").unwrap()),
        ["b", "c"]
    );
    assert_eq!(
        sorted_names(&index.query("red AND (blue OR green)").unwrap()),
        ["a", "b"]
    );
}

#[test]
fn parser_builds_expected_precedence() {
    let query = parse_query("red OR blue AND green").unwrap();
    match query {
        Query::Or(left, right) => {
            assert_eq!(*left, Query::Term("red".to_string()));
            match *right {
                Query::And(a, b) => {
                    assert_eq!(*a, Query::Term("blue".to_string()));
                    assert_eq!(*b, Query::Term("green".to_string()));
                }
                other => panic!("expected AND, got {other:?}"),
            }
        }
        other => panic!("expected OR, got {other:?}"),
    }
    assert_eq!(
        parse_query("a NEAR/2 b").unwrap(),
        Query::Near {
            left: Box::new(Query::Term("a".to_string())),
            right: Box::new(Query::Term("b".to_string())),
            distance: 2,
        }
    );
}

#[test]
fn scoring_ranks_shorter_and_denser_documents_higher() {
    let mut index = Index::new();
    index
        .add_document("short", "short", "rust rust rust")
        .unwrap();
    index
        .add_document(
            "long",
            "long",
            "rust alpha beta gamma delta epsilon zeta eta theta iota",
        )
        .unwrap();
    index
        .add_document("none", "none", "alpha beta gamma")
        .unwrap();

    let hits = index.query("rust").unwrap();
    assert_eq!(names(&hits), ["short", "long"]);
    assert!(hits[0].score > hits[1].score);
    assert!(hits[1].score > 0.0);
}

#[test]
fn hit_matches_carry_terms_and_positions() {
    let index = index_of(&[("doc", "alpha beta alpha gamma")]);
    let hits = index.query("alpha AND beta").unwrap();
    assert_eq!(hits.len(), 1);
    let hit = &hits[0];
    assert_eq!(hit.document, 0);
    assert_eq!(hit.name, "doc");
    let alpha = hit
        .matches
        .iter()
        .find(|(term, _)| term == "alpha")
        .expect("alpha matched");
    assert_eq!(alpha.1, vec![0, 2]);
    let beta = hit
        .matches
        .iter()
        .find(|(term, _)| term == "beta")
        .expect("beta matched");
    assert_eq!(beta.1, vec![1]);
}

#[test]
fn snippets_show_context_with_ellipses() {
    let text = "the quick brown fox jumps over the lazy dog";
    let index = index_of(&[("doc", text)]);
    let hit = index.query("brown").unwrap().remove(0);

    let context = snippet(text, &hit, 1);
    assert!(context.contains("quick brown fox"), "{context}");
    assert!(context.starts_with('…'), "{context}");
    assert!(context.ends_with('…'), "{context}");

    // A match at the start has no leading ellipsis.
    let hit = index.query("the").unwrap().remove(0);
    let context = snippet(text, &hit, 1);
    assert!(!context.starts_with('…'), "{context}");
    assert!(context.starts_with("the quick"), "{context}");

    // Phrase hits use the first matched position.
    let hit = index.query("\"lazy dog\"").unwrap().remove(0);
    let context = snippet(text, &hit, 1);
    assert!(context.contains("lazy dog"), "{context}");

    // No words at all.
    let hit = index.query("brown").unwrap().remove(0);
    assert_eq!(snippet("", &hit, 2), "");
}

#[test]
fn removal_drops_postings_and_reuses_slots() {
    let mut index = Index::new();
    let a = index.add_document("a", "a", "alpha beta").unwrap();
    let b = index.add_document("b", "b", "beta gamma").unwrap();

    assert!(index.remove_document(a));
    assert!(!index.remove_document(a));
    assert_eq!(index.len(), 1);
    assert_eq!(index.documents().count(), 1);
    assert!(index.postings("alpha").is_empty());
    assert!(!index.terms().any(|term| term == "alpha"));
    assert!(index.query("alpha").unwrap().is_empty());
    assert_eq!(names(&index.query("beta").unwrap()), ["b"]);

    // The freed slot is reused; posting lists stay sorted by document.
    let c = index.add_document("c", "c", "beta delta").unwrap();
    assert_eq!(c, a);
    let documents: Vec<usize> = index
        .postings("beta")
        .iter()
        .map(|posting| posting.document)
        .collect();
    assert_eq!(documents, vec![c, b]);
    assert_eq!(index.query("delta").unwrap()[0].document, c);

    assert_eq!(index.remove_document_by_id("b"), 1);
    assert_eq!(index.len(), 1);
    assert_eq!(index.remove_document_by_id("missing"), 0);
}

#[test]
fn empty_index_answers_safely() {
    let index = Index::new();
    assert!(index.is_empty());
    assert_eq!(index.len(), 0);
    assert_eq!(index.documents().count(), 0);
    assert_eq!(index.terms().count(), 0);
    assert_eq!(index.term_count(), 0);
    assert!(index.postings("anything").is_empty());
    assert!(index.query("anything").unwrap().is_empty());
    assert!(index.query("NOT anything").unwrap().is_empty());
    assert!(index.query("a OR b").unwrap().is_empty());
    assert_eq!(index.query(""), Err(QueryError::Empty));
}

#[test]
fn malformed_queries_return_errors_instead_of_panicking() {
    let index = index_of(&[("doc", "alpha beta gamma")]);
    let malformed = [
        "",
        "   ",
        "(",
        ")",
        "(alpha",
        "alpha)",
        "()",
        "alpha AND",
        "AND alpha",
        "OR alpha",
        "alpha OR OR beta",
        "alpha |",
        "NOT",
        "-",
        "alpha NOT",
        "alpha NEAR",
        "alpha NEAR/",
        "alpha NEAR/abc beta",
        "alpha NEAR/0 beta",
        "alpha NEAR/3",
        "\"unterminated",
        "alpha AND (beta OR)",
        "NEAR/3 alpha",
    ];
    for input in malformed {
        let result = index.query(input);
        assert!(result.is_err(), "expected an error for {input:?}");
    }

    // Overlong and over-nested queries hit the limits.
    let deep = format!("{}alpha{}", "(".repeat(200), ")".repeat(200));
    assert_eq!(index.query(&deep), Err(QueryError::TooDeep));
    let long = "alpha ".repeat(5_000);
    assert_eq!(index.query(&long), Err(QueryError::TooLong));

    // A moderate nesting depth still works.
    let moderate = format!("{}alpha{}", "(".repeat(10), ")".repeat(10));
    assert_eq!(index.query(&moderate).unwrap().len(), 1);
}

#[test]
fn hex_terms_are_indexed_optionally() {
    let mut index = Index::with_tokenizer(Tokenizer {
        hex_terms: true,
        ..Tokenizer::default()
    });
    index
        .add_document("doc", "doc", "header DEADBEEF trailer")
        .unwrap();
    assert_eq!(index.postings("deadbeef")[0].positions, vec![1]);
    assert_eq!(index.postings("0xdeadbeef")[0].positions, vec![1]);
    assert_eq!(index.query("0xdeadbeef").unwrap().len(), 1);

    let mut plain = Index::new();
    plain
        .add_document("doc", "doc", "header DEADBEEF trailer")
        .unwrap();
    assert_eq!(plain.postings("deadbeef").len(), 1);
    assert!(plain.postings("0xdeadbeef").is_empty());
    assert!(plain.query("0xdeadbeef").unwrap().is_empty());
}

#[test]
fn add_file_indexes_text_and_decoded_bytes() {
    let dir = TempDir::new("files");

    let mut index = Index::new();
    let text = dir.write("note.txt", b"hello indexed world");
    index.add_file(&text, b"hello indexed world").unwrap();
    assert_eq!(names(&index.query("indexed").unwrap()), ["note.txt"]);

    // Latin-1 fallback when the bytes are not UTF-8.
    let latin = dir.write("latin.txt", b"Caf\xe9 au lait");
    index.add_file(&latin, b"Caf\xe9 au lait").unwrap();
    assert_eq!(names(&index.query("café").unwrap()), ["latin.txt"]);

    // A UTF-16 LE BOM selects the encoding.
    let utf16 = dir.write(
        "wide.txt",
        &[0xFF, 0xFE, b'w', 0, b'i', 0, b'd', 0, b'e', 0],
    );
    index
        .add_file(&utf16, &[0xFF, 0xFE, b'w', 0, b'i', 0, b'd', 0, b'e', 0])
        .unwrap();
    assert_eq!(names(&index.query("wide").unwrap()), ["wide.txt"]);

    // An explicit encoding overrides detection.
    let mut explicit = Index::new();
    explicit
        .add_file_with_encoding("ebcdic.txt", b"\x88\x85\x93\x93\x96", TextEncoding::Ebcdic)
        .unwrap();
    assert_eq!(names(&explicit.query("hello").unwrap()), ["ebcdic.txt"]);
}

#[test]
fn limits_cap_documents_and_results() {
    let mut index = Index::with_config(IndexConfig {
        max_documents: 2,
        max_results: 1,
        ..IndexConfig::default()
    });
    assert!(index.add_document("a", "a", "common").is_some());
    assert!(index.add_document("b", "b", "common").is_some());
    assert!(index.add_document("c", "c", "common").is_none());
    assert_eq!(index.len(), 2);
    assert_eq!(index.query("common").unwrap().len(), 1);

    // Removing a document frees a slot for a new one.
    assert!(index.remove_document(0));
    assert!(index.add_document("c", "c", "common").is_some());
}

#[test]
fn large_synthetic_corpus_matches_manual_counts() {
    let vocabulary = [
        "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta",
    ];
    let mut index = Index::new();
    let mut texts = Vec::new();
    let mut state = 0x1234_5678_9abc_def0u64;
    for document in 0..200 {
        let mut text = String::new();
        for _ in 0..60 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let word = vocabulary[(state >> 33) as usize % vocabulary.len()];
            text.push_str(word);
            text.push(' ');
        }
        index
            .add_document(
                format!("doc{document}"),
                format!("doc{document}.txt"),
                &text,
            )
            .unwrap();
        texts.push(text);
    }

    let alpha = texts.iter().filter(|text| text.contains("alpha")).count();
    assert_eq!(index.query("alpha").unwrap().len(), alpha);

    let both = texts
        .iter()
        .filter(|text| text.contains("alpha") && text.contains("beta"))
        .count();
    assert_eq!(index.query("alpha AND beta").unwrap().len(), both);
    assert_eq!(index.query("alpha beta").unwrap().len(), both);

    let either = texts
        .iter()
        .filter(|text| text.contains("gamma") || text.contains("epsilon"))
        .count();
    assert_eq!(index.query("gamma OR epsilon").unwrap().len(), either);

    let without = texts
        .iter()
        .filter(|text| text.contains("alpha") && !text.contains("delta"))
        .count();
    assert_eq!(index.query("alpha NOT delta").unwrap().len(), without);
    assert_eq!(index.query("alpha -delta").unwrap().len(), without);

    let adjacent = texts
        .iter()
        .filter(|text| {
            let words: Vec<&str> = text.split_whitespace().collect();
            words
                .windows(2)
                .any(|pair| pair[0] == "alpha" && pair[1] == "beta")
        })
        .count();
    assert_eq!(index.query("\"alpha beta\"").unwrap().len(), adjacent);

    // Every hit of a common term is a distinct live document.
    let hits = index.query("theta OR zeta").unwrap();
    let mut documents: Vec<usize> = hits.iter().map(|hit| hit.document).collect();
    documents.sort_unstable();
    documents.dedup();
    assert_eq!(documents.len(), hits.len());
}

fn positions_of(hit: &Hit, term: &str) -> Vec<usize> {
    hit.matches
        .iter()
        .find(|(name, _)| name == term)
        .map(|(_, positions)| positions.clone())
        .unwrap_or_default()
}

#[test]
fn phrase_and_near_hits_report_matched_positions() {
    let index = index_of(&[("doc", "one two three two four")]);

    let hits = index.query("\"two three\"").unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(positions_of(&hits[0], "two"), vec![1]);
    assert_eq!(positions_of(&hits[0], "three"), vec![2]);

    let hits = index.query("one NEAR/4 four").unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(positions_of(&hits[0], "one"), vec![0]);
    assert_eq!(positions_of(&hits[0], "four"), vec![4]);
}

#[test]
fn stemming_matches_inflected_forms_when_enabled() {
    let docs = [
        ("run", "run"),
        ("runs", "runs"),
        ("running", "running fast"),
        ("walked", "walked home"),
        ("walking", "walking home"),
    ];
    let plain = index_of(&docs);
    assert_eq!(names(&plain.query("run").unwrap()), ["run"]);

    let mut index = Index::with_tokenizer(Tokenizer {
        stem: true,
        ..Tokenizer::default()
    });
    for (name, text) in docs {
        index.add_document(name, name, text).unwrap();
    }

    let mut hits = names(&index.query("run").unwrap());
    hits.sort();
    assert_eq!(hits, ["run", "running", "runs"]);
    let mut hits = names(&index.query("walk").unwrap());
    hits.sort();
    assert_eq!(hits, ["walked", "walking"]);

    // Phrases use the same stems, so positions still line up.
    let hits = index.query("\"running fast\"").unwrap();
    assert_eq!(names(&hits), ["running"]);
    assert_eq!(names(&index.query("\"run fast\"").unwrap()), ["running"]);
}

#[test]
fn stemming_leaves_non_ascii_words_and_hex_terms_intact() {
    let mut index = Index::with_tokenizer(Tokenizer {
        stem: true,
        hex_terms: true,
        ..Tokenizer::default()
    });
    index
        .add_document("doc", "doc", "Straße CAFÉ DEADBEEF")
        .unwrap();

    assert_eq!(index.postings("straße")[0].positions, vec![0]);
    assert_eq!(index.postings("café")[0].positions, vec![1]);
    assert_eq!(index.postings("deadbeef")[0].positions, vec![2]);
    assert_eq!(index.postings("0xdeadbeef")[0].positions, vec![2]);
    assert_eq!(index.query("straße").unwrap().len(), 1);
    assert_eq!(index.query("0xdeadbeef").unwrap().len(), 1);
}

#[test]
fn term_cap_bounds_the_vocabulary() {
    let mut index = Index::with_config(IndexConfig {
        max_terms: 2,
        ..IndexConfig::default()
    });
    index
        .add_document("a", "a", "alpha beta gamma alpha")
        .unwrap();
    assert_eq!(index.term_count(), 2);
    assert!(!index.postings("alpha").is_empty());
    assert!(!index.postings("beta").is_empty());
    assert!(index.postings("gamma").is_empty());
    assert!(index.query("gamma").unwrap().is_empty());
    assert_eq!(index.query("alpha").unwrap().len(), 1);

    // Existing terms still index; new ones stay out once the cap is reached.
    index.add_document("b", "b", "alpha delta").unwrap();
    assert_eq!(index.term_count(), 2);
    assert!(index.query("delta").unwrap().is_empty());
    assert_eq!(index.query("alpha").unwrap().len(), 2);

    let mut empty = Index::with_config(IndexConfig {
        max_terms: 0,
        ..IndexConfig::default()
    });
    assert!(empty.add_document("c", "c", "anything").is_some());
    assert_eq!(empty.term_count(), 0);
    assert!(empty.query("anything").unwrap().is_empty());
}

#[test]
fn bm25_ranking_orders_by_relevance() {
    let mut index = Index::with_config(IndexConfig {
        ranking: Ranking::Bm25,
        ..IndexConfig::default()
    });
    index
        .add_document("short", "short", "rust rust rust")
        .unwrap();
    index
        .add_document(
            "long",
            "long",
            "rust alpha beta gamma delta epsilon zeta eta theta iota",
        )
        .unwrap();
    index
        .add_document("none", "none", "alpha beta gamma")
        .unwrap();

    let hits = index.query("rust").unwrap();
    assert_eq!(names(&hits), ["short", "long"]);
    assert!(hits[0].score > hits[1].score);
    assert!(
        hits.iter()
            .all(|hit| hit.score.is_finite() && hit.score >= 0.0)
    );
}

#[test]
fn scores_stay_finite_for_degenerate_documents() {
    for ranking in [Ranking::TfIdf, Ranking::Bm25] {
        let mut index = Index::with_config(IndexConfig {
            ranking,
            ..IndexConfig::default()
        });
        index.add_document("empty", "empty", "").unwrap();
        index.add_document("one", "one", "alpha").unwrap();
        let hits = index.query("NOT missing").unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|hit| hit.score.is_finite()));
        let hits = index.query("alpha").unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].score.is_finite());
    }

    // A token cap of zero yields empty documents, not a panic.
    let mut index = Index::with_tokenizer(Tokenizer {
        max_tokens: 0,
        ..Tokenizer::default()
    });
    index.add_document("empty", "empty", "alpha beta").unwrap();
    assert_eq!(index.document(0).unwrap().length, 0);
    assert!(index.postings("alpha").is_empty());
    assert!(index.query("alpha").unwrap().is_empty());
    assert_eq!(index.query("NOT alpha").unwrap().len(), 1);
}

#[test]
fn extreme_near_distances_do_not_panic() {
    let index = index_of(&[("doc", "one two three")]);
    let query = format!("one NEAR/{} three", usize::MAX);
    assert_eq!(index.query(&query).unwrap().len(), 1);
    let query = format!("one NEAR/{} two", usize::MAX);
    assert_eq!(index.query(&query).unwrap().len(), 1);
    assert_eq!(
        index.query("one NEAR/abc two"),
        Err(QueryError::InvalidNearDistance("NEAR/abc".to_string()))
    );
}

#[test]
fn field_scoped_queries_restrict_terms() {
    let mut index = Index::new();
    index
        .add_document_with_fields(
            "a",
            "a",
            "body about rust",
            &[("subject", "rust indexing"), ("source", "manual guide")],
        )
        .unwrap();
    index
        .add_document_with_fields("b", "b", "another rust body", &[("subject", "cooking")])
        .unwrap();
    index
        .add_document("c", "c", "plain rust without fields")
        .unwrap();

    assert_eq!(names(&index.query("subject:rust").unwrap()), ["a"]);
    assert_eq!(index.query("rust").unwrap().len(), 3);
    assert_eq!(
        names(&index.query("subject:\"rust indexing\"").unwrap()),
        ["a"]
    );
    assert_eq!(names(&index.query("source:manual").unwrap()), ["a"]);
    assert_eq!(index.query("subject:(rust OR cooking)").unwrap().len(), 2);
    assert!(index.query("subject:missing").unwrap().is_empty());
    assert!(index.query("unknown:rust").unwrap().is_empty());

    // NOT inside a field only considers documents that carry the field.
    assert_eq!(names(&index.query("subject:(NOT cooking)").unwrap()), ["a"]);

    // Field terms do not leak into the default field.
    assert!(index.postings("indexing").is_empty());
    assert_eq!(index.field_postings("subject", "indexing").len(), 1);
    let subject_terms: Vec<&str> = index.field_terms("subject").collect();
    assert_eq!(subject_terms, ["cooking", "indexing", "rust"]);
    assert_eq!(index.fields(), ["source", "subject"]);
}

#[test]
fn wildcard_and_prefix_terms_expand_the_vocabulary() {
    let index = index_of(&[
        ("run", "run"),
        ("runs", "runs"),
        ("running", "running"),
        ("runner", "runner"),
        ("rust", "rust"),
    ]);

    assert_eq!(
        sorted_names(&index.query("run*").unwrap()),
        ["run", "runner", "running", "runs"]
    );
    assert_eq!(sorted_names(&index.query("r?n").unwrap()), ["run"]);
    assert_eq!(sorted_names(&index.query("ru*ing").unwrap()), ["running"]);
    assert_eq!(sorted_names(&index.query("*ust").unwrap()), ["rust"]);
    assert_eq!(
        sorted_names(&index.query("ru* AND rust").unwrap()),
        ["rust"]
    );
    // An escaped star is not a wildcard.
    assert_eq!(sorted_names(&index.query("run\\*").unwrap()), ["run"]);

    let mut capped = Index::with_config(IndexConfig {
        max_expansions: 2,
        ..IndexConfig::default()
    });
    for word in ["run", "runs", "rust"] {
        capped.add_document(word, word, word).unwrap();
    }
    assert_eq!(capped.query("run*").unwrap().len(), 2);

    let mut fielded = Index::new();
    fielded
        .add_document_with_fields("a", "a", "", &[("subject", "running")])
        .unwrap();
    assert_eq!(fielded.query("subject:run*").unwrap().len(), 1);
    assert!(fielded.query("subject:rust*").unwrap().is_empty());
}

#[test]
fn fuzzy_terms_match_within_edit_distance() {
    let index = index_of(&[
        ("rust", "rust"),
        ("dust", "dust"),
        ("crust", "crust"),
        ("trust", "trust"),
        ("run", "run"),
        ("runs", "runs"),
    ]);

    let one = sorted_names(&index.query("rust~1").unwrap());
    assert_eq!(one, ["crust", "dust", "rust", "trust"]);
    let two = sorted_names(&index.query("rust~2").unwrap());
    assert!(two.len() > one.len());
    assert!(two.contains(&"run".to_string()));
    assert!(two.contains(&"runs".to_string()));

    // Distances outside 1..=2 are rejected, not clamped silently.
    assert!(index.query("rust~0").is_err());
    assert!(index.query("rust~3").is_err());
    assert!(index.query("~1").is_err());

    let mut fielded = Index::new();
    fielded
        .add_document_with_fields("a", "a", "", &[("subject", "rust")])
        .unwrap();
    assert_eq!(fielded.query("subject:rust~1").unwrap().len(), 1);
    assert!(fielded.query("subject:zebra~1").unwrap().is_empty());
}

#[test]
fn escaped_special_characters_are_literal() {
    let index = index_of(&[("doc", "foo bar run")]);

    // An escaped colon does not start a field.
    assert_eq!(index.query("foo\\:bar").unwrap().len(), 1);
    // An escaped wildcard is an exact term.
    assert_eq!(index.query("run\\*").unwrap().len(), 1);
    // Escaped quotes stay inside a phrase.
    assert_eq!(index.query("\"foo \\\"bar\\\"\"").unwrap().len(), 1);
    // Escaped parentheses and brackets are text, not grouping.
    assert_eq!(index.query("\\(foo\\)").unwrap().len(), 1);
    assert_eq!(index.query("\\[foo").unwrap().len(), 1);
    // A trailing escape is kept literally and does not panic.
    assert!(index.query("run\\").is_ok());
}

fn numeric_index() -> Index {
    let mut index = Index::new();
    let documents = [
        ("small", 50u64, 1_700_000_000i64),
        ("mid", 150, 1_700_000_050),
        ("edge", 500, 1_700_000_100),
        ("large", 1000, 1_700_000_200),
    ];
    for (name, size, time) in documents {
        index
            .add_document_with_options(
                name,
                name,
                "",
                DocumentOptions::new()
                    .field("size", size.to_string())
                    .field("time", time.to_string())
                    .field("ratio", "1.5"),
            )
            .unwrap();
    }
    index
}

#[test]
fn range_queries_filter_numeric_fields() {
    let index = numeric_index();

    assert_eq!(
        sorted_names(&index.query("size:[100 TO 500]").unwrap()),
        ["edge", "mid"]
    );
    assert_eq!(
        sorted_names(&index.query("size:{100 TO 500}").unwrap()),
        ["mid"]
    );
    assert_eq!(
        sorted_names(&index.query("size:[100 TO *]").unwrap()),
        ["edge", "large", "mid"]
    );
    assert_eq!(
        sorted_names(&index.query("size:[* TO 100]").unwrap()),
        ["small"]
    );
    assert_eq!(
        sorted_names(&index.query("time:[1700000050 TO 1700000100]").unwrap()),
        ["edge", "mid"]
    );
    assert_eq!(index.query("size:[1000 TO 2000]").unwrap().len(), 1);
    assert_eq!(index.query("ratio:[1 TO 2]").unwrap().len(), 4);
    // `length` is a built-in numeric attribute (all documents have empty text).
    assert_eq!(index.query("length:[0 TO 0]").unwrap().len(), 4);

    for bad in [
        "size:[100 TO]",
        "size:[100 500]",
        "size:[a TO b]",
        "size:[100 TO 500",
        "size:[]",
        "[100 TO 500]",
    ] {
        assert!(index.query(bad).is_err(), "expected an error for {bad:?}");
    }

    let mut numbers = Index::new();
    numbers
        .add_document_with_options("n", "n", "", DocumentOptions::new().field("value", "-5"))
        .unwrap();
    assert_eq!(numbers.query("value:[-10 TO 0]").unwrap().len(), 1);
    assert!(numbers.query("value:[0 TO 10]").unwrap().is_empty());
}

#[test]
fn query_parse_returns_a_typed_ast() {
    assert_eq!(
        Query::parse("subject:foo AND run*").unwrap(),
        Query::And(
            Box::new(Query::Field {
                field: "subject".to_string(),
                query: Box::new(Query::Term("foo".to_string())),
            }),
            Box::new(Query::Wildcard("run*".to_string())),
        )
    );
    assert_eq!(
        Query::parse("size:[100 TO 500]").unwrap(),
        Query::Range {
            field: "size".to_string(),
            lower: Bound::Included("100".to_string()),
            upper: Bound::Included("500".to_string()),
        }
    );
    assert_eq!(
        Query::parse("title:\"a b\"").unwrap(),
        Query::Field {
            field: "title".to_string(),
            query: Box::new(Query::Phrase(vec!["a".to_string(), "b".to_string()])),
        }
    );
    assert_eq!(
        Query::parse("colour~2").unwrap(),
        Query::Fuzzy {
            term: "colour".to_string(),
            distance: 2,
        }
    );
    // The existing free function keeps producing the same AST.
    assert_eq!(
        Query::parse("red OR blue AND green").unwrap(),
        parse_query("red OR blue AND green").unwrap()
    );
}

#[test]
fn query_parse_reports_error_positions() {
    match Query::parse("alpha AND") {
        Err(QueryError::At { position, kind }) => {
            assert_eq!(position, "alpha AND".len());
            assert_eq!(*kind, QueryError::DanglingOperator("AND".to_string()));
        }
        other => panic!("expected a positioned error, got {other:?}"),
    }
    match Query::parse("(alpha") {
        Err(QueryError::At { position, kind }) => {
            assert_eq!(position, "(alpha".len());
            assert_eq!(*kind, QueryError::UnbalancedParenthesis);
        }
        other => panic!("expected a positioned error, got {other:?}"),
    }
    match Query::parse("alpha )") {
        Err(QueryError::At { position, kind }) => {
            assert_eq!(position, 6);
            assert_eq!(*kind, QueryError::UnbalancedParenthesis);
        }
        other => panic!("expected a positioned error, got {other:?}"),
    }
    match Query::parse("size:[1 TO nope]") {
        Err(QueryError::At { position, kind }) => {
            assert_eq!(position, 0);
            assert!(matches!(*kind, QueryError::InvalidRange(_)));
        }
        other => panic!("expected a positioned error, got {other:?}"),
    }
    // Positions are byte offsets inside the input.
    match Query::parse("\"unterminated") {
        Err(QueryError::At { position, kind }) => {
            assert_eq!(position, 0);
            assert_eq!(*kind, QueryError::UnterminatedPhrase);
        }
        other => panic!("expected a positioned error, got {other:?}"),
    }
}

#[test]
fn phrase_and_field_boosts_raise_scores() {
    let mut plain = Index::new();
    plain.add_document("doc", "doc", "quick brown fox").unwrap();
    let plain_term = plain.query("quick").unwrap()[0].score;
    let plain_phrase = plain.query("\"quick brown\"").unwrap()[0].score;
    assert!(plain_phrase > plain_term);

    let mut boosted = Index::with_config(IndexConfig {
        phrase_boost: 4.0,
        ..IndexConfig::default()
    });
    boosted
        .add_document("doc", "doc", "quick brown fox")
        .unwrap();
    assert!(boosted.query("\"quick brown\"").unwrap()[0].score > plain_phrase);

    let mut fielded = Index::with_config(IndexConfig {
        field_boosts: [("subject".to_string(), 3.0)].into_iter().collect(),
        ..IndexConfig::default()
    });
    fielded
        .add_document_with_fields("doc", "doc", "rust body", &[("subject", "rust")])
        .unwrap();
    assert!(
        fielded.query("subject:rust").unwrap()[0].score > fielded.query("rust").unwrap()[0].score
    );
}

#[test]
fn results_sort_by_score_time_and_offset() {
    let mut index = Index::new();
    index
        .add_document_with_options(
            "old",
            "old",
            "common",
            DocumentOptions::new().time(100).offset(30),
        )
        .unwrap();
    index
        .add_document_with_options(
            "new",
            "new",
            "common",
            DocumentOptions::new().time(300).offset(10),
        )
        .unwrap();
    index
        .add_document_with_options(
            "mid",
            "mid",
            "common",
            DocumentOptions::new().time(200).offset(20),
        )
        .unwrap();
    index
        .add_document_with_options("none", "none", "common", DocumentOptions::new())
        .unwrap();

    let query = Query::parse("common").unwrap();
    assert_eq!(
        names(&index.search_sorted(&query, SortBy::Time)),
        ["new", "mid", "old", "none"]
    );
    assert_eq!(
        names(&index.search_sorted(&query, SortBy::Offset)),
        ["new", "mid", "old", "none"]
    );
    let scored: Vec<usize> = index
        .search(&query)
        .iter()
        .map(|hit| hit.document)
        .collect();
    let explicit: Vec<usize> = index
        .search_with(&query, SearchOptions::new().sort_by(SortBy::Score))
        .iter()
        .map(|hit| hit.document)
        .collect();
    assert_eq!(scored, explicit);
}

#[test]
fn incremental_updates_keep_postings_and_lengths_consistent() {
    let mut index = Index::new();
    let a = index
        .add_document_with_fields("a", "a", "alpha beta", &[("subject", "old")])
        .unwrap();
    let b = index.add_document("b", "b", "beta gamma").unwrap();
    assert_eq!(index.document(a).unwrap().length, 2);

    assert!(index.remove_document(a));
    assert_eq!(index.len(), 1);
    assert!(index.postings("alpha").is_empty());
    assert!(index.field_postings("subject", "old").is_empty());

    let c = index
        .add_document_with_fields("c", "c", "gamma delta delta", &[("subject", "new")])
        .unwrap();
    assert_eq!(c, a);
    assert_eq!(index.document(c).unwrap().length, 3);
    assert_eq!(
        index
            .postings("gamma")
            .iter()
            .map(|posting| posting.document)
            .collect::<Vec<_>>(),
        vec![c, b]
    );
    // No stale postings or field values from the document that used the slot.
    assert!(index.postings("alpha").is_empty());
    assert!(index.field_postings("subject", "old").is_empty());
    assert_eq!(index.field_postings("subject", "new")[0].document, c);
    for term in index.terms() {
        for posting in index.postings(term) {
            assert!(index.document(posting.document).is_some());
        }
    }
    assert_eq!(index.query("delta").unwrap()[0].document, c);
}

#[test]
fn index_round_trips_through_the_text_format() {
    let mut index = Index::with_config(IndexConfig {
        tokenizer: Tokenizer {
            stem: true,
            ..Tokenizer::default()
        },
        phrase_boost: 3.0,
        field_boosts: [("subject".to_string(), 2.0)].into_iter().collect(),
        ..IndexConfig::default()
    });
    index
        .add_document_with_options(
            "a",
            "first",
            "running fast",
            DocumentOptions::new()
                .field("subject", "runner")
                .offset(12)
                .time(1_700_000_000),
        )
        .unwrap();
    index.add_document("b", "second", "walked home").unwrap();

    let text = index.to_text();
    let loaded = Index::from_text(&text).expect("valid index text");
    assert_eq!(loaded.len(), index.len());
    assert_eq!(loaded.term_count(), index.term_count());
    assert_eq!(loaded.config(), index.config());
    let first = loaded.document(0).unwrap();
    assert_eq!(first.name, "first");
    assert_eq!(first.offset, Some(12));
    assert_eq!(first.time, Some(1_700_000_000));
    assert_eq!(
        first.fields.get("subject").map(String::as_str),
        Some("runner")
    );
    let original_hits = index.query("run").unwrap();
    let loaded_hits = loaded.query("run").unwrap();
    assert_eq!(original_hits.len(), loaded_hits.len());
    assert_eq!(original_hits[0].name, loaded_hits[0].name);
    assert_eq!(original_hits[0].matches, loaded_hits[0].matches);
    assert_eq!(original_hits[0].score, loaded_hits[0].score);

    let dir = TempDir::new("save");
    let path = dir.0.join("index.hxi");
    index.save(&path).unwrap();
    let from_file = Index::load(&path).unwrap();
    assert_eq!(from_file.len(), index.len());
    assert_eq!(from_file.query("home").unwrap()[0].name, "second");
}

#[test]
fn index_text_validation_rejects_corrupt_files() {
    let mut index = Index::new();
    index.add_document("a", "a", "alpha beta").unwrap();
    index.add_document("b", "b", "gamma").unwrap();
    let good = index.to_text();
    assert!(Index::from_text(&good).is_ok());

    let mut duplicate = good.replace("terms 3", "terms 4");
    duplicate.push_str("term alpha 1 0 1 0\n");
    let corrupt = [
        String::new(),
        good.replace("hexcraft-index 1", "hexcraft-index 2"),
        good.replace("docs 2", "docs 3"),
        good.replace("terms 3", "terms 99"),
        good.replace("term alpha 1 0 1 0", "term alpha 1 9 1 0"),
        good.replace("term alpha 1 0 1 0", "term alpha 1 0 2 1 0"),
        good.replace("term alpha 1 0 1 0", "term alpha 1 0 1 99"),
        good.replace(" max_expansions=256", ""),
        good.replace("doc 0 a a 2 - - 0", "doc 0 a\\ a 2 - - 0"),
        format!("{good}trailing\n"),
        good[..good.len() / 2].to_string(),
        duplicate,
    ];
    for text in corrupt {
        assert!(
            Index::from_text(&text).is_err(),
            "expected an error for {text:?}"
        );
    }
}

#[test]
fn caps_bound_query_length_expansions_and_postings() {
    let mut short = Index::with_config(IndexConfig {
        max_query_chars: 8,
        ..IndexConfig::default()
    });
    short.add_document("a", "a", "alpha").unwrap();
    assert_eq!(short.query("alpha beta").unwrap_err(), QueryError::TooLong);
    assert_eq!(short.query("alpha").unwrap().len(), 1);

    let mut postings = Index::with_config(IndexConfig {
        max_postings_per_term: 1,
        ..IndexConfig::default()
    });
    postings.add_document("a", "a", "common").unwrap();
    postings.add_document("b", "b", "common").unwrap();
    assert_eq!(postings.postings("common").len(), 1);
    assert_eq!(postings.query("common").unwrap().len(), 1);

    let mut expansions = Index::with_config(IndexConfig {
        max_expansions: 2,
        ..IndexConfig::default()
    });
    for word in ["aa", "ab", "ac"] {
        expansions.add_document(word, word, word).unwrap();
    }
    assert_eq!(expansions.query("a*").unwrap().len(), 2);
    assert_eq!(expansions.query("a~1").unwrap().len(), 2);

    let mut terms = Index::with_config(IndexConfig {
        max_terms: 1,
        ..IndexConfig::default()
    });
    terms
        .add_document_with_fields("a", "a", "body", &[("subject", "field")])
        .unwrap();
    assert_eq!(terms.term_count(), 1);
    assert_eq!(terms.postings("body").len(), 1);
    assert!(terms.field_postings("subject", "field").is_empty());
}

#[test]
fn query_parsing_never_panics_on_hostile_input() {
    let pieces = [
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        ":",
        "\"",
        "\\",
        "*",
        "?",
        "~",
        "-",
        "+",
        "AND",
        "OR",
        "NOT",
        "NEAR/",
        "NEAR/0",
        "NEAR/999999999999999999999",
        "foo",
        "ä",
        " ",
        "\0",
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..500 {
        let mut input = String::new();
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let count = (state % 12) as usize + 1;
        for _ in 0..count {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            input.push_str(pieces[(state >> 33) as usize % pieces.len()]);
        }
        let _ = Query::parse(&input);
        let index = Index::new();
        let _ = index.query(&input);
        for end in [0, 1, input.len() / 2, input.len().saturating_sub(1)] {
            let mut cut = end.min(input.len());
            while !input.is_char_boundary(cut) {
                cut -= 1;
            }
            let _ = Query::parse(&input[..cut]);
        }
    }
}

#[test]
fn incremental_document_parts_keep_absolute_positions() {
    let mut index = Index::new();
    let mut builder = index
        .begin_document("big", "big", DocumentOptions::new())
        .unwrap();
    assert_eq!(index.add_document_part(&mut builder, "alpha beta"), 2);
    assert_eq!(index.add_document_part(&mut builder, "gamma delta"), 2);
    assert_eq!(index.document_position(&builder), 4);
    index.finish_document(builder);

    let positions = |term: &str| -> Vec<usize> {
        index
            .postings(term)
            .iter()
            .flat_map(|posting| posting.positions.clone())
            .collect()
    };
    assert_eq!(positions("alpha"), [0]);
    assert_eq!(positions("beta"), [1]);
    assert_eq!(positions("gamma"), [2]);
    assert_eq!(positions("delta"), [3]);
    // A phrase across the part boundary still matches.
    assert_eq!(index.query("\"beta gamma\"").unwrap().len(), 1);
    assert_eq!(index.document(0).unwrap().length, 4);
}

#[test]
fn incremental_document_is_queryable_while_partial() {
    let mut index = Index::new();
    let mut builder = index
        .begin_document("live", "live", DocumentOptions::new())
        .unwrap();
    index.add_document_part(&mut builder, "alpha");
    assert_eq!(index.query("alpha").unwrap().len(), 1);
    assert!(index.query("beta").unwrap().is_empty());
    index.add_document_part(&mut builder, "beta");
    assert_eq!(index.query("beta").unwrap().len(), 1);
    assert_eq!(index.document(0).unwrap().length, 2);
    index.finish_document(builder);
}

#[test]
fn incremental_document_respects_document_and_token_caps() {
    let mut index = Index::with_config(IndexConfig {
        tokenizer: Tokenizer {
            max_tokens: 2,
            ..Tokenizer::default()
        },
        max_documents: 1,
        ..IndexConfig::default()
    });
    let mut builder = index
        .begin_document("a", "a", DocumentOptions::new())
        .unwrap();
    assert_eq!(
        index.add_document_part(&mut builder, "one two three four"),
        2
    );
    assert_eq!(index.add_document_part(&mut builder, "five six"), 0);
    assert_eq!(index.document_position(&builder), 2);
    index.finish_document(builder);
    assert!(
        index
            .begin_document("b", "b", DocumentOptions::new())
            .is_none()
    );
    assert!(index.postings("three").is_empty());
    assert!(!index.postings("two").is_empty());
}

#[test]
fn tokenize_from_offsets_positions() {
    let tokenizer = Tokenizer::default();
    let tokens = tokenizer.tokenize_from("one two", 10);
    assert_eq!(
        tokens
            .iter()
            .map(|token| (token.term.as_str(), token.position))
            .collect::<Vec<_>>(),
        [("one", 10), ("two", 11)]
    );
}
