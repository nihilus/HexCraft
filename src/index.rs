//! Full-text indexing over documents with boolean, phrase, proximity, field,
//! wildcard, fuzzy and numeric range queries.
//!
//! An [`Index`] keeps one posting list per term: documents in ascending order,
//! each with the sorted token positions where the term occurs. Positions make
//! phrase (`"two words"`) and proximity (`a NEAR/3 b`) queries possible, and
//! per-document lengths feed the relevance score of every [`Hit`]: TF-IDF by
//! default, or Okapi BM25 ([`Ranking`]). With [`Tokenizer::stem`], terms are
//! folded with a compact Porter stemmer so inflected forms match each other.
//!
//! Terms indexed from a named field (see [`Index::add_document_with_options`])
//! are stored under `field\0term` keys, so [`Index::postings`] keeps returning
//! the default field's list while `subject:foo`, `subject:"bar baz"` and
//! `size:[100 TO 500]` address the others. `run*` expands a prefix or glob
//! pattern and `colour~1` a fuzzy term, both bounded by
//! [`IndexConfig::max_expansions`]. An index can be written to and read from a
//! compact text format with [`Index::save`] and [`Index::load`].

use crate::encoding::TextEncoding;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

/// Separates a field name from a term in the internal posting key.
const FIELD_SEPARATOR: char = '\0';

/// Maximum edit distance a fuzzy term may ask for.
pub const MAX_FUZZY_DISTANCE: usize = 2;

/// One indexed token: the folded term, its token position in the document and
/// the byte range it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub term: String,
    pub position: usize,
    pub start: usize,
    pub end: usize,
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    text.chars().take(max).collect()
}

/// Whether a folded term looks like a whole number of hex bytes, such as
/// `deadbeef`, so it can also be indexed as the hex term `0xdeadbeef`.
fn is_hex_word(term: &str) -> bool {
    term.len() >= 4
        && term.len().is_multiple_of(2)
        && term.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Splits text into folded word terms and records their positions.
///
/// A word is a maximal run of letters, digits and underscores. Positions count
/// every word, including words too short to be indexed, so a phrase never
/// matches across a skipped word. With [`Tokenizer::hex_terms`], a word that is
/// a whole number of hex bytes is indexed under its `0x` form as well.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tokenizer {
    /// Words shorter than this many characters are not indexed.
    pub min_length: usize,
    /// Longer terms are truncated to this many characters.
    pub max_length: usize,
    /// Upper bound on the words a document contributes and on its length.
    pub max_tokens: usize,
    /// Also index hex byte sequences as `0x...` terms.
    pub hex_terms: bool,
    /// Fold terms with a compact Porter stemmer, at index and query time, so
    /// `running`, `runs` and `run` all match. Only ASCII letter words are
    /// stemmed; hex terms are still indexed under their exact `0x` form.
    pub stem: bool,
}

impl Default for Tokenizer {
    fn default() -> Self {
        Self {
            min_length: 1,
            max_length: 64,
            max_tokens: 1_000_000,
            hex_terms: false,
            stem: false,
        }
    }
}

impl Tokenizer {
    pub fn tokenize(&self, text: &str) -> Vec<Token> {
        self.tokenize_measured(text).0
    }

    /// Tokenize `text` with positions starting at `start`, for text that is
    /// read and indexed in parts.
    pub fn tokenize_from(&self, text: &str, start: usize) -> Vec<Token> {
        let mut tokens = self.tokenize(text);
        for token in &mut tokens {
            token.position = token.position.saturating_add(start);
        }
        tokens
    }

    /// Tokens plus the document length (the number of word positions seen).
    fn tokenize_measured(&self, text: &str) -> (Vec<Token>, usize) {
        let mut tokens = Vec::new();
        let mut position = 0;
        let mut word = String::new();
        let mut word_start = 0;
        for (offset, c) in text.char_indices() {
            if is_word_char(c) {
                if word.is_empty() {
                    word_start = offset;
                }
                word.push(c);
            } else if !word.is_empty() {
                self.push_word(&mut tokens, &mut position, &word, word_start, offset);
                word.clear();
                if tokens.len() >= self.max_tokens {
                    return (tokens, position);
                }
            }
        }
        if !word.is_empty() {
            self.push_word(&mut tokens, &mut position, &word, word_start, text.len());
        }
        (tokens, position)
    }

    fn push_word(
        &self,
        tokens: &mut Vec<Token>,
        position: &mut usize,
        word: &str,
        start: usize,
        end: usize,
    ) {
        if *position >= self.max_tokens {
            return;
        }
        let slot = *position;
        *position += 1;
        let folded: String = word.chars().flat_map(char::to_lowercase).collect();
        if folded.chars().count() < self.min_length {
            return;
        }
        let term = truncate_chars(&folded, self.max_length);
        let indexed = if self.stem {
            stem_term(&term)
        } else {
            term.clone()
        };
        tokens.push(Token {
            term: indexed,
            position: slot,
            start,
            end,
        });
        if self.hex_terms && is_hex_word(&term) {
            tokens.push(Token {
                term: format!("0x{term}"),
                position: slot,
                start,
                end,
            });
        }
    }
}

/// Whether a byte is a vowel in the Porter sense. `y` is a vowel only when
/// the byte before it is a consonant; `previous` carries that state.
fn is_vowel(byte: u8, previous: Option<bool>) -> bool {
    match byte {
        b'a' | b'e' | b'i' | b'o' | b'u' => true,
        b'y' => matches!(previous, Some(false)),
        _ => false,
    }
}

/// Porter's measure of a word: the number of vowel-consonant sequences.
fn measure(word: &[u8]) -> usize {
    let mut count = 0;
    let mut previous: Option<bool> = None;
    for &byte in word {
        let vowel = is_vowel(byte, previous);
        if !vowel && previous == Some(true) {
            count += 1;
        }
        previous = Some(vowel);
    }
    count
}

fn contains_vowel(word: &[u8]) -> bool {
    let mut previous: Option<bool> = None;
    for &byte in word {
        let vowel = is_vowel(byte, previous);
        if vowel {
            return true;
        }
        previous = Some(vowel);
    }
    false
}

/// Whether the word ends in consonant-vowel-consonant, with the final
/// consonant not one of `w`, `x` or `y`.
fn ends_cvc(word: &[u8]) -> bool {
    let len = word.len();
    if len < 3 || matches!(word[len - 1], b'w' | b'x' | b'y') {
        return false;
    }
    let (mut first, mut second, mut third) = (false, false, false);
    let mut previous: Option<bool> = None;
    for (index, &byte) in word.iter().enumerate() {
        let vowel = is_vowel(byte, previous);
        if index + 3 >= len {
            first = second;
            second = third;
            third = vowel;
        }
        previous = Some(vowel);
    }
    !first && second && !third
}

fn ends_double_consonant(word: &[u8]) -> bool {
    let len = word.len();
    len >= 2
        && word[len - 1] == word[len - 2]
        && !matches!(word[len - 1], b'a' | b'e' | b'i' | b'o' | b'u')
}

fn step1a(word: &mut Vec<u8>) {
    if word.ends_with(b"sses") || word.ends_with(b"ies") {
        word.truncate(word.len() - 2);
    } else if word.ends_with(b"s") && !word.ends_with(b"ss") {
        word.pop();
    }
}

fn step1b(word: &mut Vec<u8>) {
    if word.ends_with(b"eed") {
        if measure(&word[..word.len() - 3]) > 0 {
            word.pop();
        }
        return;
    }
    let removed = if word.ends_with(b"ed") && contains_vowel(&word[..word.len() - 2]) {
        word.truncate(word.len() - 2);
        true
    } else if word.ends_with(b"ing") && contains_vowel(&word[..word.len() - 3]) {
        word.truncate(word.len() - 3);
        true
    } else {
        false
    };
    if !removed {
        return;
    }
    if word.ends_with(b"at") || word.ends_with(b"bl") || word.ends_with(b"iz") {
        word.push(b'e');
    } else if ends_double_consonant(word) {
        if !matches!(word.last().copied(), Some(b'l' | b's' | b'z')) {
            word.pop();
        }
    } else if measure(word) == 1 && ends_cvc(word) {
        word.push(b'e');
    }
}

fn step1c(word: &mut [u8]) {
    if word.ends_with(b"y") && contains_vowel(&word[..word.len() - 1]) {
        let last = word.len() - 1;
        word[last] = b'i';
    }
}

const STEP2: &[(&[u8], &[u8])] = &[
    (b"ational", b"ate"),
    (b"tional", b"tion"),
    (b"enci", b"ence"),
    (b"anci", b"ance"),
    (b"izer", b"ize"),
    (b"bli", b"ble"),
    (b"alli", b"al"),
    (b"entli", b"ent"),
    (b"eli", b"e"),
    (b"ousli", b"ous"),
    (b"ization", b"ize"),
    (b"ation", b"ate"),
    (b"ator", b"ate"),
    (b"alism", b"al"),
    (b"iveness", b"ive"),
    (b"fulness", b"ful"),
    (b"ousness", b"ous"),
    (b"aliti", b"al"),
    (b"iviti", b"ive"),
    (b"biliti", b"ble"),
    (b"logi", b"log"),
];

const STEP3: &[(&[u8], &[u8])] = &[
    (b"icate", b"ic"),
    (b"ative", b""),
    (b"alize", b"al"),
    (b"iciti", b"ic"),
    (b"ical", b"ic"),
    (b"ful", b""),
    (b"ness", b""),
];

const STEP4: &[(&[u8], &[u8])] = &[
    (b"al", b""),
    (b"ance", b""),
    (b"ence", b""),
    (b"er", b""),
    (b"ic", b""),
    (b"able", b""),
    (b"ible", b""),
    (b"ant", b""),
    (b"ement", b""),
    (b"ment", b""),
    (b"ent", b""),
    (b"ou", b""),
    (b"ism", b""),
    (b"ate", b""),
    (b"iti", b""),
    (b"ous", b""),
    (b"ive", b""),
    (b"ize", b""),
];

fn apply_table(word: &mut Vec<u8>, table: &[(&[u8], &[u8])], minimum_measure: usize) {
    for &(suffix, replacement) in table {
        if !word.ends_with(suffix) {
            continue;
        }
        let stem = word.len() - suffix.len();
        if measure(&word[..stem]) >= minimum_measure {
            word.truncate(stem);
            word.extend_from_slice(replacement);
        }
        return;
    }
}

fn step4(word: &mut Vec<u8>) {
    if word.ends_with(b"ion") {
        let stem = word.len() - 3;
        if stem > 0 && matches!(word[stem - 1], b's' | b't') && measure(&word[..stem]) > 1 {
            word.truncate(stem);
        }
        return;
    }
    apply_table(word, STEP4, 2);
}

fn step5a(word: &mut Vec<u8>) {
    if word.last() != Some(&b'e') {
        return;
    }
    let stem = &word[..word.len() - 1];
    let m = measure(stem);
    if m > 1 || (m == 1 && !ends_cvc(stem)) {
        word.pop();
    }
}

fn step5b(word: &mut Vec<u8>) {
    if measure(word) > 1 && ends_double_consonant(word) && word.last() == Some(&b'l') {
        word.pop();
    }
}

/// Compact Porter stemmer for ASCII letter words. Anything else (digits,
/// underscores, non-ASCII letters) is returned unchanged.
fn stem_term(term: &str) -> String {
    if term.len() < 3 || !term.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return term.to_owned();
    }
    let mut word: Vec<u8> = term.bytes().map(|byte| byte.to_ascii_lowercase()).collect();
    step1a(&mut word);
    step1b(&mut word);
    step1c(&mut word);
    apply_table(&mut word, STEP2, 1);
    apply_table(&mut word, STEP3, 1);
    step4(&mut word);
    step5a(&mut word);
    step5b(&mut word);
    word.into_iter().map(char::from).collect()
}

/// One document's entry in a term's posting list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Posting {
    pub document: usize,
    /// Sorted token positions where the term occurs in the document.
    pub positions: Vec<usize>,
}

/// One entry of the document table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    /// Internal document number, as returned by [`Index::add_document`].
    pub id: usize,
    /// Identifier supplied by the caller (a path, a case item id, ...).
    pub external_id: String,
    /// Display name, usually the file name.
    pub name: String,
    /// Number of word positions the document's main text contributed.
    pub length: usize,
    /// Tombstoned documents stay in the table until their slot is reused.
    pub removed: bool,
    /// Named values stored with the document. Names are folded to lower
    /// case; each value was also indexed as text under its field name.
    pub fields: BTreeMap<String, String>,
    /// Byte offset of the document in its source, when the caller knows it.
    pub offset: Option<u64>,
    /// Timestamp of the document, when the caller knows it.
    pub time: Option<i64>,
}

/// A document being added in parts, from [`Index::begin_document`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentBuilder {
    document: usize,
    /// Next token position, so positions stay absolute across parts.
    position: usize,
}

/// Optional metadata for [`Index::add_document_with_options`].
///
/// Field names are folded to lower case and must consist of letters, digits,
/// `_`, `-` or `.`; other names are ignored. Every field value is indexed as
/// text under the field name and kept verbatim for range queries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DocumentOptions {
    pub fields: BTreeMap<String, String>,
    /// Byte offset in the source, used by [`SortBy::Offset`].
    pub offset: Option<u64>,
    /// Timestamp, used by [`SortBy::Time`].
    pub time: Option<i64>,
}

impl DocumentOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn field(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.insert(name.into(), value.into());
        self
    }

    pub fn offset(mut self, offset: u64) -> Self {
        self.offset = Some(offset);
        self
    }

    pub fn time(mut self, time: i64) -> Self {
        self.time = Some(time);
        self
    }
}

/// Limits and tokenizer settings for an [`Index`].
#[derive(Clone, Debug, PartialEq)]
pub struct IndexConfig {
    pub tokenizer: Tokenizer,
    /// Maximum number of document slots (live plus tombstoned).
    pub max_documents: usize,
    /// Maximum number of distinct terms kept in the index. Terms beyond the
    /// cap are not indexed; their documents and positions are still counted.
    pub max_terms: usize,
    /// Maximum number of hits a query returns.
    pub max_results: usize,
    /// Maximum nesting of parentheses and NOT chains in a query.
    pub max_query_depth: usize,
    /// Maximum number of lexical tokens in a query.
    pub max_query_tokens: usize,
    /// Maximum query length in bytes.
    pub max_query_chars: usize,
    /// Maximum terms one wildcard or fuzzy term expands to.
    pub max_expansions: usize,
    /// Maximum entries in one term's posting list.
    pub max_postings_per_term: usize,
    /// Score multiplier for terms matched by a phrase.
    pub phrase_boost: f64,
    /// Score multiplier per field, applied to `field:...` queries.
    pub field_boosts: BTreeMap<String, f64>,
    /// How [`Index::search`] scores hits.
    pub ranking: Ranking,
}

impl Default for IndexConfig {
    fn default() -> Self {
        Self {
            tokenizer: Tokenizer::default(),
            max_documents: 100_000,
            max_terms: 1_000_000,
            max_results: 1_000,
            max_query_depth: 64,
            max_query_tokens: 4_096,
            max_query_chars: 65_536,
            max_expansions: 256,
            max_postings_per_term: 1_000_000,
            phrase_boost: 2.0,
            field_boosts: BTreeMap::new(),
            ranking: Ranking::default(),
        }
    }
}

/// How [`Index::search`] scores a matching document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ranking {
    /// Term frequency times inverse document frequency, normalized by the
    /// square root of the document length.
    #[default]
    TfIdf,
    /// Okapi BM25 with `k1 = 1.2` and `b = 0.75`, saturating term frequency
    /// and normalizing by the average document length.
    Bm25,
}

/// How [`Index::search_with`] orders results.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortBy {
    /// Highest relevance first.
    #[default]
    Score,
    /// Newest [`Document::time`] first; documents without one last.
    Time,
    /// Lowest [`Document::offset`] first; documents without one last.
    Offset,
}

/// Options for [`Index::search_with`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchOptions {
    pub sort_by: SortBy,
}

impl SearchOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sort_by(mut self, sort_by: SortBy) -> Self {
        self.sort_by = sort_by;
        self
    }
}

/// BM25 term-frequency saturation.
const BM25_K1: f64 = 1.2;
/// BM25 document-length normalization.
const BM25_B: f64 = 0.75;

/// An inverted index over text documents.
#[derive(Clone, Debug, Default)]
pub struct Index {
    config: IndexConfig,
    postings: BTreeMap<String, Vec<Posting>>,
    documents: Vec<Document>,
    free: Vec<usize>,
    live: usize,
}

impl Index {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: IndexConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    pub fn with_tokenizer(tokenizer: Tokenizer) -> Self {
        Self::with_config(IndexConfig {
            tokenizer,
            ..IndexConfig::default()
        })
    }

    pub fn config(&self) -> &IndexConfig {
        &self.config
    }

    pub fn tokenizer(&self) -> &Tokenizer {
        &self.config.tokenizer
    }

    /// Index one document and return its document id, or `None` when the
    /// document limit is reached.
    pub fn add_document(
        &mut self,
        id: impl Into<String>,
        name: impl Into<String>,
        text: &str,
    ) -> Option<usize> {
        self.add_document_with_options(id, name, text, DocumentOptions::default())
    }

    /// Index one document with named fields, given as `(field, value)` pairs.
    pub fn add_document_with_fields(
        &mut self,
        id: impl Into<String>,
        name: impl Into<String>,
        text: &str,
        fields: &[(&str, &str)],
    ) -> Option<usize> {
        let mut options = DocumentOptions::default();
        for (field, value) in fields {
            options
                .fields
                .insert((*field).to_string(), (*value).to_string());
        }
        self.add_document_with_options(id, name, text, options)
    }

    /// Index one document with metadata: fields, offset and timestamp.
    pub fn add_document_with_options(
        &mut self,
        id: impl Into<String>,
        name: impl Into<String>,
        text: &str,
        options: DocumentOptions,
    ) -> Option<usize> {
        let (tokens, length) = self.config.tokenizer.tokenize_measured(text);
        self.insert_document(id.into(), name.into(), &tokens, length, options)
    }

    /// Index a file, reading it as UTF-8 when it is valid UTF-8, then by BOM,
    /// and as Latin-1 otherwise.
    pub fn add_file(&mut self, path: impl AsRef<Path>, bytes: &[u8]) -> Option<usize> {
        let path = path.as_ref();
        let text = decode_file(bytes);
        self.add_document(path_id(path), path_name(path), &text)
    }

    /// Index a file decoded with an explicitly chosen encoding.
    pub fn add_file_with_encoding(
        &mut self,
        path: impl AsRef<Path>,
        bytes: &[u8],
        encoding: TextEncoding,
    ) -> Option<usize> {
        let path = path.as_ref();
        let text = encoding.decode_text(bytes);
        self.add_document(path_id(path), path_name(path), &text)
    }

    fn insert_document(
        &mut self,
        id: String,
        name: String,
        tokens: &[Token],
        length: usize,
        options: DocumentOptions,
    ) -> Option<usize> {
        let document = match self.free.pop() {
            Some(slot) => slot,
            None if self.documents.len() < self.config.max_documents => self.documents.len(),
            None => return None,
        };
        let mut fields = BTreeMap::new();
        let mut field_tokens: Vec<(String, String, usize)> = Vec::new();
        for (field, value) in options.fields {
            let Some(field) = normalize_field(&field) else {
                continue;
            };
            let (tokens, _) = self.config.tokenizer.tokenize_measured(&value);
            for token in tokens {
                field_tokens.push((field.clone(), token.term, token.position));
            }
            fields.entry(field).or_insert(value);
        }
        let entry = Document {
            id: document,
            external_id: id,
            name,
            length,
            removed: false,
            fields,
            offset: options.offset,
            time: options.time,
        };
        if document < self.documents.len() {
            self.documents[document] = entry;
        } else {
            self.documents.push(entry);
        }
        for token in tokens {
            self.insert_token("", &token.term, document, token.position);
        }
        for (field, term, position) in field_tokens {
            self.insert_token(&field, &term, document, position);
        }
        self.live += 1;
        Some(document)
    }

    /// Start adding one document in parts, for text too large to hold at once.
    ///
    /// The document is live and queryable from here on. Feed it with
    /// [`Index::add_document_part`], whose token positions continue across
    /// parts, and complete it with [`Index::finish_document`]. Returns `None`
    /// when the document limit is reached.
    pub fn begin_document(
        &mut self,
        id: impl Into<String>,
        name: impl Into<String>,
        options: DocumentOptions,
    ) -> Option<DocumentBuilder> {
        let document = match self.free.pop() {
            Some(slot) => slot,
            None if self.documents.len() < self.config.max_documents => self.documents.len(),
            None => return None,
        };
        let mut fields = BTreeMap::new();
        let mut field_tokens: Vec<(String, String, usize)> = Vec::new();
        for (field, value) in options.fields {
            let Some(field) = normalize_field(&field) else {
                continue;
            };
            let (tokens, _) = self.config.tokenizer.tokenize_measured(&value);
            for token in tokens {
                field_tokens.push((field.clone(), token.term, token.position));
            }
            fields.entry(field).or_insert(value);
        }
        let entry = Document {
            id: document,
            external_id: id.into(),
            name: name.into(),
            length: 0,
            removed: false,
            fields,
            offset: options.offset,
            time: options.time,
        };
        if document < self.documents.len() {
            self.documents[document] = entry;
        } else {
            self.documents.push(entry);
        }
        for (field, term, position) in field_tokens {
            self.insert_token(&field, &term, document, position);
        }
        self.live += 1;
        Some(DocumentBuilder {
            document,
            position: 0,
        })
    }

    /// Index the next part of a document started with [`Index::begin_document`].
    ///
    /// Token positions continue where the previous part stopped, so they stay
    /// absolute over the whole document, and the document length grows with
    /// every part so queries see a partial document correctly. Returns the
    /// number of token positions the part added.
    pub fn add_document_part(&mut self, builder: &mut DocumentBuilder, text: &str) -> usize {
        let remaining = self
            .config
            .tokenizer
            .max_tokens
            .saturating_sub(builder.position);
        let tokenizer = Tokenizer {
            max_tokens: remaining,
            ..self.config.tokenizer.clone()
        };
        let (tokens, length) = tokenizer.tokenize_measured(text);
        for token in &tokens {
            self.insert_token(
                "",
                &token.term,
                builder.document,
                builder.position.saturating_add(token.position),
            );
        }
        builder.position = builder.position.saturating_add(length);
        if let Some(entry) = self.documents.get_mut(builder.document) {
            entry.length = builder.position;
        }
        length
    }

    /// Token positions added to the document so far.
    pub fn document_position(&self, builder: &DocumentBuilder) -> usize {
        builder.position
    }

    /// Complete a document started with [`Index::begin_document`]. Its parts
    /// are already indexed; this only ends the incremental session.
    pub fn finish_document(&mut self, builder: DocumentBuilder) {
        debug_assert!(self.documents.get(builder.document).is_some());
    }

    /// Add one term occurrence, respecting the term and posting caps.
    fn insert_token(&mut self, field: &str, term: &str, document: usize, position: usize) {
        let key = term_key(field, term);
        let posting_limit = self.config.max_postings_per_term;
        match self.postings.get_mut(&key) {
            Some(list) => match list.binary_search_by_key(&document, |posting| posting.document) {
                Ok(slot) => list[slot].positions.push(position),
                Err(slot) => {
                    if list.len() < posting_limit {
                        list.insert(
                            slot,
                            Posting {
                                document,
                                positions: vec![position],
                            },
                        );
                    }
                }
            },
            None => {
                if posting_limit > 0 && self.postings.len() < self.config.max_terms {
                    self.postings.insert(
                        key,
                        vec![Posting {
                            document,
                            positions: vec![position],
                        }],
                    );
                }
            }
        }
    }

    /// Tombstone a document and drop its postings. Returns false for an
    /// unknown or already removed document.
    pub fn remove_document(&mut self, document: usize) -> bool {
        match self.documents.get_mut(document) {
            Some(entry) if !entry.removed => entry.removed = true,
            _ => return false,
        }
        self.postings.retain(|_, list| {
            list.retain(|posting| posting.document != document);
            !list.is_empty()
        });
        self.free.push(document);
        self.live -= 1;
        true
    }

    /// Remove every live document with this external id and return how many
    /// were removed.
    pub fn remove_document_by_id(&mut self, id: &str) -> usize {
        let documents: Vec<usize> = self
            .documents
            .iter()
            .filter(|document| !document.removed && document.external_id == id)
            .map(|document| document.id)
            .collect();
        documents
            .into_iter()
            .filter(|&document| self.remove_document(document))
            .count()
    }

    pub fn documents(&self) -> impl Iterator<Item = &Document> {
        self.documents.iter().filter(|document| !document.removed)
    }

    pub fn document(&self, document: usize) -> Option<&Document> {
        self.documents
            .get(document)
            .filter(|document| !document.removed)
    }

    /// Terms of the default field, in sorted order.
    pub fn terms(&self) -> impl Iterator<Item = &str> {
        self.postings
            .keys()
            .filter(|key| !key.contains(FIELD_SEPARATOR))
            .map(String::as_str)
    }

    pub fn term_count(&self) -> usize {
        self.postings.len()
    }

    /// Terms indexed for one named field, in sorted order.
    pub fn field_terms<'a>(&'a self, field: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        let prefix = if field.is_empty() {
            String::new()
        } else {
            format!("{field}{FIELD_SEPARATOR}")
        };
        let range_prefix = prefix.clone();
        self.postings
            .range(prefix.clone()..)
            .take_while(move |(key, _)| key.starts_with(range_prefix.as_str()))
            .filter_map(move |(key, _)| {
                if field.is_empty() {
                    (!key.contains(FIELD_SEPARATOR)).then_some(key.as_str())
                } else {
                    key.strip_prefix(prefix.as_str())
                }
            })
    }

    /// The posting list of a term in the default field.
    pub fn postings(&self, term: &str) -> &[Posting] {
        self.postings
            .get(term)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// The posting list of a term in one named field.
    pub fn field_postings(&self, field: &str, term: &str) -> &[Posting] {
        self.postings
            .get(&term_key(field, term))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// Names of the fields stored on live documents, in sorted order.
    pub fn fields(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for document in &self.documents {
            if !document.removed {
                names.extend(document.fields.keys().cloned());
            }
        }
        names.into_iter().collect()
    }

    pub fn len(&self) -> usize {
        self.live
    }

    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    /// Parse and evaluate a query string.
    pub fn query(&self, input: &str) -> Result<Vec<Hit>, QueryError> {
        let query = self.parse_query(input)?;
        Ok(self.search(&query))
    }

    pub fn parse_query(&self, input: &str) -> Result<Query, QueryError> {
        parse_query_with(
            input,
            &self.config.tokenizer,
            self.config.max_query_depth,
            self.config.max_query_tokens,
            self.config.max_query_chars,
        )
    }

    /// Evaluate a parsed query and rank the matching documents.
    pub fn search(&self, query: &Query) -> Vec<Hit> {
        self.search_with(query, SearchOptions::default())
    }

    /// Evaluate a parsed query with explicit result options.
    pub fn search_with(&self, query: &Query, options: SearchOptions) -> Vec<Hit> {
        let evaluator = Evaluator::new(&self.postings, &self.documents, &self.config);
        let matches = evaluator.eval(query);
        let total = evaluator.live.len().max(1) as f64;
        let average_length = if evaluator.live.is_empty() {
            1.0
        } else {
            let sum: usize = evaluator
                .live
                .iter()
                .filter_map(|&document| self.documents.get(document))
                .map(|document| document.length)
                .sum();
            (sum as f64 / evaluator.live.len() as f64).max(1.0)
        };
        let mut hits = Vec::new();
        for (document, matched) in matches {
            let Some(entry) = self.document(document) else {
                continue;
            };
            let mut score = 0.0;
            let mut terms = Vec::new();
            for (term, positions) in &matched.terms {
                let df = self.postings.get(term).map_or(1, Vec::len).max(1) as f64;
                let tf = positions.len() as f64;
                let weight = matched.weights.get(term).copied().unwrap_or(1.0);
                score += weight
                    * match self.config.ranking {
                        Ranking::TfIdf => tf * (1.0 + total / df).ln(),
                        Ranking::Bm25 => {
                            let idf = (1.0 + (total - df + 0.5).max(0.0) / (df + 0.5)).ln();
                            let normalize = BM25_K1
                                * (1.0 - BM25_B + BM25_B * entry.length as f64 / average_length);
                            idf * tf * (BM25_K1 + 1.0) / (tf + normalize)
                        }
                    };
                terms.push((display_term(term), positions.clone()));
            }
            if self.config.ranking == Ranking::TfIdf {
                score /= (entry.length.max(1) as f64).sqrt();
            }
            hits.push(Hit {
                document,
                name: entry.name.clone(),
                score,
                matches: terms,
                time: entry.time,
                offset: entry.offset,
            });
        }
        hits.sort_by(|a, b| match options.sort_by {
            SortBy::Score => compare_score(a, b),
            SortBy::Time => compare_time(a, b).then_with(|| compare_score(a, b)),
            SortBy::Offset => compare_offset(a, b).then_with(|| compare_score(a, b)),
        });
        hits.truncate(self.config.max_results);
        hits
    }

    /// [`Index::search_with`] for one sort order.
    pub fn search_sorted(&self, query: &Query, sort_by: SortBy) -> Vec<Hit> {
        self.search_with(query, SearchOptions { sort_by })
    }
}

fn compare_score(a: &Hit, b: &Hit) -> Ordering {
    b.score
        .partial_cmp(&a.score)
        .unwrap_or(Ordering::Equal)
        .then_with(|| a.document.cmp(&b.document))
}

fn compare_time(a: &Hit, b: &Hit) -> Ordering {
    match (a.time, b.time) {
        (Some(left), Some(right)) => right.cmp(&left),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn compare_offset(a: &Hit, b: &Hit) -> Ordering {
    match (a.offset, b.offset) {
        (Some(left), Some(right)) => left.cmp(&right),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn decode_file(bytes: &[u8]) -> String {
    if std::str::from_utf8(bytes).is_ok() {
        return TextEncoding::Utf8.decode_text(bytes);
    }
    // Longest BOM first: the UTF-32 LE mark starts with the UTF-16 LE one.
    for encoding in [
        TextEncoding::Utf32Le,
        TextEncoding::Utf32Be,
        TextEncoding::Utf16Le,
        TextEncoding::Utf16Be,
    ] {
        if encoding.bom().is_some_and(|bom| bytes.starts_with(bom)) {
            return encoding.decode_text(bytes);
        }
    }
    TextEncoding::Latin1.decode(bytes)
}

fn path_id(path: &Path) -> String {
    path.display().to_string()
}

fn path_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path_id(path))
}

/// Default distance for a bare `NEAR` operator.
pub const DEFAULT_NEAR_DISTANCE: usize = 10;

/// One end of a numeric range query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bound {
    Unbounded,
    /// `>= value` for the lower end, `<= value` for the upper end.
    Included(String),
    /// `> value` for the lower end, `< value` for the upper end.
    Excluded(String),
}

/// A parsed query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    Term(String),
    Phrase(Vec<String>),
    And(Box<Query>, Box<Query>),
    Or(Box<Query>, Box<Query>),
    Not(Box<Query>),
    Near {
        left: Box<Query>,
        right: Box<Query>,
        distance: usize,
    },
    /// Restrict the inner query to one named field.
    Field {
        field: String,
        query: Box<Query>,
    },
    /// A glob over terms: `*` matches any run, `?` one character.
    Wildcard(String),
    /// Terms within `distance` edits of `term`.
    Fuzzy {
        term: String,
        distance: usize,
    },
    /// A numeric range over a document field.
    Range {
        field: String,
        lower: Bound,
        upper: Bound,
    },
}

/// Why a query string could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryError {
    Empty,
    UnbalancedParenthesis,
    UnterminatedPhrase,
    UnexpectedToken(String),
    DanglingOperator(String),
    InvalidNearDistance(String),
    InvalidField(String),
    InvalidRange(String),
    InvalidFuzzy(String),
    TooDeep,
    TooLong,
    /// A parse error with the byte position where it was detected.
    At {
        position: usize,
        kind: Box<QueryError>,
    },
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QueryError::Empty => write!(f, "empty query"),
            QueryError::UnbalancedParenthesis => write!(f, "unbalanced parentheses"),
            QueryError::UnterminatedPhrase => write!(f, "unterminated quoted phrase"),
            QueryError::UnexpectedToken(token) => write!(f, "unexpected {token}"),
            QueryError::DanglingOperator(operator) => {
                write!(f, "operator {operator} has no right operand")
            }
            QueryError::InvalidNearDistance(text) => {
                write!(f, "invalid NEAR distance in `{text}`")
            }
            QueryError::InvalidField(text) => write!(f, "invalid field name `{text}`"),
            QueryError::InvalidRange(text) => write!(f, "invalid range `{text}`"),
            QueryError::InvalidFuzzy(text) => write!(f, "invalid fuzzy term `{text}`"),
            QueryError::TooDeep => write!(f, "query nests too deeply"),
            QueryError::TooLong => write!(f, "query has too many tokens"),
            QueryError::At { position, kind } => write!(f, "at byte {position}: {kind}"),
        }
    }
}

impl std::error::Error for QueryError {}

/// One matching document, ranked by relevance.
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub document: usize,
    pub name: String,
    /// Relevance score under the index's [`Ranking`]; higher is better.
    pub score: f64,
    /// Matched terms with their token positions in the document. Terms of a
    /// named field are reported as `field:term`.
    pub matches: Vec<(String, Vec<usize>)>,
    /// The document's timestamp, when it had one.
    pub time: Option<i64>,
    /// The document's byte offset, when it had one.
    pub offset: Option<u64>,
}

/// Parse a query with the default tokenizer and default limits.
pub fn parse_query(input: &str) -> Result<Query, QueryError> {
    let defaults = IndexConfig::default();
    parse_query_with(
        input,
        &defaults.tokenizer,
        defaults.max_query_depth,
        defaults.max_query_tokens,
        defaults.max_query_chars,
    )
}

impl Query {
    /// Parse a query string into the typed AST, reporting errors with the byte
    /// position where they were detected.
    pub fn parse(input: &str) -> Result<Query, QueryError> {
        let defaults = IndexConfig::default();
        parse_query_spanned(
            input,
            &defaults.tokenizer,
            defaults.max_query_depth,
            defaults.max_query_tokens,
            defaults.max_query_chars,
        )
        .map_err(|error| QueryError::At {
            position: error.position,
            kind: Box::new(error.kind),
        })
    }
}

fn parse_query_with(
    input: &str,
    tokenizer: &Tokenizer,
    max_depth: usize,
    max_tokens: usize,
    max_chars: usize,
) -> Result<Query, QueryError> {
    parse_query_spanned(input, tokenizer, max_depth, max_tokens, max_chars)
        .map_err(|error| error.kind)
}

fn parse_query_spanned(
    input: &str,
    tokenizer: &Tokenizer,
    max_depth: usize,
    max_tokens: usize,
    max_chars: usize,
) -> Result<Query, SpannedError> {
    let tokens = lex_query(input, max_tokens, max_chars)?;
    QueryParser::new(&tokens, tokenizer, max_depth, input.len()).parse()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum QueryToken {
    Word(String),
    Phrase(String),
    And,
    Or,
    Not,
    Near(Option<usize>),
    LParen,
    RParen,
}

impl QueryToken {
    fn describe(&self) -> String {
        match self {
            QueryToken::Word(word) => format!("`{word}`"),
            QueryToken::Phrase(phrase) => format!("\"{phrase}\""),
            QueryToken::And => "AND".to_string(),
            QueryToken::Or => "OR".to_string(),
            QueryToken::Not => "NOT".to_string(),
            QueryToken::Near(_) => "NEAR".to_string(),
            QueryToken::LParen => "(".to_string(),
            QueryToken::RParen => ")".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SpannedToken {
    token: QueryToken,
    position: usize,
}

/// A parse error with the byte position where it was detected.
#[derive(Clone, Debug)]
struct SpannedError {
    position: usize,
    kind: QueryError,
}

impl SpannedError {
    fn new(position: usize, kind: QueryError) -> Self {
        Self { position, kind }
    }
}

type CharIndices<'a> = std::iter::Peekable<std::str::CharIndices<'a>>;

fn lex_query(
    input: &str,
    max_tokens: usize,
    max_chars: usize,
) -> Result<Vec<SpannedToken>, SpannedError> {
    if input.len() > max_chars {
        return Err(SpannedError::new(
            max_chars.min(input.len()),
            QueryError::TooLong,
        ));
    }
    let mut tokens = Vec::new();
    let mut chars = input.char_indices().peekable();
    while let Some((position, c)) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        let token = match c {
            '(' => QueryToken::LParen,
            ')' => QueryToken::RParen,
            '|' => QueryToken::Or,
            // Explicit AND marker; AND is the default anyway.
            '+' => continue,
            '-' => QueryToken::Not,
            '"' => QueryToken::Phrase(read_phrase(&mut chars, position)?),
            _ => {
                let word = read_word(&mut chars, c, position)?;
                classify_word(&word).map_err(|error| SpannedError::new(position, error))?
            }
        };
        tokens.push(SpannedToken { token, position });
        if tokens.len() > max_tokens {
            return Err(SpannedError::new(position, QueryError::TooLong));
        }
    }
    Ok(tokens)
}

fn read_phrase(chars: &mut CharIndices<'_>, position: usize) -> Result<String, SpannedError> {
    let mut phrase = String::new();
    while let Some((_, c)) = chars.next() {
        match c {
            '\\' => {
                phrase.push(c);
                if let Some((_, escaped)) = chars.next() {
                    phrase.push(escaped);
                }
            }
            '"' => return Ok(phrase),
            _ => phrase.push(c),
        }
    }
    Err(SpannedError::new(position, QueryError::UnterminatedPhrase))
}

fn read_word(
    chars: &mut CharIndices<'_>,
    first: char,
    position: usize,
) -> Result<String, SpannedError> {
    let mut word = String::new();
    if first == '\\' {
        word.push(first);
        if let Some((_, escaped)) = chars.next() {
            word.push(escaped);
        }
    } else {
        word.push(first);
        if first == '[' || first == '{' {
            read_bracket_tail(&mut word, chars, first, position)?;
        }
    }
    loop {
        let Some(&(_, next)) = chars.peek() else {
            break;
        };
        match next {
            '\\' => {
                chars.next();
                word.push('\\');
                if let Some((_, escaped)) = chars.next() {
                    word.push(escaped);
                }
            }
            '(' | ')' | '|' | '"' => break,
            '[' | '{' => {
                chars.next();
                word.push(next);
                read_bracket_tail(&mut word, chars, next, position)?;
            }
            c if c.is_whitespace() => break,
            c => {
                chars.next();
                word.push(c);
            }
        }
    }
    Ok(word)
}

/// Consume the rest of a `[...]` or `{...}` range, spaces included, so a range
/// stays one lexical token.
fn read_bracket_tail(
    word: &mut String,
    chars: &mut CharIndices<'_>,
    open: char,
    position: usize,
) -> Result<(), SpannedError> {
    let close = if open == '[' { ']' } else { '}' };
    for (_, c) in chars.by_ref() {
        word.push(c);
        if c == close {
            return Ok(());
        }
    }
    Err(SpannedError::new(
        position,
        QueryError::InvalidRange(word.clone()),
    ))
}

fn classify_word(word: &str) -> Result<QueryToken, QueryError> {
    let upper = word.to_ascii_uppercase();
    let token = match upper.as_str() {
        "AND" => QueryToken::And,
        "OR" => QueryToken::Or,
        "NOT" => QueryToken::Not,
        "NEAR" => QueryToken::Near(None),
        _ if upper.starts_with("NEAR/") => {
            let distance = word.get(5..).unwrap_or("").parse::<usize>();
            match distance {
                Ok(distance) if distance > 0 => QueryToken::Near(Some(distance)),
                _ => return Err(QueryError::InvalidNearDistance(word.to_string())),
            }
        }
        _ => QueryToken::Word(word.to_string()),
    };
    Ok(token)
}

/// Whether `wanted` occurs in `raw` outside an escape.
fn has_unescaped(raw: &str, wanted: char) -> bool {
    let mut escaped = false;
    for c in raw.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            c if c == wanted => return true,
            _ => {}
        }
    }
    false
}

/// Resolve backslash escapes; a trailing backslash stays literal.
fn unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next) => out.push(next),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The first unescaped colon, if any, as a field prefix.
fn split_field(raw: &str) -> Option<(&str, &str)> {
    let mut escaped = false;
    for (index, c) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            ':' => return Some((&raw[..index], &raw[index + 1..])),
            _ => {}
        }
    }
    None
}

fn fold_chars(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).collect()
}

/// Fold a wildcard pattern: `*` and `?` stay wildcards, escaped ones become a
/// sentinel that can never equal an indexed term character.
fn fold_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next) if next == '*' || next == '?' => out.push('\u{1}'),
                Some(next) => out.extend(next.to_lowercase()),
                None => out.push('\\'),
            }
        } else if c == '*' || c == '?' {
            out.push(c);
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// A trailing `~` or `~N` (unescaped, after the base) as `(base, distance)`.
fn fuzzy_suffix(raw: &str) -> Option<(&str, usize)> {
    let mut escaped = false;
    let mut tilde = None;
    for (index, c) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '~' => tilde = Some(index),
            _ => {}
        }
    }
    let tilde = tilde?;
    let suffix = &raw[tilde + 1..];
    if !suffix.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if has_unescaped(&raw[..tilde], '*') || has_unescaped(&raw[..tilde], '?') {
        return None;
    }
    let distance = if suffix.is_empty() {
        1
    } else {
        suffix.parse().ok()?
    };
    Some((&raw[..tilde], distance))
}

/// Fold and validate a field name for indexing or querying.
fn normalize_field(raw: &str) -> Option<String> {
    let field = raw.trim().to_lowercase();
    if field.is_empty() || field.contains(FIELD_SEPARATOR) {
        return None;
    }
    if field
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        Some(field)
    } else {
        None
    }
}

struct QueryParser<'a> {
    tokens: &'a [SpannedToken],
    position: usize,
    tokenizer: &'a Tokenizer,
    max_depth: usize,
    depth: usize,
    end: usize,
}

impl<'a> QueryParser<'a> {
    fn new(
        tokens: &'a [SpannedToken],
        tokenizer: &'a Tokenizer,
        max_depth: usize,
        end: usize,
    ) -> Self {
        Self {
            tokens,
            position: 0,
            tokenizer,
            max_depth,
            depth: 0,
            end,
        }
    }

    fn parse(mut self) -> Result<Query, SpannedError> {
        if self.tokens.is_empty() {
            return Err(SpannedError::new(self.end, QueryError::Empty));
        }
        let query = self.parse_or()?;
        if let Some(token) = self.peek() {
            return Err(SpannedError::new(
                token.position,
                match &token.token {
                    QueryToken::RParen => QueryError::UnbalancedParenthesis,
                    other => QueryError::UnexpectedToken(other.describe()),
                },
            ));
        }
        Ok(query)
    }

    fn current_position(&self) -> usize {
        self.tokens
            .get(self.position)
            .map(|token| token.position)
            .unwrap_or(self.end)
    }

    fn peek(&self) -> Option<&'a SpannedToken> {
        self.tokens.get(self.position)
    }

    fn next(&mut self) -> Option<&'a SpannedToken> {
        let tokens = self.tokens;
        let token = tokens.get(self.position);
        if token.is_some() {
            self.position += 1;
        }
        token
    }

    fn eat(&mut self, predicate: impl Fn(&QueryToken) -> bool) -> bool {
        if self.peek().is_some_and(|token| predicate(&token.token)) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn enter(&mut self) -> Result<(), SpannedError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(SpannedError::new(
                self.current_position(),
                QueryError::TooDeep,
            ));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn require_operand(&self, operator: &str) -> Result<(), SpannedError> {
        match self.peek() {
            None
            | Some(SpannedToken {
                token: QueryToken::RParen,
                ..
            })
            | Some(SpannedToken {
                token: QueryToken::And,
                ..
            })
            | Some(SpannedToken {
                token: QueryToken::Or,
                ..
            })
            | Some(SpannedToken {
                token: QueryToken::Near(_),
                ..
            }) => Err(SpannedError::new(
                self.current_position(),
                QueryError::DanglingOperator(operator.to_string()),
            )),
            _ => Ok(()),
        }
    }

    fn starts_operand(&self) -> bool {
        matches!(
            self.peek(),
            Some(SpannedToken {
                token: QueryToken::Word(_)
                    | QueryToken::Phrase(_)
                    | QueryToken::LParen
                    | QueryToken::Not,
                ..
            })
        )
    }

    fn parse_or(&mut self) -> Result<Query, SpannedError> {
        let mut left = self.parse_and()?;
        while self.eat(|token| matches!(token, QueryToken::Or)) {
            self.require_operand("OR")?;
            let right = self.parse_and()?;
            left = Query::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Query, SpannedError> {
        let mut left = self.parse_near()?;
        loop {
            if self.eat(|token| matches!(token, QueryToken::And)) {
                self.require_operand("AND")?;
            } else if !self.starts_operand() {
                break;
            }
            let right = self.parse_near()?;
            left = Query::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_near(&mut self) -> Result<Query, SpannedError> {
        let mut left = self.parse_unary()?;
        while let Some(SpannedToken {
            token: QueryToken::Near(distance),
            ..
        }) = self.peek().cloned()
        {
            self.position += 1;
            self.require_operand("NEAR")?;
            let right = self.parse_unary()?;
            left = Query::Near {
                left: Box::new(left),
                right: Box::new(right),
                distance: distance.unwrap_or(DEFAULT_NEAR_DISTANCE),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Query, SpannedError> {
        if self.eat(|token| matches!(token, QueryToken::Not)) {
            self.enter()?;
            self.require_operand("NOT")?;
            let inner = self.parse_unary();
            self.leave();
            return Ok(Query::Not(Box::new(inner?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Query, SpannedError> {
        let position = self.current_position();
        match self.next() {
            Some(SpannedToken {
                token: QueryToken::LParen,
                ..
            }) => {
                self.enter()?;
                let inner = self.parse_or();
                self.leave();
                let inner = inner?;
                match self.next() {
                    Some(SpannedToken {
                        token: QueryToken::RParen,
                        ..
                    }) => Ok(inner),
                    _ => Err(SpannedError::new(
                        self.current_position(),
                        QueryError::UnbalancedParenthesis,
                    )),
                }
            }
            Some(SpannedToken {
                token: QueryToken::Word(word),
                ..
            }) => self.parse_word(word, position),
            Some(SpannedToken {
                token: QueryToken::Phrase(phrase),
                ..
            }) => self.parse_phrase(phrase, position),
            Some(other) => Err(SpannedError::new(
                position,
                QueryError::UnexpectedToken(other.token.describe()),
            )),
            None => Err(SpannedError::new(
                self.end,
                QueryError::UnexpectedToken("end of query".to_string()),
            )),
        }
    }

    fn parse_word(&mut self, raw: &str, position: usize) -> Result<Query, SpannedError> {
        let Some((field_raw, rest)) = split_field(raw) else {
            return self.parse_term_like(raw, position);
        };
        let field_text = unescape(field_raw);
        let Some(field) = normalize_field(&field_text) else {
            return Err(SpannedError::new(
                position,
                QueryError::InvalidField(field_text),
            ));
        };
        if rest.is_empty() {
            if self.peek().is_none() {
                return Err(SpannedError::new(
                    position,
                    QueryError::DanglingOperator(format!("{field}:")),
                ));
            }
            let inner = self.parse_unary()?;
            return Ok(Query::Field {
                field,
                query: Box::new(inner),
            });
        }
        if rest.starts_with('[') || rest.starts_with('{') {
            return self.parse_range(&field, rest, position);
        }
        let inner = self.parse_term_like(rest, position)?;
        Ok(Query::Field {
            field,
            query: Box::new(inner),
        })
    }

    fn parse_phrase(&mut self, raw: &str, position: usize) -> Result<Query, SpannedError> {
        let terms = self.query_terms(&unescape(raw));
        match terms.len() {
            0 => Err(SpannedError::new(position, QueryError::Empty)),
            1 => Ok(Query::Term(terms[0].clone())),
            _ => Ok(Query::Phrase(terms)),
        }
    }

    fn parse_term_like(&mut self, raw: &str, position: usize) -> Result<Query, SpannedError> {
        if raw.starts_with('[') || raw.starts_with('{') {
            return Err(SpannedError::new(
                position,
                QueryError::InvalidRange(raw.to_string()),
            ));
        }
        if let Some((base, distance)) = fuzzy_suffix(raw) {
            if !(1..=MAX_FUZZY_DISTANCE).contains(&distance) {
                return Err(SpannedError::new(
                    position,
                    QueryError::InvalidFuzzy(raw.to_string()),
                ));
            }
            let term = fold_chars(&unescape(base));
            if term.is_empty() {
                return Err(SpannedError::new(
                    position,
                    QueryError::InvalidFuzzy(raw.to_string()),
                ));
            }
            return Ok(Query::Fuzzy { term, distance });
        }
        if has_unescaped(raw, '*') || has_unescaped(raw, '?') {
            let pattern = fold_pattern(raw);
            if pattern.is_empty() {
                return Err(SpannedError::new(
                    position,
                    QueryError::UnexpectedToken(raw.to_string()),
                ));
            }
            return Ok(Query::Wildcard(pattern));
        }
        let terms = self.query_terms(&unescape(raw));
        match terms.len() {
            0 => Err(SpannedError::new(
                position,
                QueryError::UnexpectedToken(raw.to_string()),
            )),
            1 => Ok(Query::Term(terms[0].clone())),
            _ => Ok(Query::Phrase(terms)),
        }
    }

    fn parse_range(&self, field: &str, raw: &str, position: usize) -> Result<Query, SpannedError> {
        let bytes = raw.as_bytes();
        let close = match bytes.first() {
            Some(b'[') => b']',
            Some(b'{') => b'}',
            _ => {
                return Err(SpannedError::new(
                    position,
                    QueryError::InvalidRange(raw.to_string()),
                ));
            }
        };
        if raw.len() < 2 || bytes.last() != Some(&close) {
            return Err(SpannedError::new(
                position,
                QueryError::InvalidRange(raw.to_string()),
            ));
        }
        let inner = &raw[1..raw.len() - 1];
        let parts: Vec<&str> = inner.split_whitespace().collect();
        if parts.len() != 3 || !parts[1].eq_ignore_ascii_case("TO") {
            return Err(SpannedError::new(
                position,
                QueryError::InvalidRange(raw.to_string()),
            ));
        }
        let invalid = || SpannedError::new(position, QueryError::InvalidRange(raw.to_string()));
        let lower = parse_bound(parts[0], bytes[0] == b'[').map_err(|_| invalid())?;
        let upper = parse_bound(parts[2], close == b']').map_err(|_| invalid())?;
        Ok(Query::Range {
            field: field.to_string(),
            lower,
            upper,
        })
    }

    /// Split a query word or phrase into index terms. The minimum length does
    /// not apply to queries: a user may ask for a short term even when the
    /// index skipped it.
    fn query_terms(&self, text: &str) -> Vec<String> {
        let tokenizer = Tokenizer {
            min_length: 1,
            hex_terms: false,
            // The document token cap must not silently drop query words;
            // max_query_tokens already bounds the query.
            max_tokens: usize::MAX,
            ..self.tokenizer.clone()
        };
        tokenizer
            .tokenize(text)
            .into_iter()
            .map(|token| token.term)
            .collect()
    }
}

fn parse_bound(text: &str, inclusive: bool) -> Result<Bound, ()> {
    if text == "*" {
        return Ok(Bound::Unbounded);
    }
    if Number::parse(text).is_none() {
        return Err(());
    }
    Ok(if inclusive {
        Bound::Included(text.to_string())
    } else {
        Bound::Excluded(text.to_string())
    })
}

type Span = (usize, usize);

#[derive(Clone, Debug, Default)]
struct DocMatches {
    spans: Vec<Span>,
    terms: BTreeMap<String, Vec<usize>>,
    /// Per-term score multiplier from phrase and field boosts.
    weights: BTreeMap<String, f64>,
}

type MatchMap = BTreeMap<usize, DocMatches>;

fn merge_terms(target: &mut DocMatches, other: &DocMatches) {
    for (term, positions) in &other.terms {
        let entry = target.terms.entry(term.clone()).or_default();
        entry.extend_from_slice(positions);
        entry.sort_unstable();
        entry.dedup();
    }
    for (term, weight) in &other.weights {
        let entry = target.weights.entry(term.clone()).or_insert(*weight);
        if *weight > *entry {
            *entry = *weight;
        }
    }
}

fn merge_matches(target: &mut DocMatches, other: &DocMatches) {
    target.spans.extend_from_slice(&other.spans);
    merge_terms(target, other);
}

fn merge_maps(target: &mut MatchMap, other: MatchMap) {
    for (document, matches) in other {
        match target.get_mut(&document) {
            Some(existing) => merge_matches(existing, &matches),
            None => {
                target.insert(document, matches);
            }
        }
    }
}

/// Safety valve for proximity matching on pathological posting lists.
const MAX_PROXIMITY_STEPS: usize = 1_000_000;

/// Pairs of spans within `distance` tokens of each other, combined into the
/// span they cover.
fn near_spans(left: &[Span], right: &[Span], distance: usize) -> Vec<Span> {
    let mut out = Vec::new();
    let mut steps = 0;
    let mut cursor = 0;
    for &(left_start, left_end) in left {
        let floor = left_start.saturating_sub(distance);
        while cursor < right.len() && right[cursor].1 < floor {
            cursor += 1;
        }
        let mut probe = cursor;
        while probe < right.len() {
            steps += 1;
            if steps > MAX_PROXIMITY_STEPS {
                out.sort_unstable();
                out.dedup();
                return out;
            }
            let (right_start, right_end) = right[probe];
            if right_start > left_end.saturating_add(distance) {
                break;
            }
            let gap = if left_end < right_start {
                right_start - left_end
            } else {
                left_start.saturating_sub(right_end)
            };
            if gap <= distance && (left_start, left_end) != (right_start, right_end) {
                out.push((left_start.min(right_start), left_end.max(right_end)));
                break;
            }
            probe += 1;
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

struct Evaluator<'a> {
    postings: &'a BTreeMap<String, Vec<Posting>>,
    documents: &'a [Document],
    live: Vec<usize>,
    config: &'a IndexConfig,
}

impl<'a> Evaluator<'a> {
    fn new(
        postings: &'a BTreeMap<String, Vec<Posting>>,
        documents: &'a [Document],
        config: &'a IndexConfig,
    ) -> Self {
        let live = documents
            .iter()
            .filter(|document| !document.removed)
            .map(|document| document.id)
            .collect();
        Self {
            postings,
            documents,
            live,
            config,
        }
    }

    fn eval(&self, query: &Query) -> MatchMap {
        self.eval_in_field(query, None)
    }

    fn eval_in_field(&self, query: &Query, field: Option<&str>) -> MatchMap {
        match query {
            Query::Term(term) => self.eval_term(field, term),
            Query::Phrase(terms) => self.eval_phrase(field, terms),
            Query::And(left, right) => self.eval_and(left, right, field),
            Query::Or(left, right) => self.eval_or(left, right, field),
            Query::Not(inner) => self.eval_not(inner, field),
            Query::Near {
                left,
                right,
                distance,
            } => self.eval_near(left, right, *distance, field),
            Query::Field { field: name, query } => {
                let mut matches = self.eval_in_field(query, Some(name.as_str()));
                let boost = self.config.field_boosts.get(name).copied().unwrap_or(1.0);
                if boost != 1.0 {
                    for document in matches.values_mut() {
                        for weight in document.weights.values_mut() {
                            *weight *= boost;
                        }
                    }
                }
                matches
            }
            Query::Wildcard(pattern) => self.eval_expansion(field, pattern, None),
            Query::Fuzzy { term, distance } => {
                self.eval_expansion(field, term, Some((*distance).min(MAX_FUZZY_DISTANCE)))
            }
            Query::Range {
                field: name,
                lower,
                upper,
            } => self.eval_range(name, lower, upper),
        }
    }

    fn eval_term(&self, field: Option<&str>, term: &str) -> MatchMap {
        self.eval_key(&term_key(field.unwrap_or(""), term))
    }

    fn eval_key(&self, key: &str) -> MatchMap {
        let mut out = MatchMap::new();
        if let Some(list) = self.postings.get(key) {
            for posting in list {
                let mut matches = DocMatches {
                    spans: posting
                        .positions
                        .iter()
                        .map(|&position| (position, position))
                        .collect(),
                    ..DocMatches::default()
                };
                matches
                    .terms
                    .insert(key.to_string(), posting.positions.clone());
                matches.weights.insert(key.to_string(), 1.0);
                out.insert(posting.document, matches);
            }
        }
        out
    }

    fn eval_phrase(&self, field: Option<&str>, terms: &[String]) -> MatchMap {
        let Some((first, rest)) = terms.split_first() else {
            return MatchMap::new();
        };
        if rest.is_empty() {
            return self.eval_term(field, first);
        }
        let field = field.unwrap_or("");
        let first_key = term_key(field, first);
        let rest_keys: Vec<String> = rest.iter().map(|term| term_key(field, term)).collect();
        let Some(list) = self.postings.get(&first_key) else {
            return MatchMap::new();
        };
        let mut out = MatchMap::new();
        for posting in list {
            let mut matches = DocMatches::default();
            for &start in &posting.positions {
                let mut complete = true;
                for (offset, key) in rest_keys.iter().enumerate() {
                    let wanted = start.saturating_add(offset).saturating_add(1);
                    let present = self
                        .postings
                        .get(key)
                        .and_then(|list| {
                            list.binary_search_by_key(&posting.document, |entry| entry.document)
                                .ok()
                                .map(|slot| &list[slot])
                        })
                        .is_some_and(|entry| entry.positions.binary_search(&wanted).is_ok());
                    if !present {
                        complete = false;
                        break;
                    }
                }
                if complete {
                    matches
                        .spans
                        .push((start, start.saturating_add(terms.len().saturating_sub(1))));
                    for (offset, term) in terms.iter().enumerate() {
                        let key = term_key(field, term);
                        matches
                            .terms
                            .entry(key.clone())
                            .or_default()
                            .push(start.saturating_add(offset));
                        matches.weights.insert(key, self.config.phrase_boost);
                    }
                }
            }
            if !matches.spans.is_empty() {
                out.insert(posting.document, matches);
            }
        }
        out
    }

    fn eval_and(&self, left: &Query, right: &Query, field: Option<&str>) -> MatchMap {
        let left_map = self.eval_in_field(left, field);
        let right_map = self.eval_in_field(right, field);
        let mut out = MatchMap::new();
        for (document, mut matches) in left_map {
            if let Some(other) = right_map.get(&document) {
                merge_matches(&mut matches, other);
                out.insert(document, matches);
            }
        }
        out
    }

    fn eval_or(&self, left: &Query, right: &Query, field: Option<&str>) -> MatchMap {
        let mut out = self.eval_in_field(left, field);
        let right_map = self.eval_in_field(right, field);
        merge_maps(&mut out, right_map);
        out
    }

    fn eval_not(&self, inner: &Query, field: Option<&str>) -> MatchMap {
        let excluded = self.eval_in_field(inner, field);
        let mut out = MatchMap::new();
        for document in self.candidates(field) {
            if !excluded.contains_key(&document) {
                out.insert(document, DocMatches::default());
            }
        }
        out
    }

    /// Documents a negated field query ranges over: every live document for
    /// the default field, only documents carrying the field otherwise.
    fn candidates(&self, field: Option<&str>) -> Vec<usize> {
        match field {
            None | Some("") => self.live.clone(),
            Some("length") => self.live.clone(),
            Some(field) => self
                .live
                .iter()
                .copied()
                .filter(|&document| {
                    self.documents
                        .get(document)
                        .is_some_and(|entry| entry.fields.contains_key(field))
                })
                .collect(),
        }
    }

    fn eval_near(
        &self,
        left: &Query,
        right: &Query,
        distance: usize,
        field: Option<&str>,
    ) -> MatchMap {
        let left_map = self.eval_in_field(left, field);
        let right_map = self.eval_in_field(right, field);
        let mut out = MatchMap::new();
        for (document, left_matches) in &left_map {
            let Some(right_matches) = right_map.get(document) else {
                continue;
            };
            let mut left_spans = left_matches.spans.clone();
            let mut right_spans = right_matches.spans.clone();
            left_spans.sort_unstable();
            right_spans.sort_unstable();
            let spans = near_spans(&left_spans, &right_spans, distance);
            if spans.is_empty() {
                continue;
            }
            let mut matches = DocMatches {
                spans,
                terms: BTreeMap::new(),
                weights: BTreeMap::new(),
            };
            merge_terms(&mut matches, left_matches);
            merge_terms(&mut matches, right_matches);
            out.insert(*document, matches);
        }
        out
    }

    /// Evaluate a wildcard (`distance` None) or fuzzy term in one field.
    fn eval_expansion(
        &self,
        field: Option<&str>,
        pattern: &str,
        distance: Option<usize>,
    ) -> MatchMap {
        let mut out = MatchMap::new();
        for key in self.expand_terms(field, pattern, distance) {
            merge_maps(&mut out, self.eval_key(&key));
        }
        out
    }

    fn expand_terms(
        &self,
        field: Option<&str>,
        pattern: &str,
        distance: Option<usize>,
    ) -> Vec<String> {
        let field = field.unwrap_or("");
        let prefix = if field.is_empty() {
            String::new()
        } else {
            format!("{field}{FIELD_SEPARATOR}")
        };
        let mut out = Vec::new();
        match distance {
            Some(distance) => {
                let mut candidates: Vec<(usize, String)> = Vec::new();
                for key in self.postings.range(prefix.clone()..).map(|(key, _)| key) {
                    if !key.starts_with(prefix.as_str()) {
                        break;
                    }
                    let (key_field, term) = split_key(key);
                    if key_field != field {
                        continue;
                    }
                    let Some(found) = bounded_levenshtein(pattern, term, distance) else {
                        continue;
                    };
                    candidates.push((found, key.clone()));
                }
                candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                candidates.truncate(self.config.max_expansions);
                out.extend(candidates.into_iter().map(|(_, key)| key));
            }
            None => {
                for key in self.postings.range(prefix.clone()..).map(|(key, _)| key) {
                    if !key.starts_with(prefix.as_str()) {
                        break;
                    }
                    let (key_field, term) = split_key(key);
                    if key_field != field {
                        continue;
                    }
                    if wildcard_match(pattern, term) {
                        if out.len() >= self.config.max_expansions {
                            break;
                        }
                        out.push(key.clone());
                    }
                }
            }
        }
        out
    }

    fn eval_range(&self, field: &str, lower: &Bound, upper: &Bound) -> MatchMap {
        let mut out = MatchMap::new();
        for &document in &self.live {
            let Some(entry) = self.documents.get(document) else {
                continue;
            };
            let value = entry
                .fields
                .get(field)
                .and_then(|value| Number::parse(value))
                .or_else(|| (field == "length").then(|| Number::Int(entry.length as i128)));
            let Some(value) = value else {
                continue;
            };
            if bound_allows_lower(&value, lower) && bound_allows_upper(&value, upper) {
                out.insert(document, DocMatches::default());
            }
        }
        out
    }
}

fn term_key(field: &str, term: &str) -> String {
    if field.is_empty() {
        return term.to_string();
    }
    let mut key = String::with_capacity(field.len() + 1 + term.len());
    key.push_str(field);
    key.push(FIELD_SEPARATOR);
    key.push_str(term);
    key
}

fn split_key(key: &str) -> (&str, &str) {
    key.split_once(FIELD_SEPARATOR).unwrap_or(("", key))
}

fn display_term(key: &str) -> String {
    match key.split_once(FIELD_SEPARATOR) {
        Some((field, term)) => format!("{field}:{term}"),
        None => key.to_string(),
    }
}

/// Glob matching with `*` (any run) and `?` (one character).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            mark = t;
        } else if let Some(index) = star {
            p = index + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Levenshtein distance, giving up as soon as it is known to exceed `max`.
fn bounded_levenshtein(pattern: &str, term: &str, max: usize) -> Option<usize> {
    // A char is at least one and at most four bytes: this cheap byte-length
    // filter rejects most terms before allocating their characters.
    if pattern.len().abs_diff(term.len()) > max.saturating_mul(4) {
        return None;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let term: Vec<char> = term.chars().collect();
    if pattern.len().abs_diff(term.len()) > max {
        return None;
    }
    if pattern.is_empty() {
        return (term.len() <= max).then_some(term.len());
    }
    if term.is_empty() {
        return (pattern.len() <= max).then_some(pattern.len());
    }
    let mut previous: Vec<usize> = (0..=term.len()).collect();
    let mut current = vec![0usize; term.len() + 1];
    for (row, &pattern_char) in pattern.iter().enumerate() {
        current[0] = row + 1;
        let mut row_min = current[0];
        for (column, &term_char) in term.iter().enumerate() {
            let cost = usize::from(pattern_char != term_char);
            current[column + 1] = (previous[column + 1] + 1)
                .min(current[column] + 1)
                .min(previous[column] + cost);
            row_min = row_min.min(current[column + 1]);
        }
        if row_min > max {
            return None;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let distance = previous[term.len()];
    (distance <= max).then_some(distance)
}

/// A numeric field value: integers stay exact, everything else is a float.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Number {
    Int(i128),
    Float(f64),
}

impl Number {
    fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        if let Ok(value) = text.parse::<i128>() {
            return Some(Number::Int(value));
        }
        text.parse::<f64>()
            .ok()
            .filter(|value| value.is_finite())
            .map(Number::Float)
    }

    fn compare(self, other: Self) -> Option<Ordering> {
        match (self, other) {
            (Number::Int(left), Number::Int(right)) => Some(left.cmp(&right)),
            (left, right) => left.as_f64().partial_cmp(&right.as_f64()),
        }
    }

    fn as_f64(self) -> f64 {
        match self {
            Number::Int(value) => value as f64,
            Number::Float(value) => value,
        }
    }
}

fn bound_allows_lower(value: &Number, bound: &Bound) -> bool {
    match bound {
        Bound::Unbounded => true,
        Bound::Included(text) => Number::parse(text)
            .and_then(|bound| value.compare(bound))
            .is_some_and(|ordering| ordering != Ordering::Less),
        Bound::Excluded(text) => Number::parse(text)
            .and_then(|bound| value.compare(bound))
            .is_some_and(|ordering| ordering == Ordering::Greater),
    }
}

fn bound_allows_upper(value: &Number, bound: &Bound) -> bool {
    match bound {
        Bound::Unbounded => true,
        Bound::Included(text) => Number::parse(text)
            .and_then(|bound| value.compare(bound))
            .is_some_and(|ordering| ordering != Ordering::Greater),
        Bound::Excluded(text) => Number::parse(text)
            .and_then(|bound| value.compare(bound))
            .is_some_and(|ordering| ordering == Ordering::Less),
    }
}

/// A one-line context excerpt around the first match of `hit`, with up to
/// `radius` tokens on each side and ellipses where text was cut.
///
/// `text` should be the document text the hit was found in; positions are
/// resolved with the default tokenizer. Use [`snippet_with`] when the index
/// used a custom tokenizer.
pub fn snippet(text: &str, hit: &Hit, radius: usize) -> String {
    snippet_with(&Tokenizer::default(), text, hit, radius)
}

/// [`snippet`] with an explicit tokenizer, matching the one the index used.
pub fn snippet_with(tokenizer: &Tokenizer, text: &str, hit: &Hit, radius: usize) -> String {
    snippet_from_tokens(text, &tokenizer.tokenize(text), hit, radius)
}

/// [`snippet_with`] given the tokens already read from `text`.
///
/// The tokens' positions need not start at zero: text indexed in parts keeps
/// its absolute token positions, and `hit` refers to those.
pub fn snippet_from_tokens(text: &str, tokens: &[Token], hit: &Hit, radius: usize) -> String {
    if tokens.is_empty() {
        return String::new();
    }
    let center_position = hit
        .matches
        .iter()
        .filter_map(|(_, positions)| positions.first())
        .min()
        .copied();
    let center = center_position
        .and_then(|position| tokens.iter().position(|token| token.position == position))
        .or_else(|| {
            hit.matches
                .iter()
                .find_map(|(term, _)| tokens.iter().position(|token| &token.term == term))
        })
        .unwrap_or(0);
    let first = center.saturating_sub(radius);
    let last = (center + radius).min(tokens.len() - 1);
    let mut out = String::new();
    if first > 0 {
        out.push('…');
    }
    out.push_str(text[tokens[first].start..tokens[last].end].trim());
    if last + 1 < tokens.len() {
        out.push('…');
    }
    collapse_whitespace(&out)
}

fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(c);
        }
    }
    out
}

/// One error in a saved index file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexFormatError {
    pub line: usize,
    pub message: String,
}

impl IndexFormatError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for IndexFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for IndexFormatError {}

/// Escape one whitespace-free token of the text format.
fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' ' => out.push_str("\\s"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if c.is_whitespace() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn unescape_text(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(next) = chars.next() else {
            return Err("trailing escape".to_string());
        };
        match next {
            's' => out.push(' '),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '\\' => out.push('\\'),
            'x' => {
                let high = chars
                    .next()
                    .and_then(|c| c.to_digit(16))
                    .ok_or_else(|| "truncated \\x escape".to_string())?;
                let low = chars
                    .next()
                    .and_then(|c| c.to_digit(16))
                    .ok_or_else(|| "truncated \\x escape".to_string())?;
                let byte = (high * 16 + low) as u8;
                if !byte.is_ascii() {
                    return Err("non-ASCII \\x escape".to_string());
                }
                out.push(char::from(byte));
            }
            'u' => {
                if chars.next() != Some('{') {
                    return Err("malformed \\u escape".to_string());
                }
                let mut hex = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '}' {
                        closed = true;
                        break;
                    }
                    if !c.is_ascii_hexdigit() || hex.len() >= 6 {
                        return Err("malformed \\u escape".to_string());
                    }
                    hex.push(c);
                }
                if !closed {
                    return Err("truncated \\u escape".to_string());
                }
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| "malformed \\u escape".to_string())?;
                let Some(c) = char::from_u32(code) else {
                    return Err("invalid \\u escape".to_string());
                };
                out.push(c);
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    Ok(out)
}

impl Index {
    /// Serialize the index into the compact text format read by
    /// [`Index::from_text`].
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("hexcraft-index 1\n");
        let config = &self.config;
        let ranking = match config.ranking {
            Ranking::TfIdf => "tfidf",
            Ranking::Bm25 => "bm25",
        };
        out.push_str("config");
        out.push_str(&format!(" ranking={ranking}"));
        out.push_str(&format!(" min_length={}", config.tokenizer.min_length));
        out.push_str(&format!(" max_length={}", config.tokenizer.max_length));
        out.push_str(&format!(" max_tokens={}", config.tokenizer.max_tokens));
        out.push_str(&format!(
            " hex_terms={}",
            if config.tokenizer.hex_terms { 1 } else { 0 }
        ));
        out.push_str(&format!(
            " stem={}",
            if config.tokenizer.stem { 1 } else { 0 }
        ));
        out.push_str(&format!(" max_documents={}", config.max_documents));
        out.push_str(&format!(" max_terms={}", config.max_terms));
        out.push_str(&format!(" max_results={}", config.max_results));
        out.push_str(&format!(" max_query_depth={}", config.max_query_depth));
        out.push_str(&format!(" max_query_tokens={}", config.max_query_tokens));
        out.push_str(&format!(" max_query_chars={}", config.max_query_chars));
        out.push_str(&format!(" max_expansions={}", config.max_expansions));
        out.push_str(&format!(
            " max_postings_per_term={}",
            config.max_postings_per_term
        ));
        out.push_str(&format!(" phrase_boost={}", config.phrase_boost));
        for (field, boost) in &config.field_boosts {
            out.push_str(&format!(" field_boost={}:{boost}", escape_text(field)));
        }
        out.push('\n');

        let live: Vec<&Document> = self
            .documents
            .iter()
            .filter(|document| !document.removed)
            .collect();
        let ranks: BTreeMap<usize, usize> = live
            .iter()
            .enumerate()
            .map(|(rank, document)| (document.id, rank))
            .collect();
        out.push_str(&format!("docs {}\n", live.len()));
        for (rank, document) in live.iter().enumerate() {
            out.push_str(&format!(
                "doc {} {} {} {} {} {} {}",
                rank,
                escape_text(&document.external_id),
                escape_text(&document.name),
                document.length,
                document
                    .offset
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                document
                    .time
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                document.fields.len()
            ));
            for (field, value) in &document.fields {
                out.push_str(&format!(" {} {}", escape_text(field), escape_text(value)));
            }
            out.push('\n');
        }
        out.push_str(&format!("terms {}\n", self.postings.len()));
        for (term, postings) in &self.postings {
            let entries: Vec<(usize, &Posting)> = postings
                .iter()
                .filter_map(|posting| ranks.get(&posting.document).map(|&rank| (rank, posting)))
                .collect();
            out.push_str(&format!("term {} {}", escape_text(term), entries.len()));
            for (rank, posting) in entries {
                out.push_str(&format!(" {} {}", rank, posting.positions.len()));
                for position in &posting.positions {
                    out.push_str(&format!(" {position}"));
                }
            }
            out.push('\n');
        }
        out
    }

    /// Read an index written by [`Index::to_text`], validating its structure
    /// and limits. Document ids are renumbered densely in file order.
    pub fn from_text(text: &str) -> Result<Index, IndexFormatError> {
        let mut reader = TextReader::new(text);
        let (line, header) = reader.next()?;
        if header.trim() != "hexcraft-index 1" {
            return Err(IndexFormatError::new(
                line,
                "not a hexcraft index (expected `hexcraft-index 1`)",
            ));
        }
        let (line, config_line) = reader.next()?;
        let mut parts = config_line.split_whitespace();
        let word = next_part(&mut parts, line, "config line")?;
        if word != "config" {
            return Err(IndexFormatError::new(
                line,
                format!("expected `config`, found `{word}`"),
            ));
        }
        let config = parse_config(&mut parts, line)?;

        let (line, docs_line) = reader.next()?;
        let mut parts = docs_line.split_whitespace();
        let word = next_part(&mut parts, line, "document count")?;
        if word != "docs" {
            return Err(IndexFormatError::new(
                line,
                format!("expected `docs`, found `{word}`"),
            ));
        }
        let document_count = parse_usize_part(&mut parts, line, "document count")?;
        no_more(&mut parts, line)?;
        if document_count > config.max_documents {
            return Err(IndexFormatError::new(
                line,
                format!(
                    "{document_count} documents exceed max_documents {}",
                    config.max_documents
                ),
            ));
        }
        let mut documents: Vec<Document> = Vec::new();
        let mut ids: BTreeMap<usize, usize> = BTreeMap::new();
        let mut previous_id: Option<usize> = None;
        for _ in 0..document_count {
            let (line, document_line) = reader.next()?;
            let mut parts = document_line.split_whitespace();
            let word = next_part(&mut parts, line, "document")?;
            if word != "doc" {
                return Err(IndexFormatError::new(
                    line,
                    format!("expected `doc`, found `{word}`"),
                ));
            }
            let id = parse_usize_part(&mut parts, line, "document id")?;
            if previous_id.is_some_and(|previous| id <= previous) {
                return Err(IndexFormatError::new(
                    line,
                    "document ids must be strictly increasing",
                ));
            }
            previous_id = Some(id);
            let rank = documents.len();
            ids.insert(id, rank);
            let external_id = parse_text_part(&mut parts, line, "external id")?;
            let name = parse_text_part(&mut parts, line, "document name")?;
            let length = parse_usize_part(&mut parts, line, "document length")?;
            if length > config.tokenizer.max_tokens {
                return Err(IndexFormatError::new(
                    line,
                    format!(
                        "document length {length} exceeds max_tokens {}",
                        config.tokenizer.max_tokens
                    ),
                ));
            }
            let offset = parse_optional_u64(next_part(&mut parts, line, "offset")?, line)?;
            let time = parse_optional_i64(next_part(&mut parts, line, "time")?, line)?;
            let field_count = parse_usize_part(&mut parts, line, "field count")?;
            let mut fields = BTreeMap::new();
            for _ in 0..field_count {
                let field = parse_text_part(&mut parts, line, "field name")?;
                let value = parse_text_part(&mut parts, line, "field value")?;
                if field.is_empty() {
                    return Err(IndexFormatError::new(line, "empty field name"));
                }
                if fields.insert(field.clone(), value).is_some() {
                    return Err(IndexFormatError::new(
                        line,
                        format!("duplicate field `{field}`"),
                    ));
                }
            }
            no_more(&mut parts, line)?;
            documents.push(Document {
                id: rank,
                external_id,
                name,
                length,
                removed: false,
                fields,
                offset,
                time,
            });
        }

        let (line, terms_line) = reader.next()?;
        let mut parts = terms_line.split_whitespace();
        let word = next_part(&mut parts, line, "term count")?;
        if word != "terms" {
            return Err(IndexFormatError::new(
                line,
                format!("expected `terms`, found `{word}`"),
            ));
        }
        let term_count = parse_usize_part(&mut parts, line, "term count")?;
        no_more(&mut parts, line)?;
        if term_count > config.max_terms {
            return Err(IndexFormatError::new(
                line,
                format!("{term_count} terms exceed max_terms {}", config.max_terms),
            ));
        }
        let mut postings: BTreeMap<String, Vec<Posting>> = BTreeMap::new();
        for _ in 0..term_count {
            let (line, term_line) = reader.next()?;
            let mut parts = term_line.split_whitespace();
            let word = next_part(&mut parts, line, "term")?;
            if word != "term" {
                return Err(IndexFormatError::new(
                    line,
                    format!("expected `term`, found `{word}`"),
                ));
            }
            let term = parse_text_part(&mut parts, line, "term text")?;
            if term.is_empty() {
                return Err(IndexFormatError::new(line, "empty term"));
            }
            let (key_field, key_term) = split_key(&term);
            if term.contains(FIELD_SEPARATOR) && (key_field.is_empty() || key_term.is_empty()) {
                return Err(IndexFormatError::new(line, "malformed field term"));
            }
            let posting_count = parse_usize_part(&mut parts, line, "posting count")?;
            if posting_count == 0 {
                return Err(IndexFormatError::new(line, "term without postings"));
            }
            if posting_count > config.max_postings_per_term {
                return Err(IndexFormatError::new(
                    line,
                    format!(
                        "{posting_count} postings exceed max_postings_per_term {}",
                        config.max_postings_per_term
                    ),
                ));
            }
            let mut list = Vec::new();
            let mut previous_document: Option<usize> = None;
            for _ in 0..posting_count {
                let document_id = parse_usize_part(&mut parts, line, "posting document")?;
                let Some(&rank) = ids.get(&document_id) else {
                    return Err(IndexFormatError::new(
                        line,
                        format!("posting references unknown document {document_id}"),
                    ));
                };
                if previous_document.is_some_and(|previous| rank <= previous) {
                    return Err(IndexFormatError::new(
                        line,
                        "posting documents must be strictly increasing",
                    ));
                }
                previous_document = Some(rank);
                if !key_field.is_empty() && !documents[rank].fields.contains_key(key_field) {
                    return Err(IndexFormatError::new(
                        line,
                        format!("posting for field `{key_field}` on a document without it"),
                    ));
                }
                let position_count = parse_usize_part(&mut parts, line, "position count")?;
                if position_count == 0 {
                    return Err(IndexFormatError::new(line, "posting without positions"));
                }
                let mut positions = Vec::new();
                let mut previous_position: Option<usize> = None;
                for _ in 0..position_count {
                    let position = parse_usize_part(&mut parts, line, "position")?;
                    if previous_position.is_some_and(|previous| position <= previous) {
                        return Err(IndexFormatError::new(
                            line,
                            "positions must be strictly increasing",
                        ));
                    }
                    if key_field.is_empty() && position >= documents[rank].length {
                        return Err(IndexFormatError::new(
                            line,
                            format!(
                                "position {position} beyond document length {}",
                                documents[rank].length
                            ),
                        ));
                    }
                    previous_position = Some(position);
                    positions.push(position);
                }
                list.push(Posting {
                    document: rank,
                    positions,
                });
            }
            no_more(&mut parts, line)?;
            if postings.insert(term.clone(), list).is_some() {
                return Err(IndexFormatError::new(
                    line,
                    format!("duplicate term `{term}`"),
                ));
            }
        }
        if let Some((line, _)) = reader.option() {
            return Err(IndexFormatError::new(
                line,
                "trailing content after the last term",
            ));
        }
        let live = documents.len();
        Ok(Index {
            config,
            postings,
            documents,
            free: Vec::new(),
            live,
        })
    }

    /// Write the index to `path` in the text format.
    pub fn save(&self, path: impl AsRef<Path>) -> std::io::Result<()> {
        std::fs::write(path, self.to_text())
    }

    /// Read an index written by [`Index::save`].
    pub fn load(path: impl AsRef<Path>) -> std::io::Result<Index> {
        let text = std::fs::read_to_string(path)?;
        Index::from_text(&text)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    }
}

const REQUIRED_CONFIG_KEYS: &[&str] = &[
    "ranking",
    "min_length",
    "max_length",
    "max_tokens",
    "hex_terms",
    "stem",
    "max_documents",
    "max_terms",
    "max_results",
    "max_query_depth",
    "max_query_tokens",
    "max_query_chars",
    "max_expansions",
    "max_postings_per_term",
    "phrase_boost",
];

fn parse_config(
    parts: &mut std::str::SplitWhitespace<'_>,
    line: usize,
) -> Result<IndexConfig, IndexFormatError> {
    let mut config = IndexConfig::default();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for part in parts {
        let Some((key, value)) = part.split_once('=') else {
            return Err(IndexFormatError::new(
                line,
                format!("config entry `{part}` is not key=value"),
            ));
        };
        if key != "field_boost" && !seen.insert(key.to_string()) {
            return Err(IndexFormatError::new(
                line,
                format!("duplicate config key `{key}`"),
            ));
        }
        match key {
            "ranking" => {
                config.ranking = match value {
                    "tfidf" => Ranking::TfIdf,
                    "bm25" => Ranking::Bm25,
                    other => {
                        return Err(IndexFormatError::new(
                            line,
                            format!("unknown ranking `{other}`"),
                        ));
                    }
                }
            }
            "min_length" => config.tokenizer.min_length = parse_usize(value, line, key)?,
            "max_length" => config.tokenizer.max_length = parse_usize(value, line, key)?,
            "max_tokens" => config.tokenizer.max_tokens = parse_usize(value, line, key)?,
            "hex_terms" => config.tokenizer.hex_terms = parse_flag(value, line, key)?,
            "stem" => config.tokenizer.stem = parse_flag(value, line, key)?,
            "max_documents" => config.max_documents = parse_usize(value, line, key)?,
            "max_terms" => config.max_terms = parse_usize(value, line, key)?,
            "max_results" => config.max_results = parse_usize(value, line, key)?,
            "max_query_depth" => config.max_query_depth = parse_usize(value, line, key)?,
            "max_query_tokens" => config.max_query_tokens = parse_usize(value, line, key)?,
            "max_query_chars" => config.max_query_chars = parse_usize(value, line, key)?,
            "max_expansions" => config.max_expansions = parse_usize(value, line, key)?,
            "max_postings_per_term" => {
                config.max_postings_per_term = parse_usize(value, line, key)?;
            }
            "phrase_boost" => config.phrase_boost = parse_boost(value, line, key)?,
            "field_boost" => {
                let Some((field, boost)) = value.split_once(':') else {
                    return Err(IndexFormatError::new(
                        line,
                        format!("field boost `{value}` is not field:boost"),
                    ));
                };
                let field =
                    unescape_text(field).map_err(|message| IndexFormatError::new(line, message))?;
                let Some(field) = normalize_field(&field) else {
                    return Err(IndexFormatError::new(
                        line,
                        format!("invalid field name `{field}`"),
                    ));
                };
                config
                    .field_boosts
                    .insert(field, parse_boost(boost, line, key)?);
            }
            other => {
                return Err(IndexFormatError::new(
                    line,
                    format!("unknown config key `{other}`"),
                ));
            }
        }
    }
    for key in REQUIRED_CONFIG_KEYS {
        if !seen.contains(*key) {
            return Err(IndexFormatError::new(
                line,
                format!("missing config key `{key}`"),
            ));
        }
    }
    Ok(config)
}

fn parse_usize(value: &str, line: usize, key: &str) -> Result<usize, IndexFormatError> {
    value
        .parse()
        .map_err(|_| IndexFormatError::new(line, format!("`{key}` is not a number: `{value}`")))
}

fn parse_flag(value: &str, line: usize, key: &str) -> Result<bool, IndexFormatError> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(IndexFormatError::new(
            line,
            format!("`{key}` must be 0 or 1: `{value}`"),
        )),
    }
}

fn parse_boost(value: &str, line: usize, key: &str) -> Result<f64, IndexFormatError> {
    match value.parse::<f64>() {
        Ok(boost) if boost.is_finite() && boost >= 0.0 => Ok(boost),
        _ => Err(IndexFormatError::new(
            line,
            format!("`{key}` must be a non-negative number: `{value}`"),
        )),
    }
}

fn next_part<'a>(
    parts: &mut std::str::SplitWhitespace<'a>,
    line: usize,
    what: &str,
) -> Result<&'a str, IndexFormatError> {
    parts
        .next()
        .ok_or_else(|| IndexFormatError::new(line, format!("missing {what}")))
}

fn parse_usize_part(
    parts: &mut std::str::SplitWhitespace<'_>,
    line: usize,
    what: &str,
) -> Result<usize, IndexFormatError> {
    let text = next_part(parts, line, what)?;
    text.parse()
        .map_err(|_| IndexFormatError::new(line, format!("`{what}` is not a number: `{text}`")))
}

fn parse_text_part(
    parts: &mut std::str::SplitWhitespace<'_>,
    line: usize,
    what: &str,
) -> Result<String, IndexFormatError> {
    let text = next_part(parts, line, what)?;
    unescape_text(text).map_err(|message| IndexFormatError::new(line, format!("{what}: {message}")))
}

fn parse_optional_u64(text: &str, line: usize) -> Result<Option<u64>, IndexFormatError> {
    if text == "-" {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| IndexFormatError::new(line, format!("offset is not a number: `{text}`")))
}

fn parse_optional_i64(text: &str, line: usize) -> Result<Option<i64>, IndexFormatError> {
    if text == "-" {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| IndexFormatError::new(line, format!("time is not a number: `{text}`")))
}

fn no_more(parts: &mut std::str::SplitWhitespace<'_>, line: usize) -> Result<(), IndexFormatError> {
    match parts.next() {
        Some(extra) => Err(IndexFormatError::new(
            line,
            format!("unexpected trailing token `{extra}`"),
        )),
        None => Ok(()),
    }
}

struct TextReader<'a> {
    lines: std::iter::Enumerate<std::str::Lines<'a>>,
    end_line: usize,
}

impl<'a> TextReader<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            lines: text.lines().enumerate(),
            end_line: text.lines().count(),
        }
    }

    fn next(&mut self) -> Result<(usize, &'a str), IndexFormatError> {
        while let Some((number, line)) = self.lines.next() {
            if line.trim().is_empty() {
                continue;
            }
            return Ok((number + 1, line));
        }
        Err(IndexFormatError::new(
            self.end_line,
            "unexpected end of index",
        ))
    }

    fn option(&mut self) -> Option<(usize, &'a str)> {
        for (number, line) in self.lines.by_ref() {
            if line.trim().is_empty() {
                continue;
            }
            return Some((number + 1, line));
        }
        None
    }
}
