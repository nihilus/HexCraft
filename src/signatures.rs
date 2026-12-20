//! File-signature database in the X-Ways/WinHex GREP notation.
//!
//! A signature is a byte pattern with wildcards, alternatives and optional
//! groups, plus an offset constraint on where the pattern starts:
//!
//! | Syntax | Meaning |
//! |---|---|
//! | `4D 5A` | the bytes `4D` and `5A`; spaces and commas separate bytes and are optional |
//! | `??` | any byte |
//! | `?F` | any high nibble, low nibble `F` |
//! | `4?` | high nibble `4`, any low nibble |
//! | `(4D 5A\|5A 4D)` | one of the alternatives |
//! | `[ 3C ]` | optional group: its content matches once or not at all |
//! | `@0` | the pattern starts at offset 0 |
//! | `@0-4096` | the pattern starts at any offset from 0 to 4096, inclusive |
//!
//! Alternatives and optional groups nest, and a pattern without an `@`
//! constraint may match at any offset. A pattern must require at least one
//! byte. The pattern is compiled once into mask/value byte sequences with the
//! alternatives expanded, so matching is a linear walk over those bytes.
//!
//! Every signature also carries a rank and a category, which doubles as its
//! group: when several signatures match, the higher rank is reported first.
//! [`SignatureDefinition`] describes a signature before it is compiled, and a
//! [`SignatureDb`] can import and export definitions as tab-separated text or
//! as a small GREP-style XML document.
//!
//! The module also holds a YARA-subset scanner: [`YaraRule::parse`] reads
//! `import "module"`, `rule name : tags { meta: ..., strings: ...,
//! condition: ... }` text with a bounded lexer, and a [`YaraRuleSet`] scans
//! bytes with the parsed rules, reporting the matching strings with their
//! ranges. Text strings support the `nocase`, `wide`, `ascii`, `fullword`,
//! `xor`, `base64`, `base64wide` and `private` modifiers, hex strings support
//! `??`/nibble wildcards and `[n-m]` jumps, and regular expressions go
//! through [`crate::regex`]. Conditions combine string references, `#a`
//! counts, `@a` offsets, `!a` lengths, `filesize`, `entrypoint`,
//! `uint16(offset)`-style reads, `any|all|none|N of them` over string sets
//! like `$a*`, `for any of them : ( ... )` iteration, comparisons, arithmetic
//! and bitwise operators, parentheses and `and`/`or`/`not`, and the `pe`,
//! `elf`, `math`, `hash`, `dotnet` and `console` modules. A set groups rules
//! by namespace, carries external variables and expands bounded `include`s.

use std::fmt;
use std::ops::Range;

use crate::regex::{Regex, RegexOptions};

/// Maximum number of concrete byte sequences one pattern may expand to.
const MAX_VARIANTS: usize = 256;

/// The most matches [`SignatureDb::scan`] and [`SignatureDb::scan_all`]
/// return.
pub const MAX_SCAN_MATCHES: usize = 4096;

/// The most signatures [`SignatureDb::scan_all`] considers. A larger
/// database is scanned highest rank first, so the least ranked signatures are
/// the ones left out.
pub const MAX_SCAN_SIGNATURES: usize = 4096;

/// The most problem warnings one import reports; everything past it is only
/// counted.
const MAX_IMPORT_WARNINGS: usize = 64;

/// One byte of a compiled pattern: `mask` selects the bits that must equal
/// `value`. `??` is `(0x00, 0x00)`, `?F` is `(0x0F, 0x0F)` and `4?` is
/// `(0x40, 0xF0)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PatternByte {
    value: u8,
    mask: u8,
}

impl PatternByte {
    fn matches(self, byte: u8) -> bool {
        byte & self.mask == self.value
    }
}

/// Where a pattern may start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Offset {
    Any,
    Exact(usize),
    Range { start: usize, end: usize },
}

impl Offset {
    fn contains(self, offset: usize) -> bool {
        match self {
            Offset::Any => true,
            Offset::Exact(at) => offset == at,
            Offset::Range { start, end } => offset >= start && offset <= end,
        }
    }
}

/// One file type: a GREP-notation pattern plus its name, extension and
/// category.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub name: String,
    /// Lower-case extension without the leading dot.
    pub extension: String,
    /// Lower-case category, such as `image` or `disk image`.
    pub category: String,
    /// Ordering against other signatures: the higher rank is reported first.
    pub rank: i32,
    /// The pattern as written, in GREP notation.
    pub pattern: String,
    variants: Vec<Vec<PatternByte>>,
    offset: Offset,
}

impl Signature {
    /// Parse one signature. The pattern syntax is documented in the module
    /// documentation.
    pub fn parse(
        name: &str,
        extension: &str,
        category: &str,
        pattern: &str,
    ) -> Result<Signature, SignatureError> {
        if name.trim().is_empty() {
            return Err(SignatureError::EmptyName);
        }
        let extension = extension
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if extension.is_empty() {
            return Err(SignatureError::EmptyExtension);
        }
        let tokens = tokenize(pattern)?;
        let (offset, nodes) = Parser::new(tokens).parse()?;
        let variants = expand(&nodes)?;
        if variants.is_empty() || variants.iter().any(|variant| variant.is_empty()) {
            return Err(SignatureError::EmptyPattern);
        }
        Ok(Signature {
            name: name.trim().to_string(),
            extension,
            category: category.trim().to_ascii_lowercase(),
            rank: 0,
            pattern: pattern.trim().to_string(),
            variants,
            offset,
        })
    }

    /// The shortest length this signature can match.
    pub fn min_len(&self) -> usize {
        self.variants.iter().map(Vec::len).min().unwrap_or_default()
    }

    /// The same signature with a different rank.
    pub fn with_rank(mut self, rank: i32) -> Self {
        self.rank = rank;
        self
    }

    /// The inclusive offsets the pattern may start at, or `None` when it is
    /// unconstrained.
    pub fn offset_bounds(&self) -> Option<(usize, usize)> {
        match self.offset {
            Offset::Any => None,
            Offset::Exact(at) => Some((at, at)),
            Offset::Range { start, end } => Some((start, end)),
        }
    }

    /// Whether the pattern starts at `offset` of `bytes` and matches there.
    fn matches(&self, bytes: &[u8], offset: usize) -> bool {
        self.offset.contains(offset) && self.matches_bytes_at(bytes, offset)
    }

    /// Whether the pattern bytes match at `offset`, ignoring the offset
    /// constraint.
    fn matches_bytes_at(&self, bytes: &[u8], offset: usize) -> bool {
        let Some(rest) = bytes.get(offset..) else {
            return false;
        };
        self.variants.iter().any(|variant| {
            rest.len() >= variant.len()
                && variant
                    .iter()
                    .zip(rest)
                    .all(|(pattern, &byte)| pattern.matches(byte))
        })
    }

    /// Where this signature's pattern sits when its file starts at
    /// `file_start`, or `None` when the file start is out of range.
    fn pattern_position(&self, bytes: &[u8], file_start: usize) -> Option<usize> {
        match self.offset {
            Offset::Any => Some(file_start),
            Offset::Exact(anchor) => file_start.checked_add(anchor),
            Offset::Range { start, end } => {
                let end = file_start.checked_add(end)?;
                let begin = file_start.checked_add(start)?;
                (begin..=end).find(|&position| {
                    position < bytes.len() && self.matches_bytes_at(bytes, position)
                })
            }
        }
    }
}

/// A signature as a user or an external database describes it: the GREP
/// pattern together with the group and rank that order it.
///
/// The pattern uses the same syntax as [`Signature::parse`]: hex bytes with
/// `??`, `?F` and `4?` wildcards, `(a|b)` alternatives, `[..]` optional groups
/// and an `@N` or `@N-M` offset constraint. The group becomes the compiled
/// signature's category.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureDefinition {
    pub name: String,
    pub extension: String,
    pub group: String,
    pub rank: i32,
    pub pattern: String,
}

impl SignatureDefinition {
    /// Describe a signature, normalising the extension and the group the way
    /// [`Signature::parse`] does.
    pub fn new(name: &str, extension: &str, group: &str, rank: i32, pattern: &str) -> Self {
        Self {
            name: name.trim().to_string(),
            extension: extension
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase(),
            group: group.trim().to_ascii_lowercase(),
            rank,
            pattern: pattern.trim().to_string(),
        }
    }

    /// Describe an already compiled signature.
    pub fn from_signature(signature: &Signature) -> Self {
        Self {
            name: signature.name.clone(),
            extension: signature.extension.clone(),
            group: signature.category.clone(),
            rank: signature.rank,
            pattern: signature.pattern.clone(),
        }
    }

    /// Compile the pattern into a [`Signature`] carrying this rank.
    pub fn parse(&self) -> Result<Signature, SignatureError> {
        let mut signature =
            Signature::parse(&self.name, &self.extension, &self.group, &self.pattern)?;
        signature.rank = self.rank;
        Ok(signature)
    }
}

/// Why a signature pattern could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureError {
    EmptyName,
    EmptyExtension,
    /// No bytes, or only bytes that an optional group can drop.
    EmptyPattern,
    OddHexDigits(usize),
    InvalidHex(char),
    InvalidOffset(String),
    UnexpectedToken(char),
    UnterminatedGroup(char),
    UnmatchedClose(char),
    /// The alternatives and optional groups expand to too many sequences.
    TooManyVariants(usize),
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureError::EmptyName => write!(f, "the signature name is empty"),
            SignatureError::EmptyExtension => write!(f, "the signature extension is empty"),
            SignatureError::EmptyPattern => write!(f, "the pattern is empty or can match nothing"),
            SignatureError::OddHexDigits(count) => {
                write!(f, "odd number of hex digits ({count})")
            }
            SignatureError::InvalidHex(c) => write!(f, "invalid hex character {c:?}"),
            SignatureError::InvalidOffset(text) => {
                write!(f, "invalid offset constraint {text:?}")
            }
            SignatureError::UnexpectedToken(c) => write!(f, "unexpected {c:?}"),
            SignatureError::UnterminatedGroup(c) => {
                write!(f, "unterminated group, expected {c:?}")
            }
            SignatureError::UnmatchedClose(c) => write!(f, "unmatched {c:?}"),
            SignatureError::TooManyVariants(max) => {
                write!(f, "the pattern expands to more than {max} alternatives")
            }
        }
    }
}

impl std::error::Error for SignatureError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nibble {
    Hex(u8),
    Any,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    Nibble(Nibble),
    OpenParen,
    CloseParen,
    OpenBracket,
    CloseBracket,
    Pipe,
    /// Start offset and, for a range, the inclusive end.
    Offset(usize, Option<usize>),
}

impl Token {
    fn symbol(self) -> char {
        match self {
            Token::Nibble(..) => '?',
            Token::OpenParen => '(',
            Token::CloseParen => ')',
            Token::OpenBracket => '[',
            Token::CloseBracket => ']',
            Token::Pipe => '|',
            Token::Offset(..) => '@',
        }
    }
}

fn tokenize(pattern: &str) -> Result<Vec<Token>, SignatureError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' | '\r' | '\n' | ',' => i += 1,
            '(' => {
                tokens.push(Token::OpenParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::CloseParen);
                i += 1;
            }
            '[' => {
                tokens.push(Token::OpenBracket);
                i += 1;
            }
            ']' => {
                tokens.push(Token::CloseBracket);
                i += 1;
            }
            '|' => {
                tokens.push(Token::Pipe);
                i += 1;
            }
            '?' => {
                tokens.push(Token::Nibble(Nibble::Any));
                i += 1;
            }
            '@' => {
                i += 1;
                let start = parse_offset_number(&chars, &mut i)?;
                let end = if chars.get(i) == Some(&'-') {
                    i += 1;
                    Some(parse_offset_number(&chars, &mut i)?)
                } else {
                    None
                };
                if let Some(end) = end
                    && end < start
                {
                    return Err(SignatureError::InvalidOffset(format!("@{start}-{end}")));
                }
                tokens.push(Token::Offset(start, end));
            }
            _ => match c.to_digit(16) {
                Some(value) => {
                    tokens.push(Token::Nibble(Nibble::Hex(value as u8)));
                    i += 1;
                }
                None => return Err(SignatureError::InvalidHex(c)),
            },
        }
    }
    Ok(tokens)
}

fn parse_offset_number(chars: &[char], i: &mut usize) -> Result<usize, SignatureError> {
    let begin = *i;
    while *i < chars.len() && chars[*i].is_ascii_digit() {
        *i += 1;
    }
    let text: String = chars[begin..*i].iter().collect();
    text.parse()
        .map_err(|_| SignatureError::InvalidOffset(format!("@{text}")))
}

/// A parsed pattern element, before the alternatives are expanded.
enum Node {
    Byte(PatternByte),
    Alternatives(Vec<Vec<Node>>),
    Optional(Vec<Node>),
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn parse(mut self) -> Result<(Offset, Vec<Node>), SignatureError> {
        let offset = match self.peek() {
            Some(Token::Offset(start, end)) => {
                let offset = match end {
                    Some(end) => Offset::Range {
                        start: *start,
                        end: *end,
                    },
                    None => Offset::Exact(*start),
                };
                self.pos += 1;
                offset
            }
            _ => Offset::Any,
        };
        let nodes = self.sequence()?;
        match self.peek() {
            None => Ok((offset, nodes)),
            Some(token) => Err(match token {
                Token::CloseParen => SignatureError::UnmatchedClose(')'),
                Token::CloseBracket => SignatureError::UnmatchedClose(']'),
                token => SignatureError::UnexpectedToken(token.symbol()),
            }),
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    /// Parse a sequence up to the end of the input or the next closing token.
    fn sequence(&mut self) -> Result<Vec<Node>, SignatureError> {
        let mut nodes = Vec::new();
        let mut nibbles = Vec::new();
        loop {
            match self.peek() {
                None | Some(Token::CloseParen) | Some(Token::CloseBracket) | Some(Token::Pipe) => {
                    break;
                }
                Some(Token::Nibble(nibble)) => {
                    nibbles.push(*nibble);
                    self.pos += 1;
                }
                Some(Token::OpenParen) => {
                    flush_nibbles(&mut nibbles, &mut nodes)?;
                    self.pos += 1;
                    nodes.push(Node::Alternatives(self.alternatives()?));
                }
                Some(Token::OpenBracket) => {
                    flush_nibbles(&mut nibbles, &mut nodes)?;
                    self.pos += 1;
                    let inner = self.sequence()?;
                    match self.peek() {
                        Some(Token::CloseBracket) => self.pos += 1,
                        _ => return Err(SignatureError::UnterminatedGroup(']')),
                    }
                    nodes.push(Node::Optional(inner));
                }
                Some(Token::Offset(..)) => {
                    return Err(SignatureError::UnexpectedToken('@'));
                }
            }
        }
        flush_nibbles(&mut nibbles, &mut nodes)?;
        Ok(nodes)
    }

    fn alternatives(&mut self) -> Result<Vec<Vec<Node>>, SignatureError> {
        let mut branches = Vec::new();
        loop {
            branches.push(self.sequence()?);
            match self.peek() {
                Some(Token::Pipe) => self.pos += 1,
                Some(Token::CloseParen) => {
                    self.pos += 1;
                    return Ok(branches);
                }
                _ => return Err(SignatureError::UnterminatedGroup(')')),
            }
        }
    }
}

fn flush_nibbles(nibbles: &mut Vec<Nibble>, nodes: &mut Vec<Node>) -> Result<(), SignatureError> {
    if nibbles.is_empty() {
        return Ok(());
    }
    if !nibbles.len().is_multiple_of(2) {
        return Err(SignatureError::OddHexDigits(nibbles.len()));
    }
    for pair in nibbles.chunks_exact(2) {
        let (high, low) = (pair[0], pair[1]);
        let high_value = match high {
            Nibble::Hex(value) => value << 4,
            Nibble::Any => 0,
        };
        let low_value = match low {
            Nibble::Hex(value) => value,
            Nibble::Any => 0,
        };
        let high_mask = match high {
            Nibble::Hex(_) => 0xF0,
            Nibble::Any => 0,
        };
        let low_mask = match low {
            Nibble::Hex(_) => 0x0F,
            Nibble::Any => 0,
        };
        nodes.push(Node::Byte(PatternByte {
            value: high_value | low_value,
            mask: high_mask | low_mask,
        }));
    }
    nibbles.clear();
    Ok(())
}

/// Expand every alternative and optional group into concrete byte sequences.
fn expand(nodes: &[Node]) -> Result<Vec<Vec<PatternByte>>, SignatureError> {
    expand_sequence(nodes)
}

fn expand_sequence(nodes: &[Node]) -> Result<Vec<Vec<PatternByte>>, SignatureError> {
    let mut variants: Vec<Vec<PatternByte>> = vec![Vec::new()];
    for node in nodes {
        let pieces = expand_node(node)?;
        let total = variants.len().saturating_mul(pieces.len());
        if total > MAX_VARIANTS {
            return Err(SignatureError::TooManyVariants(MAX_VARIANTS));
        }
        let mut next = Vec::with_capacity(total);
        for prefix in &variants {
            for piece in &pieces {
                let mut variant = prefix.clone();
                variant.extend_from_slice(piece);
                next.push(variant);
            }
        }
        variants = next;
    }
    Ok(variants)
}

fn expand_node(node: &Node) -> Result<Vec<Vec<PatternByte>>, SignatureError> {
    match node {
        Node::Byte(byte) => Ok(vec![vec![*byte]]),
        Node::Alternatives(branches) => {
            let mut out = Vec::new();
            for branch in branches {
                let variants = expand_sequence(branch)?;
                if out.len() + variants.len() > MAX_VARIANTS {
                    return Err(SignatureError::TooManyVariants(MAX_VARIANTS));
                }
                out.extend(variants);
            }
            Ok(out)
        }
        Node::Optional(nodes) => {
            let mut out = vec![Vec::new()];
            let variants = expand_sequence(nodes)?;
            if out.len() + variants.len() > MAX_VARIANTS {
                return Err(SignatureError::TooManyVariants(MAX_VARIANTS));
            }
            out.extend(variants);
            Ok(out)
        }
    }
}

/// One signature match found by [`SignatureDb::scan`] or
/// [`SignatureDb::scan_all`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match<'a> {
    /// Offset in the scanned bytes where the pattern starts.
    pub offset: usize,
    pub signature: &'a Signature,
    /// The rank of [`Self::signature`].
    pub rank: i32,
}

/// What one import added, what it skipped and why.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Signatures added to the database.
    pub added: usize,
    /// Entries that could not be imported: malformed fields, a bad pattern,
    /// or an XML element that was never closed.
    pub skipped: usize,
    /// Human-readable problems, each naming its line. The list is capped and
    /// ends with a note when there were more.
    pub warnings: Vec<String>,
}

impl ImportReport {
    /// Whether every entry the import read was used.
    pub fn is_clean(&self) -> bool {
        self.skipped == 0 && self.warnings.is_empty()
    }
}

/// A set of compiled signatures.
#[derive(Clone, Debug, Default)]
pub struct SignatureDb {
    signatures: Vec<Signature>,
}

impl SignatureDb {
    pub fn new() -> Self {
        Self::default()
    }

    /// The built-in database of common forensic file types.
    pub fn builtin() -> Self {
        let mut db = Self::new();
        for &(name, extension, category, pattern) in BUILTIN {
            let signature = Signature::parse(name, extension, category, pattern)
                .unwrap_or_else(|error| panic!("built-in signature {name:?}: {error}"));
            db.add(signature);
        }
        db
    }

    pub fn add(&mut self, signature: Signature) {
        self.signatures.push(signature);
    }

    /// Compile a definition and add it.
    pub fn add_definition(
        &mut self,
        definition: &SignatureDefinition,
    ) -> Result<(), SignatureError> {
        self.add(definition.parse()?);
        Ok(())
    }

    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// The database as definitions, in database order.
    pub fn definitions(&self) -> Vec<SignatureDefinition> {
        self.signatures
            .iter()
            .map(SignatureDefinition::from_signature)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.signatures.len()
    }

    pub fn is_empty(&self) -> bool {
        self.signatures.is_empty()
    }

    /// The first signature with this name, in database order.
    pub fn get(&self, name: &str) -> Option<&Signature> {
        self.signatures
            .iter()
            .find(|signature| signature.name == name)
    }

    /// Remove every signature with this name; returns how many were removed.
    pub fn remove(&mut self, name: &str) -> usize {
        let before = self.signatures.len();
        self.signatures.retain(|signature| signature.name != name);
        before - self.signatures.len()
    }

    /// Remove the signature at `index`, if it exists.
    pub fn remove_at(&mut self, index: usize) -> Option<Signature> {
        if index < self.signatures.len() {
            Some(self.signatures.remove(index))
        } else {
            None
        }
    }

    /// Every signature whose pattern starts at `offset` and matches there, in
    /// database order.
    pub fn matches_at(&self, bytes: &[u8], offset: usize) -> Vec<&Signature> {
        self.signatures
            .iter()
            .filter(|signature| signature.matches(bytes, offset))
            .collect()
    }

    /// Scan for signatures at every possible file start. A signature with an
    /// offset constraint (`@N`) has its pattern at `start + N`, so it is
    /// found at any offset in the scanned bytes, not only when its anchor
    /// happens to fall at absolute offset `N`. At each file start only the
    /// first matching signature is reported; the match offset is the
    /// position of the pattern start. At most [`MAX_SCAN_MATCHES`] matches are
    /// returned, in ascending offset order.
    pub fn scan(&self, bytes: &[u8]) -> Vec<Match<'_>> {
        let mut found = Vec::new();
        for start in 0..bytes.len() {
            if found.len() >= MAX_SCAN_MATCHES {
                break;
            }
            for signature in &self.signatures {
                let Some(position) = signature.pattern_position(bytes, start) else {
                    continue;
                };
                let matched = match signature.offset {
                    Offset::Range { .. } => position < bytes.len(),
                    _ => signature.matches_bytes_at(bytes, position),
                };
                if matched {
                    found.push(Match {
                        offset: position,
                        signature,
                        rank: signature.rank,
                    });
                    break;
                }
            }
        }
        found.sort_by_key(|matched| matched.offset);
        found.dedup_by_key(|matched| matched.offset);
        found.truncate(MAX_SCAN_MATCHES);
        found
    }

    /// Scan for every signature match in `bytes`.
    ///
    /// Unlike [`Self::scan`], which stops at the first signature for each
    /// offset, every matching signature is reported with its rank. An offset
    /// constraint applies to the pattern's absolute position. Matches come
    /// sorted by offset and then by rank, highest first, so equal ranks keep
    /// database order. At most [`MAX_SCAN_SIGNATURES`] signatures are
    /// considered, highest rank first, and at most [`MAX_SCAN_MATCHES`]
    /// matches are returned.
    pub fn scan_all(&self, bytes: &[u8]) -> Vec<Match<'_>> {
        let mut ordered: Vec<&Signature> = self.signatures.iter().collect();
        ordered.sort_by_key(|signature| std::cmp::Reverse(signature.rank));
        ordered.truncate(MAX_SCAN_SIGNATURES);
        let mut found = Vec::new();
        for offset in 0..bytes.len() {
            for signature in &ordered {
                if !signature.offset.contains(offset) || !signature.matches_bytes_at(bytes, offset)
                {
                    continue;
                }
                found.push(Match {
                    offset,
                    signature,
                    rank: signature.rank,
                });
                if found.len() >= MAX_SCAN_MATCHES {
                    return found;
                }
            }
        }
        found
    }

    /// Identify the signature at offset 0: the first signature (in database
    /// order) whose pattern matches there. Signatures anchored at a non-zero
    /// offset are found with [`Self::matches_at`] or [`Self::scan`].
    pub fn identify(&self, bytes: &[u8]) -> Option<&Signature> {
        self.signatures
            .iter()
            .find(|signature| signature.matches(bytes, 0))
    }

    /// Every signature with this extension, case-insensitively and with or
    /// without the leading dot.
    pub fn by_extension(&self, extension: &str) -> Vec<&Signature> {
        let wanted = extension
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        self.signatures
            .iter()
            .filter(|signature| signature.extension == wanted)
            .collect()
    }

    /// The distinct categories, sorted.
    pub fn categories(&self) -> Vec<&str> {
        let mut categories: Vec<&str> = self
            .signatures
            .iter()
            .map(|signature| signature.category.as_str())
            .collect();
        categories.sort_unstable();
        categories.dedup();
        categories
    }

    /// Import signatures from the line format:
    ///
    /// ```text
    /// name<TAB>extension<TAB>group<TAB>rank<TAB>pattern
    /// ```
    ///
    /// Without a tab, the first four whitespace-separated words are the name,
    /// extension, group and rank and the rest of the line is the pattern, so
    /// a name with spaces needs tabs. Blank lines and lines starting with `#`
    /// are skipped. A malformed line is skipped with a warning; it never
    /// aborts the import.
    pub fn import_text(&mut self, text: &str) -> ImportReport {
        let mut report = ImportReport::default();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match import_definition(line) {
                Ok(signature) => {
                    self.add(signature);
                    report.added += 1;
                }
                Err(message) => {
                    report.skipped += 1;
                    push_warning(&mut report, format!("line {}: {message}", index + 1));
                }
            }
        }
        report
    }

    /// Export every signature in database order, one per line, in the format
    /// [`Self::import_text`] reads. The output is canonical: importing it and
    /// exporting again reproduces it byte for byte. Tabs and line breaks in a
    /// field become spaces, since the format has no escaping.
    pub fn export_text(&self) -> String {
        let mut out = String::new();
        for signature in &self.signatures {
            out.push_str(&text_field(&signature.name));
            out.push('\t');
            out.push_str(&text_field(&signature.extension));
            out.push('\t');
            out.push_str(&text_field(&signature.category));
            out.push('\t');
            out.push_str(&signature.rank.to_string());
            out.push('\t');
            out.push_str(&text_field(&signature.pattern));
            out.push('\n');
        }
        out
    }

    /// Import signatures from a GREP-style XML document:
    ///
    /// ```xml
    /// <signatures>
    ///   <signature name="JPEG image" extension="jpg" group="image" rank="10"
    ///              pattern="FF D8 FF"/>
    ///   <signature name="PNG image" ext="png" category="image" rank="20">
    ///     89 50 4E 47 0D 0A 1A 0A
    ///   </signature>
    /// </signatures>
    /// ```
    ///
    /// `signature` and `sig` elements are read wherever they appear,
    /// case-insensitively. `ext` is accepted for `extension`, `category` for
    /// `group`, a missing rank is 0, and the pattern may be the element's text
    /// instead of an attribute. Entities are decoded and comments,
    /// declarations and unknown elements are skipped. Malformed input is
    /// reported as warnings and never panics.
    pub fn import_xml(&mut self, xml: &str) -> ImportReport {
        let mut report = ImportReport::default();
        let mut pos = 0;
        let mut open: Option<XmlSignature> = None;
        loop {
            match next_xml_event(xml, &mut pos) {
                Ok(None) => break,
                Ok(Some(XmlEvent::Text(text))) => {
                    if let Some(element) = &mut open {
                        element.text.push_str(&decode_entities(text));
                    }
                }
                Ok(Some(XmlEvent::Start {
                    name,
                    attributes,
                    self_closing,
                })) => {
                    if !is_signature_element(name) {
                        continue;
                    }
                    if let Some(previous) = open.take() {
                        report.skipped += 1;
                        push_warning(
                            &mut report,
                            format!("line {}: <signature> is not closed", previous.line),
                        );
                    }
                    let element = XmlSignature {
                        line: line_of(xml, pos),
                        attributes,
                        text: String::new(),
                    };
                    if self_closing {
                        add_xml_signature(self, element, &mut report);
                    } else {
                        open = Some(element);
                    }
                }
                Ok(Some(XmlEvent::End(name))) => {
                    if !is_signature_element(name) {
                        continue;
                    }
                    match open.take() {
                        Some(element) => add_xml_signature(self, element, &mut report),
                        None => push_warning(
                            &mut report,
                            format!("line {}: unexpected </{name}>", line_of(xml, pos)),
                        ),
                    }
                }
                Err(message) => {
                    push_warning(
                        &mut report,
                        format!("line {}: {message}", line_of(xml, pos)),
                    );
                    if pos >= xml.len() {
                        break;
                    }
                    // Skip the offending '<' and keep reading what follows.
                    pos += 1;
                }
            }
        }
        if let Some(element) = open {
            report.skipped += 1;
            push_warning(
                &mut report,
                format!("line {}: <signature> is not closed", element.line),
            );
        }
        report
    }
}

// ---------------------------------------------------------------------------
// Import and export helpers
// ---------------------------------------------------------------------------

fn import_definition(line: &str) -> Result<Signature, String> {
    definition_from_text(line)?
        .parse()
        .map_err(|error| error.to_string())
}

/// One line of the text format: five tab-separated fields, or whitespace
/// where the first four fields are single words.
fn definition_from_text(line: &str) -> Result<SignatureDefinition, String> {
    let (name, extension, group, rank, pattern) = if line.contains('\t') {
        let fields: Vec<&str> = line.splitn(5, '\t').collect();
        if fields.len() != 5 {
            return Err(format!(
                "expected 5 tab-separated fields, found {}",
                fields.len()
            ));
        }
        (
            fields[0].trim(),
            fields[1].trim(),
            fields[2].trim(),
            fields[3].trim(),
            fields[4].trim().to_string(),
        )
    } else {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            return Err(format!(
                "expected at least 5 fields, found {}",
                fields.len()
            ));
        }
        (
            fields[0],
            fields[1],
            fields[2],
            fields[3],
            fields[4..].join(" "),
        )
    };
    let rank: i32 = rank.parse().map_err(|_| format!("invalid rank {rank:?}"))?;
    Ok(SignatureDefinition::new(
        name, extension, group, rank, &pattern,
    ))
}

/// A field as one line of text: the line format has no escaping, so tabs and
/// line breaks become spaces.
fn text_field(field: &str) -> String {
    field
        .chars()
        .map(|c| match c {
            '\t' | '\r' | '\n' => ' ',
            c => c,
        })
        .collect()
}

fn push_warning(report: &mut ImportReport, warning: String) {
    if report.warnings.len() < MAX_IMPORT_WARNINGS {
        report.warnings.push(warning);
    } else if report.warnings.len() == MAX_IMPORT_WARNINGS {
        report.warnings.push("further warnings omitted".to_string());
    }
}

fn line_of(text: &str, pos: usize) -> usize {
    text.get(..pos)
        .map_or(1, |prefix| prefix.matches('\n').count() + 1)
}

// ---------------------------------------------------------------------------
// A small XML reader for the GREP import
// ---------------------------------------------------------------------------

enum XmlEvent<'a> {
    Start {
        name: &'a str,
        attributes: Vec<(String, String)>,
        self_closing: bool,
    },
    End(&'a str),
    Text(&'a str),
}

/// One `<signature>` element being collected.
struct XmlSignature {
    line: usize,
    attributes: Vec<(String, String)>,
    text: String,
}

/// The next event of `xml`, starting at `pos`, or `None` at the end.
fn next_xml_event<'a>(xml: &'a str, pos: &mut usize) -> Result<Option<XmlEvent<'a>>, String> {
    loop {
        if *pos >= xml.len() {
            return Ok(None);
        }
        let rest = &xml[*pos..];
        let Some(lt) = rest.find('<') else {
            *pos = xml.len();
            return Ok(Some(XmlEvent::Text(rest)));
        };
        if lt > 0 {
            *pos += lt;
            return Ok(Some(XmlEvent::Text(&rest[..lt])));
        }
        if let Some(comment) = rest.strip_prefix("<!--") {
            let end = comment.find("-->").ok_or("unterminated comment")?;
            *pos += 4 + end + 3;
            continue;
        }
        if rest.starts_with("<?") {
            let end = rest.find("?>").ok_or("unterminated declaration")?;
            *pos += end + 2;
            continue;
        }
        if rest.starts_with("<!") {
            let end = rest.find('>').ok_or("unterminated declaration")?;
            *pos += end + 1;
            continue;
        }
        if let Some(after) = rest.strip_prefix("</") {
            let end = after.find('>').ok_or("unterminated end tag")?;
            let name = after[..end].trim();
            *pos += 2 + end + 1;
            return Ok(Some(XmlEvent::End(name)));
        }
        let body = &rest[1..];
        let name_end = body
            .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
            .unwrap_or(body.len());
        let name = &body[..name_end];
        if name.is_empty() {
            return Err("empty tag name".to_string());
        }
        let mut cursor = name_end;
        let mut attributes = Vec::new();
        let self_closing;
        loop {
            while cursor < body.len() && (body.as_bytes()[cursor] as char).is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= body.len() {
                return Err(format!("unterminated <{name}> tag"));
            }
            if body[cursor..].starts_with("/>") {
                self_closing = true;
                cursor += 2;
                break;
            }
            if body[cursor..].starts_with('>') {
                self_closing = false;
                cursor += 1;
                break;
            }
            let attr_start = cursor;
            while cursor < body.len() {
                let byte = body.as_bytes()[cursor];
                if byte == b'=' || (byte as char).is_ascii_whitespace() {
                    break;
                }
                cursor += 1;
            }
            let attr_name = &body[attr_start..cursor];
            while cursor < body.len() && (body.as_bytes()[cursor] as char).is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= body.len() || body.as_bytes()[cursor] != b'=' {
                return Err(format!("attribute {attr_name:?} has no value"));
            }
            cursor += 1;
            while cursor < body.len() && (body.as_bytes()[cursor] as char).is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= body.len() {
                return Err(format!("attribute {attr_name:?} has no value"));
            }
            let value = if matches!(body.as_bytes()[cursor], b'"' | b'\'') {
                let quote = body.as_bytes()[cursor] as char;
                cursor += 1;
                let end = body[cursor..]
                    .find(quote)
                    .ok_or_else(|| format!("unterminated value for {attr_name:?}"))?;
                let value = &body[cursor..cursor + end];
                cursor += end + 1;
                value
            } else {
                let start = cursor;
                while cursor < body.len() {
                    let byte = body.as_bytes()[cursor];
                    if (byte as char).is_ascii_whitespace() || byte == b'>' || byte == b'/' {
                        break;
                    }
                    cursor += 1;
                }
                &body[start..cursor]
            };
            if attr_name.is_empty() {
                return Err("empty attribute name".to_string());
            }
            attributes.push((attr_name.to_string(), decode_entities(value)));
        }
        *pos += 1 + cursor;
        return Ok(Some(XmlEvent::Start {
            name,
            attributes,
            self_closing,
        }));
    }
}

fn is_signature_element(name: &str) -> bool {
    name.eq_ignore_ascii_case("signature") || name.eq_ignore_ascii_case("sig")
}

/// The last attribute named in `names`, case-insensitively.
fn xml_attribute<'a>(attributes: &'a [(String, String)], names: &[&str]) -> Option<&'a str> {
    attributes.iter().rev().find_map(|(key, value)| {
        let key = key.to_ascii_lowercase();
        names.contains(&key.as_str()).then_some(value.as_str())
    })
}

fn add_xml_signature(db: &mut SignatureDb, element: XmlSignature, report: &mut ImportReport) {
    let line = element.line;
    let Some(name) = xml_attribute(&element.attributes, &["name"]) else {
        report.skipped += 1;
        push_warning(
            report,
            format!("line {line}: a <signature> without a name was skipped"),
        );
        return;
    };
    let extension =
        xml_attribute(&element.attributes, &["extension", "ext", "suffix"]).unwrap_or("");
    let group = xml_attribute(&element.attributes, &["group", "category"]).unwrap_or("");
    let rank = match xml_attribute(&element.attributes, &["rank"]) {
        Some(text) => match text.trim().parse::<i32>() {
            Ok(rank) => rank,
            Err(_) => {
                report.skipped += 1;
                push_warning(
                    report,
                    format!("line {line}: signature {name:?} has an invalid rank {text:?}"),
                );
                return;
            }
        },
        None => 0,
    };
    let pattern = xml_attribute(&element.attributes, &["pattern"])
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let text = element.text.trim();
            (!text.is_empty()).then(|| text.to_string())
        });
    let Some(pattern) = pattern else {
        report.skipped += 1;
        push_warning(
            report,
            format!("line {line}: signature {name:?} has no pattern"),
        );
        return;
    };
    let definition = SignatureDefinition::new(name, extension, group, rank, &pattern);
    match definition.parse() {
        Ok(signature) => {
            db.add(signature);
            report.added += 1;
        }
        Err(error) => {
            report.skipped += 1;
            push_warning(report, format!("line {line}: signature {name:?}: {error}"));
        }
    }
}

fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        match after.find(';') {
            Some(semi) => match decode_entity(&after[..semi]) {
                Some(decoded) => {
                    out.push(decoded);
                    rest = &after[semi + 1..];
                }
                None => {
                    out.push('&');
                    rest = after;
                }
            },
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let number = entity.strip_prefix('#')?;
            let value = match number
                .strip_prefix('x')
                .or_else(|| number.strip_prefix('X'))
            {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse::<u32>().ok()?,
            };
            char::from_u32(value)
        }
    }
}

/// The built-in signatures as `(name, extension, category, pattern)`.
const BUILTIN: &[(&str, &str, &str, &str)] = &[
    // Image
    ("JPEG image", "jpg", "image", "FF D8 FF"),
    ("PNG image", "png", "image", "89 50 4E 47 0D 0A 1A 0A"),
    ("GIF image", "gif", "image", "47 49 46 38"),
    ("BMP image", "bmp", "image", "42 4D"),
    ("TIFF image (little-endian)", "tif", "image", "49 49 2A 00"),
    ("TIFF image (big-endian)", "tif", "image", "4D 4D 00 2A"),
    (
        "WebP image",
        "webp",
        "image",
        "52 49 46 46 ?? ?? ?? ?? 57 45 42 50",
    ),
    ("ICO icon", "ico", "image", "00 00 01 00"),
    ("HEIC image", "heic", "image", "@4 66 74 79 70 68 65 69 63"),
    // Video
    ("MP4 video", "mp4", "video", "@4 66 74 79 70"),
    (
        "AVI video",
        "avi",
        "video",
        "52 49 46 46 ?? ?? ?? ?? 41 56 49 20",
    ),
    ("Matroska video", "mkv", "video", "1A 45 DF A3"),
    ("MPEG program stream", "mpg", "video", "00 00 01 BA"),
    ("Flash video", "flv", "video", "46 4C 56 01"),
    // Audio
    ("MP3 audio (ID3)", "mp3", "audio", "49 44 33"),
    (
        "WAV audio",
        "wav",
        "audio",
        "52 49 46 46 ?? ?? ?? ?? 57 41 56 45",
    ),
    ("FLAC audio", "flac", "audio", "66 4C 61 43"),
    ("Ogg audio", "ogg", "audio", "4F 67 67 53"),
    (
        "AIFF audio",
        "aiff",
        "audio",
        "46 4F 52 4D ?? ?? ?? ?? 41 49 46 46",
    ),
    // Archive
    ("ZIP archive", "zip", "archive", "50 4B 03 04"),
    ("RAR archive", "rar", "archive", "52 61 72 21 1A 07"),
    ("7-Zip archive", "7z", "archive", "37 7A BC AF 27 1C"),
    ("gzip stream", "gz", "archive", "1F 8B"),
    ("bzip2 archive", "bz2", "archive", "42 5A 68"),
    ("xz stream", "xz", "archive", "FD 37 7A 58 5A 00"),
    ("Zstandard stream", "zst", "archive", "28 B5 2F FD"),
    ("LZ4 stream", "lz4", "archive", "04 22 4D 18"),
    ("tar archive", "tar", "archive", "@257 75 73 74 61 72"),
    // Document
    ("PDF document", "pdf", "document", "25 50 44 46 2D"),
    (
        "OLE compound document",
        "doc",
        "document",
        "D0 CF 11 E0 A1 B1 1A E1",
    ),
    ("RTF document", "rtf", "document", "7B 5C 72 74 66"),
    // Database
    (
        "SQLite database",
        "sqlite",
        "database",
        "53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00",
    ),
    ("ESE database", "edb", "database", "@4 EF CD AB 89"),
    // Executable
    (
        // A fat Mach-O starts with a big- or little-endian architecture count;
        // the pattern separates it from the identical Java class magic.
        "Mach-O universal binary",
        "macho",
        "executable",
        "(CA FE BA BE 00 00 00 (0?|10)|BE BA FE CA (0?|10) 00 00 00)",
    ),
    ("Java class", "class", "executable", "CA FE BA BE"),
    (
        "Mach-O binary",
        "macho",
        "executable",
        "(FE ED FA CE|FE ED FA CF|CE FA ED FE|CF FA ED FE)",
    ),
    ("ELF binary", "elf", "executable", "7F 45 4C 46"),
    ("PE executable", "exe", "executable", "4D 5A"),
    // Filesystem
    (
        "FAT12/16 boot sector",
        "img",
        "filesystem",
        "@54 46 41 54 (31 32|31 36)",
    ),
    (
        "FAT32 boot sector",
        "img",
        "filesystem",
        "@82 46 41 54 33 32",
    ),
    (
        "NTFS volume",
        "img",
        "filesystem",
        "@3 4E 54 46 53 20 20 20 20",
    ),
    ("ext2/3/4 filesystem", "img", "filesystem", "@1080 53 EF"),
    ("HFS+ volume", "hfs", "filesystem", "@1024 (48 2B|48 58)"),
    ("APFS container", "apfs", "filesystem", "@32 4E 58 53 42"),
    (
        "btrfs filesystem",
        "btrfs",
        "filesystem",
        "@65600 5F 42 48 52 66 53 5F 4D",
    ),
    (
        "ISO9660 filesystem",
        "iso",
        "filesystem",
        "@32769 43 44 30 30 31",
    ),
    (
        "exFAT filesystem",
        "exfat",
        "filesystem",
        "@3 45 58 46 41 54 20 20 20",
    ),
    ("SquashFS filesystem", "sqfs", "filesystem", "68 73 71 73"),
    ("XFS filesystem", "xfs", "filesystem", "58 46 53 42"),
    // Disk image
    ("QCOW2 disk image", "qcow2", "disk image", "51 46 49 FB"),
    ("VMDK disk image", "vmdk", "disk image", "4B 44 4D 56"),
    (
        "E01 evidence file",
        "e01",
        "disk image",
        "45 56 46 09 0D 0A FF 00",
    ),
    (
        "LUKS encrypted volume",
        "img",
        "disk image",
        "4C 55 4B 53 BA BE",
    ),
    (
        "BitLocker volume",
        "img",
        "disk image",
        "@3 2D 46 56 45 2D 46 53 2D",
    ),
    // A VHD keeps its footer (or a copy of it) at the end, so it is found by
    // scanning rather than at a fixed header offset.
    ("VHD footer", "vhd", "disk image", "63 6F 6E 65 63 74 69 78"),
    // Log
    (
        "Windows Event Log",
        "evtx",
        "log",
        "45 6C 66 46 69 6C 65 00",
    ),
    // Registry
    ("Windows Registry hive", "regf", "registry", "72 65 67 66"),
    // Shortcut
    (
        "Windows shortcut",
        "lnk",
        "shortcut",
        "4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46",
    ),
    (
        "Internet shortcut",
        "url",
        "shortcut",
        "5B 49 6E 74 65 72 6E 65 74 53 68 6F 72 74 63 75 74 5D",
    ),
    // Email
    ("Outlook PST/OST", "pst", "email", "21 42 44 4E"),
    // Filesystem (extended)
    (
        "UBI erase counter header",
        "ubi",
        "filesystem",
        "55 42 49 23",
    ),
    ("UBI volume header", "ubi", "filesystem", "55 42 49 21"),
    ("UBIFS node", "ubifs", "filesystem", "31 18 10 06"),
    (
        // Both byte orders, restricted to the node types that open an image:
        // dirent, inode and cleanmarker.
        "JFFS2 filesystem",
        "jffs2",
        "filesystem",
        "(85 19 01 E0|85 19 02 E0|85 19 03 20|19 85 E0 01|19 85 E0 02|19 85 20 03)",
    ),
    (
        // The endian-agnostic signature sits 16 bytes into the superblock.
        "CramFS filesystem",
        "cramfs",
        "filesystem",
        "@16 43 6F 6D 70 72 65 73 73 65 64 20 52 4F 4D 46 53",
    ),
    (
        "RomFS filesystem",
        "romfs",
        "filesystem",
        "@0 2D 72 6F 6D 31 66 73 2D",
    ),
    (
        "UDF filesystem",
        "udf",
        "filesystem",
        "@32768 00 42 45 41 30 31",
    ),
    ("JFS filesystem", "jfs", "filesystem", "@32768 4A 46 53 31"),
    (
        "HPFS filesystem",
        "hpfs",
        "filesystem",
        "@8192 49 E8 95 F9 C5 E9 53 FA",
    ),
    (
        // The superblock is at 64 KiB; its magic string sits 52 bytes in.
        "ReiserFS filesystem",
        "reiserfs",
        "filesystem",
        "@65588 52 65 49 73 45 72",
    ),
    (
        // The superblock magic at 8192 + 0x55C, in both byte orders for UFS1
        // and UFS2.
        "UFS filesystem",
        "ufs",
        "filesystem",
        "@9564 (54 19 01 00|19 01 54 19|00 01 19 54|19 54 01 19)",
    ),
    ("HFS classic volume", "hfs", "filesystem", "@1024 42 44"),
    (
        "QNX6 filesystem",
        "qnx6",
        "filesystem",
        "@8192 (22 11 19 68|68 19 11 22)",
    ),
    ("QNX4 filesystem", "qnx4", "filesystem", "@512 54 19 01 00"),
    (
        "Minix filesystem",
        "minix",
        "filesystem",
        "@1040 (7F 13|8F 13|68 24|78 24|5A 4D)",
    ),
    (
        "BeOS BFS filesystem",
        "bfs",
        "filesystem",
        "@544 42 46 53 31",
    ),
    // Firmware
    ("uImage firmware image", "uimage", "firmware", "27 05 19 56"),
    ("Device tree blob", "dtb", "firmware", "D0 0D FE ED"),
    (
        "Android boot image",
        "img",
        "firmware",
        "@0 41 4E 44 52 4F 49 44 21",
    ),
    ("TRX firmware image", "trx", "firmware", "@0 48 44 52 30"),
    ("CHK firmware image", "chk", "firmware", "@0 2A 23 24 5E"),
    (
        "CFE bootloader",
        "cfe",
        "firmware",
        "43 46 45 31 43 46 45 31",
    ),
    // Archive (extended)
    (
        "CPIO newc archive",
        "cpio",
        "archive",
        "(30 37 30 37 30 31|30 37 30 37 30 32)",
    ),
    (
        "Microsoft Cabinet archive",
        "cab",
        "archive",
        "4D 53 43 46 00 00 00 00",
    ),
    ("ARJ archive", "arj", "archive", "60 EA"),
    (
        // LZMA alone header: properties byte and the common dictionary sizes.
        "LZMA compressed data",
        "lzma",
        "archive",
        "(5D|6E|6D|6C) (00 00 00 10|00 00 00 20|00 00 00 01|00 00 00 02|00 00 00 04|00 00 80 00|00 00 40 00|00 00 20 00|00 00 10 00|00 00 08 00|00 00 02 00|00 00 01 00)",
    ),
    ("LZ4 legacy stream", "lz4", "archive", "02 21 4C 18"),
    ("Zstandard skippable frame", "zst", "archive", "5? 2A 4D 18"),
    (
        "LZO compressed data",
        "lzo",
        "archive",
        "89 4C 5A 4F 00 0D 0A 1A 0A",
    ),
    // Disk image (extended)
    (
        "VirtualBox VDI disk image",
        "vdi",
        "disk image",
        "@0 3C 3C 3C 20 4F 72 61 63 6C 65 20 56 4D 20 56 69 72 74 75 61 6C 42 6F 78 20 44 69 73 6B 20 49 6D 61 67 65",
    ),
    (
        "VHDX disk image",
        "vhdx",
        "disk image",
        "@0 76 68 64 78 66 69 6C 65",
    ),
    (
        // The UDIF trailer, found by scanning since it sits at the end.
        "Apple UDIF disk image",
        "dmg",
        "disk image",
        "6B 6F 6C 79 00 00 00 04 00 00 02 00",
    ),
    ("AFF forensic image", "aff", "disk image", "@0 41 46 46"),
    (
        "Volume Shadow Copy store",
        "vss",
        "disk image",
        "76 73 73 (01|02) 01 00 00 00",
    ),
    (
        "Android sparse image",
        "img",
        "disk image",
        "@0 3A FF 26 ED",
    ),
];

// ---------------------------------------------------------------------------
// YARA subset rules
// ---------------------------------------------------------------------------

use std::cell::OnceCell;
use std::path::Path;

/// The namespace [`YaraRuleSet::add_rule`] and [`YaraRuleSet::add_source`] add
/// rules to.
pub const DEFAULT_YARA_NAMESPACE: &str = "default";

/// Most rules one [`YaraRuleSet`] holds, across all namespaces.
pub const MAX_YARA_RULES: usize = 1024;

/// Most strings one YARA rule may define.
pub const MAX_YARA_STRINGS: usize = 64;

/// Most matches one string reports in a scan.
pub const MAX_YARA_STRING_MATCHES: usize = 1024;

/// Most rule matches [`YaraRuleSet::scan`] returns.
pub const MAX_YARA_MATCHES: usize = 4096;

/// Longest buffer [`YaraRuleSet::scan`] reads; longer input is truncated.
pub const MAX_YARA_SCAN_LEN: usize = 64 * 1024 * 1024;

/// Longest rule source accepted by [`YaraRule::parse`], in bytes.
const MAX_YARA_RULE_LEN: usize = 256 * 1024;

/// Longest source or expanded include text accepted by the rule set, in
/// bytes.
const MAX_YARA_SOURCE_LEN: usize = 1024 * 1024;

/// Most lexical tokens one source may have.
const MAX_YARA_TOKENS: usize = 16 * 1024;

/// Deepest nesting of a condition expression.
const MAX_YARA_DEPTH: usize = 64;

/// Deepest recursion of one condition evaluation, which also bounds long
/// operator chains.
const MAX_YARA_EVAL_DEPTH: usize = 1024;

/// Longest text string, regular expression or meta text accepted, in bytes.
const MAX_YARA_TEXT_LEN: usize = 64 * 1024;

/// Most elements in one hex string.
const MAX_YARA_HEX_ELEMENTS: usize = 4096;

/// Largest hex jump `[n-m]`; an open-ended jump stops here.
const MAX_YARA_JUMP: usize = 4096;

/// Most positions one hex string keeps while matching.
const MAX_YARA_HEX_STATES: usize = 4096;

/// Work budget for one scan, in compared bytes, hex states and hashed bytes.
const MAX_YARA_SCAN_WORK: u64 = 1 << 30;

/// Most modules one source may import.
const MAX_YARA_MODULES: usize = 16;

/// Most external variables a rule set may define.
const MAX_YARA_EXTERNALS: usize = 64;

/// Most arguments one module function call may have.
const MAX_YARA_ARGS: usize = 8;

/// How deeply `include` may nest.
const MAX_YARA_INCLUDE_DEPTH: usize = 8;

/// Most files one source may include, at every depth.
const MAX_YARA_INCLUDE_FILES: usize = 32;

/// Total bytes one source may include.
const MAX_YARA_INCLUDE_BYTES: usize = 1024 * 1024;

/// Most iterations of `for ... : ( ... )` loops in one rule evaluation.
const MAX_YARA_LOOP_ITERATIONS: u32 = 4096;

/// Most PE sections read into the `pe` module.
const MAX_YARA_SECTIONS: usize = 96;

/// Bytes PE section entropy may read in one scan.
const MAX_YARA_ENTROPY_BYTES: usize = 8 * 1024 * 1024;

/// Most encodings (xor keys, base64 permutations, wide forms) one string may
/// expand to.
const MAX_YARA_TEXT_VARIANTS: usize = 512;

/// Total bytes of all encodings of one string.
const MAX_YARA_VARIANT_BYTES: usize = 8 * 1024 * 1024;

/// The modules `import` accepts.
const YARA_MODULES: &[&str] = &["pe", "elf", "math", "hash", "dotnet", "console"];

/// Why a YARA rule could not be parsed or added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YaraErrorKind {
    /// The source is longer than the limit.
    RuleTooLong(usize),
    /// The source lexes to more than this many tokens.
    TooManyTokens(usize),
    /// The set already holds this many rules.
    TooManyRules(usize),
    /// The rule defines more than this many strings.
    TooManyStrings(usize),
    /// The hex string has more than this many elements.
    TooManyHexElements(usize),
    /// A string, regular expression or meta text is longer than the limit.
    StringTooLong(usize),
    /// A rule with this name is already in the set.
    DuplicateRule(String),
    /// The string is defined twice in one rule.
    DuplicateString(String),
    /// The section appears twice in one rule.
    DuplicateSection(String),
    UnexpectedCharacter(char),
    UnexpectedToken(String),
    Expected(&'static str),
    UnterminatedComment,
    UnterminatedText,
    UnterminatedRegex,
    UnterminatedHexString,
    /// An escape that text strings do not support.
    InvalidEscape(char),
    /// A hex byte that is not two hex digits or `?`.
    InvalidHexByte(String),
    /// A malformed `[n-m]` jump.
    InvalidJump(String),
    /// A jump larger than the limit.
    JumpTooLarge(usize),
    /// A number literal that does not fit.
    InvalidNumber(String),
    /// The regular expression did not compile.
    InvalidRegex(String),
    /// An identifier after a string that is not a modifier.
    UnknownModifier(String),
    /// A modifier the subset does not implement for this string kind.
    UnsupportedModifier(String),
    /// The condition refers to a string the rule does not define.
    UnknownString(String),
    /// The rule has no `condition:` section.
    MissingCondition,
    /// The `condition:` section has no expression.
    EmptyCondition,
    /// A text or hex string with no content.
    EmptyString,
    /// The condition nests deeper than the limit.
    TooDeep(usize),
    /// `import "name"` names something that is not a module.
    UnknownModule(String),
    /// The condition uses a module that was not imported.
    ModuleNotImported(String),
    /// A module has no such field.
    UnknownModuleField(String),
    /// A module has no such function.
    UnknownModuleFunction(String),
    /// A module function was called with the wrong arguments.
    InvalidArguments(String),
    /// The condition uses a name that is not a keyword, module or external.
    UnknownIdentifier(String),
    /// An external variable name or rule namespace is not an identifier.
    InvalidIdentifier(String),
    /// The set already holds this many modules.
    TooManyModules(usize),
    /// The set already holds this many external variables.
    TooManyExternals(usize),
    /// A string expands to too many encodings.
    TooManyVariants(usize),
    /// `include` could not read a file, or nested too deep.
    IncludeFailed(String),
    /// `include` is only supported through [`YaraRuleSet::add_source`].
    IncludeNotAllowed,
    /// A file could not be read.
    IoError(String),
}

impl fmt::Display for YaraErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            YaraErrorKind::RuleTooLong(max) => {
                write!(f, "the rule is longer than {max} bytes")
            }
            YaraErrorKind::TooManyTokens(max) => {
                write!(f, "the rule has more than {max} tokens")
            }
            YaraErrorKind::TooManyRules(max) => {
                write!(f, "the rule set already holds {max} rules")
            }
            YaraErrorKind::TooManyStrings(max) => {
                write!(f, "the rule has more than {max} strings")
            }
            YaraErrorKind::TooManyHexElements(max) => {
                write!(f, "the hex string has more than {max} elements")
            }
            YaraErrorKind::StringTooLong(max) => {
                write!(f, "the string is longer than {max} bytes")
            }
            YaraErrorKind::DuplicateRule(name) => {
                write!(f, "a rule named {name:?} is already in the set")
            }
            YaraErrorKind::DuplicateString(id) => {
                write!(f, "the string {id} is defined twice")
            }
            YaraErrorKind::DuplicateSection(section) => {
                write!(f, "the {section} section appears twice")
            }
            YaraErrorKind::UnexpectedCharacter(c) => write!(f, "unexpected character {c:?}"),
            YaraErrorKind::UnexpectedToken(token) => write!(f, "unexpected {token}"),
            YaraErrorKind::Expected(what) => write!(f, "expected {what}"),
            YaraErrorKind::UnterminatedComment => write!(f, "unterminated comment"),
            YaraErrorKind::UnterminatedText => write!(f, "unterminated text string"),
            YaraErrorKind::UnterminatedRegex => write!(f, "unterminated regular expression"),
            YaraErrorKind::UnterminatedHexString => write!(f, "unterminated hex string"),
            YaraErrorKind::InvalidEscape(c) => write!(f, "invalid escape \\{c}"),
            YaraErrorKind::InvalidHexByte(text) => write!(f, "invalid hex byte {text:?}"),
            YaraErrorKind::InvalidJump(text) => write!(f, "invalid jump {text:?}"),
            YaraErrorKind::JumpTooLarge(max) => {
                write!(f, "the hex jump is larger than {max} bytes")
            }
            YaraErrorKind::InvalidNumber(text) => write!(f, "invalid number {text:?}"),
            YaraErrorKind::InvalidRegex(message) => {
                write!(f, "invalid regular expression: {message}")
            }
            YaraErrorKind::UnknownModifier(name) => {
                write!(f, "unknown string modifier {name:?}")
            }
            YaraErrorKind::UnsupportedModifier(name) => {
                write!(f, "the modifier {name:?} is not supported here")
            }
            YaraErrorKind::UnknownString(id) => {
                write!(f, "no string {id} is defined in the rule")
            }
            YaraErrorKind::MissingCondition => write!(f, "the rule has no condition section"),
            YaraErrorKind::EmptyCondition => write!(f, "the condition is empty"),
            YaraErrorKind::EmptyString => write!(f, "the string is empty"),
            YaraErrorKind::TooDeep(max) => {
                write!(f, "the expression nests deeper than {max} levels")
            }
            YaraErrorKind::UnknownModule(name) => write!(f, "unknown module {name:?}"),
            YaraErrorKind::ModuleNotImported(name) => {
                write!(f, "the module {name:?} is not imported")
            }
            YaraErrorKind::UnknownModuleField(name) => {
                write!(f, "the module has no field {name:?}")
            }
            YaraErrorKind::UnknownModuleFunction(name) => {
                write!(f, "the module has no function {name:?}")
            }
            YaraErrorKind::InvalidArguments(name) => {
                write!(f, "invalid arguments for {name}")
            }
            YaraErrorKind::UnknownIdentifier(name) => write!(f, "unknown identifier {name:?}"),
            YaraErrorKind::InvalidIdentifier(name) => {
                write!(f, "{name:?} is not a valid identifier")
            }
            YaraErrorKind::TooManyModules(max) => {
                write!(f, "the source imports more than {max} modules")
            }
            YaraErrorKind::TooManyExternals(max) => {
                write!(f, "the rule set already holds {max} external variables")
            }
            YaraErrorKind::TooManyVariants(max) => {
                write!(f, "the string expands beyond the limit of {max}")
            }
            YaraErrorKind::IncludeFailed(message) => write!(f, "include failed: {message}"),
            YaraErrorKind::IncludeNotAllowed => {
                write!(
                    f,
                    "include is only supported when adding a source to a rule set"
                )
            }
            YaraErrorKind::IoError(message) => write!(f, "cannot read the file: {message}"),
        }
    }
}

/// A YARA parse error: what went wrong and its byte position in the source.
///
/// Errors raised while adding to a set rather than while reading source (a
/// duplicate rule, a full set) report position 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YaraError {
    pub position: usize,
    pub kind: YaraErrorKind,
}

impl YaraError {
    fn new(position: usize, kind: YaraErrorKind) -> Self {
        Self { position, kind }
    }
}

impl fmt::Display for YaraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "YARA error at byte {}: {}", self.position, self.kind)
    }
}

impl std::error::Error for YaraError {}

/// One value of a rule's `meta:` section, or of an external variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YaraMetaValue {
    Text(String),
    Integer(i64),
    Boolean(bool),
}

/// One parsed YARA rule.
#[derive(Clone, Debug)]
pub struct YaraRule {
    pub name: String,
    pub tags: Vec<String>,
    pub meta: Vec<(String, YaraMetaValue)>,
    /// The namespace the rule belongs to when it is in a set.
    pub namespace: String,
    /// A private rule is never reported.
    pub private: bool,
    /// A global rule gates every other rule in its namespace.
    pub global: bool,
    /// The modules the source imported.
    pub imports: Vec<String>,
    strings: Vec<YaraString>,
    condition: Condition,
}

impl YaraRule {
    /// Parse one rule:
    ///
    /// ```text
    /// import "pe"
    /// rule name : tag1 tag2 {
    ///     meta: ...
    ///     strings: ...
    ///     condition: ...
    /// }
    /// ```
    ///
    /// `private` and `global` before `rule` are kept on the rule. The
    /// `meta:` and `strings:` sections are optional; `condition:` is required.
    /// Module imports must precede uses in the condition.
    pub fn parse(source: &str) -> Result<YaraRule, YaraError> {
        Self::parse_with_externals(source, &[])
    }

    /// Like [`Self::parse`], with external variables the condition may use.
    pub fn parse_with_externals(
        source: &str,
        externals: &[(String, YaraMetaValue)],
    ) -> Result<YaraRule, YaraError> {
        if source.len() > MAX_YARA_RULE_LEN {
            return Err(YaraError::new(
                MAX_YARA_RULE_LEN,
                YaraErrorKind::RuleTooLong(MAX_YARA_RULE_LEN),
            ));
        }
        let mut parser = YaraParser::new(source);
        parser.externals = externals
            .iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        while parser.peek_ident("import")? {
            parser.parse_import()?;
        }
        if parser.peek_ident("include")? {
            let token = parser.next_token()?;
            return Err(YaraError::new(
                token.position,
                YaraErrorKind::IncludeNotAllowed,
            ));
        }
        let rule = parser.parse_rule()?;
        if let Some(token) = parser.next()? {
            return Err(YaraError::new(
                token.position,
                YaraErrorKind::UnexpectedToken(token.token.describe()),
            ));
        }
        Ok(rule)
    }

    /// The identifiers of the rule's strings, with the leading `$`.
    pub fn string_ids(&self) -> impl Iterator<Item = &str> {
        self.strings.iter().map(|string| string.id.as_str())
    }
}

/// One matching rule reported by [`YaraRuleSet::scan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YaraMatch {
    pub rule: String,
    /// The namespace the rule was added to.
    pub namespace: String,
    pub tags: Vec<String>,
    /// Every matched string as `(identifier, range)`, the identifier with its
    /// leading `$`. Private strings are left out.
    pub strings: Vec<(String, Range<usize>)>,
}

/// A set of parsed YARA rules, grouped by namespace.
#[derive(Clone, Debug, Default)]
pub struct YaraRuleSet {
    rules: Vec<YaraRule>,
    imports: Vec<String>,
    externals: Vec<(String, YaraMetaValue)>,
}

impl YaraRuleSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse one rule and add it. `include` is expanded and imports declared in
    /// the source are merged into the set's.
    pub fn add_rule(&mut self, source: &str) -> Result<(), YaraError> {
        let (mut rules, imports) = self.parse_source(source, Path::new("."))?;
        if rules.len() != 1 {
            return Err(YaraError::new(
                0,
                YaraErrorKind::Expected("exactly one rule"),
            ));
        }
        rules[0].namespace = DEFAULT_YARA_NAMESPACE.to_string();
        self.commit(rules, imports)
    }

    /// Parse a source with any number of `import`, `include` and rule
    /// statements and add the rules to the default namespace.
    ///
    /// `include "path"` is expanded before parsing: paths are relative to the
    /// current directory (or to the including file, with [`Self::add_file`]),
    /// `include` may nest up to a fixed depth, at most a fixed number of files
    /// and bytes are read, and the expanded text is capped. Positions in an
    /// error refer to the expanded text.
    pub fn add_source(&mut self, source: &str) -> Result<(), YaraError> {
        self.add_source_in(DEFAULT_YARA_NAMESPACE, source)
    }

    /// Like [`Self::add_source`], adding the rules to `namespace`.
    pub fn add_source_in(&mut self, namespace: &str, source: &str) -> Result<(), YaraError> {
        if !is_valid_ident(namespace) {
            return Err(YaraError::new(
                0,
                YaraErrorKind::InvalidIdentifier(namespace.to_string()),
            ));
        }
        let (mut rules, imports) = self.parse_source(source, Path::new("."))?;
        for rule in &mut rules {
            rule.namespace = namespace.to_string();
        }
        self.commit(rules, imports)
    }

    /// Read a rule file and add its rules to the default namespace, resolving
    /// its includes relative to the file.
    pub fn add_file(&mut self, path: impl AsRef<Path>) -> Result<(), YaraError> {
        let path = path.as_ref();
        let source = read_source_file(path, MAX_YARA_SOURCE_LEN)?;
        let base = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let (mut rules, imports) = self.parse_source(&source, base)?;
        for rule in &mut rules {
            rule.namespace = DEFAULT_YARA_NAMESPACE.to_string();
        }
        self.commit(rules, imports)
    }

    /// Add an already parsed rule in its namespace. Rule names must be unique
    /// within a namespace, and at most [`MAX_YARA_RULES`] rules are kept.
    pub fn add(&mut self, mut rule: YaraRule) -> Result<(), YaraError> {
        if rule.namespace.is_empty() {
            rule.namespace = DEFAULT_YARA_NAMESPACE.to_string();
        }
        let imports = rule.imports.clone();
        self.commit(vec![rule], imports)
    }

    /// Import a module for rules added later, and for this set's conditions.
    pub fn import_module(&mut self, module: &str) -> Result<(), YaraError> {
        if !YARA_MODULES.contains(&module) {
            return Err(YaraError::new(
                0,
                YaraErrorKind::UnknownModule(module.to_string()),
            ));
        }
        if self.imports.iter().any(|name| name == module) {
            return Ok(());
        }
        if self.imports.len() >= MAX_YARA_MODULES {
            return Err(YaraError::new(
                0,
                YaraErrorKind::TooManyModules(MAX_YARA_MODULES),
            ));
        }
        self.imports.push(module.to_string());
        Ok(())
    }

    /// Define an external variable the conditions of later rules may use.
    /// Defining the same name again replaces its value.
    pub fn define_external(&mut self, name: &str, value: YaraMetaValue) -> Result<(), YaraError> {
        if !is_valid_ident(name) {
            return Err(YaraError::new(
                0,
                YaraErrorKind::InvalidIdentifier(name.to_string()),
            ));
        }
        if let Some(entry) = self.externals.iter_mut().find(|(key, _)| key == name) {
            entry.1 = value;
            return Ok(());
        }
        if self.externals.len() >= MAX_YARA_EXTERNALS {
            return Err(YaraError::new(
                0,
                YaraErrorKind::TooManyExternals(MAX_YARA_EXTERNALS),
            ));
        }
        self.externals.push((name.to_string(), value));
        Ok(())
    }

    /// The external variables, in definition order.
    pub fn externals(&self) -> &[(String, YaraMetaValue)] {
        &self.externals
    }

    /// Every rule, in insertion order.
    pub fn rules(&self) -> &[YaraRule] {
        &self.rules
    }

    /// The rules of one namespace, in insertion order.
    pub fn rules_in(&self, namespace: &str) -> Vec<&YaraRule> {
        self.rules
            .iter()
            .filter(|rule| rule.namespace == namespace)
            .collect()
    }

    /// The distinct namespaces, sorted.
    pub fn namespaces(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .rules
            .iter()
            .map(|rule| rule.namespace.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Scan `bytes` and return one entry per rule whose condition holds.
    ///
    /// Input past [`MAX_YARA_SCAN_LEN`] is not read (but `filesize` still
    /// reports the real length), each string reports at most
    /// [`MAX_YARA_STRING_MATCHES`] matches, at most [`MAX_YARA_MATCHES`] rule
    /// matches are returned, and the whole scan shares a fixed work budget, so
    /// hostile rules or data cannot make it run unbounded.
    ///
    /// Global rules gate their namespace: if one does not match, no rule of
    /// that namespace is reported. Global and private rules are never
    /// reported themselves.
    pub fn scan(&self, bytes: &[u8]) -> Vec<YaraMatch> {
        let data = &bytes[..bytes.len().min(MAX_YARA_SCAN_LEN)];
        let file_size = bytes.len() as u64;
        let mut work = YaraWork::new(MAX_YARA_SCAN_WORK);
        let state = YaraScanState::new(data, &self.externals);

        // Global rules gate their namespace, so they are evaluated first.
        let mut namespace_status: Vec<(&str, bool)> = Vec::new();
        for rule in self.rules.iter().filter(|rule| rule.global) {
            let matched = evaluate_rule(rule, &state, file_size, &mut work).is_some();
            match namespace_status
                .iter_mut()
                .find(|(namespace, _)| *namespace == rule.namespace)
            {
                Some((_, status)) => *status = *status && matched,
                None => namespace_status.push((rule.namespace.as_str(), matched)),
            }
        }
        let namespace_ok = |namespace: &str| {
            namespace_status
                .iter()
                .find(|(name, _)| *name == namespace)
                .map_or(true, |(_, status)| *status)
        };

        let mut found = Vec::new();
        for rule in self.rules.iter().filter(|rule| !rule.global) {
            if found.len() >= MAX_YARA_MATCHES {
                break;
            }
            if rule.private || !namespace_ok(&rule.namespace) {
                continue;
            }
            if let Some(matched) = evaluate_rule(rule, &state, file_size, &mut work) {
                found.push(matched);
            }
        }
        found
    }

    fn parse_source(
        &self,
        source: &str,
        base: &Path,
    ) -> Result<(Vec<YaraRule>, Vec<String>), YaraError> {
        if source.len() > MAX_YARA_SOURCE_LEN {
            return Err(YaraError::new(
                MAX_YARA_SOURCE_LEN,
                YaraErrorKind::RuleTooLong(MAX_YARA_SOURCE_LEN),
            ));
        }
        let mut includes = IncludeState::default();
        let expanded = expand_includes(source, base, &mut includes)?;
        if expanded.len() > MAX_YARA_SOURCE_LEN {
            return Err(YaraError::new(
                MAX_YARA_SOURCE_LEN,
                YaraErrorKind::RuleTooLong(MAX_YARA_SOURCE_LEN),
            ));
        }
        let mut parser = YaraParser::new(&expanded);
        parser.imports = self.imports.clone();
        parser.externals = self
            .externals
            .iter()
            .map(|(name, _)| name.clone())
            .collect();
        let mut rules = Vec::new();
        let mut imports = Vec::new();
        while let Some(statement) = parser.parse_statement()? {
            match statement {
                YaraStatement::Import(name) => {
                    if !imports.contains(&name) {
                        imports.push(name);
                    }
                }
                YaraStatement::Rule(rule) => rules.push(rule),
            }
        }
        Ok((rules, imports))
    }

    fn commit(&mut self, rules: Vec<YaraRule>, imports: Vec<String>) -> Result<(), YaraError> {
        if self.rules.len().saturating_add(rules.len()) > MAX_YARA_RULES {
            return Err(YaraError::new(
                0,
                YaraErrorKind::TooManyRules(MAX_YARA_RULES),
            ));
        }
        for (index, rule) in rules.iter().enumerate() {
            let duplicate = self
                .rules
                .iter()
                .chain(rules[..index].iter())
                .any(|existing| existing.namespace == rule.namespace && existing.name == rule.name);
            if duplicate {
                return Err(YaraError::new(
                    0,
                    YaraErrorKind::DuplicateRule(rule.name.clone()),
                ));
            }
        }
        let mut merged = self.imports.clone();
        for name in imports {
            if !merged.contains(&name) {
                merged.push(name);
            }
        }
        if merged.len() > MAX_YARA_MODULES {
            return Err(YaraError::new(
                0,
                YaraErrorKind::TooManyModules(MAX_YARA_MODULES),
            ));
        }
        self.imports = merged;
        self.rules.extend(rules);
        Ok(())
    }
}

fn is_valid_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    match bytes.next() {
        Some(first) if is_ident_start(first) => {}
        _ => return false,
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

// ---------------------------------------------------------------------------
// Bounded include expansion
// ---------------------------------------------------------------------------

/// What one source has read through `include`.
#[derive(Default)]
struct IncludeState {
    depth: usize,
    files: usize,
    bytes: usize,
}

fn read_source_file(path: &Path, max: usize) -> Result<String, YaraError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        YaraError::new(
            0,
            YaraErrorKind::IoError(format!("{}: {error}", path.display())),
        )
    })?;
    if metadata.len() > max as u64 {
        return Err(YaraError::new(0, YaraErrorKind::RuleTooLong(max)));
    }
    std::fs::read_to_string(path).map_err(|error| {
        YaraError::new(
            0,
            YaraErrorKind::IoError(format!("{}: {error}", path.display())),
        )
    })
}

/// Replace every top-level `include "path"` statement with the file's text,
/// recursively, within the include limits.
fn expand_includes(
    source: &str,
    base: &Path,
    state: &mut IncludeState,
) -> Result<String, YaraError> {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut index = 0;
    let mut brace_depth = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                let start = index;
                index += 1;
                while index < bytes.len() {
                    match bytes[index] {
                        b'\\' => index += 2,
                        b'"' => {
                            index += 1;
                            break;
                        }
                        _ => index += 1,
                    }
                }
                out.push_str(&source[start..index.min(source.len())]);
            }
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                let start = index;
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
                out.push_str(&source[start..index]);
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                let start = index;
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    index += 1;
                }
                index = (index + 2).min(bytes.len());
                out.push_str(&source[start..index]);
            }
            b'{' => {
                brace_depth += 1;
                out.push('{');
                index += 1;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                out.push('}');
                index += 1;
            }
            byte if brace_depth == 0 && is_ident_start(byte) => {
                let start = index;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
                {
                    index += 1;
                }
                let word = &source[start..index];
                if word != "include" {
                    out.push_str(word);
                    continue;
                }
                while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                    index += 1;
                }
                if bytes.get(index) != Some(&b'"') {
                    return Err(YaraError::new(
                        start,
                        YaraErrorKind::Expected("a quoted file path after include"),
                    ));
                }
                let Some(path_text) = read_include_path(source, &mut index) else {
                    return Err(YaraError::new(start, YaraErrorKind::UnterminatedText));
                };
                let path = base.join(&path_text);
                if state.depth >= MAX_YARA_INCLUDE_DEPTH {
                    return Err(YaraError::new(
                        start,
                        YaraErrorKind::IncludeFailed(format!(
                            "{}: nested deeper than {MAX_YARA_INCLUDE_DEPTH}",
                            path.display()
                        )),
                    ));
                }
                if state.files >= MAX_YARA_INCLUDE_FILES {
                    return Err(YaraError::new(
                        start,
                        YaraErrorKind::IncludeFailed(format!(
                            "{}: more than {MAX_YARA_INCLUDE_FILES} files",
                            path.display()
                        )),
                    ));
                }
                let remaining = MAX_YARA_INCLUDE_BYTES.saturating_sub(state.bytes);
                let metadata = std::fs::metadata(&path).map_err(|error| {
                    YaraError::new(
                        start,
                        YaraErrorKind::IncludeFailed(format!("{}: {error}", path.display())),
                    )
                })?;
                if metadata.len() > remaining as u64 {
                    return Err(YaraError::new(
                        start,
                        YaraErrorKind::IncludeFailed(format!(
                            "{}: more than {MAX_YARA_INCLUDE_BYTES} included bytes",
                            path.display()
                        )),
                    ));
                }
                let text = std::fs::read_to_string(&path).map_err(|error| {
                    YaraError::new(
                        start,
                        YaraErrorKind::IncludeFailed(format!("{}: {error}", path.display())),
                    )
                })?;
                state.files += 1;
                state.bytes += text.len();
                state.depth += 1;
                let expanded = expand_includes(&text, path.parent().unwrap_or(base), state);
                state.depth -= 1;
                out.push_str(&expanded?);
            }
            _ => {
                let character = source[index..].chars().next().unwrap_or('\u{FFFD}');
                out.push(character);
                index += character.len_utf8();
            }
        }
    }
    Ok(out)
}

/// Read the quoted path starting at `position` (which points at the opening
/// quote), advancing past the closing quote.
fn read_include_path(source: &str, position: &mut usize) -> Option<String> {
    let bytes = source.as_bytes();
    let mut index = *position + 1;
    let mut path = String::new();
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                *position = index + 1;
                return Some(path);
            }
            b'\\' => {
                let escape = source[index + 1..].chars().next()?;
                match escape {
                    '\\' => path.push('\\'),
                    '"' => path.push('"'),
                    'n' => path.push('\n'),
                    't' => path.push('\t'),
                    other => {
                        path.push('\\');
                        path.push(other);
                    }
                }
                index += 1 + escape.len_utf8();
            }
            _ => {
                let character = source[index..].chars().next()?;
                path.push(character);
                index += character.len_utf8();
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Strings, modifiers and matching
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct YaraString {
    id: String,
    pattern: YaraPattern,
    private: bool,
}

#[derive(Clone, Debug)]
enum YaraPattern {
    Text {
        /// Every encoding to search for: ascii/wide forms, base64
        /// permutations and xor keys.
        variants: Vec<Vec<u8>>,
        nocase: bool,
        fullword: bool,
    },
    Hex {
        elements: Vec<HexElement>,
        fullword: bool,
    },
    Regex {
        regex: Regex,
        fullword: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HexElement {
    Byte { value: u8, mask: u8 },
    Jump { min: usize, max: usize },
}

#[derive(Clone, Copy, Debug, Default)]
struct YaraModifiers {
    nocase: bool,
    wide: bool,
    ascii: bool,
    fullword: bool,
    private: bool,
    base64: bool,
    base64wide: bool,
    /// The xor keys to try, inclusive.
    xor: Option<(u8, u8)>,
}

/// Build every byte encoding a text string searches for, within the variant
/// limits.
fn build_text_variants(
    bytes: &[u8],
    modifiers: &YaraModifiers,
    position: usize,
) -> Result<Vec<Vec<u8>>, YaraError> {
    let mut forms: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    if modifiers.base64 || modifiers.base64wide {
        for variant in base64_variants(bytes) {
            if modifiers.base64wide {
                let wide = to_wide(&variant);
                push_text_variant(&mut forms, &mut total, wide, position)?;
            }
            if modifiers.base64 {
                push_text_variant(&mut forms, &mut total, variant, position)?;
            }
        }
    } else {
        let ascii = modifiers.ascii || !modifiers.wide;
        if ascii {
            push_text_variant(&mut forms, &mut total, bytes.to_vec(), position)?;
        }
        if modifiers.wide {
            push_text_variant(&mut forms, &mut total, to_wide(bytes), position)?;
        }
    }
    if let Some((low, high)) = modifiers.xor {
        let base = std::mem::take(&mut forms);
        total = 0;
        for form in base {
            for key in low..=high {
                let variant: Vec<u8> = form.iter().map(|byte| byte ^ key).collect();
                push_text_variant(&mut forms, &mut total, variant, position)?;
            }
        }
    }
    Ok(forms)
}

fn push_text_variant(
    forms: &mut Vec<Vec<u8>>,
    total: &mut usize,
    variant: Vec<u8>,
    position: usize,
) -> Result<(), YaraError> {
    if forms.len() >= MAX_YARA_TEXT_VARIANTS {
        return Err(YaraError::new(
            position,
            YaraErrorKind::TooManyVariants(MAX_YARA_TEXT_VARIANTS),
        ));
    }
    *total = total.saturating_add(variant.len());
    if *total > MAX_YARA_VARIANT_BYTES {
        return Err(YaraError::new(
            position,
            YaraErrorKind::TooManyVariants(MAX_YARA_VARIANT_BYTES),
        ));
    }
    forms.push(variant);
    Ok(())
}

fn to_wide(bytes: &[u8]) -> Vec<u8> {
    let mut wide = Vec::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        wide.push(byte);
        wide.push(0);
    }
    wide
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3).saturating_mul(4));
    for chunk in data.chunks(3) {
        let first = chunk[0] as u32;
        let second = chunk.get(1).copied().unwrap_or(0) as u32;
        let third = chunk.get(2).copied().unwrap_or(0) as u32;
        let bits = first << 16 | second << 8 | third;
        out.push(BASE64_ALPHABET[(bits >> 18) as usize & 63]);
        out.push(BASE64_ALPHABET[(bits >> 12) as usize & 63]);
        if chunk.len() > 1 {
            out.push(BASE64_ALPHABET[(bits >> 6) as usize & 63]);
        } else {
            out.push(b'=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[bits as usize & 63]);
        } else {
            out.push(b'=');
        }
    }
    out
}

/// The base64 encodings of a string at the three possible byte alignments,
/// with the characters that depend on the surrounding bytes removed.
fn base64_variants(needle: &[u8]) -> Vec<Vec<u8>> {
    let mut variants = Vec::new();
    for prefix in 0..3 {
        let mut prefixed = vec![0u8; prefix];
        prefixed.extend_from_slice(needle);
        let encoded = base64_encode(&prefixed);
        let bits = 8 * (prefix + needle.len());
        let drop_front = (8 * prefix).div_ceil(6);
        let end = (bits / 6).min(encoded.len());
        if drop_front < end {
            variants.push(encoded[drop_front..end].to_vec());
        }
    }
    variants
}

impl YaraString {
    fn matches(&self, data: &[u8], work: &mut YaraWork) -> Vec<Range<usize>> {
        let mut found = Vec::new();
        match &self.pattern {
            YaraPattern::Text {
                variants,
                nocase,
                fullword,
            } => {
                for variant in variants {
                    find_text(data, variant, *nocase, &mut found, work);
                    if found.len() >= MAX_YARA_STRING_MATCHES || work.exhausted() {
                        break;
                    }
                }
                if *fullword {
                    found.retain(|range| is_fullword(data, range));
                }
            }
            YaraPattern::Hex { elements, fullword } => {
                find_hex(data, elements, &mut found, work);
                if *fullword {
                    found.retain(|range| is_fullword(data, range));
                }
            }
            YaraPattern::Regex { regex, fullword } => {
                if work.charge(data.len() as u64) {
                    found.extend(regex.find_all_bounded(data, MAX_YARA_STRING_MATCHES));
                    if *fullword {
                        found.retain(|range| is_fullword(data, range));
                    }
                }
            }
        }
        found.sort_by_key(|range| (range.start, range.end));
        found.dedup();
        found.truncate(MAX_YARA_STRING_MATCHES);
        found
    }
}

/// Whether a match has no ASCII letter or digit next to it.
fn is_fullword(data: &[u8], range: &Range<usize>) -> bool {
    let before = range
        .start
        .checked_sub(1)
        .and_then(|index| data.get(index))
        .map_or(true, |byte| !byte.is_ascii_alphanumeric());
    let after = data
        .get(range.end)
        .map_or(true, |byte| !byte.is_ascii_alphanumeric());
    before && after
}

fn find_text(
    data: &[u8],
    needle: &[u8],
    nocase: bool,
    found: &mut Vec<Range<usize>>,
    work: &mut YaraWork,
) {
    if needle.is_empty() || needle.len() > data.len() {
        return;
    }
    for start in 0..=data.len() - needle.len() {
        if found.len() >= MAX_YARA_STRING_MATCHES || work.exhausted() {
            return;
        }
        let mut matched = true;
        for (offset, &wanted) in needle.iter().enumerate() {
            if !work.charge(1) {
                return;
            }
            let byte = data[start + offset];
            let equal = if nocase {
                byte.eq_ignore_ascii_case(&wanted)
            } else {
                byte == wanted
            };
            if !equal {
                matched = false;
                break;
            }
        }
        if matched {
            found.push(start..start + needle.len());
        }
    }
}

fn find_hex(
    data: &[u8],
    elements: &[HexElement],
    found: &mut Vec<Range<usize>>,
    work: &mut YaraWork,
) {
    let Some(&first) = elements.first() else {
        return;
    };
    let mut positions = Vec::new();
    for start in 0..=data.len() {
        if found.len() >= MAX_YARA_STRING_MATCHES || work.exhausted() {
            return;
        }
        if let HexElement::Byte { value, mask } = first {
            let Some(&byte) = data.get(start) else {
                continue;
            };
            if !work.charge(1) {
                return;
            }
            if byte & mask != value {
                continue;
            }
        }
        positions.clear();
        positions.push(start);
        for element in elements {
            let mut next = Vec::new();
            match *element {
                HexElement::Byte { value, mask } => {
                    for &position in &positions {
                        let Some(&byte) = data.get(position) else {
                            continue;
                        };
                        if !work.charge(1) {
                            return;
                        }
                        if byte & mask == value {
                            next.push(position + 1);
                        }
                    }
                }
                HexElement::Jump { min, max } => {
                    for &position in &positions {
                        for step in min..=max {
                            if !work.charge(1) {
                                return;
                            }
                            let Some(target) = position.checked_add(step) else {
                                break;
                            };
                            if target > data.len() {
                                break;
                            }
                            next.push(target);
                        }
                    }
                }
            }
            next.sort_unstable();
            next.dedup();
            next.truncate(MAX_YARA_HEX_STATES);
            positions = next;
            if positions.is_empty() {
                break;
            }
        }
        if let Some(&end) = positions.first()
            && end > start
        {
            found.push(start..end);
        }
    }
}

// ---------------------------------------------------------------------------
// Modules
// ---------------------------------------------------------------------------

/// A value a module exposes: integers, strings and doubles, nested in arrays
/// and dictionaries.
#[derive(Clone, Debug, PartialEq)]
enum DataValue {
    Integer(i64),
    Float(f64),
    Text(String),
    Array(Vec<DataValue>),
    Dict(Vec<(String, DataValue)>),
}

impl DataValue {
    fn field(&self, name: &str) -> Option<&DataValue> {
        match self {
            DataValue::Dict(fields) => fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn index(&self, index: usize) -> Option<&DataValue> {
        match self {
            DataValue::Array(items) => items.get(index),
            _ => None,
        }
    }
}

/// Everything one scan shares between rules: the data, the external
/// variables and the lazily built module values.
struct YaraScanState<'a> {
    data: &'a [u8],
    externals: &'a [(String, YaraMetaValue)],
    pe: OnceCell<DataValue>,
    elf: OnceCell<DataValue>,
    dotnet: OnceCell<DataValue>,
    md5: OnceCell<String>,
    sha1: OnceCell<String>,
    sha256: OnceCell<String>,
}

impl<'a> YaraScanState<'a> {
    fn new(data: &'a [u8], externals: &'a [(String, YaraMetaValue)]) -> Self {
        Self {
            data,
            externals,
            pe: OnceCell::new(),
            elf: OnceCell::new(),
            dotnet: OnceCell::new(),
            md5: OnceCell::new(),
            sha1: OnceCell::new(),
            sha256: OnceCell::new(),
        }
    }

    /// The object a module exposes, built at most once per scan.
    fn module(&self, name: &str) -> Option<&DataValue> {
        match name {
            "pe" => Some(self.pe.get_or_init(|| build_pe(self.data))),
            "elf" => Some(self.elf.get_or_init(|| build_elf(self.data))),
            "dotnet" => Some(self.dotnet.get_or_init(|| build_dotnet(self.data))),
            _ => None,
        }
    }
}

fn push_field(fields: &mut Vec<(String, DataValue)>, name: &str, value: DataValue) {
    fields.push((name.to_string(), value));
}

/// Shannon entropy of `data`, in bits per byte.
fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let length = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

fn mean(data: &[u8]) -> Value {
    if data.is_empty() {
        return Value::Undefined;
    }
    let sum: u64 = data.iter().map(|&byte| byte as u64).sum();
    Value::Float(sum as f64 / data.len() as f64)
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

struct PeSection {
    name: String,
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

struct PeHeader {
    machine: u16,
    timestamp: u32,
    number_of_sections: u16,
    entry_rva: u32,
    subsystem: u16,
    size_of_headers: u32,
    sections: Vec<PeSection>,
    /// (RVA, size) of the CLR runtime header, the 15th data directory.
    com_descriptor: (u32, u32),
}

fn parse_pe_header(data: &[u8]) -> Option<PeHeader> {
    if data.get(0..2)? != b"MZ" {
        return None;
    }
    let pe_offset = read_u32_at(data, 0x3C, true)? as usize;
    if data.get(pe_offset..pe_offset.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_offset + 4;
    let machine = read_u16_at(data, coff, true)?;
    let number_of_sections = read_u16_at(data, coff + 2, true)?;
    let timestamp = read_u32_at(data, coff + 4, true)?;
    let optional_size = read_u16_at(data, coff + 16, true)? as usize;
    let optional = coff.checked_add(20)?;
    let magic = read_u16_at(data, optional, true)?;
    if magic != 0x10B && magic != 0x20B {
        return None;
    }
    let entry_rva = read_u32_at(data, optional + 16, true)?;
    let size_of_headers = read_u32_at(data, optional + 60, true)?;
    let subsystem_offset = if magic == 0x10B {
        optional + 68
    } else {
        optional + 64
    };
    let subsystem = read_u16_at(data, subsystem_offset, true).unwrap_or(0);
    let directory_count_offset = if magic == 0x10B {
        optional + 92
    } else {
        optional + 108
    };
    let directory_base = if magic == 0x10B {
        optional + 96
    } else {
        optional + 112
    };
    let directory_count = read_u32_at(data, directory_count_offset, true)
        .unwrap_or(0)
        .min(16) as usize;
    let com_descriptor = if directory_count > 14 {
        let entry = directory_base + 14 * 8;
        (
            read_u32_at(data, entry, true).unwrap_or(0),
            read_u32_at(data, entry + 4, true).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    let table = optional.checked_add(optional_size)?;
    let mut sections = Vec::new();
    for index in 0..(number_of_sections as usize).min(MAX_YARA_SECTIONS) {
        let base = table.checked_add(index.checked_mul(40)?)?;
        let Some(entry) = data.get(base..base.checked_add(40)?) else {
            break;
        };
        let name_bytes = &entry[0..8];
        let name_end = name_bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
        sections.push(PeSection {
            name,
            virtual_size: u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]),
            virtual_address: u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]),
            raw_size: u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]),
            raw_offset: u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]),
        });
    }

    Some(PeHeader {
        machine,
        timestamp,
        number_of_sections,
        entry_rva,
        subsystem,
        size_of_headers,
        sections,
        com_descriptor,
    })
}

/// Map a relative virtual address to a file offset through the section table.
fn rva_to_offset(pe: &PeHeader, rva: u32) -> Option<usize> {
    if rva < pe.size_of_headers {
        return Some(rva as usize);
    }
    for section in &pe.sections {
        let span = section.virtual_size.max(section.raw_size);
        if rva >= section.virtual_address && rva < section.virtual_address.saturating_add(span) {
            let delta = rva - section.virtual_address;
            if delta < section.raw_size {
                return (section.raw_offset as usize).checked_add(delta as usize);
            }
            return None;
        }
    }
    None
}

fn build_pe(data: &[u8]) -> DataValue {
    let mut fields = Vec::new();
    match parse_pe_header(data) {
        None => push_field(&mut fields, "is_pe", DataValue::Integer(0)),
        Some(pe) => {
            push_field(&mut fields, "is_pe", DataValue::Integer(1));
            push_field(
                &mut fields,
                "number_of_sections",
                DataValue::Integer(pe.number_of_sections as i64),
            );
            push_field(
                &mut fields,
                "machine",
                DataValue::Integer(pe.machine as i64),
            );
            push_field(
                &mut fields,
                "subsystem",
                DataValue::Integer(pe.subsystem as i64),
            );
            push_field(
                &mut fields,
                "timestamp",
                DataValue::Integer(pe.timestamp as i64),
            );
            if let Some(entry) = rva_to_offset(&pe, pe.entry_rva) {
                push_field(&mut fields, "entry_point", DataValue::Integer(entry as i64));
            }
            let mut entropy_budget = MAX_YARA_ENTROPY_BYTES;
            let mut sections = Vec::with_capacity(pe.sections.len());
            for section in &pe.sections {
                let mut section_fields = Vec::new();
                push_field(
                    &mut section_fields,
                    "name",
                    DataValue::Text(section.name.clone()),
                );
                push_field(
                    &mut section_fields,
                    "virtual_address",
                    DataValue::Integer(section.virtual_address as i64),
                );
                push_field(
                    &mut section_fields,
                    "virtual_size",
                    DataValue::Integer(section.virtual_size as i64),
                );
                push_field(
                    &mut section_fields,
                    "raw_data_offset",
                    DataValue::Integer(section.raw_offset as i64),
                );
                push_field(
                    &mut section_fields,
                    "raw_data_size",
                    DataValue::Integer(section.raw_size as i64),
                );
                let start = (section.raw_offset as usize).min(data.len());
                let end = (section.raw_offset as usize)
                    .saturating_add(section.raw_size as usize)
                    .min(data.len());
                let slice = &data[start..end];
                if !slice.is_empty() && slice.len() <= entropy_budget {
                    push_field(
                        &mut section_fields,
                        "entropy",
                        DataValue::Float(entropy(slice)),
                    );
                    entropy_budget -= slice.len();
                }
                sections.push(DataValue::Dict(section_fields));
            }
            push_field(&mut fields, "sections", DataValue::Array(sections));
        }
    }
    DataValue::Dict(fields)
}

fn build_dotnet(data: &[u8]) -> DataValue {
    let is_dotnet = parse_pe_header(data)
        .map(|pe| pe.com_descriptor.0 != 0 && pe.com_descriptor.1 != 0)
        .unwrap_or(false);
    DataValue::Dict(vec![(
        "is_dotnet".to_string(),
        DataValue::Integer(if is_dotnet { 1 } else { 0 }),
    )])
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

struct ElfHeader {
    e_type: u16,
    machine: u16,
    entry: u64,
    section_count: u32,
}

fn parse_elf_header(data: &[u8]) -> Option<ElfHeader> {
    if data.get(0..4)? != b"\x7FELF" {
        return None;
    }
    let class = *data.get(4)?;
    let little = match data.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    match class {
        1 => {
            let e_type = read_u16_at(data, 16, little)?;
            let machine = read_u16_at(data, 18, little)?;
            let entry = read_u32_at(data, 24, little)? as u64;
            let section_offset = read_u32_at(data, 32, little)? as usize;
            let section_count = read_u16_at(data, 48, little)?;
            let section_count = if section_count == 0 {
                read_u32_at(data, section_offset.checked_add(20)?, little).unwrap_or(0)
            } else {
                section_count as u32
            };
            Some(ElfHeader {
                e_type,
                machine,
                entry,
                section_count,
            })
        }
        2 => {
            let e_type = read_u16_at(data, 16, little)?;
            let machine = read_u16_at(data, 18, little)?;
            let entry = read_u64_at(data, 24, little)?;
            let section_offset = usize::try_from(read_u64_at(data, 40, little)?).ok()?;
            let section_count = read_u16_at(data, 60, little)?;
            let section_count = if section_count == 0 {
                read_u64_at(data, section_offset.checked_add(32)?, little)
                    .unwrap_or(0)
                    .min(u32::MAX as u64) as u32
            } else {
                section_count as u32
            };
            Some(ElfHeader {
                e_type,
                machine,
                entry,
                section_count,
            })
        }
        _ => None,
    }
}

fn build_elf(data: &[u8]) -> DataValue {
    let mut fields = Vec::new();
    match parse_elf_header(data) {
        None => push_field(&mut fields, "is_elf", DataValue::Integer(0)),
        Some(elf) => {
            push_field(&mut fields, "is_elf", DataValue::Integer(1));
            push_field(&mut fields, "type", DataValue::Integer(elf.e_type as i64));
            push_field(
                &mut fields,
                "machine",
                DataValue::Integer(elf.machine as i64),
            );
            push_field(
                &mut fields,
                "entry_point",
                DataValue::Integer(elf.entry.min(i64::MAX as u64) as i64),
            );
            push_field(
                &mut fields,
                "number_of_sections",
                DataValue::Integer(elf.section_count as i64),
            );
        }
    }
    DataValue::Dict(fields)
}

/// The `entrypoint` keyword: the PE entry point file offset, or the ELF entry
/// address.
fn entrypoint_value(data: &[u8]) -> Value {
    if let Some(pe) = parse_pe_header(data) {
        return match rva_to_offset(&pe, pe.entry_rva) {
            Some(offset) => Value::Integer(offset as i64),
            None => Value::Undefined,
        };
    }
    if let Some(elf) = parse_elf_header(data) {
        return Value::Integer(elf.entry.min(i64::MAX as u64) as i64);
    }
    Value::Undefined
}

// ---------------------------------------------------------------------------
// Byte readers
// ---------------------------------------------------------------------------

fn read_u16_at(data: &[u8], offset: usize, little: bool) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    let pair = [bytes[0], bytes[1]];
    Some(if little {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    })
}

fn read_u32_at(data: &[u8], offset: usize, little: bool) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    let quad = [bytes[0], bytes[1], bytes[2], bytes[3]];
    Some(if little {
        u32::from_le_bytes(quad)
    } else {
        u32::from_be_bytes(quad)
    })
}

fn read_u64_at(data: &[u8], offset: usize, little: bool) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    let octet = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ];
    Some(if little {
        u64::from_le_bytes(octet)
    } else {
        u64::from_be_bytes(octet)
    })
}

// ---------------------------------------------------------------------------
// Module functions
// ---------------------------------------------------------------------------

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    out
}

fn value_to_text(value: &Value) -> String {
    match value {
        Value::Undefined => "undefined".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Integer(number) => number.to_string(),
        Value::Float(number) => number.to_string(),
        Value::Text(text) => text.clone(),
        Value::Object => "<object>".to_string(),
    }
}

fn single_text(args: &[Value]) -> Option<&str> {
    match args {
        [Value::Text(text)] => Some(text),
        _ => None,
    }
}

/// The `(offset, size)` arguments of a data function, if they are two
/// non-negative integers inside `length`.
fn byte_range(args: &[Value], length: usize) -> Option<(usize, usize)> {
    if args.len() != 2 {
        return None;
    }
    let offset = args[0].as_int()?;
    let size = args[1].as_int()?;
    if offset < 0 || size < 0 {
        return None;
    }
    let offset = usize::try_from(offset).ok()?;
    let size = usize::try_from(size).ok()?;
    if offset.checked_add(size)? > length {
        return None;
    }
    Some((offset, size))
}

fn call_module(
    module: &str,
    function: &str,
    args: &[Value],
    state: &YaraScanState<'_>,
    work: &mut YaraWork,
) -> Value {
    match (module, function) {
        ("math", "entropy") => {
            if let Some(text) = single_text(args) {
                Value::Float(entropy(text.as_bytes()))
            } else if let Some((offset, size)) = byte_range(args, state.data.len()) {
                if work.charge(size as u64) {
                    Value::Float(entropy(&state.data[offset..offset + size]))
                } else {
                    Value::Undefined
                }
            } else {
                Value::Undefined
            }
        }
        ("math", "mean") => {
            if let Some(text) = single_text(args) {
                mean(text.as_bytes())
            } else if let Some((offset, size)) = byte_range(args, state.data.len()) {
                if work.charge(size as u64) {
                    mean(&state.data[offset..offset + size])
                } else {
                    Value::Undefined
                }
            } else {
                Value::Undefined
            }
        }
        ("math", "in_range") => {
            if args.len() == 3
                && let (Some(value), Some(low), Some(high)) =
                    (args[0].as_float(), args[1].as_float(), args[2].as_float())
            {
                Value::Bool(low <= value && value <= high)
            } else {
                Value::Undefined
            }
        }
        ("math", "min") | ("math", "max") => {
            if args.len() == 2
                && let (Some(left), Some(right)) = (args[0].as_int(), args[1].as_int())
            {
                Value::Integer(if function == "min" {
                    left.min(right)
                } else {
                    left.max(right)
                })
            } else {
                Value::Undefined
            }
        }
        ("math", "to_number") => match args.first() {
            Some(Value::Bool(flag)) => Value::Integer(if *flag { 1 } else { 0 }),
            Some(Value::Integer(number)) => Value::Integer(*number),
            Some(Value::Float(number)) => Value::Integer(*number as i64),
            Some(Value::Text(text)) => text
                .trim()
                .parse::<i64>()
                .map(Value::Integer)
                .unwrap_or(Value::Undefined),
            _ => Value::Undefined,
        },
        ("math", "abs") => match args.first().and_then(Value::as_int) {
            Some(number) => number
                .checked_abs()
                .map(Value::Integer)
                .unwrap_or(Value::Undefined),
            None => Value::Undefined,
        },
        ("hash", "md5") => hash_call(
            &state.md5,
            crate::checksums::Algorithm::Md5,
            args,
            state,
            work,
        ),
        ("hash", "sha1") => hash_call(
            &state.sha1,
            crate::checksums::Algorithm::Sha1,
            args,
            state,
            work,
        ),
        ("hash", "sha256") => hash_call(
            &state.sha256,
            crate::checksums::Algorithm::Sha256,
            args,
            state,
            work,
        ),
        ("console", "log") => {
            let parts: Vec<String> = args.iter().take(MAX_YARA_ARGS).map(value_to_text).collect();
            eprintln!("[yara] {}", parts.join(" "));
            Value::Bool(true)
        }
        _ => Value::Undefined,
    }
}

fn hash_call(
    cell: &OnceCell<String>,
    algorithm: crate::checksums::Algorithm,
    args: &[Value],
    state: &YaraScanState<'_>,
    work: &mut YaraWork,
) -> Value {
    if args.is_empty() {
        if cell.get().is_none() && !work.charge(state.data.len() as u64) {
            return Value::Undefined;
        }
        let digest = cell.get_or_init(|| hex_lower(&algorithm.raw(state.data)));
        Value::Text(digest.clone())
    } else if let Some(text) = single_text(args) {
        if !work.charge(text.len() as u64) {
            return Value::Undefined;
        }
        Value::Text(hex_lower(&algorithm.raw(text.as_bytes())))
    } else if let Some((offset, size)) = byte_range(args, state.data.len()) {
        if !work.charge(size as u64) {
            return Value::Undefined;
        }
        Value::Text(hex_lower(
            &algorithm.raw(&state.data[offset..offset + size]),
        ))
    } else {
        Value::Undefined
    }
}

// ---------------------------------------------------------------------------
// Condition values and evaluation
// ---------------------------------------------------------------------------

/// A fixed budget of matching work, so a scan of hostile rules or data stops.
struct YaraWork {
    remaining: u64,
}

impl YaraWork {
    fn new(budget: u64) -> Self {
        Self { remaining: budget }
    }

    /// Spend `amount`; returns false (and empties the budget) when it does
    /// not fit.
    fn charge(&mut self, amount: u64) -> bool {
        match self.remaining.checked_sub(amount) {
            Some(remaining) => {
                self.remaining = remaining;
                true
            }
            None => {
                self.remaining = 0;
                false
            }
        }
    }

    fn exhausted(&self) -> bool {
        self.remaining == 0
    }
}

/// The value of one condition sub-expression. `@a` is undefined when the
/// string did not match, and comparing an undefined value is false.
#[derive(Clone, Debug, PartialEq)]
enum Value {
    Undefined,
    Bool(bool),
    Integer(i64),
    Float(f64),
    Text(String),
    /// A module object or array: only `defined` can inspect it further.
    Object,
}

impl Value {
    fn truthy(&self) -> bool {
        match self {
            Value::Undefined => false,
            Value::Bool(value) => *value,
            Value::Integer(value) => *value != 0,
            Value::Float(value) => *value != 0.0,
            Value::Text(text) => !text.is_empty(),
            Value::Object => true,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Value::Bool(value) => Some(if *value { 1 } else { 0 }),
            Value::Integer(value) => Some(*value),
            Value::Float(value) if value.is_finite() => Some(*value as i64),
            _ => None,
        }
    }

    fn as_float(&self) -> Option<f64> {
        match self {
            Value::Bool(value) => Some(if *value { 1.0 } else { 0.0 }),
            Value::Integer(value) => Some(*value as f64),
            Value::Float(value) => Some(*value),
            _ => None,
        }
    }
}

fn data_value(data: &DataValue) -> Value {
    match data {
        DataValue::Integer(number) => Value::Integer(*number),
        DataValue::Float(number) => Value::Float(*number),
        DataValue::Text(text) => Value::Text(text.clone()),
        DataValue::Array(_) | DataValue::Dict(_) => Value::Object,
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Condition {
    True,
    False,
    Integer(i64),
    Text(String),
    Filesize,
    Entrypoint,
    External(String),
    StringMatch(String),
    StringCount(String),
    StringOffset(String, Option<Box<Condition>>),
    StringLength(String, Option<Box<Condition>>),
    ModulePath {
        module: String,
        segments: Vec<PathSegment>,
    },
    ModuleCall {
        module: String,
        function: String,
        args: Vec<Condition>,
    },
    Not(Box<Condition>),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
    Compare {
        op: CompareOp,
        left: Box<Condition>,
        right: Box<Condition>,
    },
    Arithmetic {
        op: ArithmeticOp,
        left: Box<Condition>,
        right: Box<Condition>,
    },
    Bitwise {
        op: BitwiseOp,
        left: Box<Condition>,
        right: Box<Condition>,
    },
    BitwiseNot(Box<Condition>),
    Negate(Box<Condition>),
    Defined(Box<Condition>),
    At {
        inner: Box<Condition>,
        offset: Box<Condition>,
    },
    In {
        inner: Box<Condition>,
        start: Box<Condition>,
        end: Box<Condition>,
    },
    Of {
        count: OfCount,
        set: OfSet,
    },
    ForOf {
        count: OfCount,
        set: OfSet,
        body: Box<Condition>,
    },
    ReadInt {
        kind: ReadKind,
        offset: Box<Condition>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompareOp {
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArithmeticOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BitwiseOp {
    And,
    Or,
    Xor,
    Shl,
    Shr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OfCount {
    Any,
    None,
    All,
    AtLeast(u64),
}

impl OfCount {
    fn satisfied(self, matched: usize, total: usize) -> bool {
        match self {
            OfCount::Any => matched >= 1,
            OfCount::None => matched == 0,
            OfCount::All => total > 0 && matched == total,
            OfCount::AtLeast(needed) => matched as u64 >= needed,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum OfSet {
    Them,
    Items(Vec<OfItem>),
}

#[derive(Clone, Debug, PartialEq)]
enum OfItem {
    Exact(String),
    Prefix(String),
}

impl OfSet {
    /// The indexes of the strings the set selects.
    fn resolve(&self, strings: &[YaraString]) -> Vec<usize> {
        match self {
            OfSet::Them => (0..strings.len()).collect(),
            OfSet::Items(items) => {
                let mut indexes = Vec::new();
                for item in items {
                    for (index, string) in strings.iter().enumerate() {
                        let selected = match item {
                            OfItem::Exact(id) => string.id == *id,
                            OfItem::Prefix(prefix) => string.id.starts_with(prefix),
                        };
                        if selected && !indexes.contains(&index) {
                            indexes.push(index);
                        }
                    }
                }
                indexes
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum PathSegment {
    Field(String),
    Index(Box<Condition>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadKind {
    U8,
    U16Le,
    U16Be,
    U32Le,
    U32Be,
    I8,
    I16Le,
    I16Be,
    I32Le,
    I32Be,
}

impl ReadKind {
    fn from_name(name: &str) -> Option<ReadKind> {
        Some(match name {
            "uint8" | "uint8be" | "uint8le" => ReadKind::U8,
            "uint16" | "uint16le" => ReadKind::U16Le,
            "uint16be" => ReadKind::U16Be,
            "uint32" | "uint32le" => ReadKind::U32Le,
            "uint32be" => ReadKind::U32Be,
            "int8" | "int8be" | "int8le" => ReadKind::I8,
            "int16" | "int16le" => ReadKind::I16Le,
            "int16be" => ReadKind::I16Be,
            "int32" | "int32le" => ReadKind::I32Le,
            "int32be" => ReadKind::I32Be,
            _ => return None,
        })
    }

    fn read(self, data: &[u8], offset: usize) -> Value {
        match self {
            ReadKind::U8 => data
                .get(offset)
                .map(|&byte| Value::Integer(byte as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::I8 => data
                .get(offset)
                .map(|&byte| Value::Integer(byte as i8 as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::U16Le => read_u16_at(data, offset, true)
                .map(|number| Value::Integer(number as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::U16Be => read_u16_at(data, offset, false)
                .map(|number| Value::Integer(number as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::U32Le => read_u32_at(data, offset, true)
                .map(|number| Value::Integer(number as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::U32Be => read_u32_at(data, offset, false)
                .map(|number| Value::Integer(number as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::I16Le => read_u16_at(data, offset, true)
                .map(|number| Value::Integer(number as i16 as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::I16Be => read_u16_at(data, offset, false)
                .map(|number| Value::Integer(number as i16 as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::I32Le => read_u32_at(data, offset, true)
                .map(|number| Value::Integer(number as i32 as i64))
                .unwrap_or(Value::Undefined),
            ReadKind::I32Be => read_u32_at(data, offset, false)
                .map(|number| Value::Integer(number as i32 as i64))
                .unwrap_or(Value::Undefined),
        }
    }
}

/// The rule strings' matches and the scan-wide state, for evaluating one
/// rule's condition.
struct YaraScanContext<'a> {
    strings: &'a [YaraString],
    matches: &'a [Vec<Range<usize>>],
    file_size: u64,
    state: &'a YaraScanState<'a>,
}

impl YaraScanContext<'_> {
    fn count(&self, id: &str) -> usize {
        self.ranges(id).len()
    }

    fn ranges(&self, id: &str) -> &[Range<usize>] {
        match self.index(id) {
            Some(index) => &self.matches[index],
            None => &[],
        }
    }

    fn index(&self, id: &str) -> Option<usize> {
        self.strings.iter().position(|string| string.id == id)
    }
}

/// The mutable state of one condition evaluation: the current `for` string
/// and the loop iteration budget.
#[derive(Default)]
struct EvalEnv {
    current: Option<String>,
    iterations: u32,
    depth: usize,
}

/// Resolve an anonymous reference (`$`, `#`, `@`, `!`) to the current loop
/// string, and a named one to itself.
fn resolve_id<'a>(id: &'a str, env: &'a EvalEnv) -> Option<&'a str> {
    if id.is_empty() {
        env.current.as_deref()
    } else {
        Some(id)
    }
}

fn match_index(
    index: Option<&Condition>,
    context: &YaraScanContext<'_>,
    env: &mut EvalEnv,
    work: &mut YaraWork,
) -> Option<usize> {
    match index {
        None => Some(0),
        Some(expression) => {
            let value = expression.evaluate(context, env, work);
            let number = value.as_int()?;
            if number < 1 {
                return None;
            }
            usize::try_from(number - 1).ok()
        }
    }
}

fn compare_values(op: CompareOp, left: &Value, right: &Value) -> Value {
    if matches!(left, Value::Undefined) || matches!(right, Value::Undefined) {
        return Value::Bool(false);
    }
    if let (Value::Text(left), Value::Text(right)) = (left, right) {
        return Value::Bool(match op {
            CompareOp::Equal => left == right,
            CompareOp::NotEqual => left != right,
            CompareOp::Less => left < right,
            CompareOp::LessEqual => left <= right,
            CompareOp::Greater => left > right,
            CompareOp::GreaterEqual => left >= right,
        });
    }
    match (left.as_float(), right.as_float()) {
        (Some(left), Some(right)) => Value::Bool(match op {
            CompareOp::Equal => left == right,
            CompareOp::NotEqual => left != right,
            CompareOp::Less => left < right,
            CompareOp::LessEqual => left <= right,
            CompareOp::Greater => left > right,
            CompareOp::GreaterEqual => left >= right,
        }),
        _ => Value::Bool(false),
    }
}

fn arithmetic(op: ArithmeticOp, left: &Value, right: &Value) -> Value {
    if matches!(left, Value::Float(_)) || matches!(right, Value::Float(_)) {
        let (Some(left), Some(right)) = (left.as_float(), right.as_float()) else {
            return Value::Undefined;
        };
        return match op {
            ArithmeticOp::Add => Value::Float(left + right),
            ArithmeticOp::Sub => Value::Float(left - right),
            ArithmeticOp::Mul => Value::Float(left * right),
            ArithmeticOp::Div => {
                if right == 0.0 {
                    Value::Undefined
                } else {
                    Value::Float(left / right)
                }
            }
            ArithmeticOp::Mod => Value::Undefined,
        };
    }
    let (Some(left), Some(right)) = (left.as_int(), right.as_int()) else {
        return Value::Undefined;
    };
    let result = match op {
        ArithmeticOp::Add => left.checked_add(right),
        ArithmeticOp::Sub => left.checked_sub(right),
        ArithmeticOp::Mul => left.checked_mul(right),
        ArithmeticOp::Div => left.checked_div(right),
        ArithmeticOp::Mod => left.checked_rem(right),
    };
    result.map(Value::Integer).unwrap_or(Value::Undefined)
}

fn bitwise(op: BitwiseOp, left: &Value, right: &Value) -> Value {
    let (Some(left), Some(right)) = (left.as_int(), right.as_int()) else {
        return Value::Undefined;
    };
    match op {
        BitwiseOp::And => Value::Integer(left & right),
        BitwiseOp::Or => Value::Integer(left | right),
        BitwiseOp::Xor => Value::Integer(left ^ right),
        BitwiseOp::Shl => {
            if (0..64).contains(&right) {
                left.checked_shl(right as u32)
                    .map(Value::Integer)
                    .unwrap_or(Value::Undefined)
            } else {
                Value::Undefined
            }
        }
        BitwiseOp::Shr => {
            if (0..64).contains(&right) {
                left.checked_shr(right as u32)
                    .map(Value::Integer)
                    .unwrap_or(Value::Undefined)
            } else {
                Value::Undefined
            }
        }
    }
}

fn external_value(name: &str, state: &YaraScanState<'_>) -> Value {
    state
        .externals
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| match value {
            YaraMetaValue::Text(text) => Value::Text(text.clone()),
            YaraMetaValue::Integer(number) => Value::Integer(*number),
            YaraMetaValue::Boolean(flag) => Value::Bool(*flag),
        })
        .unwrap_or(Value::Undefined)
}

impl Condition {
    fn evaluate(
        &self,
        context: &YaraScanContext<'_>,
        env: &mut EvalEnv,
        work: &mut YaraWork,
    ) -> Value {
        if env.depth >= MAX_YARA_EVAL_DEPTH {
            return Value::Undefined;
        }
        env.depth += 1;
        let value = self.evaluate_inner(context, env, work);
        env.depth -= 1;
        value
    }

    fn evaluate_inner(
        &self,
        context: &YaraScanContext<'_>,
        env: &mut EvalEnv,
        work: &mut YaraWork,
    ) -> Value {
        match self {
            Condition::True => Value::Bool(true),
            Condition::False => Value::Bool(false),
            Condition::Integer(number) => Value::Integer(*number),
            Condition::Text(text) => Value::Text(text.clone()),
            Condition::Filesize => Value::Integer(context.file_size.min(i64::MAX as u64) as i64),
            Condition::Entrypoint => entrypoint_value(context.state.data),
            Condition::External(name) => external_value(name, context.state),
            Condition::StringMatch(id) => {
                Value::Bool(resolve_id(id, env).is_some_and(|id| context.count(id) > 0))
            }
            Condition::StringCount(id) => {
                Value::Integer(resolve_id(id, env).map_or(0, |id| context.count(id)) as i64)
            }
            Condition::StringOffset(id, index) => {
                let Some(position) = match_index(index.as_deref(), context, env, work) else {
                    return Value::Undefined;
                };
                let Some(id) = resolve_id(id, env) else {
                    return Value::Undefined;
                };
                match context.ranges(id).get(position) {
                    Some(range) => Value::Integer(range.start as i64),
                    None => Value::Undefined,
                }
            }
            Condition::StringLength(id, index) => {
                let Some(position) = match_index(index.as_deref(), context, env, work) else {
                    return Value::Undefined;
                };
                let Some(id) = resolve_id(id, env) else {
                    return Value::Undefined;
                };
                match context.ranges(id).get(position) {
                    Some(range) => Value::Integer((range.end - range.start) as i64),
                    None => Value::Undefined,
                }
            }
            Condition::ModulePath { module, segments } => {
                let Some(mut current) = context.state.module(module) else {
                    return Value::Undefined;
                };
                for segment in segments {
                    let next = match segment {
                        PathSegment::Field(name) => current.field(name),
                        PathSegment::Index(index) => {
                            let value = index.evaluate(context, env, work);
                            let Some(position) = value
                                .as_int()
                                .and_then(|number| usize::try_from(number).ok())
                            else {
                                return Value::Undefined;
                            };
                            current.index(position)
                        }
                    };
                    match next {
                        Some(value) => current = value,
                        None => return Value::Undefined,
                    }
                }
                data_value(current)
            }
            Condition::ModuleCall {
                module,
                function,
                args,
            } => {
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    values.push(arg.evaluate(context, env, work));
                }
                call_module(module, function, &values, context.state, work)
            }
            Condition::Not(inner) => Value::Bool(!inner.evaluate(context, env, work).truthy()),
            Condition::And(left, right) => {
                if !left.evaluate(context, env, work).truthy() {
                    Value::Bool(false)
                } else {
                    Value::Bool(right.evaluate(context, env, work).truthy())
                }
            }
            Condition::Or(left, right) => {
                if left.evaluate(context, env, work).truthy() {
                    Value::Bool(true)
                } else {
                    Value::Bool(right.evaluate(context, env, work).truthy())
                }
            }
            Condition::Compare { op, left, right } => {
                let left = left.evaluate(context, env, work);
                let right = right.evaluate(context, env, work);
                compare_values(*op, &left, &right)
            }
            Condition::Arithmetic { op, left, right } => {
                let left = left.evaluate(context, env, work);
                let right = right.evaluate(context, env, work);
                arithmetic(*op, &left, &right)
            }
            Condition::Bitwise { op, left, right } => {
                let left = left.evaluate(context, env, work);
                let right = right.evaluate(context, env, work);
                bitwise(*op, &left, &right)
            }
            Condition::BitwiseNot(inner) => match inner.evaluate(context, env, work).as_int() {
                Some(value) => Value::Integer(!value),
                None => Value::Undefined,
            },
            Condition::Negate(inner) => match inner.evaluate(context, env, work) {
                Value::Integer(value) => value
                    .checked_neg()
                    .map(Value::Integer)
                    .unwrap_or(Value::Undefined),
                Value::Float(value) => Value::Float(-value),
                Value::Bool(flag) => Value::Integer(if flag { -1 } else { 0 }),
                _ => Value::Undefined,
            },
            Condition::Defined(inner) => Value::Bool(!matches!(
                inner.evaluate(context, env, work),
                Value::Undefined
            )),
            Condition::At { inner, offset } => {
                let offset = offset.evaluate(context, env, work);
                if let Condition::StringMatch(id) = inner.as_ref() {
                    let Some(id) = resolve_id(id, env) else {
                        return Value::Undefined;
                    };
                    let Some(offset) = offset
                        .as_int()
                        .and_then(|number| usize::try_from(number).ok())
                    else {
                        return Value::Bool(false);
                    };
                    return Value::Bool(
                        context.ranges(id).iter().any(|range| range.start == offset),
                    );
                }
                let value = inner.evaluate(context, env, work);
                match (value.as_int(), offset.as_int()) {
                    (Some(left), Some(right)) => Value::Bool(left == right),
                    _ => Value::Bool(false),
                }
            }
            Condition::In { inner, start, end } => {
                let start = start.evaluate(context, env, work);
                let end = end.evaluate(context, env, work);
                let (Some(start), Some(end)) = (start.as_int(), end.as_int()) else {
                    return Value::Bool(false);
                };
                if start > end {
                    return Value::Bool(false);
                }
                let inside = |offset: usize| {
                    let offset = offset as i64;
                    offset >= start && offset <= end
                };
                match inner.as_ref() {
                    Condition::StringMatch(id) => {
                        let Some(id) = resolve_id(id, env) else {
                            return Value::Bool(false);
                        };
                        Value::Bool(context.ranges(id).iter().any(|range| inside(range.start)))
                    }
                    Condition::StringCount(id) => {
                        let Some(id) = resolve_id(id, env) else {
                            return Value::Integer(0);
                        };
                        let count = context
                            .ranges(id)
                            .iter()
                            .filter(|range| inside(range.start))
                            .count();
                        Value::Integer(count as i64)
                    }
                    Condition::StringOffset(id, _) => {
                        let Some(id) = resolve_id(id, env) else {
                            return Value::Bool(false);
                        };
                        Value::Bool(
                            context
                                .ranges(id)
                                .first()
                                .is_some_and(|range| inside(range.start)),
                        )
                    }
                    Condition::StringLength(id, _) => {
                        let Some(id) = resolve_id(id, env) else {
                            return Value::Bool(false);
                        };
                        Value::Bool(
                            context
                                .ranges(id)
                                .first()
                                .is_some_and(|range| inside(range.end - range.start)),
                        )
                    }
                    other => {
                        let value = other.evaluate(context, env, work);
                        match value.as_int() {
                            Some(number) => Value::Bool(number >= start && number <= end),
                            None => Value::Bool(false),
                        }
                    }
                }
            }
            Condition::Of { count, set } => {
                let indexes = set.resolve(context.strings);
                let matched = indexes
                    .iter()
                    .filter(|&&index| !context.matches[index].is_empty())
                    .count();
                Value::Bool(count.satisfied(matched, indexes.len()))
            }
            Condition::ForOf { count, set, body } => {
                let indexes = set.resolve(context.strings);
                let total = indexes.len();
                let mut matched = 0usize;
                for index in indexes {
                    if env.iterations >= MAX_YARA_LOOP_ITERATIONS || !work.charge(1) {
                        return Value::Undefined;
                    }
                    env.iterations += 1;
                    let saved = env.current.take();
                    env.current = Some(context.strings[index].id.clone());
                    let value = body.evaluate(context, env, work);
                    env.current = saved;
                    if value.truthy() {
                        matched += 1;
                    }
                }
                Value::Bool(count.satisfied(matched, total))
            }
            Condition::ReadInt { kind, offset } => {
                let offset = offset.evaluate(context, env, work);
                match offset
                    .as_int()
                    .and_then(|number| usize::try_from(number).ok())
                {
                    Some(offset) => kind.read(context.state.data, offset),
                    None => Value::Undefined,
                }
            }
        }
    }
}

/// Match one rule's strings, evaluate its condition and collect its report.
fn evaluate_rule(
    rule: &YaraRule,
    state: &YaraScanState<'_>,
    file_size: u64,
    work: &mut YaraWork,
) -> Option<YaraMatch> {
    let spans: Vec<Vec<Range<usize>>> = rule
        .strings
        .iter()
        .map(|string| string.matches(state.data, work))
        .collect();
    let context = YaraScanContext {
        strings: &rule.strings,
        matches: &spans,
        file_size,
        state,
    };
    let mut env = EvalEnv::default();
    if !rule.condition.evaluate(&context, &mut env, work).truthy() {
        return None;
    }
    let mut strings = Vec::new();
    'strings: for (string, ranges) in rule.strings.iter().zip(&spans) {
        if string.private {
            continue;
        }
        for range in ranges {
            if strings.len() >= MAX_YARA_STRING_MATCHES {
                break 'strings;
            }
            strings.push((string.id.clone(), range.clone()));
        }
    }
    Some(YaraMatch {
        rule: rule.name.clone(),
        namespace: rule.namespace.clone(),
        tags: rule.tags.clone(),
        strings,
    })
}

// ---------------------------------------------------------------------------
// YARA lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum YaraToken {
    Ident(String),
    Number(u64),
    Text(Vec<u8>),
    Regex(String),
    StringRef(String),
    CountRef(String),
    OffsetRef(String),
    LengthRef(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Dot,
    DotDot,
    Minus,
    Plus,
    Star,
    Slash,
    Percent,
    Pipe,
    Amp,
    Caret,
    Tilde,
    ShiftLeft,
    ShiftRight,
    Eq,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
}

impl YaraToken {
    fn describe(&self) -> String {
        match self {
            YaraToken::Ident(name) => format!("identifier {name:?}"),
            YaraToken::Number(number) => format!("number {number}"),
            YaraToken::Text(_) => "a text string".to_string(),
            YaraToken::Regex(_) => "a regular expression".to_string(),
            YaraToken::StringRef(id) => format!("string reference ${id}"),
            YaraToken::CountRef(id) => format!("string count #{id}"),
            YaraToken::OffsetRef(id) => format!("string offset @{id}"),
            YaraToken::LengthRef(id) => format!("string length !{id}"),
            YaraToken::LBrace => "'{'".to_string(),
            YaraToken::RBrace => "'}'".to_string(),
            YaraToken::LParen => "'('".to_string(),
            YaraToken::RParen => "')'".to_string(),
            YaraToken::LBracket => "'['".to_string(),
            YaraToken::RBracket => "']'".to_string(),
            YaraToken::Colon => "':'".to_string(),
            YaraToken::Comma => "','".to_string(),
            YaraToken::Dot => "'.'".to_string(),
            YaraToken::DotDot => "'..'".to_string(),
            YaraToken::Minus => "'-'".to_string(),
            YaraToken::Plus => "'+'".to_string(),
            YaraToken::Star => "'*'".to_string(),
            YaraToken::Slash => "'/'".to_string(),
            YaraToken::Percent => "'%'".to_string(),
            YaraToken::Pipe => "'|'".to_string(),
            YaraToken::Amp => "'&'".to_string(),
            YaraToken::Caret => "'^'".to_string(),
            YaraToken::Tilde => "'~'".to_string(),
            YaraToken::ShiftLeft => "'<<'".to_string(),
            YaraToken::ShiftRight => "'>>'".to_string(),
            YaraToken::Eq => "'='".to_string(),
            YaraToken::EqEq => "'=='".to_string(),
            YaraToken::NotEq => "'!='".to_string(),
            YaraToken::Lt => "'<'".to_string(),
            YaraToken::Le => "'<='".to_string(),
            YaraToken::Gt => "'>'".to_string(),
            YaraToken::Ge => "'>='".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
struct SpannedToken {
    token: YaraToken,
    position: usize,
}

/// A bounded lexer over rule source: every token is capped in count and size,
/// and scanning always advances, so malformed input ends in an error.
struct YaraLexer<'a> {
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
    token_count: usize,
    /// The previous token was `=`, so `/` opens a regular expression.
    after_eq: bool,
}

impl<'a> YaraLexer<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
            token_count: 0,
            after_eq: false,
        }
    }

    fn error(&self, position: usize, kind: YaraErrorKind) -> YaraError {
        YaraError::new(position, kind)
    }

    fn skip_ignored(&mut self) -> Result<(), YaraError> {
        loop {
            while let Some(&byte) = self.bytes.get(self.pos) {
                if !byte.is_ascii_whitespace() {
                    break;
                }
                self.pos += 1;
            }
            let rest = self.source.get(self.pos..).unwrap_or("");
            if rest.starts_with("//") {
                match self.bytes[self.pos..]
                    .iter()
                    .position(|&byte| byte == b'\n')
                {
                    Some(end) => self.pos += end + 1,
                    None => self.pos = self.bytes.len(),
                }
            } else if rest.starts_with("/*") {
                let start = self.pos;
                match rest.get(2..).unwrap_or("").find("*/") {
                    Some(end) => self.pos += 2 + end + 2,
                    None => return Err(self.error(start, YaraErrorKind::UnterminatedComment)),
                }
            } else {
                return Ok(());
            }
        }
    }

    fn next_token(&mut self) -> Result<Option<SpannedToken>, YaraError> {
        self.skip_ignored()?;
        if self.pos >= self.bytes.len() {
            return Ok(None);
        }
        if self.token_count >= MAX_YARA_TOKENS {
            return Err(self.error(self.pos, YaraErrorKind::TooManyTokens(MAX_YARA_TOKENS)));
        }
        self.token_count += 1;
        let position = self.pos;
        let byte = self.bytes[self.pos];
        let token = match byte {
            b'{' => {
                self.pos += 1;
                YaraToken::LBrace
            }
            b'}' => {
                self.pos += 1;
                YaraToken::RBrace
            }
            b'(' => {
                self.pos += 1;
                YaraToken::LParen
            }
            b')' => {
                self.pos += 1;
                YaraToken::RParen
            }
            b'[' => {
                self.pos += 1;
                YaraToken::LBracket
            }
            b']' => {
                self.pos += 1;
                YaraToken::RBracket
            }
            b':' => {
                self.pos += 1;
                YaraToken::Colon
            }
            b',' => {
                self.pos += 1;
                YaraToken::Comma
            }
            b'.' => {
                self.pos += 1;
                if self.bytes.get(self.pos) == Some(&b'.') {
                    self.pos += 1;
                    YaraToken::DotDot
                } else {
                    YaraToken::Dot
                }
            }
            b'-' => {
                self.pos += 1;
                YaraToken::Minus
            }
            b'+' => {
                self.pos += 1;
                YaraToken::Plus
            }
            b'*' => {
                self.pos += 1;
                YaraToken::Star
            }
            b'%' => {
                self.pos += 1;
                YaraToken::Percent
            }
            b'|' => {
                self.pos += 1;
                YaraToken::Pipe
            }
            b'&' => {
                self.pos += 1;
                YaraToken::Amp
            }
            b'^' => {
                self.pos += 1;
                YaraToken::Caret
            }
            b'~' => {
                self.pos += 1;
                YaraToken::Tilde
            }
            b'=' => {
                self.pos += 1;
                if self.bytes.get(self.pos) == Some(&b'=') {
                    self.pos += 1;
                    YaraToken::EqEq
                } else {
                    YaraToken::Eq
                }
            }
            b'!' => {
                self.pos += 1;
                if self.bytes.get(self.pos) == Some(&b'=') {
                    self.pos += 1;
                    YaraToken::NotEq
                } else {
                    YaraToken::LengthRef(self.scan_name())
                }
            }
            b'<' => {
                self.pos += 1;
                match self.bytes.get(self.pos) {
                    Some(&b'=') => {
                        self.pos += 1;
                        YaraToken::Le
                    }
                    Some(&b'<') => {
                        self.pos += 1;
                        YaraToken::ShiftLeft
                    }
                    _ => YaraToken::Lt,
                }
            }
            b'>' => {
                self.pos += 1;
                match self.bytes.get(self.pos) {
                    Some(&b'=') => {
                        self.pos += 1;
                        YaraToken::Ge
                    }
                    Some(&b'>') => {
                        self.pos += 1;
                        YaraToken::ShiftRight
                    }
                    _ => YaraToken::Gt,
                }
            }
            b'$' | b'#' | b'@' => {
                self.pos += 1;
                let name = self.scan_name();
                match byte {
                    b'$' => YaraToken::StringRef(name),
                    b'#' => YaraToken::CountRef(name),
                    _ => YaraToken::OffsetRef(name),
                }
            }
            b'"' => YaraToken::Text(self.scan_text()?),
            b'/' => {
                if self.after_eq {
                    YaraToken::Regex(self.scan_regex()?)
                } else {
                    self.pos += 1;
                    YaraToken::Slash
                }
            }
            b'0'..=b'9' => self.scan_number()?,
            byte if is_ident_start(byte) => YaraToken::Ident(self.scan_name()),
            _ => {
                let character = self
                    .source
                    .get(self.pos..)
                    .and_then(|rest| rest.chars().next())
                    .unwrap_or('\u{FFFD}');
                return Err(self.error(position, YaraErrorKind::UnexpectedCharacter(character)));
            }
        };
        self.after_eq = matches!(token, YaraToken::Eq);
        Ok(Some(SpannedToken { token, position }))
    }

    fn scan_name(&mut self) -> String {
        let start = self.pos;
        while let Some(&byte) = self.bytes.get(self.pos) {
            if !(byte.is_ascii_alphanumeric() || byte == b'_') {
                break;
            }
            self.pos += 1;
        }
        self.source[start..self.pos].to_string()
    }

    fn scan_number(&mut self) -> Result<YaraToken, YaraError> {
        let start = self.pos;
        let value = if self.bytes.get(self.pos) == Some(&b'0')
            && matches!(self.bytes.get(self.pos + 1), Some(&b'x') | Some(&b'X'))
        {
            self.pos += 2;
            let digits = self.pos;
            while let Some(&byte) = self.bytes.get(self.pos) {
                if !byte.is_ascii_hexdigit() {
                    break;
                }
                self.pos += 1;
            }
            let text = &self.source[digits..self.pos];
            if text.is_empty() {
                return Err(self.error(start, YaraErrorKind::InvalidNumber("0x".to_string())));
            }
            u64::from_str_radix(text, 16).map_err(|_| {
                self.error(
                    start,
                    YaraErrorKind::InvalidNumber(self.source[start..self.pos].to_string()),
                )
            })?
        } else {
            while let Some(&byte) = self.bytes.get(self.pos) {
                if !byte.is_ascii_digit() {
                    break;
                }
                self.pos += 1;
            }
            let text = &self.source[start..self.pos];
            text.parse::<u64>()
                .map_err(|_| self.error(start, YaraErrorKind::InvalidNumber(text.to_string())))?
        };
        Ok(YaraToken::Number(value))
    }

    fn scan_text(&mut self) -> Result<Vec<u8>, YaraError> {
        let start = self.pos;
        self.pos += 1;
        let mut text = Vec::new();
        loop {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return Err(self.error(start, YaraErrorKind::UnterminatedText));
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(text);
                }
                b'\\' => {
                    let escape = self.pos;
                    self.pos += 1;
                    let Some(&code) = self.bytes.get(self.pos) else {
                        return Err(self.error(start, YaraErrorKind::UnterminatedText));
                    };
                    self.pos += 1;
                    match code {
                        b'n' => text.push(b'\n'),
                        b'r' => text.push(b'\r'),
                        b't' => text.push(b'\t'),
                        b'\\' => text.push(b'\\'),
                        b'"' => text.push(b'"'),
                        b'x' => {
                            let value = self.scan_hex_escape(escape)?;
                            text.push(value);
                        }
                        other => {
                            return Err(
                                self.error(escape, YaraErrorKind::InvalidEscape(other as char))
                            );
                        }
                    }
                }
                other => {
                    text.push(other);
                    self.pos += 1;
                }
            }
            if text.len() > MAX_YARA_TEXT_LEN {
                return Err(self.error(start, YaraErrorKind::StringTooLong(MAX_YARA_TEXT_LEN)));
            }
        }
    }

    fn scan_hex_escape(&mut self, position: usize) -> Result<u8, YaraError> {
        let mut value = 0u8;
        for _ in 0..2 {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return Err(self.error(position, YaraErrorKind::InvalidEscape('x')));
            };
            let Some(digit) = (byte as char).to_digit(16) else {
                return Err(self.error(position, YaraErrorKind::InvalidEscape('x')));
            };
            value = value << 4 | digit as u8;
            self.pos += 1;
        }
        Ok(value)
    }

    fn scan_regex(&mut self) -> Result<String, YaraError> {
        let start = self.pos;
        self.pos += 1;
        let body = self.pos;
        let mut in_class = false;
        loop {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return Err(self.error(start, YaraErrorKind::UnterminatedRegex));
            };
            match byte {
                b'\\' => {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return Err(self.error(start, YaraErrorKind::UnterminatedRegex));
                    }
                    self.pos += 1;
                }
                b'[' if !in_class => {
                    in_class = true;
                    self.pos += 1;
                }
                b']' if in_class => {
                    in_class = false;
                    self.pos += 1;
                }
                b'/' if !in_class => {
                    let pattern = &self.source[body..self.pos];
                    self.pos += 1;
                    let mut flags = String::new();
                    while let Some(&flag) = self.bytes.get(self.pos) {
                        match flag {
                            b'i' | b's' => {
                                flags.push(flag as char);
                                self.pos += 1;
                            }
                            _ => break,
                        }
                    }
                    if pattern.len() > MAX_YARA_TEXT_LEN {
                        return Err(
                            self.error(start, YaraErrorKind::StringTooLong(MAX_YARA_TEXT_LEN))
                        );
                    }
                    if flags.is_empty() {
                        return Ok(pattern.to_string());
                    }
                    return Ok(format!("(?{flags}){pattern}"));
                }
                _ => self.pos += 1,
            }
        }
    }

    /// Read a hex string body; the `{` has already been consumed and `brace`
    /// is its position.
    fn read_hex_literal(&mut self, brace: usize) -> Result<Vec<HexElement>, YaraError> {
        let mut elements = Vec::new();
        loop {
            self.skip_ignored()?;
            let Some(&byte) = self.bytes.get(self.pos) else {
                return Err(self.error(brace, YaraErrorKind::UnterminatedHexString));
            };
            match byte {
                b'}' => {
                    self.pos += 1;
                    if elements.is_empty() {
                        return Err(self.error(brace, YaraErrorKind::EmptyString));
                    }
                    return Ok(elements);
                }
                b'[' => elements.push(self.read_jump()?),
                b'?' | b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                    elements.push(self.read_hex_byte()?);
                }
                _ => {
                    let character = self
                        .source
                        .get(self.pos..)
                        .and_then(|rest| rest.chars().next())
                        .unwrap_or('\u{FFFD}');
                    return Err(self.error(self.pos, YaraErrorKind::UnexpectedCharacter(character)));
                }
            }
            if elements.len() > MAX_YARA_HEX_ELEMENTS {
                return Err(self.error(
                    brace,
                    YaraErrorKind::TooManyHexElements(MAX_YARA_HEX_ELEMENTS),
                ));
            }
        }
    }

    fn read_hex_byte(&mut self) -> Result<HexElement, YaraError> {
        let start = self.pos;
        let high = self.read_hex_nibble(start)?;
        let low = self.read_hex_nibble(start)?;
        let (value, mask) = match (high, low) {
            (Some(high), Some(low)) => (high << 4 | low, 0xFF),
            (Some(high), None) => (high << 4, 0xF0),
            (None, Some(low)) => (low, 0x0F),
            (None, None) => (0, 0),
        };
        Ok(HexElement::Byte { value, mask })
    }

    fn read_hex_nibble(&mut self, start: usize) -> Result<Option<u8>, YaraError> {
        let Some(&byte) = self.bytes.get(self.pos) else {
            return Err(self.error(
                start,
                YaraErrorKind::InvalidHexByte(self.source[start..self.pos].to_string()),
            ));
        };
        if byte == b'?' {
            self.pos += 1;
            return Ok(None);
        }
        let Some(digit) = (byte as char).to_digit(16) else {
            return Err(self.error(
                start,
                YaraErrorKind::InvalidHexByte(self.source[start..self.pos].to_string()),
            ));
        };
        self.pos += 1;
        Ok(Some(digit as u8))
    }

    fn read_jump(&mut self) -> Result<HexElement, YaraError> {
        let start = self.pos;
        self.pos += 1;
        let low = self.read_optional_number();
        let mut high = None;
        let mut open = false;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
            high = self.read_optional_number();
            open = high.is_none();
        }
        if self.bytes.get(self.pos) != Some(&b']') {
            let end = self.pos.min(self.bytes.len());
            return Err(self.error(
                start,
                YaraErrorKind::InvalidJump(self.source[start..end].to_string()),
            ));
        }
        self.pos += 1;
        let (min, max) = match (low, high, open) {
            (Some(low), None, false) => (low, low),
            (Some(low), Some(high), _) => (low, high),
            (None, Some(high), _) => (0, high),
            (Some(low), None, true) => (low, MAX_YARA_JUMP),
            (None, None, true) => (0, MAX_YARA_JUMP),
            (None, None, false) => {
                return Err(self.error(start, YaraErrorKind::InvalidJump("[]".to_string())));
            }
        };
        if min > max {
            return Err(self.error(start, YaraErrorKind::InvalidJump(format!("[{min}-{max}]"))));
        }
        if max > MAX_YARA_JUMP {
            return Err(self.error(start, YaraErrorKind::JumpTooLarge(MAX_YARA_JUMP)));
        }
        Ok(HexElement::Jump { min, max })
    }

    fn read_optional_number(&mut self) -> Option<usize> {
        let start = self.pos;
        while let Some(&byte) = self.bytes.get(self.pos) {
            if !byte.is_ascii_digit() {
                break;
            }
            self.pos += 1;
        }
        if start == self.pos {
            return None;
        }
        Some(
            self.source[start..self.pos]
                .parse::<usize>()
                .unwrap_or(usize::MAX),
        )
    }
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

// ---------------------------------------------------------------------------
// YARA parser
// ---------------------------------------------------------------------------

enum YaraStatement {
    Import(String),
    Rule(YaraRule),
}

struct YaraParser<'a> {
    lexer: YaraLexer<'a>,
    peeked: Option<SpannedToken>,
    depth: usize,
    imports: Vec<String>,
    externals: Vec<String>,
    loop_depth: usize,
}

impl<'a> YaraParser<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            lexer: YaraLexer::new(source),
            peeked: None,
            depth: 0,
            imports: Vec::new(),
            externals: Vec::new(),
            loop_depth: 0,
        }
    }

    fn peek(&mut self) -> Result<Option<&SpannedToken>, YaraError> {
        if self.peeked.is_none() {
            self.peeked = self.lexer.next_token()?;
        }
        Ok(self.peeked.as_ref())
    }

    fn next(&mut self) -> Result<Option<SpannedToken>, YaraError> {
        let _ = self.peek()?;
        Ok(self.peeked.take())
    }

    fn next_token(&mut self) -> Result<SpannedToken, YaraError> {
        match self.next()? {
            Some(token) => Ok(token),
            None => Err(YaraError::new(
                self.lexer.bytes.len(),
                YaraErrorKind::Expected("more input"),
            )),
        }
    }

    fn peek_token(&mut self) -> Result<Option<YaraToken>, YaraError> {
        Ok(self.peek()?.map(|token| token.token.clone()))
    }

    fn peek_ident(&mut self, keyword: &str) -> Result<bool, YaraError> {
        match self.peek()? {
            Some(SpannedToken {
                token: YaraToken::Ident(word),
                ..
            }) => Ok(word == keyword),
            _ => Ok(false),
        }
    }

    fn expect_colon(&mut self) -> Result<(), YaraError> {
        let token = self.next_token()?;
        match token.token {
            YaraToken::Colon => Ok(()),
            other => Err(YaraError::new(
                token.position,
                YaraErrorKind::UnexpectedToken(other.describe()),
            )),
        }
    }

    fn parse_statement(&mut self) -> Result<Option<YaraStatement>, YaraError> {
        let Some(token) = self.peek()?.cloned() else {
            return Ok(None);
        };
        match token.token {
            YaraToken::Ident(word) if word == "import" => {
                let name = self.parse_import()?;
                Ok(Some(YaraStatement::Import(name)))
            }
            YaraToken::Ident(word) if word == "include" => Err(YaraError::new(
                token.position,
                YaraErrorKind::IncludeNotAllowed,
            )),
            _ => Ok(Some(YaraStatement::Rule(self.parse_rule()?))),
        }
    }

    fn parse_import(&mut self) -> Result<String, YaraError> {
        let keyword = self.next_token()?;
        let token = self.next_token()?;
        let name = match token.token {
            YaraToken::Text(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            other => {
                return Err(YaraError::new(
                    token.position,
                    YaraErrorKind::UnexpectedToken(other.describe()),
                ));
            }
        };
        if !YARA_MODULES.contains(&name.as_str()) {
            return Err(YaraError::new(
                token.position,
                YaraErrorKind::UnknownModule(name),
            ));
        }
        if !self.imports.contains(&name) {
            if self.imports.len() >= MAX_YARA_MODULES {
                return Err(YaraError::new(
                    keyword.position,
                    YaraErrorKind::TooManyModules(MAX_YARA_MODULES),
                ));
            }
            self.imports.push(name.clone());
        }
        Ok(name)
    }

    fn parse_rule(&mut self) -> Result<YaraRule, YaraError> {
        let mut private = false;
        let mut global = false;
        loop {
            if self.peek_ident("private")? {
                self.next()?;
                private = true;
            } else if self.peek_ident("global")? {
                self.next()?;
                global = true;
            } else {
                break;
            }
        }

        let keyword = self.next_token()?;
        match &keyword.token {
            YaraToken::Ident(word) if word == "rule" => {}
            _ => {
                return Err(YaraError::new(
                    keyword.position,
                    YaraErrorKind::Expected("'rule'"),
                ));
            }
        }

        let name_token = self.next_token()?;
        let name = match name_token.token {
            YaraToken::Ident(name) => name,
            _ => {
                return Err(YaraError::new(
                    name_token.position,
                    YaraErrorKind::Expected("a rule name"),
                ));
            }
        };

        let mut tags = Vec::new();
        if matches!(self.peek_token()?, Some(YaraToken::Colon)) {
            self.next()?;
            while let Some(YaraToken::Ident(tag)) = self.peek_token()? {
                self.next()?;
                tags.push(tag);
            }
        }

        let brace = self.next_token()?;
        if !matches!(brace.token, YaraToken::LBrace) {
            return Err(YaraError::new(
                brace.position,
                YaraErrorKind::Expected("'{'"),
            ));
        }

        let mut meta = Vec::new();
        let mut strings = Vec::new();
        let mut condition = None;
        let mut seen_meta = false;
        let mut seen_strings = false;
        loop {
            let token = self.next_token()?;
            match token.token {
                YaraToken::RBrace => break,
                YaraToken::Ident(section) => match section.as_str() {
                    "meta" => {
                        if seen_meta {
                            return Err(YaraError::new(
                                token.position,
                                YaraErrorKind::DuplicateSection("meta".to_string()),
                            ));
                        }
                        seen_meta = true;
                        self.expect_colon()?;
                        self.parse_meta(&mut meta)?;
                    }
                    "strings" => {
                        if seen_strings {
                            return Err(YaraError::new(
                                token.position,
                                YaraErrorKind::DuplicateSection("strings".to_string()),
                            ));
                        }
                        seen_strings = true;
                        self.expect_colon()?;
                        self.parse_strings(&mut strings)?;
                    }
                    "condition" => {
                        if condition.is_some() {
                            return Err(YaraError::new(
                                token.position,
                                YaraErrorKind::DuplicateSection("condition".to_string()),
                            ));
                        }
                        self.expect_colon()?;
                        condition = Some(self.parse_condition(&strings)?);
                    }
                    other => {
                        return Err(YaraError::new(
                            token.position,
                            YaraErrorKind::UnexpectedToken(format!("section {other:?}")),
                        ));
                    }
                },
                other => {
                    return Err(YaraError::new(
                        token.position,
                        YaraErrorKind::UnexpectedToken(other.describe()),
                    ));
                }
            }
        }

        let Some(condition) = condition else {
            return Err(YaraError::new(
                name_token.position,
                YaraErrorKind::MissingCondition,
            ));
        };
        Ok(YaraRule {
            name,
            tags,
            meta,
            namespace: DEFAULT_YARA_NAMESPACE.to_string(),
            private,
            global,
            imports: self.imports.clone(),
            strings,
            condition,
        })
    }

    fn parse_meta(&mut self, meta: &mut Vec<(String, YaraMetaValue)>) -> Result<(), YaraError> {
        loop {
            let is_entry = matches!(
                self.peek()?,
                Some(SpannedToken {
                    token: YaraToken::Ident(word),
                    ..
                }) if word != "strings" && word != "condition"
            );
            if !is_entry {
                return Ok(());
            }
            let key_token = self.next_token()?;
            let key = match key_token.token {
                YaraToken::Ident(key) => key,
                other => {
                    return Err(YaraError::new(
                        key_token.position,
                        YaraErrorKind::UnexpectedToken(other.describe()),
                    ));
                }
            };
            let eq = self.next_token()?;
            if !matches!(eq.token, YaraToken::Eq) {
                return Err(YaraError::new(
                    eq.position,
                    YaraErrorKind::UnexpectedToken(eq.token.describe()),
                ));
            }
            let value_token = self.next_token()?;
            let value = match value_token.token {
                YaraToken::Text(bytes) => {
                    YaraMetaValue::Text(String::from_utf8_lossy(&bytes).into_owned())
                }
                YaraToken::Number(number) => {
                    YaraMetaValue::Integer(i64::try_from(number).map_err(|_| {
                        YaraError::new(
                            value_token.position,
                            YaraErrorKind::InvalidNumber(number.to_string()),
                        )
                    })?)
                }
                YaraToken::Minus => {
                    let number_token = self.next_token()?;
                    let number = match number_token.token {
                        YaraToken::Number(number) => number,
                        other => {
                            return Err(YaraError::new(
                                number_token.position,
                                YaraErrorKind::UnexpectedToken(other.describe()),
                            ));
                        }
                    };
                    let negative = i64::try_from(number)
                        .ok()
                        .and_then(|number| number.checked_neg());
                    match negative {
                        Some(value) => YaraMetaValue::Integer(value),
                        None => {
                            return Err(YaraError::new(
                                value_token.position,
                                YaraErrorKind::InvalidNumber(format!("-{number}")),
                            ));
                        }
                    }
                }
                YaraToken::Ident(word) if word == "true" => YaraMetaValue::Boolean(true),
                YaraToken::Ident(word) if word == "false" => YaraMetaValue::Boolean(false),
                other => {
                    return Err(YaraError::new(
                        value_token.position,
                        YaraErrorKind::UnexpectedToken(other.describe()),
                    ));
                }
            };
            meta.push((key, value));
        }
    }

    fn parse_strings(&mut self, strings: &mut Vec<YaraString>) -> Result<(), YaraError> {
        loop {
            let next = self.peek()?.cloned();
            let Some(SpannedToken {
                token: YaraToken::StringRef(id),
                position,
            }) = next
            else {
                return Ok(());
            };
            if id.is_empty() {
                return Err(YaraError::new(
                    position,
                    YaraErrorKind::Expected("a string identifier after '$'"),
                ));
            }
            self.next()?;
            let identifier = format!("${id}");
            if strings.iter().any(|string| string.id == identifier) {
                return Err(YaraError::new(
                    position,
                    YaraErrorKind::DuplicateString(identifier),
                ));
            }
            let eq = self.next_token()?;
            if !matches!(eq.token, YaraToken::Eq) {
                return Err(YaraError::new(
                    eq.position,
                    YaraErrorKind::UnexpectedToken(eq.token.describe()),
                ));
            }
            let value_token = self.next_token()?;
            let (pattern, private) = match value_token.token {
                YaraToken::Text(bytes) => {
                    if bytes.is_empty() {
                        return Err(YaraError::new(
                            value_token.position,
                            YaraErrorKind::EmptyString,
                        ));
                    }
                    let modifiers = self.parse_modifiers()?;
                    if (modifiers.base64 || modifiers.base64wide)
                        && (modifiers.wide
                            || modifiers.ascii
                            || modifiers.nocase
                            || modifiers.xor.is_some())
                    {
                        let name = if modifiers.wide {
                            "wide"
                        } else if modifiers.ascii {
                            "ascii"
                        } else if modifiers.nocase {
                            "nocase"
                        } else {
                            "xor"
                        };
                        return Err(YaraError::new(
                            value_token.position,
                            YaraErrorKind::UnsupportedModifier(name.to_string()),
                        ));
                    }
                    let variants = build_text_variants(&bytes, &modifiers, value_token.position)?;
                    (
                        YaraPattern::Text {
                            variants,
                            nocase: modifiers.nocase,
                            fullword: modifiers.fullword,
                        },
                        modifiers.private,
                    )
                }
                YaraToken::Regex(pattern) => {
                    let modifiers = self.parse_modifiers()?;
                    if modifiers.wide {
                        return Err(YaraError::new(
                            value_token.position,
                            YaraErrorKind::UnsupportedModifier("wide".to_string()),
                        ));
                    }
                    if modifiers.xor.is_some() {
                        return Err(YaraError::new(
                            value_token.position,
                            YaraErrorKind::UnsupportedModifier("xor".to_string()),
                        ));
                    }
                    if modifiers.base64 || modifiers.base64wide {
                        return Err(YaraError::new(
                            value_token.position,
                            YaraErrorKind::UnsupportedModifier("base64".to_string()),
                        ));
                    }
                    let options = RegexOptions {
                        case_insensitive: modifiers.nocase,
                        ..RegexOptions::default()
                    };
                    let regex = Regex::with_options(&pattern, options).map_err(|error| {
                        YaraError::new(
                            value_token.position,
                            YaraErrorKind::InvalidRegex(error.to_string()),
                        )
                    })?;
                    (
                        YaraPattern::Regex {
                            regex,
                            fullword: modifiers.fullword,
                        },
                        modifiers.private,
                    )
                }
                YaraToken::LBrace => {
                    let elements = self.lexer.read_hex_literal(value_token.position)?;
                    let modifiers = self.parse_modifiers()?;
                    if modifiers.nocase
                        || modifiers.wide
                        || modifiers.ascii
                        || modifiers.xor.is_some()
                        || modifiers.base64
                        || modifiers.base64wide
                    {
                        let name = if modifiers.nocase {
                            "nocase"
                        } else if modifiers.wide {
                            "wide"
                        } else if modifiers.ascii {
                            "ascii"
                        } else if modifiers.xor.is_some() {
                            "xor"
                        } else if modifiers.base64 {
                            "base64"
                        } else {
                            "base64wide"
                        };
                        return Err(YaraError::new(
                            value_token.position,
                            YaraErrorKind::UnsupportedModifier(name.to_string()),
                        ));
                    }
                    (
                        YaraPattern::Hex {
                            elements,
                            fullword: modifiers.fullword,
                        },
                        modifiers.private,
                    )
                }
                other => {
                    return Err(YaraError::new(
                        value_token.position,
                        YaraErrorKind::UnexpectedToken(other.describe()),
                    ));
                }
            };
            strings.push(YaraString {
                id: identifier,
                pattern,
                private,
            });
            if strings.len() > MAX_YARA_STRINGS {
                return Err(YaraError::new(
                    position,
                    YaraErrorKind::TooManyStrings(MAX_YARA_STRINGS),
                ));
            }
        }
    }

    fn parse_modifiers(&mut self) -> Result<YaraModifiers, YaraError> {
        let mut modifiers = YaraModifiers::default();
        loop {
            let next = self.peek()?.cloned();
            let Some(SpannedToken {
                token: YaraToken::Ident(word),
                position,
            }) = next
            else {
                return Ok(modifiers);
            };
            match word.as_str() {
                "nocase" => {
                    modifiers.nocase = true;
                    self.next()?;
                }
                "wide" => {
                    modifiers.wide = true;
                    self.next()?;
                }
                "ascii" => {
                    modifiers.ascii = true;
                    self.next()?;
                }
                "fullword" => {
                    modifiers.fullword = true;
                    self.next()?;
                }
                "private" => {
                    modifiers.private = true;
                    self.next()?;
                }
                "base64" => {
                    modifiers.base64 = true;
                    self.next()?;
                }
                "base64wide" => {
                    modifiers.base64wide = true;
                    self.next()?;
                }
                "xor" => {
                    self.next()?;
                    modifiers.xor = Some(self.parse_xor_range(position)?);
                }
                "condition" | "meta" | "strings" => return Ok(modifiers),
                _ => {
                    return Err(YaraError::new(
                        position,
                        YaraErrorKind::UnknownModifier(word),
                    ));
                }
            }
        }
    }

    fn parse_xor_range(&mut self, position: usize) -> Result<(u8, u8), YaraError> {
        if !matches!(self.peek_token()?, Some(YaraToken::LParen)) {
            return Ok((1, 255));
        }
        self.next()?;
        let low_token = self.next_token()?;
        let low = match low_token.token {
            YaraToken::Number(number) if number <= 255 => number as u8,
            _ => {
                return Err(YaraError::new(
                    low_token.position,
                    YaraErrorKind::Expected("an xor key from 0 to 255"),
                ));
            }
        };
        let high = if matches!(self.peek_token()?, Some(YaraToken::Minus)) {
            self.next()?;
            let high_token = self.next_token()?;
            match high_token.token {
                YaraToken::Number(number) if number <= 255 => number as u8,
                _ => {
                    return Err(YaraError::new(
                        high_token.position,
                        YaraErrorKind::Expected("an xor key from 0 to 255"),
                    ));
                }
            }
        } else {
            low
        };
        let close = self.next_token()?;
        if !matches!(close.token, YaraToken::RParen) {
            return Err(YaraError::new(
                close.position,
                YaraErrorKind::Expected("')'"),
            ));
        }
        if low > high {
            return Err(YaraError::new(
                position,
                YaraErrorKind::InvalidNumber(format!("xor({low}-{high})")),
            ));
        }
        Ok((low, high))
    }

    fn parse_condition(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        match self.peek()? {
            Some(SpannedToken {
                token: YaraToken::RBrace,
                position,
            }) => {
                return Err(YaraError::new(*position, YaraErrorKind::EmptyCondition));
            }
            None => {
                return Err(YaraError::new(
                    self.lexer.bytes.len(),
                    YaraErrorKind::EmptyCondition,
                ));
            }
            _ => {}
        }
        self.parse_or(strings)
    }

    fn parse_or(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut left = self.parse_and(strings)?;
        while self.peek_ident("or")? {
            self.next()?;
            let right = self.parse_and(strings)?;
            left = Condition::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut left = self.parse_not(strings)?;
        while self.peek_ident("and")? {
            self.next()?;
            let right = self.parse_not(strings)?;
            left = Condition::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        if self.peek_ident("not")? {
            let end = self.lexer.bytes.len();
            let position = self.peek()?.map_or(end, |token| token.position);
            self.enter_depth(position)?;
            self.next()?;
            let inner = self.parse_not(strings)?;
            self.depth -= 1;
            return Ok(Condition::Not(Box::new(inner)));
        }
        self.parse_comparison(strings)
    }

    fn parse_comparison(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let left = self.parse_bit_or(strings)?;
        let op = match self.peek_token()? {
            Some(YaraToken::EqEq) => Some(CompareOp::Equal),
            Some(YaraToken::NotEq) => Some(CompareOp::NotEqual),
            Some(YaraToken::Lt) => Some(CompareOp::Less),
            Some(YaraToken::Le) => Some(CompareOp::LessEqual),
            Some(YaraToken::Gt) => Some(CompareOp::Greater),
            Some(YaraToken::Ge) => Some(CompareOp::GreaterEqual),
            _ => None,
        };
        let Some(op) = op else {
            return Ok(left);
        };
        self.next()?;
        let right = self.parse_bit_or(strings)?;
        Ok(Condition::Compare {
            op,
            left: Box::new(left),
            right: Box::new(right),
        })
    }

    fn parse_bit_or(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut left = self.parse_bit_xor(strings)?;
        while matches!(self.peek_token()?, Some(YaraToken::Pipe)) {
            self.next()?;
            let right = self.parse_bit_xor(strings)?;
            left = Condition::Bitwise {
                op: BitwiseOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_bit_xor(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut left = self.parse_bit_and(strings)?;
        while matches!(self.peek_token()?, Some(YaraToken::Caret)) {
            self.next()?;
            let right = self.parse_bit_and(strings)?;
            left = Condition::Bitwise {
                op: BitwiseOp::Xor,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_bit_and(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut left = self.parse_shift(strings)?;
        while matches!(self.peek_token()?, Some(YaraToken::Amp)) {
            self.next()?;
            let right = self.parse_shift(strings)?;
            left = Condition::Bitwise {
                op: BitwiseOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_shift(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut left = self.parse_add(strings)?;
        loop {
            let op = match self.peek_token()? {
                Some(YaraToken::ShiftLeft) => BitwiseOp::Shl,
                Some(YaraToken::ShiftRight) => BitwiseOp::Shr,
                _ => return Ok(left),
            };
            self.next()?;
            let right = self.parse_add(strings)?;
            left = Condition::Bitwise {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
    }

    fn parse_add(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut left = self.parse_mul(strings)?;
        loop {
            let op = match self.peek_token()? {
                Some(YaraToken::Plus) => ArithmeticOp::Add,
                Some(YaraToken::Minus) => ArithmeticOp::Sub,
                _ => return Ok(left),
            };
            self.next()?;
            let right = self.parse_mul(strings)?;
            left = Condition::Arithmetic {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
    }

    fn parse_mul(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut left = self.parse_unary(strings)?;
        loop {
            let op = match self.peek_token()? {
                Some(YaraToken::Star) => ArithmeticOp::Mul,
                Some(YaraToken::Slash) => ArithmeticOp::Div,
                Some(YaraToken::Percent) => ArithmeticOp::Mod,
                _ => return Ok(left),
            };
            self.next()?;
            let right = self.parse_unary(strings)?;
            left = Condition::Arithmetic {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
    }

    fn parse_unary(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        if self.peek_ident("defined")? {
            let end = self.lexer.bytes.len();
            let position = self.peek()?.map_or(end, |token| token.position);
            self.enter_depth(position)?;
            self.next()?;
            let inner = self.parse_unary(strings)?;
            self.depth -= 1;
            return Ok(Condition::Defined(Box::new(inner)));
        }
        match self.peek_token()? {
            Some(YaraToken::Minus) => {
                let position = self.next_token()?.position;
                self.enter_depth(position)?;
                let inner = self.parse_unary(strings);
                self.depth -= 1;
                Ok(Condition::Negate(Box::new(inner?)))
            }
            Some(YaraToken::Tilde) => {
                let position = self.next_token()?.position;
                self.enter_depth(position)?;
                let inner = self.parse_unary(strings);
                self.depth -= 1;
                Ok(Condition::BitwiseNot(Box::new(inner?)))
            }
            _ => self.parse_postfix(strings),
        }
    }

    fn parse_postfix(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let mut condition = self.parse_primary(strings)?;
        loop {
            if self.peek_ident("at")? {
                let position = self.next_token()?.position;
                self.enter_depth(position)?;
                let offset = self.parse_add(strings);
                self.depth -= 1;
                condition = Condition::At {
                    inner: Box::new(condition),
                    offset: Box::new(offset?),
                };
            } else if self.peek_ident("in")? {
                self.next()?;
                let open = self.next_token()?;
                if !matches!(open.token, YaraToken::LParen) {
                    return Err(YaraError::new(
                        open.position,
                        YaraErrorKind::Expected("'('"),
                    ));
                }
                self.enter_depth(open.position)?;
                let start = self.parse_add(strings)?;
                let dots = self.next_token()?;
                if !matches!(dots.token, YaraToken::DotDot) {
                    return Err(YaraError::new(
                        dots.position,
                        YaraErrorKind::Expected("'..'"),
                    ));
                }
                let end = self.parse_add(strings)?;
                let close = self.next_token()?;
                self.depth -= 1;
                if !matches!(close.token, YaraToken::RParen) {
                    return Err(YaraError::new(
                        close.position,
                        YaraErrorKind::Expected("')'"),
                    ));
                }
                condition = Condition::In {
                    inner: Box::new(condition),
                    start: Box::new(start),
                    end: Box::new(end),
                };
            } else {
                return Ok(condition);
            }
        }
    }

    fn parse_primary(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let token = self.next_token()?;
        match token.token {
            YaraToken::LParen => {
                self.enter_depth(token.position)?;
                let inner = self.parse_or(strings)?;
                self.depth -= 1;
                let close = self.next_token()?;
                if !matches!(close.token, YaraToken::RParen) {
                    return Err(YaraError::new(
                        close.position,
                        YaraErrorKind::UnexpectedToken(close.token.describe()),
                    ));
                }
                Ok(inner)
            }
            YaraToken::Number(number) => {
                if self.peek_ident("of")? {
                    self.parse_of(OfCount::AtLeast(number), strings)
                } else {
                    let number = i64::try_from(number).map_err(|_| {
                        YaraError::new(
                            token.position,
                            YaraErrorKind::InvalidNumber(number.to_string()),
                        )
                    })?;
                    Ok(Condition::Integer(number))
                }
            }
            YaraToken::Text(bytes) => Ok(Condition::Text(
                String::from_utf8_lossy(&bytes).into_owned(),
            )),
            YaraToken::Ident(word) => self.parse_ident_primary(word, token.position, strings),
            YaraToken::StringRef(id) => {
                self.check_string_ref(strings, &id, token.position)?;
                Ok(Condition::StringMatch(full_string_id(&id)))
            }
            YaraToken::CountRef(id) => {
                self.check_string_ref(strings, &id, token.position)?;
                Ok(Condition::StringCount(full_string_id(&id)))
            }
            YaraToken::OffsetRef(id) => {
                self.check_string_ref(strings, &id, token.position)?;
                let index = self.parse_optional_index(strings)?;
                Ok(Condition::StringOffset(
                    full_string_id(&id),
                    index.map(Box::new),
                ))
            }
            YaraToken::LengthRef(id) => {
                self.check_string_ref(strings, &id, token.position)?;
                let index = self.parse_optional_index(strings)?;
                Ok(Condition::StringLength(
                    full_string_id(&id),
                    index.map(Box::new),
                ))
            }
            other => Err(YaraError::new(
                token.position,
                YaraErrorKind::UnexpectedToken(other.describe()),
            )),
        }
    }

    fn parse_ident_primary(
        &mut self,
        word: String,
        position: usize,
        strings: &[YaraString],
    ) -> Result<Condition, YaraError> {
        match word.as_str() {
            "true" => return Ok(Condition::True),
            "false" => return Ok(Condition::False),
            "filesize" => return Ok(Condition::Filesize),
            "entrypoint" => return Ok(Condition::Entrypoint),
            "any" => {
                return if self.peek_ident("of")? {
                    self.parse_of(OfCount::Any, strings)
                } else {
                    Err(YaraError::new(position, YaraErrorKind::Expected("'of'")))
                };
            }
            "all" => {
                return if self.peek_ident("of")? {
                    self.parse_of(OfCount::All, strings)
                } else {
                    Err(YaraError::new(position, YaraErrorKind::Expected("'of'")))
                };
            }
            "none" => {
                return if self.peek_ident("of")? {
                    self.parse_of(OfCount::None, strings)
                } else {
                    Err(YaraError::new(position, YaraErrorKind::Expected("'of'")))
                };
            }
            "for" => return self.parse_for(strings),
            _ => {}
        }
        if let Some(kind) = ReadKind::from_name(&word) {
            return self.parse_read_int(kind, position, strings);
        }
        if YARA_MODULES.contains(&word.as_str()) {
            if self.imports.contains(&word) {
                return self.parse_module_path(word, strings);
            }
            return Err(YaraError::new(
                position,
                YaraErrorKind::ModuleNotImported(word),
            ));
        }
        if self.externals.contains(&word) {
            return Ok(Condition::External(word));
        }
        Err(YaraError::new(
            position,
            YaraErrorKind::UnknownIdentifier(word),
        ))
    }

    fn parse_read_int(
        &mut self,
        kind: ReadKind,
        position: usize,
        strings: &[YaraString],
    ) -> Result<Condition, YaraError> {
        let open = self.next_token()?;
        if !matches!(open.token, YaraToken::LParen) {
            return Err(YaraError::new(
                open.position,
                YaraErrorKind::Expected("'('"),
            ));
        }
        self.enter_depth(position)?;
        let offset = if matches!(self.peek_token()?, Some(YaraToken::RParen)) {
            Condition::Integer(0)
        } else {
            self.parse_or(strings)?
        };
        let close = self.next_token()?;
        self.depth -= 1;
        if !matches!(close.token, YaraToken::RParen) {
            return Err(YaraError::new(
                close.position,
                YaraErrorKind::Expected("')'"),
            ));
        }
        Ok(Condition::ReadInt {
            kind,
            offset: Box::new(offset),
        })
    }

    fn parse_module_path(
        &mut self,
        module: String,
        strings: &[YaraString],
    ) -> Result<Condition, YaraError> {
        let mut segments: Vec<PathSegment> = Vec::new();
        loop {
            match self.peek_token()? {
                Some(YaraToken::Dot) => {
                    self.next()?;
                    let field_token = self.next_token()?;
                    let field = match field_token.token {
                        YaraToken::Ident(field) => field,
                        _ => {
                            return Err(YaraError::new(
                                field_token.position,
                                YaraErrorKind::Expected("a module field"),
                            ));
                        }
                    };
                    if segments.is_empty()
                        && !module_function_known(&module, &field)
                        && !module_field_known(&module, &field)
                    {
                        return Err(YaraError::new(
                            field_token.position,
                            YaraErrorKind::UnknownModuleField(format!("{module}.{field}")),
                        ));
                    }
                    segments.push(PathSegment::Field(field));
                }
                Some(YaraToken::LBracket) => {
                    let open = self.next_token()?;
                    self.enter_depth(open.position)?;
                    let index = self.parse_or(strings)?;
                    let close = self.next_token()?;
                    self.depth -= 1;
                    if !matches!(close.token, YaraToken::RBracket) {
                        return Err(YaraError::new(
                            close.position,
                            YaraErrorKind::Expected("']'"),
                        ));
                    }
                    segments.push(PathSegment::Index(Box::new(index)));
                }
                Some(YaraToken::LParen) => {
                    let open = self.next_token()?;
                    let function = match segments.as_slice() {
                        [PathSegment::Field(name)] => name.clone(),
                        _ => {
                            return Err(YaraError::new(
                                open.position,
                                YaraErrorKind::UnknownModuleFunction(format!("{module}(...)")),
                            ));
                        }
                    };
                    if !module_function_known(&module, &function) {
                        return Err(YaraError::new(
                            open.position,
                            YaraErrorKind::UnknownModuleFunction(format!("{module}.{function}")),
                        ));
                    }
                    self.enter_depth(open.position)?;
                    let args = self.parse_call_args(strings);
                    self.depth -= 1;
                    let args = args?;
                    self.check_arguments(&module, &function, &args, open.position)?;
                    return Ok(Condition::ModuleCall {
                        module,
                        function,
                        args,
                    });
                }
                _ => break,
            }
        }
        Ok(Condition::ModulePath { module, segments })
    }

    fn parse_call_args(&mut self, strings: &[YaraString]) -> Result<Vec<Condition>, YaraError> {
        let mut args = Vec::new();
        if matches!(self.peek_token()?, Some(YaraToken::RParen)) {
            self.next()?;
            return Ok(args);
        }
        loop {
            if args.len() >= MAX_YARA_ARGS {
                return Err(YaraError::new(
                    self.peek()?.map_or(0, |token| token.position),
                    YaraErrorKind::InvalidArguments(format!("at most {MAX_YARA_ARGS} arguments")),
                ));
            }
            let arg = self.parse_or(strings)?;
            args.push(arg);
            let separator = self.next_token()?;
            match separator.token {
                YaraToken::Comma => continue,
                YaraToken::RParen => break,
                other => {
                    return Err(YaraError::new(
                        separator.position,
                        YaraErrorKind::UnexpectedToken(other.describe()),
                    ));
                }
            }
        }
        Ok(args)
    }

    fn check_arguments(
        &self,
        module: &str,
        function: &str,
        args: &[Condition],
        position: usize,
    ) -> Result<(), YaraError> {
        let expected: &[usize] = match (module, function) {
            ("math", "entropy") | ("math", "mean") => &[1, 2],
            ("math", "in_range") => &[3],
            ("math", "min") | ("math", "max") => &[2],
            ("math", "to_number") | ("math", "abs") => &[1],
            ("hash", _) => &[0, 1, 2],
            ("console", "log") => return Ok(()),
            _ => return Ok(()),
        };
        if expected.contains(&args.len()) {
            Ok(())
        } else {
            Err(YaraError::new(
                position,
                YaraErrorKind::InvalidArguments(format!("{module}.{function}")),
            ))
        }
    }

    fn parse_of(&mut self, count: OfCount, strings: &[YaraString]) -> Result<Condition, YaraError> {
        self.next()?;
        let set = self.parse_of_set(strings)?;
        Ok(Condition::Of { count, set })
    }

    fn parse_of_set(&mut self, strings: &[YaraString]) -> Result<OfSet, YaraError> {
        let token = self.next_token()?;
        match token.token {
            YaraToken::Ident(word) if word == "them" => Ok(OfSet::Them),
            YaraToken::LParen => {
                let mut items = Vec::new();
                loop {
                    let item = self.next_token()?;
                    let id = match item.token {
                        YaraToken::StringRef(id) if !id.is_empty() => id,
                        _ => {
                            return Err(YaraError::new(
                                item.position,
                                YaraErrorKind::Expected("a string identifier"),
                            ));
                        }
                    };
                    let wildcard = matches!(self.peek_token()?, Some(YaraToken::Star));
                    if wildcard {
                        self.next()?;
                        items.push(OfItem::Prefix(format!("${id}")));
                    } else {
                        let full = format!("${id}");
                        if !strings.iter().any(|string| string.id == full) {
                            return Err(YaraError::new(
                                item.position,
                                YaraErrorKind::UnknownString(full),
                            ));
                        }
                        items.push(OfItem::Exact(full));
                    }
                    let separator = self.next_token()?;
                    match separator.token {
                        YaraToken::Comma => continue,
                        YaraToken::RParen => break,
                        other => {
                            return Err(YaraError::new(
                                separator.position,
                                YaraErrorKind::UnexpectedToken(other.describe()),
                            ));
                        }
                    }
                }
                Ok(OfSet::Items(items))
            }
            other => Err(YaraError::new(
                token.position,
                YaraErrorKind::UnexpectedToken(other.describe()),
            )),
        }
    }

    fn parse_for(&mut self, strings: &[YaraString]) -> Result<Condition, YaraError> {
        let count_token = self.next_token()?;
        let count = match count_token.token {
            YaraToken::Ident(word) if word == "any" => OfCount::Any,
            YaraToken::Ident(word) if word == "all" => OfCount::All,
            YaraToken::Ident(word) if word == "none" => OfCount::None,
            YaraToken::Number(number) => OfCount::AtLeast(number),
            _ => {
                return Err(YaraError::new(
                    count_token.position,
                    YaraErrorKind::Expected("any, all, none or a number"),
                ));
            }
        };
        let of = self.next_token()?;
        if !matches!(&of.token, YaraToken::Ident(word) if word == "of") {
            return Err(YaraError::new(of.position, YaraErrorKind::Expected("'of'")));
        }
        let set = self.parse_of_set(strings)?;
        let colon = self.next_token()?;
        if !matches!(colon.token, YaraToken::Colon) {
            return Err(YaraError::new(
                colon.position,
                YaraErrorKind::Expected("':'"),
            ));
        }
        let open = self.next_token()?;
        if !matches!(open.token, YaraToken::LParen) {
            return Err(YaraError::new(
                open.position,
                YaraErrorKind::Expected("'('"),
            ));
        }
        self.enter_depth(open.position)?;
        self.loop_depth += 1;
        let body = self.parse_or(strings);
        self.loop_depth -= 1;
        self.depth -= 1;
        let body = body?;
        let close = self.next_token()?;
        if !matches!(close.token, YaraToken::RParen) {
            return Err(YaraError::new(
                close.position,
                YaraErrorKind::Expected("')'"),
            ));
        }
        Ok(Condition::ForOf {
            count,
            set,
            body: Box::new(body),
        })
    }

    fn parse_optional_index(
        &mut self,
        strings: &[YaraString],
    ) -> Result<Option<Condition>, YaraError> {
        if !matches!(self.peek_token()?, Some(YaraToken::LBracket)) {
            return Ok(None);
        }
        let open = self.next_token()?;
        self.enter_depth(open.position)?;
        let index = self.parse_or(strings)?;
        let close = self.next_token()?;
        self.depth -= 1;
        if !matches!(close.token, YaraToken::RBracket) {
            return Err(YaraError::new(
                close.position,
                YaraErrorKind::Expected("']'"),
            ));
        }
        Ok(Some(index))
    }

    fn check_string_ref(
        &self,
        strings: &[YaraString],
        id: &str,
        position: usize,
    ) -> Result<(), YaraError> {
        if id.is_empty() {
            return if self.loop_depth > 0 {
                Ok(())
            } else {
                Err(YaraError::new(
                    position,
                    YaraErrorKind::Expected("a string identifier after '$'"),
                ))
            };
        }
        let wanted = format!("${id}");
        if strings.iter().any(|string| string.id == wanted) {
            Ok(())
        } else {
            Err(YaraError::new(
                position,
                YaraErrorKind::UnknownString(wanted),
            ))
        }
    }

    fn enter_depth(&mut self, position: usize) -> Result<(), YaraError> {
        self.depth += 1;
        if self.depth > MAX_YARA_DEPTH {
            return Err(YaraError::new(
                position,
                YaraErrorKind::TooDeep(MAX_YARA_DEPTH),
            ));
        }
        Ok(())
    }
}

/// A named reference keeps its `$`; an anonymous one stays empty so that it
/// resolves to the current `for` string.
fn full_string_id(id: &str) -> String {
    if id.is_empty() {
        String::new()
    } else {
        format!("${id}")
    }
}

fn module_field_known(module: &str, field: &str) -> bool {
    match module {
        "pe" => matches!(
            field,
            "is_pe"
                | "number_of_sections"
                | "entry_point"
                | "machine"
                | "sections"
                | "subsystem"
                | "timestamp"
        ),
        "elf" => matches!(
            field,
            "is_elf" | "type" | "machine" | "entry_point" | "number_of_sections"
        ),
        "dotnet" => matches!(field, "is_dotnet"),
        _ => false,
    }
}

fn module_function_known(module: &str, function: &str) -> bool {
    match module {
        "math" => matches!(
            function,
            "entropy" | "mean" | "in_range" | "min" | "max" | "to_number" | "abs"
        ),
        "hash" => matches!(function, "md5" | "sha1" | "sha256"),
        "console" => matches!(function, "log"),
        _ => false,
    }
}
