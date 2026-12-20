//! A small byte-oriented regular expression engine.
//!
//! A pattern is parsed into an AST, compiled once into a Thompson NFA and
//! simulated with a Pike VM. Matching is polynomial in the input length times
//! the program size, so a pathological pattern such as `(a*)*` cannot
//! backtrack exponentially.
//!
//! The supported syntax is a subset of the usual Perl-style dialect:
//! literals, `.`, character classes with ranges, negation and POSIX classes,
//! the `\d \w \s` families (and their negations), `\n \r \t \f \xHH` and
//! escaped punctuation, the `^`/`$`/`\A`/`\z` anchors, `\b`/`\B` word
//! boundaries, capturing groups (numbered, and named with `(?P<name>...)` or
//! `(?<name>...)`), non-capturing groups `(?:...)`, alternation, greedy and
//! non-greedy quantifiers (`* + ? {n} {n,} {n,m}`, each optionally followed by
//! `?`), backreferences (`\1`, `\k<name>`, `(?P=name)`), lookahead and
//! lookbehind assertions (`(?=)`, `(?!)`, `(?<=)`, `(?<!)`), and the `i`, `s`
//! and `m` flags as a prefix or inline (`(?i)`, `(?i:...)`, `(?-i)`).
//!
//! Matching is byte-oriented over `&[u8]`: non-ASCII bytes in the pattern are
//! literals, one byte each. It uses leftmost-first (Perl) semantics, so
//! alternation prefers its left branch and greedy quantifiers prefer to
//! repeat, while non-greedy ones prefer to stop.
//!
//! Some constructs cannot be simulated by a Pike VM and are rejected with a
//! [`RegexError`] instead: atomic groups `(?>...)` and possessive quantifiers
//! (`*+`, `++`, `?+`, `{n,m}+`), because committing to one match would need
//! backtracking. Lookbehind must have a fixed byte length, and captures made
//! inside a lookaround are not reported. A backreference to a group that did
//! not participate in the match fails, and inside a repetition a group that
//! did not participate in the last iteration may keep an earlier value.
//!
//! Every resource is capped: pattern length, compiled program size, capture
//! group count, input length and match count all have limits, and the VM's
//! work per search is bounded by a step budget, so hostile patterns fail to
//! match instead of hanging or exhausting memory.
//!
//! The public limits are [`MAX_PATTERN_LEN`], [`MAX_PROGRAM_LEN`], [`MAX_REPEAT`],
//! [`MAX_INPUT_LEN`] and [`MAX_MATCHES`]. Searches silently consider only the
//! first [`MAX_INPUT_LEN`] bytes of a longer input, and
//! [`Regex::find_all_bounded`] collects at most [`MAX_MATCHES`] matches.
//!
//! # Examples
//!
//! ```
//! use hexcraft::regex::Regex;
//!
//! let re = Regex::new("a+").unwrap();
//! assert_eq!(re.find(b"baaac"), Some(1..4));
//! ```

use std::collections::HashSet;
use std::fmt;
use std::ops::Range;
use std::rc::Rc;

/// Longest pattern accepted, in bytes.
pub const MAX_PATTERN_LEN: usize = 64 * 1024;
/// Largest compiled program accepted, in instructions.
pub const MAX_PROGRAM_LEN: usize = 100_000;
/// Largest repetition count accepted in `{n}`, `{n,}` or `{n,m}`.
pub const MAX_REPEAT: u32 = 1_000;
/// Longest input searched: longer buffers are truncated to this length.
pub const MAX_INPUT_LEN: usize = 256 * 1024 * 1024;
/// Most matches one iterator returns, so an empty pattern on a huge input
/// cannot allocate without bound.
pub const MAX_MATCHES: usize = 1 << 20;
/// Most capture groups one pattern may have.
const MAX_GROUPS: usize = 1024;
/// Most capture slots times program instructions accepted: each thread holds
/// one capture vector, so this bounds the memory the VM can spend on them.
const MAX_CAPTURE_WORK: usize = 4 * 1024 * 1024;

/// Compile-time options.
///
/// `RegexOptions::default()` leaves every flag off. The inline flags
/// `(?i)`, `(?s)` and `(?m)` turn the same options on (or off with `(?-i)`)
/// from inside a pattern.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegexOptions {
    /// Fold ASCII case in literals and character classes.
    pub case_insensitive: bool,
    /// Let `.` match a newline byte.
    pub dot_matches_newline: bool,
    /// Let `^` and `$` match at line boundaries.
    pub multi_line: bool,
}

/// A pattern error, with the byte position in the pattern where it was found.
///
/// It is returned by [`Regex::new`] and [`Regex::with_options`] for malformed
/// patterns and for patterns that exceed a compile-time cap. The
/// [`std::fmt::Display`] implementation renders it as `regex error at byte N:
/// message`, and it implements [`std::error::Error`], so it can be propagated
/// with `?` or reported by error-handling crates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexError {
    /// Byte offset in the pattern where the error was detected.
    pub position: usize,
    /// Human-readable description of the problem.
    pub message: String,
}

impl RegexError {
    fn new(position: usize, message: impl Into<String>) -> Self {
        RegexError {
            position,
            message: message.into(),
        }
    }
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "regex error at byte {}: {}", self.position, self.message)
    }
}

impl std::error::Error for RegexError {}

/// A set of byte values, one bit per value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ByteSet([u64; 4]);

impl ByteSet {
    const EMPTY: ByteSet = ByteSet([0; 4]);

    fn full() -> Self {
        ByteSet([u64::MAX; 4])
    }

    fn single(byte: u8) -> Self {
        let mut set = ByteSet::EMPTY;
        set.insert(byte);
        set
    }

    fn range(first: u8, last: u8) -> Self {
        let mut set = ByteSet::EMPTY;
        for byte in first..=last {
            set.insert(byte);
        }
        set
    }

    fn digits() -> Self {
        ByteSet::range(b'0', b'9')
    }

    fn word() -> Self {
        let mut set = ByteSet::range(b'0', b'9');
        set.union(ByteSet::range(b'A', b'Z'));
        set.union(ByteSet::range(b'a', b'z'));
        set.insert(b'_');
        set
    }

    fn space() -> Self {
        let mut set = ByteSet::EMPTY;
        for byte in [b' ', b'\t', b'\n', b'\r', 0x0B, 0x0C] {
            set.insert(byte);
        }
        set
    }

    fn contains(self, byte: u8) -> bool {
        self.0[byte as usize / 64] & (1 << (byte % 64)) != 0
    }

    fn insert(&mut self, byte: u8) {
        self.0[byte as usize / 64] |= 1 << (byte % 64);
    }

    fn remove(&mut self, byte: u8) {
        self.0[byte as usize / 64] &= !(1 << (byte % 64));
    }

    fn union(&mut self, other: ByteSet) {
        for (slot, bits) in self.0.iter_mut().zip(other.0) {
            *slot |= bits;
        }
    }

    fn negate(self) -> Self {
        ByteSet(self.0.map(|bits| !bits))
    }

    /// Add the other case of every ASCII letter in the set.
    fn fold_ascii_case(&mut self) {
        for byte in b'a'..=b'z' {
            if self.contains(byte) {
                self.insert(byte - (b'a' - b'A'));
            }
        }
        for byte in b'A'..=b'Z' {
            if self.contains(byte) {
                self.insert(byte + (b'a' - b'A'));
            }
        }
    }
}

/// The byte set of a POSIX class name, without the `[: :]` delimiters.
fn posix_class(name: &[u8]) -> Option<ByteSet> {
    let digits = ByteSet::digits();
    let upper = ByteSet::range(b'A', b'Z');
    let lower = ByteSet::range(b'a', b'z');
    let mut alnum = digits;
    alnum.union(upper);
    alnum.union(lower);
    Some(match name {
        b"alnum" => alnum,
        b"alpha" => {
            let mut set = upper;
            set.union(lower);
            set
        }
        b"ascii" => ByteSet::range(0, 0x7F),
        b"blank" => {
            let mut set = ByteSet::single(b' ');
            set.insert(b'\t');
            set
        }
        b"cntrl" => {
            let mut set = ByteSet::range(0, 0x1F);
            set.insert(0x7F);
            set
        }
        b"digit" => digits,
        b"graph" => ByteSet::range(0x21, 0x7E),
        b"lower" => lower,
        b"print" => ByteSet::range(0x20, 0x7E),
        b"punct" => {
            let mut set = ByteSet::range(0x21, 0x7E);
            for byte in b'0'..=b'9' {
                set.remove(byte);
            }
            for byte in b'A'..=b'Z' {
                set.remove(byte);
            }
            for byte in b'a'..=b'z' {
                set.remove(byte);
            }
            set
        }
        b"space" => ByteSet::space(),
        b"upper" => upper,
        b"word" => ByteSet::word(),
        b"xdigit" => {
            let mut set = digits;
            set.union(ByteSet::range(b'A', b'F'));
            set.union(ByteSet::range(b'a', b'f'));
            set
        }
        _ => return None,
    })
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AssertKind {
    StartText,
    EndText,
    StartLine,
    EndLine,
    WordBoundary,
    NotWordBoundary,
}

impl AssertKind {
    fn holds(self, haystack: &[u8], pos: usize) -> bool {
        match self {
            AssertKind::StartText => pos == 0,
            AssertKind::EndText => pos == haystack.len(),
            AssertKind::StartLine => pos == 0 || haystack[pos - 1] == b'\n',
            AssertKind::EndLine => pos == haystack.len() || haystack[pos] == b'\n',
            AssertKind::WordBoundary | AssertKind::NotWordBoundary => {
                let before = pos
                    .checked_sub(1)
                    .map(|index| is_word_byte(haystack[index]));
                let after = haystack.get(pos).copied().map(is_word_byte);
                let boundary = before.unwrap_or(false) != after.unwrap_or(false);
                if self == AssertKind::WordBoundary {
                    boundary
                } else {
                    !boundary
                }
            }
        }
    }
}

/// A zero-width assertion kind that needs a sub-match to decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LookKind {
    Ahead,
    NotAhead,
    Behind,
    NotBehind,
}

/// The parsed pattern.
enum Ast {
    Empty,
    Byte(ByteSet),
    Assert(AssertKind),
    Backref(usize),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        node: Box<Ast>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
    Capture {
        index: usize,
        node: Box<Ast>,
    },
    Look {
        kind: LookKind,
        id: usize,
        position: usize,
        node: Box<Ast>,
    },
}

/// Flag state, saved and restored around groups.
#[derive(Clone, Copy, Debug, Default)]
struct Flags {
    case_insensitive: bool,
    dot_matches_newline: bool,
    multi_line: bool,
}

/// Deepest group nesting accepted, so parsing and compiling stay well inside
/// the stack.
const MAX_DEPTH: usize = 256;
/// Deepest lookaround nesting accepted: each level runs a nested sub-match.
const MAX_LOOK_DEPTH: usize = 16;

/// What the parser produced besides the AST.
struct Parsed {
    ast: Ast,
    /// Names by group index; index 0 is the whole match and is always `None`.
    names: Vec<Option<String>>,
    look_count: usize,
}

struct Parser<'a> {
    pattern: &'a [u8],
    pos: usize,
    depth: usize,
    look_depth: usize,
    flags: Flags,
    names: Vec<Option<String>>,
    look_count: usize,
}

impl<'a> Parser<'a> {
    fn new(pattern: &'a str, options: RegexOptions) -> Self {
        Parser {
            pattern: pattern.as_bytes(),
            pos: 0,
            depth: 0,
            look_depth: 0,
            flags: Flags {
                case_insensitive: options.case_insensitive,
                dot_matches_newline: options.dot_matches_newline,
                multi_line: options.multi_line,
            },
            names: vec![None],
            look_count: 0,
        }
    }

    fn parse(mut self) -> Result<Parsed, RegexError> {
        let ast = self.parse_alt()?;
        if let Some(byte) = self.peek() {
            let message = if byte == b')' {
                "unmatched ')'".to_string()
            } else {
                format!("unexpected character {:?}", byte as char)
            };
            return Err(RegexError::new(self.pos, message));
        }
        Ok(Parsed {
            ast,
            names: self.names,
            look_count: self.look_count,
        })
    }

    fn parse_alt(&mut self) -> Result<Ast, RegexError> {
        let mut branches = vec![self.parse_concat()?];
        while self.eat(b'|') {
            branches.push(self.parse_concat()?);
        }
        Ok(if branches.len() == 1 {
            branches.pop().expect("one branch")
        } else {
            Ast::Alt(branches)
        })
    }

    fn parse_concat(&mut self) -> Result<Ast, RegexError> {
        let mut items = Vec::new();
        while let Some(byte) = self.peek() {
            if byte == b'|' || byte == b')' {
                break;
            }
            items.push(self.parse_repeat()?);
        }
        Ok(match items.len() {
            0 => Ast::Empty,
            1 => items.pop().expect("one item"),
            _ => Ast::Concat(items),
        })
    }

    fn parse_repeat(&mut self) -> Result<Ast, RegexError> {
        let atom = self.parse_atom()?;
        let (min, max) = match self.peek() {
            Some(b'*') => {
                self.pos += 1;
                (0, None)
            }
            Some(b'+') => {
                self.pos += 1;
                (1, None)
            }
            Some(b'?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some(b'{') => self.parse_braces()?,
            _ => return Ok(atom),
        };
        let greedy = !self.eat(b'?');
        if self.peek() == Some(b'+') {
            return Err(RegexError::new(
                self.pos,
                "possessive quantifiers are not supported by the Pike VM engine",
            ));
        }
        if let Some(byte) = self.peek()
            && matches!(byte, b'*' | b'+' | b'?' | b'{')
        {
            return Err(RegexError::new(
                self.pos,
                "repetition operator follows a repetition",
            ));
        }
        Ok(Ast::Repeat {
            node: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    /// Parse `{n}`, `{n,}` or `{n,m}`; the leading `{` is at `self.pos`.
    fn parse_braces(&mut self) -> Result<(u32, Option<u32>), RegexError> {
        let start = self.pos;
        self.pos += 1;
        let min = self.parse_count(start)?;
        let max = match self.peek() {
            Some(b'}') => Some(min),
            Some(b',') => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    None
                } else {
                    Some(self.parse_count(start)?)
                }
            }
            _ => return Err(RegexError::new(start, "malformed repetition")),
        };
        if self.peek() != Some(b'}') {
            return Err(RegexError::new(start, "unclosed repetition"));
        }
        self.pos += 1;
        if let Some(max) = max
            && min > max
        {
            return Err(RegexError::new(start, "repetition minimum exceeds maximum"));
        }
        Ok((min, max))
    }

    fn parse_count(&mut self, start: usize) -> Result<u32, RegexError> {
        let digits_start = self.pos;
        let mut value: u64 = 0;
        while let Some(byte) = self.peek() {
            if !byte.is_ascii_digit() {
                break;
            }
            self.pos += 1;
            value = value * 10 + u64::from(byte - b'0');
            if value > u64::from(MAX_REPEAT) {
                return Err(RegexError::new(
                    start,
                    format!("repetition count exceeds {MAX_REPEAT}"),
                ));
            }
        }
        if self.pos == digits_start {
            return Err(RegexError::new(start, "expected a repetition count"));
        }
        Ok(value as u32)
    }

    fn parse_atom(&mut self) -> Result<Ast, RegexError> {
        let Some(byte) = self.next() else {
            return Err(RegexError::new(self.pos, "unexpected end of pattern"));
        };
        match byte {
            b'(' => {
                let open = self.pos - 1;
                if self.peek() == Some(b'?') {
                    let marker = self.peek_at(1);
                    if !matches!(
                        marker,
                        Some(b':') | Some(b'=') | Some(b'!') | Some(b'<') | Some(b'P') | Some(b'>')
                    ) {
                        return self.parse_flag_setting(open);
                    }
                }
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err(RegexError::new(open, "groups nested too deeply"));
                }
                let saved = self.flags;
                let ast = self.parse_group(open);
                self.flags = saved;
                self.depth -= 1;
                ast
            }
            b'[' => Ok(Ast::Byte(self.parse_class()?)),
            b'.' => {
                let mut set = ByteSet::full();
                if !self.flags.dot_matches_newline {
                    set.remove(b'\n');
                }
                Ok(Ast::Byte(set))
            }
            b'^' => Ok(Ast::Assert(if self.flags.multi_line {
                AssertKind::StartLine
            } else {
                AssertKind::StartText
            })),
            b'$' => Ok(Ast::Assert(if self.flags.multi_line {
                AssertKind::EndLine
            } else {
                AssertKind::EndText
            })),
            b'\\' => self.parse_escape(),
            b'*' | b'+' | b'?' => Err(RegexError::new(
                self.pos - 1,
                "repetition operator without an expression",
            )),
            b'{' => Err(RegexError::new(
                self.pos - 1,
                "repetition without an expression",
            )),
            _ => Ok(Ast::Byte(self.literal(byte))),
        }
    }

    /// Parse a group; the opening `(` has been consumed.
    fn parse_group(&mut self, open: usize) -> Result<Ast, RegexError> {
        if !self.eat(b'?') {
            let index = self.names.len();
            self.names.push(None);
            let node = self.parse_group_body(open)?;
            return Ok(Ast::Capture {
                index,
                node: Box::new(node),
            });
        }
        match self.peek() {
            Some(b':') => {
                self.pos += 1;
                self.parse_group_body(open)
            }
            Some(b'=') => {
                self.pos += 1;
                self.parse_look(open, LookKind::Ahead)
            }
            Some(b'!') => {
                self.pos += 1;
                self.parse_look(open, LookKind::NotAhead)
            }
            Some(b'<') => match self.peek_at(1) {
                Some(b'=') => {
                    self.pos += 2;
                    self.parse_look(open, LookKind::Behind)
                }
                Some(b'!') => {
                    self.pos += 2;
                    self.parse_look(open, LookKind::NotBehind)
                }
                _ => {
                    self.pos += 1;
                    self.parse_named_group(open)
                }
            },
            Some(b'P') => match self.peek_at(1) {
                Some(b'<') => {
                    self.pos += 2;
                    self.parse_named_group(open)
                }
                Some(b'=') => {
                    self.pos += 2;
                    self.parse_named_backref(open)
                }
                _ => Err(RegexError::new(open, "unsupported group syntax")),
            },
            Some(b'>') => Err(RegexError::new(
                open,
                "atomic groups are not supported by the Pike VM engine",
            )),
            _ => Err(RegexError::new(open, "unsupported group syntax")),
        }
    }

    fn parse_group_body(&mut self, open: usize) -> Result<Ast, RegexError> {
        let inner = self.parse_alt()?;
        if !self.eat(b')') {
            return Err(RegexError::new(open, "unclosed group"));
        }
        Ok(inner)
    }

    fn parse_named_group(&mut self, open: usize) -> Result<Ast, RegexError> {
        let name = self.read_name(b'>', open)?;
        if self.name_index(&name).is_some() {
            return Err(RegexError::new(
                open,
                format!("duplicate group name {name:?}"),
            ));
        }
        let index = self.names.len();
        self.names.push(Some(name));
        let node = self.parse_group_body(open)?;
        Ok(Ast::Capture {
            index,
            node: Box::new(node),
        })
    }

    fn parse_named_backref(&mut self, open: usize) -> Result<Ast, RegexError> {
        let name = self.read_name(b')', open)?;
        let index = self.name_index(&name).ok_or_else(|| {
            RegexError::new(open, format!("backreference to undefined group {name:?}"))
        })?;
        Ok(Ast::Backref(index))
    }

    fn parse_look(&mut self, open: usize, kind: LookKind) -> Result<Ast, RegexError> {
        self.look_depth += 1;
        if self.look_depth > MAX_LOOK_DEPTH {
            return Err(RegexError::new(open, "lookarounds nested too deeply"));
        }
        let id = self.look_count;
        self.look_count += 1;
        let node = self.parse_group_body(open)?;
        self.look_depth -= 1;
        Ok(Ast::Look {
            kind,
            id,
            position: open,
            node: Box::new(node),
        })
    }

    /// Parse `(?flags)` or `(?flags:...)`; the `(` has been consumed and the
    /// next byte is `?`.
    fn parse_flag_setting(&mut self, open: usize) -> Result<Ast, RegexError> {
        self.pos += 1;
        let saved = self.flags;
        let mut enabled = true;
        let mut any = false;
        loop {
            match self.next() {
                None => return Err(RegexError::new(open, "unclosed flags group")),
                Some(b')') => {
                    if !any {
                        return Err(RegexError::new(open, "empty flags group"));
                    }
                    return Ok(Ast::Empty);
                }
                Some(b':') => {
                    if !any {
                        return Err(RegexError::new(open, "empty flags group"));
                    }
                    self.depth += 1;
                    if self.depth > MAX_DEPTH {
                        return Err(RegexError::new(open, "groups nested too deeply"));
                    }
                    let inner = self.parse_alt()?;
                    if !self.eat(b')') {
                        return Err(RegexError::new(open, "unclosed group"));
                    }
                    self.depth -= 1;
                    self.flags = saved;
                    return Ok(inner);
                }
                Some(b'-') => enabled = false,
                Some(flag @ (b'i' | b's' | b'm')) => {
                    any = true;
                    let field = match flag {
                        b'i' => &mut self.flags.case_insensitive,
                        b's' => &mut self.flags.dot_matches_newline,
                        _ => &mut self.flags.multi_line,
                    };
                    *field = enabled;
                }
                Some(other) => {
                    return Err(RegexError::new(
                        self.pos - 1,
                        format!("unknown flag {:?}", other as char),
                    ));
                }
            }
        }
    }

    fn read_name(&mut self, terminator: u8, open: usize) -> Result<String, RegexError> {
        let mut name = String::new();
        loop {
            match self.next() {
                None => return Err(RegexError::new(open, "unclosed group name")),
                Some(byte) if byte == terminator => break,
                Some(byte) if byte.is_ascii_alphanumeric() || byte == b'_' => {
                    name.push(byte as char);
                }
                Some(byte) => {
                    return Err(RegexError::new(
                        self.pos - 1,
                        format!("invalid group name character {:?}", byte as char),
                    ));
                }
            }
        }
        if name.is_empty() || name.as_bytes()[0].is_ascii_digit() {
            return Err(RegexError::new(open, "invalid group name"));
        }
        Ok(name)
    }

    fn name_index(&self, name: &str) -> Option<usize> {
        self.names
            .iter()
            .position(|candidate| candidate.as_deref() == Some(name))
    }

    fn literal(&self, byte: u8) -> ByteSet {
        let mut set = ByteSet::single(byte);
        if self.flags.case_insensitive {
            set.fold_ascii_case();
        }
        set
    }

    /// Parse a character class; the leading `[` has been consumed.
    fn parse_class(&mut self) -> Result<ByteSet, RegexError> {
        let start = self.pos - 1;
        let negated = self.eat(b'^');
        let mut set = ByteSet::EMPTY;
        let mut first = true;
        loop {
            let Some(byte) = self.peek() else {
                return Err(RegexError::new(start, "unclosed character class"));
            };
            if byte == b']' && !first {
                self.pos += 1;
                break;
            }
            first = false;
            if byte == b'[' && self.peek_at(1) == Some(b':') {
                set.union(self.parse_posix_class(start)?);
                // A dash right after a set is a literal dash.
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                    set.insert(b'-');
                }
                continue;
            }
            match self.parse_class_item(start)? {
                ClassItem::Set(part) => {
                    set.union(part);
                    // A dash right after a set escape is a literal dash.
                    if self.peek() == Some(b'-') {
                        self.pos += 1;
                        set.insert(b'-');
                    }
                }
                ClassItem::Byte(low) => {
                    let is_range = self.peek() == Some(b'-')
                        && self.peek_at(1).is_some()
                        && self.peek_at(1) != Some(b']');
                    if !is_range {
                        set.insert(low);
                        continue;
                    }
                    self.pos += 1;
                    let high = match self.parse_class_item(start)? {
                        ClassItem::Byte(high) => high,
                        ClassItem::Set(_) => {
                            return Err(RegexError::new(
                                self.pos,
                                "character class escape cannot end a range",
                            ));
                        }
                    };
                    if low > high {
                        return Err(RegexError::new(start, "invalid character class range"));
                    }
                    for value in low..=high {
                        set.insert(value);
                    }
                }
            }
        }
        if self.flags.case_insensitive {
            set.fold_ascii_case();
        }
        Ok(if negated { set.negate() } else { set })
    }

    /// Parse a `[:name:]` POSIX class inside a bracket expression.
    fn parse_posix_class(&mut self, class_start: usize) -> Result<ByteSet, RegexError> {
        let open = self.pos;
        self.pos += 2;
        let negated = self.eat(b'^');
        let name_start = self.pos;
        while let Some(byte) = self.peek() {
            if byte == b':' {
                break;
            }
            self.pos += 1;
        }
        let name = &self.pattern[name_start..self.pos];
        if !self.eat(b':') || !self.eat(b']') {
            return Err(RegexError::new(
                open,
                "malformed POSIX character class (expected [:name:])",
            ));
        }
        let mut set = posix_class(name).ok_or_else(|| {
            RegexError::new(
                class_start,
                format!(
                    "unknown POSIX character class {:?}",
                    String::from_utf8_lossy(name)
                ),
            )
        })?;
        if negated {
            set = set.negate();
        }
        Ok(set)
    }

    fn parse_class_item(&mut self, class_start: usize) -> Result<ClassItem, RegexError> {
        let Some(byte) = self.next() else {
            return Err(RegexError::new(class_start, "unclosed character class"));
        };
        if byte != b'\\' {
            return Ok(ClassItem::Byte(byte));
        }
        let escape = self.pos - 1;
        let Some(code) = self.next() else {
            return Err(RegexError::new(escape, "trailing backslash"));
        };
        Ok(match code {
            b'd' => ClassItem::Set(ByteSet::digits()),
            b'D' => ClassItem::Set(ByteSet::digits().negate()),
            b'w' => ClassItem::Set(ByteSet::word()),
            b'W' => ClassItem::Set(ByteSet::word().negate()),
            b's' => ClassItem::Set(ByteSet::space()),
            b'S' => ClassItem::Set(ByteSet::space().negate()),
            b'b' => ClassItem::Byte(0x08),
            b'n' => ClassItem::Byte(b'\n'),
            b'r' => ClassItem::Byte(b'\r'),
            b't' => ClassItem::Byte(b'\t'),
            b'f' => ClassItem::Byte(0x0C),
            b'x' => ClassItem::Byte(self.parse_hex_escape(escape)?),
            _ if code.is_ascii_alphanumeric() => {
                return Err(RegexError::new(
                    escape,
                    format!("invalid escape \\{}", code as char),
                ));
            }
            _ => ClassItem::Byte(code),
        })
    }

    fn parse_escape(&mut self) -> Result<Ast, RegexError> {
        let start = self.pos - 1;
        let Some(code) = self.next() else {
            return Err(RegexError::new(start, "trailing backslash"));
        };
        match code {
            b'b' => return Ok(Ast::Assert(AssertKind::WordBoundary)),
            b'B' => return Ok(Ast::Assert(AssertKind::NotWordBoundary)),
            b'A' => return Ok(Ast::Assert(AssertKind::StartText)),
            b'z' => return Ok(Ast::Assert(AssertKind::EndText)),
            b'k' => {
                if !self.eat(b'<') {
                    return Err(RegexError::new(start, "expected \\k<name>"));
                }
                let name = self.read_name(b'>', start)?;
                let index = self.name_index(&name).ok_or_else(|| {
                    RegexError::new(start, format!("backreference to undefined group {name:?}"))
                })?;
                return Ok(Ast::Backref(index));
            }
            b'1'..=b'9' => {
                let mut index = usize::from(code - b'0');
                while let Some(digit) = self.peek() {
                    if !digit.is_ascii_digit() {
                        break;
                    }
                    let candidate = index * 10 + usize::from(digit - b'0');
                    if candidate >= self.names.len() {
                        break;
                    }
                    self.pos += 1;
                    index = candidate;
                }
                if index >= self.names.len() {
                    return Err(RegexError::new(
                        start,
                        format!("backreference to undefined group {index}"),
                    ));
                }
                return Ok(Ast::Backref(index));
            }
            _ => {}
        }
        let mut set = match code {
            b'd' => ByteSet::digits(),
            b'D' => ByteSet::digits().negate(),
            b'w' => ByteSet::word(),
            b'W' => ByteSet::word().negate(),
            b's' => ByteSet::space(),
            b'S' => ByteSet::space().negate(),
            b'n' => ByteSet::single(b'\n'),
            b'r' => ByteSet::single(b'\r'),
            b't' => ByteSet::single(b'\t'),
            b'f' => ByteSet::single(0x0C),
            b'x' => ByteSet::single(self.parse_hex_escape(start)?),
            _ if code.is_ascii_alphanumeric() => {
                return Err(RegexError::new(
                    start,
                    format!("invalid escape \\{}", code as char),
                ));
            }
            _ => ByteSet::single(code),
        };
        if self.flags.case_insensitive {
            set.fold_ascii_case();
        }
        Ok(Ast::Byte(set))
    }

    fn parse_hex_escape(&mut self, start: usize) -> Result<u8, RegexError> {
        let mut value = 0u8;
        for _ in 0..2 {
            let Some(byte) = self.next() else {
                return Err(RegexError::new(start, "truncated \\x escape"));
            };
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(RegexError::new(start, "invalid hex digit in \\x escape")),
            };
            value = value << 4 | digit;
        }
        Ok(value)
    }

    fn peek(&self) -> Option<u8> {
        self.pattern.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.pattern.get(self.pos + offset).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek();
        if byte.is_some() {
            self.pos += 1;
        }
        byte
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
}

enum ClassItem {
    Byte(u8),
    Set(ByteSet),
}

/// One Thompson NFA instruction. Pcs are indexes into the whole program, and
/// a lookaround body is a self-contained run of instructions ending in
/// [`Inst::SubMatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inst {
    /// Consume one byte from the set, then continue at `next`.
    Byte { set: ByteSet, next: usize },
    /// Continue at `first`, or else at `second`. `first` has priority.
    Split { first: usize, second: usize },
    /// Continue at `next` if the assertion holds at the current position.
    Assert { kind: AssertKind, next: usize },
    /// Set capture slot `slot` to the current position, then continue.
    Save { slot: usize, next: usize },
    /// Start comparing the text captured by `group`; `compare` steps through
    /// it one byte at a time and `done` is the continuation.
    BackrefStart {
        group: usize,
        compare: usize,
        done: usize,
    },
    /// Compare one byte of a backreference and continue at `compare` (more
    /// bytes) or `done` (the capture is exhausted).
    BackrefByte {
        ptr_slot: usize,
        end_slot: usize,
        compare: usize,
        done: usize,
    },
    /// Continue at `next` if the sub-match indexed by `look` holds here.
    Look {
        kind: LookKind,
        look: usize,
        next: usize,
    },
    /// The whole pattern matched.
    Match,
    /// A lookaround body matched.
    SubMatch,
}

/// One compiled lookaround body: an entry pc and, for lookbehind, the exact
/// number of bytes the body consumes.
#[derive(Clone, Copy, Debug, Default)]
struct LookProgram {
    start: usize,
    fixed_len: Option<usize>,
}

/// The exact byte length `ast` consumes, if every way it can match consumes
/// that many bytes.
fn fixed_length(ast: &Ast) -> Option<usize> {
    match ast {
        Ast::Empty | Ast::Assert(_) | Ast::Look { .. } => Some(0),
        Ast::Byte(_) => Some(1),
        Ast::Backref(_) => None,
        Ast::Concat(items) => {
            let mut total = 0usize;
            for item in items {
                total = total.checked_add(fixed_length(item)?)?;
            }
            Some(total)
        }
        Ast::Alt(branches) => {
            let mut lengths = branches.iter().map(fixed_length);
            let first = lengths.next()??;
            if lengths.all(|length| length == Some(first)) {
                Some(first)
            } else {
                None
            }
        }
        Ast::Repeat { node, min, max, .. } => {
            let length = fixed_length(node)?;
            match max {
                Some(max) if max == min => length.checked_mul(*min as usize),
                _ if length == 0 => Some(0),
                _ => None,
            }
        }
        Ast::Capture { node, .. } => fixed_length(node),
    }
}

struct Compiler {
    program: Vec<Inst>,
    looks: Vec<LookProgram>,
    error_position: usize,
    has_backrefs: bool,
    backref_ptr_slot: usize,
    backref_end_slot: usize,
}

impl Compiler {
    fn new(error_position: usize, look_count: usize, backref_ptr_slot: usize) -> Self {
        Compiler {
            program: Vec::new(),
            looks: vec![LookProgram::default(); look_count],
            error_position,
            has_backrefs: false,
            backref_ptr_slot,
            backref_end_slot: backref_ptr_slot + 1,
        }
    }

    fn emit(&mut self, inst: Inst) -> Result<usize, RegexError> {
        if self.program.len() >= MAX_PROGRAM_LEN {
            return Err(RegexError::new(
                self.error_position,
                format!("compiled program exceeds {MAX_PROGRAM_LEN} instructions"),
            ));
        }
        self.program.push(inst);
        Ok(self.program.len() - 1)
    }

    /// Compile `ast` so that it continues at `next`, returning the entry pc.
    fn compile(&mut self, ast: &Ast, next: usize) -> Result<usize, RegexError> {
        match ast {
            Ast::Empty => Ok(next),
            Ast::Byte(set) => self.emit(Inst::Byte { set: *set, next }),
            Ast::Assert(kind) => self.emit(Inst::Assert { kind: *kind, next }),
            Ast::Backref(group) => {
                self.has_backrefs = true;
                let compare = self.program.len();
                self.emit(Inst::BackrefByte {
                    ptr_slot: self.backref_ptr_slot,
                    end_slot: self.backref_end_slot,
                    compare,
                    done: next,
                })?;
                self.emit(Inst::BackrefStart {
                    group: *group,
                    compare,
                    done: next,
                })
            }
            Ast::Concat(items) => {
                let mut entry = next;
                for item in items.iter().rev() {
                    entry = self.compile(item, entry)?;
                }
                Ok(entry)
            }
            Ast::Alt(branches) => {
                let mut starts = Vec::with_capacity(branches.len());
                for branch in branches {
                    starts.push(self.compile(branch, next)?);
                }
                let mut entry = starts.pop().expect("an alternation has a branch");
                while let Some(start) = starts.pop() {
                    entry = self.emit(Inst::Split {
                        first: start,
                        second: entry,
                    })?;
                }
                Ok(entry)
            }
            Ast::Repeat {
                node,
                min,
                max,
                greedy,
            } => {
                let mut entry = next;
                match max {
                    None => entry = self.compile_star(node, entry, *greedy)?,
                    Some(max) => {
                        for _ in *min..*max {
                            entry = self.compile_optional(node, entry, *greedy)?;
                        }
                    }
                }
                for _ in 0..*min {
                    entry = self.compile(node, entry)?;
                }
                Ok(entry)
            }
            Ast::Capture { index, node } => {
                let index = *index;
                let exit = self.emit(Inst::Save {
                    slot: 2 * index + 1,
                    next,
                })?;
                let body = self.compile(node, exit)?;
                self.emit(Inst::Save {
                    slot: 2 * index,
                    next: body,
                })
            }
            Ast::Look {
                kind,
                id,
                position,
                node,
            } => {
                let sub_match = self.emit(Inst::SubMatch)?;
                let sub_start = self.compile(node, sub_match)?;
                let fixed_len = match kind {
                    LookKind::Behind | LookKind::NotBehind => {
                        Some(fixed_length(node).ok_or_else(|| {
                            RegexError::new(
                                *position,
                                "variable-length lookbehind is not supported",
                            )
                        })?)
                    }
                    _ => None,
                };
                self.looks[*id] = LookProgram {
                    start: sub_start,
                    fixed_len,
                };
                self.emit(Inst::Look {
                    kind: *kind,
                    look: *id,
                    next,
                })
            }
        }
    }

    fn compile_star(&mut self, node: &Ast, next: usize, greedy: bool) -> Result<usize, RegexError> {
        let split = self.emit(Inst::Split {
            first: usize::MAX,
            second: usize::MAX,
        })?;
        let body = self.compile(node, split)?;
        self.program[split] = if greedy {
            Inst::Split {
                first: body,
                second: next,
            }
        } else {
            Inst::Split {
                first: next,
                second: body,
            }
        };
        Ok(split)
    }

    fn compile_optional(
        &mut self,
        node: &Ast,
        next: usize,
        greedy: bool,
    ) -> Result<usize, RegexError> {
        // Unlike a star, the body continues at `next`: it may run at most once.
        let body = self.compile(node, next)?;
        self.emit(Inst::Split {
            first: if greedy { body } else { next },
            second: if greedy { next } else { body },
        })
    }
}

/// A thread's capture slots: `None` for a group that has not participated.
type Caps = Rc<[Option<usize>]>;

/// An entry on the epsilon-closure stack: a pc and the captures reaching it.
type Pending = (usize, Caps);

/// A thread: a program counter, the position where its match attempt started
/// and the capture slots collected so far.
#[derive(Clone, Debug)]
struct Thread {
    pc: usize,
    start: usize,
    caps: Caps,
}

/// A thread list for the Pike VM. Without backreferences threads are
/// deduplicated by program counter alone, with a generation-stamped visited
/// set: the first thread to reach a pc is the highest-priority one. With
/// backreferences the captures influence matching, so the visited set keys on
/// the captures too and a hard thread cap bounds memory.
struct ThreadList {
    threads: Vec<Thread>,
    seen: Vec<u32>,
    generation: u32,
    seen_caps: HashSet<(usize, Caps)>,
    capture_aware: bool,
    max_threads: usize,
}

impl ThreadList {
    fn new(program_len: usize, capture_aware: bool, max_threads: usize) -> Self {
        ThreadList {
            threads: Vec::new(),
            seen: vec![0; program_len],
            generation: 1,
            seen_caps: HashSet::new(),
            capture_aware,
            max_threads,
        }
    }

    fn is_empty(&self) -> bool {
        self.threads.is_empty()
    }

    fn contains(&self, pc: usize, caps: &Caps) -> bool {
        if self.capture_aware {
            self.seen_caps.contains(&(pc, caps.clone()))
        } else {
            self.seen[pc] == self.generation
        }
    }

    fn mark(&mut self, pc: usize, caps: &Caps) {
        if self.capture_aware {
            self.seen_caps.insert((pc, caps.clone()));
        } else {
            self.seen[pc] = self.generation;
        }
    }

    fn clear(&mut self) {
        self.threads.clear();
        if self.capture_aware {
            self.seen_caps.clear();
            return;
        }
        if self.generation == u32::MAX {
            self.seen.fill(0);
            self.generation = 0;
        }
        self.generation += 1;
    }
}

/// The capture groups of one match: group 0 is the whole match.
///
/// Returned by [`Regex::captures`]. The lifetime is tied to the compiled
/// [`Regex`], not to the searched input: the spans are stored positions, so a
/// `Captures` may outlive the haystack it was matched against.
#[derive(Clone)]
pub struct Captures<'r> {
    regex: &'r Regex,
    slots: Vec<Option<usize>>,
}

impl Captures<'_> {
    /// The span of capture group `index`, if it participated.
    ///
    /// Returns `None` when `index` is out of range or the group did not
    /// participate in the match.
    pub fn get(&self, index: usize) -> Option<Range<usize>> {
        let start = (*self.slots.get(2 * index)?)?;
        let end = (*self.slots.get(2 * index + 1)?)?;
        Some(start..end)
    }

    /// The span of the group called `name`, if it participated.
    ///
    /// Returns `None` when no group has that name or it did not participate in
    /// the match.
    pub fn name(&self, name: &str) -> Option<Range<usize>> {
        self.regex
            .name_index(name)
            .and_then(|index| self.get(index))
    }

    /// The number of groups, including group 0.
    ///
    /// This is always at least 1, because group 0 is the whole match.
    pub fn len(&self) -> usize {
        self.regex.names.len()
    }

    /// Whether there are no groups.
    ///
    /// Always `false` for a real match: group 0 (the whole match) always
    /// exists. It is provided for symmetry with [`Captures::len`].
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every group's span in index order.
    ///
    /// Yields [`Captures::len`] items; groups that did not participate are
    /// `None`.
    pub fn iter(&self) -> impl Iterator<Item = Option<Range<usize>>> + '_ {
        (0..self.len()).map(|index| self.get(index))
    }
}

impl fmt::Debug for Captures<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// A compiled regular expression.
///
/// Compile a pattern once with [`Regex::new`] or [`Regex::with_options`], then
/// search any number of inputs. Matching is byte-oriented over `&[u8]` (see the
/// [module documentation](crate::regex) for the supported syntax and matching
/// model) and runs in time polynomial in the input length times the program
/// size, so there is no catastrophic backtracking.
///
/// All search methods consider at most the first [`MAX_INPUT_LEN`] bytes of a
/// longer input, and none of them panic on arbitrary input bytes: a search
/// that cannot match simply returns no match.
#[derive(Clone, Debug)]
pub struct Regex {
    program: Vec<Inst>,
    start: usize,
    looks: Vec<LookProgram>,
    /// Names by group index; index 0 is the whole match and is always `None`.
    names: Vec<Option<String>>,
    has_backrefs: bool,
    slots: usize,
}

impl Regex {
    /// Compile a pattern with default options.
    ///
    /// # Errors
    ///
    /// Returns a [`RegexError`] when the pattern is malformed or exceeds a
    /// compile-time cap (pattern length, compiled program size, capture groups
    /// or capture-state budget).
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::regex::Regex;
    ///
    /// let re = Regex::new(r"\d+").unwrap();
    /// assert_eq!(re.find(b"order 66"), Some(6..8));
    /// ```
    pub fn new(pattern: &str) -> Result<Regex, RegexError> {
        Regex::with_options(pattern, RegexOptions::default())
    }

    /// Compile a pattern with the given options. The `(?i)`, `(?s)` and
    /// `(?m)` flags turn the same options on, as a prefix or inline.
    ///
    /// # Errors
    ///
    /// Returns a [`RegexError`] under the same conditions as [`Regex::new`].
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::regex::{Regex, RegexOptions};
    ///
    /// let options = RegexOptions {
    ///     case_insensitive: true,
    ///     ..RegexOptions::default()
    /// };
    /// let re = Regex::with_options("hello", options).unwrap();
    /// assert!(re.is_match(b"HELLO"));
    /// ```
    pub fn with_options(pattern: &str, options: RegexOptions) -> Result<Regex, RegexError> {
        if pattern.len() > MAX_PATTERN_LEN {
            return Err(RegexError::new(
                MAX_PATTERN_LEN,
                format!("pattern is longer than {MAX_PATTERN_LEN} bytes"),
            ));
        }
        let parsed = Parser::new(pattern, options).parse()?;
        let group_count = parsed.names.len() - 1;
        if group_count > MAX_GROUPS {
            return Err(RegexError::new(
                pattern.len(),
                format!("more than {MAX_GROUPS} capture groups"),
            ));
        }
        // Two slots per group (start and end), plus group 0, plus two scratch
        // slots that hold a backreference's progress.
        let slots = 2 * (group_count + 1) + 2;
        let mut compiler = Compiler::new(pattern.len(), parsed.look_count, slots - 2);
        let match_pc = compiler.emit(Inst::Match)?;
        let start = compiler.compile(&parsed.ast, match_pc)?;
        if compiler.program.len().saturating_mul(slots) > MAX_CAPTURE_WORK {
            return Err(RegexError::new(
                pattern.len(),
                "program and capture groups exceed the capture-state budget",
            ));
        }
        Ok(Regex {
            program: compiler.program,
            start,
            looks: compiler.looks,
            names: parsed.names,
            has_backrefs: compiler.has_backrefs,
            slots,
        })
    }

    /// Whether the pattern matches anywhere in the input.
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::regex::Regex;
    ///
    /// let re = Regex::new("cat").unwrap();
    /// assert!(re.is_match(b"a cat here"));
    /// assert!(!re.is_match(b"dog"));
    /// ```
    pub fn is_match(&self, haystack: &[u8]) -> bool {
        self.find(haystack).is_some()
    }

    /// The leftmost match in the input.
    pub fn find(&self, haystack: &[u8]) -> Option<Range<usize>> {
        self.find_from(haystack, 0)
    }

    /// The leftmost match starting at or after `start`. Anchors such as `^`
    /// still refer to the beginning of the whole input, not to `start`.
    ///
    /// If the input is longer than [`MAX_INPUT_LEN`] it is truncated first, so
    /// a `start` beyond that length finds nothing. Returns `None` when `start`
    /// is past the end of the (truncated) input or nothing matches at or after
    /// it.
    pub fn find_from(&self, haystack: &[u8], start: usize) -> Option<Range<usize>> {
        self.search(haystack, start).map(|(found, _)| found)
    }

    /// The leftmost match and its capture groups.
    ///
    /// The returned [`Captures`] borrows this regex, not `haystack`.
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::regex::Regex;
    ///
    /// let re = Regex::new(r"(\w+)@(?P<domain>\w+)").unwrap();
    /// let caps = re.captures(b"mail: user@example").unwrap();
    /// assert_eq!(caps.get(1), Some(6..10));
    /// assert_eq!(caps.name("domain"), Some(11..18));
    /// ```
    pub fn captures(&self, haystack: &[u8]) -> Option<Captures<'_>> {
        let (_, slots) = self.search(haystack, 0)?;
        Some(Captures {
            regex: self,
            slots: slots.to_vec(),
        })
    }

    /// The name of every capture group in index order, `None` for unnamed
    /// ones. Index 0 is the whole match, which is never named.
    ///
    /// There is always at least one entry, for group 0.
    pub fn capture_names(&self) -> impl Iterator<Item = Option<&str>> {
        self.names.iter().map(|name| name.as_deref())
    }

    /// Every non-overlapping match, left to right, at most [`MAX_MATCHES`].
    /// An empty match advances the search by one byte so iteration always
    /// makes progress.
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::regex::Regex;
    ///
    /// let re = Regex::new(r"[a-z]+").unwrap();
    /// assert_eq!(re.find_iter(b"ab cd"), vec![0..2, 3..5]);
    /// ```
    pub fn find_iter(&self, haystack: &[u8]) -> Vec<Range<usize>> {
        self.find_all_bounded(haystack, usize::MAX)
    }

    /// Like [`Regex::find_iter`], but stops after `limit` matches (itself
    /// capped at [`MAX_MATCHES`]).
    ///
    /// The input is truncated to [`MAX_INPUT_LEN`] first, like every other
    /// search.
    pub fn find_all_bounded(&self, haystack: &[u8], limit: usize) -> Vec<Range<usize>> {
        let haystack = &haystack[..haystack.len().min(MAX_INPUT_LEN)];
        let limit = limit.min(MAX_MATCHES);
        let mut matches = Vec::new();
        let mut pos = 0;
        while matches.len() < limit && pos <= haystack.len() {
            let Some((found, _)) = self.run(haystack, pos) else {
                break;
            };
            let (start, end) = (found.start, found.end);
            matches.push(found);
            if end > start {
                pos = end;
            } else if end == haystack.len() {
                break;
            } else {
                pos = end + 1;
            }
        }
        matches
    }

    fn name_index(&self, name: &str) -> Option<usize> {
        self.names
            .iter()
            .position(|candidate| candidate.as_deref() == Some(name))
    }

    fn max_threads(&self) -> usize {
        (MAX_CAPTURE_WORK / self.slots.max(1)).clamp(64, 65_536)
    }

    fn empty_caps(&self) -> Caps {
        Rc::from(vec![None; self.slots])
    }

    /// Upper bound on VM work for one search: twice the worst case of
    /// `(input + 1) * (program + 1)` thread additions, plus slack.
    fn step_budget(&self, input_len: usize) -> u64 {
        let positions = input_len as u64 + 1;
        let program = self.program.len() as u64 + 1;
        positions
            .saturating_mul(program)
            .saturating_mul(2)
            .saturating_add(1024)
    }

    fn search(&self, haystack: &[u8], start: usize) -> Option<(Range<usize>, Caps)> {
        let haystack = &haystack[..haystack.len().min(MAX_INPUT_LEN)];
        if start > haystack.len() {
            return None;
        }
        self.run(haystack, start)
    }

    /// Run the Pike VM from `from`, returning the leftmost-first match.
    fn run(&self, haystack: &[u8], from: usize) -> Option<(Range<usize>, Caps)> {
        let budget = self.step_budget(haystack.len());
        let mut steps = 0u64;
        let mut current =
            ThreadList::new(self.program.len(), self.has_backrefs, self.max_threads());
        let mut next = ThreadList::new(self.program.len(), self.has_backrefs, self.max_threads());
        let mut stack = Vec::new();
        let mut pos = from;
        let mut matched: Option<(Range<usize>, Caps)> = None;

        while pos <= haystack.len() {
            if matched.is_none() {
                if current.is_empty() {
                    // Reset the visited marks left by an attempt that died at
                    // an earlier position, so this position starts fresh.
                    current.clear();
                }
                // A new attempt at this position has the lowest priority, so
                // an earlier start is never lost while a later one is tried.
                self.add_thread(
                    &mut current,
                    self.start,
                    pos,
                    pos,
                    self.empty_caps(),
                    haystack,
                    &mut steps,
                    budget,
                    &mut stack,
                );
            }
            if current.is_empty() {
                if matched.is_some() {
                    break;
                }
                pos += 1;
                continue;
            }
            for index in 0..current.threads.len() {
                let thread = current.threads[index].clone();
                match self.program[thread.pc] {
                    Inst::Match => {
                        let mut slots = thread.caps.to_vec();
                        slots[0] = Some(thread.start);
                        slots[1] = Some(pos);
                        matched = Some((thread.start..pos, Rc::from(slots)));
                        // Everything after this thread has lower priority, so
                        // it cannot produce a better match.
                        break;
                    }
                    Inst::Byte { .. } | Inst::BackrefByte { .. } => {
                        self.step_thread(
                            &thread, pos, haystack, &mut next, &mut steps, budget, &mut stack,
                        );
                    }
                    _ => {}
                }
            }
            std::mem::swap(&mut current, &mut next);
            next.clear();
            pos += 1;
            if steps > budget {
                break;
            }
        }
        matched
    }

    /// Run one lookaround body as an anchored sub-match starting at
    /// `start_pos`. For lookbehind, `require_end` demands that the match ends
    /// exactly there.
    #[allow(clippy::too_many_arguments)]
    fn run_sub(
        &self,
        look: &LookProgram,
        haystack: &[u8],
        start_pos: usize,
        require_end: Option<usize>,
        seed: &Caps,
        steps: &mut u64,
        budget: u64,
    ) -> bool {
        // Charge the fresh visited sets to the shared budget, so repeated
        // lookaround evaluation stays bounded.
        *steps = steps.saturating_add(self.program.len() as u64 + 1);
        if *steps > budget {
            return false;
        }
        let mut current =
            ThreadList::new(self.program.len(), self.has_backrefs, self.max_threads());
        let mut next = ThreadList::new(self.program.len(), self.has_backrefs, self.max_threads());
        let mut stack = Vec::new();
        let mut pos = start_pos;
        let mut started = false;

        while pos <= haystack.len() {
            if current.is_empty() {
                if started {
                    return false;
                }
                current.clear();
                self.add_thread(
                    &mut current,
                    look.start,
                    pos,
                    start_pos,
                    seed.clone(),
                    haystack,
                    steps,
                    budget,
                    &mut stack,
                );
                started = true;
                if current.is_empty() {
                    return false;
                }
            }
            for index in 0..current.threads.len() {
                let thread = current.threads[index].clone();
                match self.program[thread.pc] {
                    Inst::SubMatch => {
                        if require_end.is_none_or(|end| pos == end) {
                            return true;
                        }
                    }
                    Inst::Byte { .. } | Inst::BackrefByte { .. } => {
                        self.step_thread(
                            &thread, pos, haystack, &mut next, steps, budget, &mut stack,
                        );
                    }
                    _ => {}
                }
            }
            std::mem::swap(&mut current, &mut next);
            next.clear();
            pos += 1;
            if *steps > budget {
                return false;
            }
        }
        false
    }

    /// Whether a zero-width lookaround holds at `pos`.
    #[allow(clippy::too_many_arguments)]
    fn look_holds(
        &self,
        kind: LookKind,
        look: usize,
        pos: usize,
        haystack: &[u8],
        caps: &Caps,
        steps: &mut u64,
        budget: u64,
    ) -> bool {
        let program = &self.looks[look];
        let found = match kind {
            LookKind::Ahead | LookKind::NotAhead => {
                self.run_sub(program, haystack, pos, None, caps, steps, budget)
            }
            LookKind::Behind | LookKind::NotBehind => {
                let Some(length) = program.fixed_len else {
                    return false;
                };
                if pos < length {
                    false
                } else {
                    self.run_sub(
                        program,
                        haystack,
                        pos - length,
                        Some(pos),
                        caps,
                        steps,
                        budget,
                    )
                }
            }
        };
        match kind {
            LookKind::Ahead | LookKind::Behind => found,
            LookKind::NotAhead | LookKind::NotBehind => !found,
        }
    }

    /// Process one consuming instruction of a thread at `pos`.
    #[allow(clippy::too_many_arguments)]
    fn step_thread(
        &self,
        thread: &Thread,
        pos: usize,
        haystack: &[u8],
        next: &mut ThreadList,
        steps: &mut u64,
        budget: u64,
        stack: &mut Vec<Pending>,
    ) {
        let byte = haystack.get(pos).copied();
        match self.program[thread.pc] {
            Inst::Byte { set, next: target } => {
                if let Some(byte) = byte
                    && set.contains(byte)
                {
                    self.add_thread(
                        next,
                        target,
                        pos + 1,
                        thread.start,
                        thread.caps.clone(),
                        haystack,
                        steps,
                        budget,
                        stack,
                    );
                }
            }
            Inst::BackrefByte {
                ptr_slot,
                end_slot,
                compare,
                done,
            } => {
                let ptr = thread.caps[ptr_slot].unwrap_or(0);
                let end = thread.caps[end_slot].unwrap_or(0);
                if ptr < end && byte == Some(haystack[ptr]) {
                    let mut slots = thread.caps.to_vec();
                    slots[ptr_slot] = Some(ptr + 1);
                    let target = if ptr + 1 == end { done } else { compare };
                    self.add_thread(
                        next,
                        target,
                        pos + 1,
                        thread.start,
                        Rc::from(slots),
                        haystack,
                        steps,
                        budget,
                        stack,
                    );
                }
            }
            _ => {}
        }
    }

    /// Follow the epsilon closure from `pc` and append the reachable consuming
    /// instructions and `Match` to `list`, in priority order.
    #[allow(clippy::too_many_arguments)]
    fn add_thread(
        &self,
        list: &mut ThreadList,
        pc: usize,
        pos: usize,
        start: usize,
        caps: Caps,
        haystack: &[u8],
        steps: &mut u64,
        budget: u64,
        stack: &mut Vec<Pending>,
    ) {
        stack.clear();
        stack.push((pc, caps));
        while let Some((pc, caps)) = stack.pop() {
            if list.contains(pc, &caps) {
                continue;
            }
            list.mark(pc, &caps);
            *steps += 1;
            if *steps > budget {
                return;
            }
            match self.program[pc] {
                Inst::Byte { .. } | Inst::Match | Inst::BackrefByte { .. } | Inst::SubMatch => {
                    if list.threads.len() < list.max_threads {
                        list.threads.push(Thread { pc, start, caps });
                    }
                }
                Inst::Assert { kind, next } => {
                    if kind.holds(haystack, pos) {
                        stack.push((next, caps));
                    }
                }
                Inst::Split { first, second } => {
                    // LIFO: `first` is explored before `second`.
                    stack.push((second, caps.clone()));
                    stack.push((first, caps));
                }
                Inst::Save { slot, next } => {
                    let mut slots = caps.to_vec();
                    slots[slot] = Some(pos);
                    stack.push((next, Rc::from(slots)));
                }
                Inst::BackrefStart {
                    group,
                    compare,
                    done,
                } => {
                    let (Some(first), Some(last)) = (caps[2 * group], caps[2 * group + 1]) else {
                        continue;
                    };
                    if first == last {
                        stack.push((done, caps));
                    } else {
                        let mut slots = caps.to_vec();
                        slots[self.slots - 2] = Some(first);
                        slots[self.slots - 1] = Some(last);
                        stack.push((compare, Rc::from(slots)));
                    }
                }
                Inst::Look { kind, look, next } => {
                    if self.look_holds(kind, look, pos, haystack, &caps, steps, budget) {
                        stack.push((next, caps));
                    }
                }
            }
        }
    }
}
