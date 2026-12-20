//! Interpreter for WinHex `.tpl` structure templates.
//!
//! The existing [`crate::template`] module is HexCraft's own simple field
//! overlay; this module reads the template language shipped with WinHex and
//! X-Ways Forensics.
//!
//! # Supported language
//!
//! Header directives (any order before `begin`): `template "title"`,
//! `description "..."`, `applies_to`/`appliesto file|disk|RAM` (also
//! `file/disk`), `sector-aligned`, `requires <offset> "hex"` (repeatable),
//! `fixed_start <offset>`, `big-endian`/`little-endian`, `hexadecimal`/
//! `decimal`/`octal`, `read-only` and `multiple [size]`. An unknown header
//! directive is a parse error.
//!
//! Body statements: `begin` ... `end`, `goto`/`gotoex`, `move`,
//! `section`/`endsection`, `numbering`, repeated blocks
//! `{ ... } [count]` (`count` is a constant, a previously read field, a
//! formula, or `unlimited`), `ifEqual`/`ifGreater`/`ifFound` chains with
//! `else` and `EndIf`, `ExitLoop` and `Exit`, `const <type> <value> <title>`
//! and `multiple <size>`. `end` inside a block terminates evaluation.
//! `~` in an expression is the current repetition counter; `Bytes_per_sector`,
//! `Bytes_per_cluster`, `Bytes_per_record` and `Base_offset` are predefined
//! constants a template may use or override.
//! On top of WinHex's language this module adds script statements:
//! `if <expr> { ... } else { ... }` and `while <expr> { ... }` (both share a
//! bounded iteration budget), `set <name> = <expr>` and
//! `output <expr> [title]`, plus `struct "title" { ... }` and
//! `union "title" { ... }` blocks. A union evaluates every member at the same
//! offset and continues after the longest one.
//!
//! Types: `int8`..`int64` and `uint8`/`byte`..`uint64` (including the 24- and
//! 48-bit forms), `varint` (SQLite-style), `boole8`/`boolean`/`boole16`/
//! `boole32`, `hex`, `char`, `char16`, `string`, `string16`, `zstring`,
//! `zstring16`, `uint_flex`, `bitfield`, `binary`, `GUID`, `float`/`single`/
//! `real`, `double`, `longdouble`/`extended` and the date types
//! `DOSDateTime`, `AppleDateTime`, `FileTime`, `OLEDateTime`, `SQLDateTime`,
//! `UNIXDateTime`/`time_t` and `JavaDateTime`. Counts may be constants, field
//! names or parenthesised formulas with `+ - * / % & | ^` and the comparisons
//! `== != < <= > >=` (for `if`/`while`). Little-endian is the default;
//! `big-endian` switches the header or one declaration.
//!
//! Declarations may be arrays, with `[count]` next to the type or the title:
//! elements are named `name[0]`, `name[1]`, ... unless the title contains `~`,
//! which is replaced by the element number. `unlimited` reads until the data
//! ends. Modifiers include `big-endian`/`little-endian`,
//! `hexadecimal`/`decimal`/`octal`, `read-only`/`read-write`, `hidden`
//! (evaluated and kept as a variable, not displayed) and text code pages
//! `cp1252`/`ansi`, `cp437`/`oem`, `cp037`/`ebcdic`, `latin1`, `latin9`,
//! `utf8`, `utf16`/`unicode`/`utf16le`, `utf16be`, `utf32le` and `utf32be`.
//! A field title may be followed by `color=<name>` and `comment="..."` hints.
//!
//! # Script statements
//!
//! The same interpreter runs WinHex scripts: `set <name> = <expr>`,
//! `output`/`print`, `if` and `while` in either the brace form or the
//! `endif`/`endwhile` form, `break`, `continue`, `move`, `goto`, `read`/`readln`
//! (WinHex's `read <name> <count>` and the count-first form),
//! `write`, `find`, `replace`, `block`, `copy`, `delete`, `insert`,
//! `exit [code]`, `message` and `checksum [algorithm]`. Expressions have the
//! full operator set (`+ - * / % & | ^ << >> == != < <= > >= && || ! ~` and
//! `? :`) and the string functions `length`, `hex`, `concat` and `substr`,
//! plus `blockstart`, `blockend` and `blocklength`. Variables are looked up
//! from the innermost scope out. A script never writes blindly: its changes
//! are recorded in [`ScriptOutcome`] and [`ScriptOutcome::apply`] (or
//! [`WinHexTemplate::run_script`]) replays them through the [`Document`] API.
//!
//! # Conditional chains
//!
//! `ifEqual`/`ifGreater` open a chain. Every `else` and every further
//! `ifEqual`/`ifGreater` up to the matching `EndIf` belongs to that chain: the
//! first true condition runs its body and skips the rest of the chain, an
//! `else` body runs when reached and evaluation continues with the next
//! condition, and one `EndIf` closes the whole chain. An `ifEqual` in the
//! *then* part of another conditional is parsed as a nested conditional; the
//! WinHex documentation forbids nesting, but shipped templates use both
//! forms.
//!
//! # Safety
//!
//! All positions use checked arithmetic against the buffer. A field is only
//! read when it fits, loops are capped at [`MAX_LOOP_ITERATIONS`], long
//! values are truncated for display at [`MAX_DISPLAY_BYTES`], zstrings stop
//! at [`MAX_STRING_BYTES`], and unsupported constructs are reported as
//! diagnostics instead of panicking. Scripts are capped in source size
//! ([`MAX_TEMPLATE_SOURCE`]), output ([`MAX_SCRIPT_OUTPUT`]), messages and
//! recorded edits ([`MAX_SCRIPT_EDITS`], [`MAX_SCRIPT_EDIT_BYTES`]), and edits
//! are limited to a [`MAX_SCRIPT_DOCUMENT`] working copy.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;

use crate::checksums::Algorithm;
use crate::document::Document;
use crate::encoding::TextEncoding;

/// A loop is stopped after this many iterations, even for `unlimited` or a
/// huge constant count.
pub const MAX_LOOP_ITERATIONS: usize = 1_000_000;

/// Maximum nesting of expressions and loop bodies. Hostile input must not be
/// able to exhaust the stack.
pub const MAX_NESTING_DEPTH: usize = 64;

/// Maximum bytes retained by evaluated fields and their text. A loop that
/// keeps reading large fields stops here instead of exhausting memory.
pub const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum diagnostics collected before they are summarized.
pub const MAX_ERRORS: usize = 1000;

/// Text and hex values are only rendered for this many bytes; the rest is
/// replaced by an ellipsis.
pub const MAX_DISPLAY_BYTES: usize = 4096;

/// A `zstring` stops searching for its terminator after this many bytes,
/// WinHex's limit for strings edited through a template.
pub const MAX_STRING_BYTES: usize = 8192;

/// The largest `binary` field, in bits.
pub const MAX_BINARY_BITS: usize = 4096;

/// Maximum source size of a WinHex template or script.
pub const MAX_TEMPLATE_SOURCE: usize = 4 * 1024 * 1024;

/// Maximum edits a script may record before it is stopped.
pub const MAX_SCRIPT_EDITS: usize = 65_536;

/// Maximum bytes a script may insert through recorded edits.
pub const MAX_SCRIPT_EDIT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum text a script may print.
pub const MAX_SCRIPT_OUTPUT: usize = 1024 * 1024;

/// Maximum messages a script may record.
pub const MAX_SCRIPT_MESSAGES: usize = 1024;

/// Maximum document size a script may edit: its working copy.
pub const MAX_SCRIPT_DOCUMENT: usize = 64 * 1024 * 1024;

/// The WinHex/X-Ways template language this module implements, as
/// `(feature, supported, note)`.
///
/// Every entry is `true`: the table documents what is covered and how the
/// underspecified parts were decided. A template that uses something not
/// listed here is reported through [`WinHexTemplate::unsupported`].
pub const SUPPORTED_FEATURES: &[(&str, bool, &str)] = &[
    (
        "header directives",
        true,
        "template, description, applies_to/appliesto, fixed_start, sector-aligned, requires, big-endian, little-endian, hexadecimal, decimal, octal, read-only, multiple [size]",
    ),
    (
        "integer types",
        true,
        "int8..int64 and uint8/byte..uint64 including the 24- and 48-bit forms; boole8/boolean, boole16, boole32",
    ),
    (
        "varint",
        true,
        "SQLite-style variable-length integer of 1 to 9 bytes",
    ),
    ("uint_flex", true, "arbitrary bit order within 32 bits"),
    ("binary", true, "bit string with an optional bit count"),
    (
        "floats",
        true,
        "float/single/real (32-bit), double (64-bit) and longdouble/extended (x87 80-bit)",
    ),
    (
        "text types",
        true,
        "char, char16, string, string16, zstring, zstring16",
    ),
    ("hex", true, "raw bytes, displayed as hex"),
    ("boolean", true, "boole8/boolean, boole16 and boole32"),
    (
        "date types",
        true,
        "DOSDateTime, AppleDateTime, FileTime, OLEDateTime, SQLDateTime, UNIXDateTime/time_t and JavaDateTime; rendered as UTC timestamps",
    ),
    ("GUID", true, "Windows byte order"),
    (
        "code pages",
        true,
        "cp1252/ansi, cp437/oem, cp037/ebcdic, latin1, latin9, utf8, utf16/unicode/utf16le/utf16be, utf32le/utf32be",
    ),
    (
        "arrays",
        true,
        "[N], [formula] and [unlimited]; elements are name[i] or the title with ~ replaced",
    ),
    (
        "formulas",
        true,
        "parenthesised expressions with + - * / % & | ^ and comparisons in conditions; ~ is the repetition counter",
    ),
    (
        "numbering",
        true,
        "numbering <expression> sets the ~ counter",
    ),
    (
        "goto/gotoex/move",
        true,
        "goto is relative to the interpretation start, gotoex absolute",
    ),
    ("sections", true, "section/endsection, nested"),
    (
        "repeated blocks",
        true,
        "{ ... } [count], [unlimited], ExitLoop",
    ),
    (
        "conditionals",
        true,
        "ifEqual/ifGreater chains with else and EndIf, including the shipped templates' nested and unterminated forms",
    ),
    (
        "ifFound",
        true,
        "tests whether the last find or replace succeeded",
    ),
    (
        "exitLoop/exit",
        true,
        "exitLoop leaves the loop, exit ends the template",
    ),
    (
        "struct/union blocks",
        true,
        "HexCraft extension: struct \"title\" { ... } and union \"title\" { ... }",
    ),
    (
        "color/comment hints",
        true,
        "color=<name> and comment=\"...\" after a field title",
    ),
    (
        "const",
        true,
        "const <type> <value> <title>, listed as a field and usable in later formulas",
    ),
    (
        "predefined constants",
        true,
        "Bytes_per_sector, Bytes_per_cluster and Bytes_per_record default to 512 and Base_offset to the interpretation start; set can override them",
    ),
    (
        "multiple",
        true,
        "header size and a body multiple <size>; the record size is reported in Evaluation::record_size",
    ),
    (
        "local modifier",
        true,
        "accepted; timestamps are shown in UTC rather than the local time zone",
    ),
    (
        "script: set/output",
        true,
        "set <name> = <expr>, output/print <expr> [title]",
    ),
    (
        "script: while/if",
        true,
        "brace form and endif/endwhile form, with break and continue",
    ),
    (
        "script: read/readln",
        true,
        "read <count> [name] and WinHex's read <name> <count>; readln <name>",
    ),
    (
        "script: editing",
        true,
        "write, find, replace/replaceAll, block, copy, delete, insert; edits are recorded, not applied to the evidence",
    ),
    (
        "script: message/checksum",
        true,
        "message and checksum [algorithm]",
    ),
    (
        "script: string functions",
        true,
        "length/len, hex, concat, substr, blockstart, blockend, blocklength/blocksize",
    ),
];

/// A parse or template diagnostic with the source line that caused it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateDiagnostic {
    pub line: usize,
    pub message: String,
}

impl TemplateDiagnostic {
    pub fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for TemplateDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TemplateDiagnostic {}

/// Where the template expects to be applied, from `applies_to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppliesTo {
    File,
    Disk,
    Ram,
    /// `applies_to file/disk`.
    Any,
}

/// One `requires <offset> "hex"` check from the header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirement {
    pub offset: usize,
    pub bytes: Vec<u8>,
}

/// How integer values are rendered, from `hexadecimal`, `decimal` or
/// `octal` in the header or on one declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumberBase {
    Decimal,
    Hexadecimal,
    Octal,
}

/// One evaluated field of a template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedField {
    pub offset: usize,
    pub name: String,
    pub type_name: String,
    pub value: String,
    /// The innermost `section "..."` the field was read in, if any.
    pub section: String,
    /// A `color=<name>` hint from the declaration, if any.
    pub color: Option<String>,
    /// A `comment="..."` hint from the declaration, if any.
    pub comment: Option<String>,
}

/// Evaluation output: the fields that were read, plus diagnostics for
/// everything that could not be read or understood.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evaluation {
    pub fields: Vec<EvaluatedField>,
    pub errors: Vec<String>,
    /// The record size set by `multiple <size>` (header or body), for
    /// navigating to neighbouring records.
    pub record_size: Option<usize>,
}

/// One recorded change a script wants to make to the document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptEdit {
    /// Offset in the document as the script saw it when the edit was made.
    pub offset: usize,
    /// Bytes removed starting at `offset`.
    pub remove: usize,
    /// Bytes inserted in their place.
    pub insert: Vec<u8>,
}

/// Side effects of a WinHex script: what it printed, changed and decided.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptOutcome {
    pub output: String,
    pub edits: Vec<ScriptEdit>,
    pub messages: Vec<String>,
    pub exit_code: i32,
}

impl ScriptOutcome {
    /// Replay the edits through a document, in the order the script made
    /// them. Returns the number of edits applied.
    pub fn apply(&self, document: &mut Document) -> Result<usize, TemplateDiagnostic> {
        if document.is_read_only() {
            return Err(TemplateDiagnostic::new(1, "the document is read-only"));
        }
        let mut applied = 0;
        for edit in &self.edits {
            let end = edit
                .offset
                .checked_add(edit.remove)
                .ok_or_else(|| TemplateDiagnostic::new(1, "edit offset overflow"))?;
            // `replace` returns false for a no-op as well as for a failure.
            let unchanged = {
                let bytes = document.bytes();
                end <= bytes.len() && bytes[edit.offset..end] == edit.insert[..]
            };
            if !document.replace(edit.offset..end, &edit.insert) && !unchanged {
                return Err(TemplateDiagnostic::new(
                    1,
                    format!("edit at 0x{:X} could not be applied", edit.offset),
                ));
            }
            applied += 1;
        }
        Ok(applied)
    }
}

/// A script evaluation: the fields it read, its diagnostics and its side
/// effects.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptRun {
    pub evaluation: Evaluation,
    pub outcome: ScriptOutcome,
}

/// A parsed WinHex template.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WinHexTemplate {
    pub name: String,
    pub description: Option<String>,
    pub applies_to: Option<AppliesTo>,
    pub requires: Vec<Requirement>,
    pub fixed_start: Option<usize>,
    pub sector_aligned: bool,
    pub big_endian: bool,
    pub hexadecimal: bool,
    pub octal: bool,
    pub read_only: bool,
    pub multiple: bool,
    /// The record size from `multiple <size>` in the header, if given.
    pub multiple_size: Option<usize>,
    /// Declarations and commands the parser recognized syntactically but the
    /// interpreter does not implement. Empty for a fully supported template.
    pub unsupported: Vec<TemplateDiagnostic>,
    body: Vec<Statement>,
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Statement {
    Read(ReadDecl),
    Move {
        expression: Expr,
        line: usize,
    },
    Goto {
        expression: Expr,
        relative: bool,
        line: usize,
    },
    Section(String),
    EndSection,
    Numbering {
        expression: Expr,
        line: usize,
    },
    Repeat {
        body: Vec<Statement>,
        count: Count,
        line: usize,
    },
    Conditional(Vec<Link>),
    /// `if <expression> { ... } else { ... }`
    If {
        condition: Expr,
        then_body: Vec<Statement>,
        else_body: Vec<Statement>,
        line: usize,
    },
    /// `while <expression> { ... }`
    While {
        condition: Expr,
        body: Vec<Statement>,
        line: usize,
    },
    /// `set <name> = <expression>`
    Assign {
        name: String,
        expression: Expr,
        line: usize,
    },
    /// `output <expression> [title]`
    Output {
        expression: Expr,
        name: String,
        line: usize,
    },
    /// `struct "title" { ... }`
    Struct {
        name: String,
        body: Vec<Statement>,
    },
    /// `union "title" { ... }`
    Union {
        name: String,
        body: Vec<Statement>,
    },
    /// `read <count> [title]` or WinHex's `read <name> <count>`: bytes into
    /// a variable, cursor advances.
    ReadBytes {
        count: Expr,
        name: String,
        line: usize,
    },
    /// `readln <name>`: bytes up to and including the line break.
    ReadLine {
        name: String,
        line: usize,
    },
    /// `read <name> <count>` in WinHex's own argument order.
    ReadNamed {
        name: String,
        count: Expr,
        line: usize,
    },
    /// `const <type> <value> <title>`: a named constant.
    Const {
        type_name: String,
        name: String,
        expression: Expr,
        line: usize,
    },
    /// `multiple <size>` in the body: the size of one record.
    Multiple {
        expression: Expr,
        line: usize,
    },
    /// `write <data>`: overwrite at the cursor.
    WriteBytes {
        data: Expr,
        line: usize,
    },
    /// `find <pattern>`: move the cursor to the next match.
    FindBytes {
        pattern: Expr,
        line: usize,
    },
    /// `replace <pattern> <replacement> [count]`.
    ReplaceBytes {
        pattern: Expr,
        replacement: Expr,
        limit: Option<Expr>,
        line: usize,
    },
    /// `block <start> <end>`.
    Block {
        start: Expr,
        end: Expr,
        line: usize,
    },
    CopyBlock {
        line: usize,
    },
    DeleteBlock {
        line: usize,
    },
    /// `insert [data]`: the clipboard when no data is given.
    InsertBytes {
        data: Option<Expr>,
        line: usize,
    },
    Message {
        arguments: Vec<Expr>,
        line: usize,
    },
    Checksum {
        algorithm: Option<String>,
        line: usize,
    },
    ExitCode {
        code: Option<Expr>,
        line: usize,
    },
    Break,
    Continue,
    ExitLoop(usize),
    Exit,
    Terminate,
    Unsupported {
        line: usize,
        text: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReadDecl {
    line: usize,
    type_name: String,
    kind: ReadKind,
    name: String,
    big_endian: Option<bool>,
    /// How integers are rendered, from `hexadecimal`, `decimal` or `octal`.
    base: Option<NumberBase>,
    /// How text values are decoded, from a code-page modifier.
    code_page: Option<TextEncoding>,
    /// Evaluated and kept as a variable, but not shown as a field.
    hidden: bool,
    color: Option<String>,
    comment: Option<String>,
    /// Elements to read as an array; `None` is a single value.
    array: Option<Count>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReadKind {
    Int {
        signed: bool,
        bytes: usize,
    },
    /// `boole8`/`boolean`, `boole16` or `boole32`: shown as TRUE/FALSE, kept
    /// as its integer value for conditions.
    Boolean {
        bytes: usize,
    },
    /// SQLite-style variable-length integer, 1 to 9 bytes.
    VarInt,
    Hex(Expr),
    Char {
        count: Expr,
        wide: bool,
    },
    String {
        count: Expr,
        wide: bool,
    },
    ZString {
        wide: bool,
    },
    UintFlex(Vec<u8>),
    BitField {
        high: u8,
        low: u8,
    },
    Binary {
        bits: Expr,
    },
    Guid,
    Float {
        bytes: usize,
    },
    DosDateTime,
    AppleDateTime,
    FileTime,
    OleDateTime,
    SqlDateTime,
    UnixDateTime,
    JavaDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Count {
    Unlimited,
    Expr(Expr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    /// `None` for an `else` body.
    condition: Option<Condition>,
    body: Vec<Statement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Condition {
    kind: CondKind,
    left: Expr,
    right: Expr,
    line: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CondKind {
    Equal,
    Greater,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    Number(i128),
    HexBytes(Vec<u8>),
    Quoted(String),
    Name(String),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    BitNot(Box<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    Binary(Box<Expr>, BinOp, Box<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    LogicalAnd,
    LogicalOr,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

fn comparison_result(operator: BinOp, ordering: Ordering) -> Option<bool> {
    match operator {
        BinOp::Equal => Some(ordering == Ordering::Equal),
        BinOp::NotEqual => Some(ordering != Ordering::Equal),
        BinOp::Less => Some(ordering == Ordering::Less),
        BinOp::LessEqual => Some(ordering != Ordering::Greater),
        BinOp::Greater => Some(ordering == Ordering::Greater),
        BinOp::GreaterEqual => Some(ordering != Ordering::Less),
        BinOp::Add
        | BinOp::Sub
        | BinOp::Mul
        | BinOp::Div
        | BinOp::Rem
        | BinOp::And
        | BinOp::Or
        | BinOp::Xor
        | BinOp::Shl
        | BinOp::Shr
        | BinOp::LogicalAnd
        | BinOp::LogicalOr => None,
    }
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenKind {
    Word(String),
    Quoted(String),
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Comma,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Amp,
    Pipe,
    Caret,
}

impl TokenKind {
    fn describe(&self) -> String {
        match self {
            TokenKind::Word(word) => format!("{word:?}"),
            TokenKind::Quoted(text) => format!("\"{text}\""),
            TokenKind::LBracket => "'['".into(),
            TokenKind::RBracket => "']'".into(),
            TokenKind::LBrace => "'{'".into(),
            TokenKind::RBrace => "'}'".into(),
            TokenKind::LParen => "'('".into(),
            TokenKind::RParen => "')'".into(),
            TokenKind::Comma => "','".into(),
            TokenKind::Plus => "'+'".into(),
            TokenKind::Minus => "'-'".into(),
            TokenKind::Star => "'*'".into(),
            TokenKind::Slash => "'/'".into(),
            TokenKind::Percent => "'%'".into(),
            TokenKind::Amp => "'&'".into(),
            TokenKind::Pipe => "'|'".into(),
            TokenKind::Caret => "'^'".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    line: usize,
}

fn is_word_breaker(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '{' | '}' | '[' | ']' | '(' | ')' | ',' | '"' | '+' | '*' | '%' | '&' | '|' | '^' | '/'
        )
}

fn lex(source: &str) -> Result<Vec<Token>, TemplateDiagnostic> {
    let mut tokens = Vec::new();
    let mut chars = source.chars().peekable();
    let mut line = 1usize;

    while let Some(&c) = chars.peek() {
        match c {
            '\n' => {
                line += 1;
                chars.next();
            }
            c if c.is_whitespace() => {
                chars.next();
            }
            '/' => {
                let mut look = chars.clone();
                look.next();
                if look.peek() == Some(&'/') {
                    for next in chars.by_ref() {
                        if next == '\n' {
                            line += 1;
                            break;
                        }
                    }
                } else {
                    chars.next();
                    tokens.push(Token {
                        kind: TokenKind::Slash,
                        line,
                    });
                }
            }
            '"' => {
                let start_line = line;
                chars.next();
                let mut text = String::new();
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\n') => {
                            line += 1;
                            text.push('\n');
                        }
                        Some(ch) => text.push(ch),
                        None => {
                            return Err(TemplateDiagnostic::new(
                                start_line,
                                "unterminated quoted string",
                            ));
                        }
                    }
                }
                tokens.push(Token {
                    kind: TokenKind::Quoted(text),
                    line: start_line,
                });
            }
            '{' | '}' | '[' | ']' | '(' | ')' | ',' | '+' | '*' | '%' | '&' | '|' | '^' => {
                chars.next();
                let kind = match c {
                    '{' => TokenKind::LBrace,
                    '}' => TokenKind::RBrace,
                    '[' => TokenKind::LBracket,
                    ']' => TokenKind::RBracket,
                    '(' => TokenKind::LParen,
                    ')' => TokenKind::RParen,
                    ',' => TokenKind::Comma,
                    '+' => TokenKind::Plus,
                    '*' => TokenKind::Star,
                    '%' => TokenKind::Percent,
                    '&' => TokenKind::Amp,
                    '|' => TokenKind::Pipe,
                    _ => TokenKind::Caret,
                };
                tokens.push(Token { kind, line });
            }
            '-' => {
                chars.next();
                tokens.push(Token {
                    kind: TokenKind::Minus,
                    line,
                });
            }
            _ => {
                let mut word = String::new();
                while let Some(&ch) = chars.peek() {
                    if is_word_breaker(ch) {
                        break;
                    }
                    if ch == '-' {
                        let mut look = chars.clone();
                        look.next();
                        let next = look.peek().copied();
                        // A hyphen stays in the word only for spellings like
                        // read-only or big-endian; "2-1" is subtraction.
                        let hyphenated = !word.is_empty()
                            && next.map(|n| n.is_ascii_alphabetic()).unwrap_or(false);
                        if !hyphenated {
                            break;
                        }
                    }
                    word.push(ch);
                    chars.next();
                }
                tokens.push(Token {
                    kind: TokenKind::Word(word),
                    line,
                });
            }
        }
    }
    Ok(tokens)
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

fn parse_number_text(text: &str) -> Option<i128> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let value = match rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        Some(hex) => i128::from_str_radix(hex, 16).ok()?,
        None => rest.parse::<i128>().ok()?,
    };
    Some(if negative { -value } else { value })
}

fn parse_hex_text(text: &str) -> Result<Vec<u8>, String> {
    let digits: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ',' | '-' | ':'))
        .collect();
    if digits.is_empty() {
        return Err("empty hex value".into());
    }
    if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid hex value {text:?}"));
    }
    let digits = if digits.len() % 2 == 1 {
        format!("0{digits}")
    } else {
        digits
    };
    Ok(digits
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
            let low = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
            (high << 4) | low
        })
        .collect())
}

/// Rebuild a plausible variable name from bracket tokens: words are joined
/// with spaces, punctuation is attached as written.
fn pieces_to_name(pieces: &[TokenKind]) -> String {
    let mut text = String::new();
    let mut previous_was_word = false;
    for piece in pieces {
        match piece {
            TokenKind::Word(word) | TokenKind::Quoted(word) => {
                if previous_was_word {
                    text.push(' ');
                }
                text.push_str(word);
                previous_was_word = true;
                continue;
            }
            TokenKind::LParen => text.push('('),
            TokenKind::RParen => text.push(')'),
            TokenKind::Comma => text.push(','),
            TokenKind::Plus => text.push('+'),
            TokenKind::Minus => text.push('-'),
            TokenKind::Star => text.push('*'),
            TokenKind::Slash => text.push('/'),
            TokenKind::Percent => text.push('%'),
            TokenKind::Amp => text.push('&'),
            TokenKind::Pipe => text.push('|'),
            TokenKind::Caret => text.push('^'),
            TokenKind::LBracket => text.push('['),
            TokenKind::RBracket => text.push(']'),
            TokenKind::LBrace => text.push('{'),
            TokenKind::RBrace => text.push('}'),
        }
        previous_was_word = false;
    }
    text
}

fn is_reserved_word(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "end"
            | "endif"
            | "else"
            | "begin"
            | "section"
            | "endsection"
            | "numbering"
            | "goto"
            | "gotoex"
            | "move"
            | "ifequal"
            | "ifgreater"
            | "iffound"
            | "if"
            | "while"
            | "set"
            | "output"
            | "print"
            | "struct"
            | "union"
            | "break"
            | "continue"
            | "endwhile"
            | "read"
            | "readln"
            | "const"
            | "multiple"
            | "write"
            | "find"
            | "replace"
            | "block"
            | "copy"
            | "delete"
            | "insert"
            | "message"
            | "checksum"
            | "exitloop"
            | "exit"
            | "unlimited"
    )
}

struct Parser {
    tokens: Vec<Token>,
    position: usize,
    last_line: usize,
    anonymous: usize,
    depth: usize,
    unsupported: Vec<TemplateDiagnostic>,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            position: 0,
            last_line: 1,
            anonymous: 0,
            depth: 0,
            unsupported: Vec::new(),
        }
    }

    fn enter_depth(&mut self, line: usize) -> Result<(), TemplateDiagnostic> {
        self.depth += 1;
        if self.depth > MAX_NESTING_DEPTH {
            self.depth -= 1;
            return Err(TemplateDiagnostic::new(
                line,
                format!("nesting deeper than {MAX_NESTING_DEPTH} levels"),
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.position)
    }

    fn peek_kind(&self) -> Option<&TokenKind> {
        self.peek().map(|token| &token.kind)
    }

    fn peek_word_lower(&self) -> Option<String> {
        match self.peek_kind() {
            Some(TokenKind::Word(word)) => Some(word.to_ascii_lowercase()),
            _ => None,
        }
    }

    fn line(&self) -> usize {
        self.peek()
            .map(|token| token.line)
            .unwrap_or(self.last_line)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.position).cloned();
        if let Some(token) = &token {
            self.last_line = token.line;
            self.position += 1;
        }
        token
    }

    fn parse_heading_name(&mut self, what: &str) -> Result<String, TemplateDiagnostic> {
        let line = self.line();
        match self.next() {
            Some(Token {
                kind: TokenKind::Quoted(name),
                ..
            }) => Ok(name),
            Some(Token {
                kind: TokenKind::Word(name),
                ..
            }) => Ok(name),
            Some(other) => Err(TemplateDiagnostic::new(
                other.line,
                format!("expected {what}, found {}", other.kind.describe()),
            )),
            None => Err(TemplateDiagnostic::new(line, format!("expected {what}"))),
        }
    }

    fn parse_offset_literal(&mut self, what: &str) -> Result<usize, TemplateDiagnostic> {
        let line = self.line();
        let token = self
            .next()
            .ok_or_else(|| TemplateDiagnostic::new(line, format!("expected {what}")))?;
        let TokenKind::Word(word) = &token.kind else {
            return Err(TemplateDiagnostic::new(
                token.line,
                format!("expected {what}, found {}", token.kind.describe()),
            ));
        };
        let Some(value) = parse_number_text(word) else {
            return Err(TemplateDiagnostic::new(
                token.line,
                format!("invalid {what} {word:?} (use decimal or 0x hex)"),
            ));
        };
        if value < 0 || value > usize::MAX as i128 {
            return Err(TemplateDiagnostic::new(
                token.line,
                format!("{what} {value} is out of range"),
            ));
        }
        Ok(value as usize)
    }

    fn parse_hex_value(&mut self, what: &str) -> Result<Vec<u8>, TemplateDiagnostic> {
        let line = self.line();
        match self.next() {
            Some(Token {
                kind: TokenKind::Quoted(text),
                line,
            })
            | Some(Token {
                kind: TokenKind::Word(text),
                line,
            }) => parse_hex_text(&text).map_err(|message| TemplateDiagnostic::new(line, message)),
            Some(other) => Err(TemplateDiagnostic::new(
                other.line,
                format!("expected {what}, found {}", other.kind.describe()),
            )),
            None => Err(TemplateDiagnostic::new(line, format!("expected {what}"))),
        }
    }

    fn parse_applies_to(&mut self) -> Result<AppliesTo, TemplateDiagnostic> {
        let line = self.line();
        let mut text = self
            .parse_heading_name("applies_to source")?
            .to_ascii_lowercase();
        if self.peek_kind() == Some(&TokenKind::Slash) {
            self.next();
            text.push('/');
            text.push_str(
                &self
                    .parse_heading_name("applies_to source")?
                    .to_ascii_lowercase(),
            );
        }
        match text.as_str() {
            "file" => Ok(AppliesTo::File),
            "disk" => Ok(AppliesTo::Disk),
            "ram" => Ok(AppliesTo::Ram),
            "file/disk" | "disk/file" => Ok(AppliesTo::Any),
            _ => Err(TemplateDiagnostic::new(
                line,
                format!("unsupported applies_to source {text:?}"),
            )),
        }
    }

    fn parse_template(mut self) -> Result<WinHexTemplate, TemplateDiagnostic> {
        let mut template = WinHexTemplate::default();
        loop {
            let line = self.line();
            match self.next() {
                Some(Token {
                    kind: TokenKind::Word(word),
                    line,
                }) => match word.to_ascii_lowercase().as_str() {
                    "begin" => break,
                    "template" => template.name = self.parse_heading_name("template title")?,
                    "description" => {
                        template.description = Some(self.parse_heading_name("description")?)
                    }
                    "applies_to" | "appliesto" => {
                        template.applies_to = Some(self.parse_applies_to()?)
                    }
                    "sector-aligned" => template.sector_aligned = true,
                    "requires" => {
                        let offset = self.parse_offset_literal("requires offset")?;
                        let bytes = self.parse_hex_value("requires hex value")?;
                        template.requires.push(Requirement { offset, bytes });
                    }
                    "fixed_start" => {
                        template.fixed_start =
                            Some(self.parse_offset_literal("fixed_start offset")?)
                    }
                    "big-endian" => template.big_endian = true,
                    "little-endian" => template.big_endian = false,
                    "hexadecimal" => template.hexadecimal = true,
                    "octal" => template.octal = true,
                    "read-only" => template.read_only = true,
                    "multiple" => {
                        template.multiple = true;
                        let numeric = matches!(
                            self.peek_kind(),
                            Some(TokenKind::Word(word)) if parse_number_text(word).is_some()
                        );
                        if numeric {
                            template.multiple_size =
                                Some(self.parse_offset_literal("multiple size")?);
                        }
                    }
                    _ => {
                        return Err(TemplateDiagnostic::new(
                            line,
                            format!("unknown header directive {word:?}"),
                        ));
                    }
                },
                // Some shipped templates quote a whole header line, as in
                // "requires 11 0F": re-lex it and read it as directives.
                Some(Token {
                    kind: TokenKind::Quoted(text),
                    line,
                }) => {
                    let mut inner = lex(&text)?;
                    if inner.is_empty()
                        || matches!(
                            inner.first().map(|token| &token.kind),
                            Some(TokenKind::Quoted(_))
                        )
                    {
                        return Err(TemplateDiagnostic::new(
                            line,
                            "unexpected quoted header directive",
                        ));
                    }
                    for token in &mut inner {
                        token.line = line;
                    }
                    self.tokens.splice(self.position..self.position, inner);
                }
                Some(other) => {
                    return Err(TemplateDiagnostic::new(
                        other.line,
                        format!(
                            "expected a header directive or begin, found {}",
                            other.kind.describe()
                        ),
                    ));
                }
                None => {
                    return Err(TemplateDiagnostic::new(line, "missing begin"));
                }
            }
        }
        template.body = self.parse_statements(&[], false, false)?;
        template.unsupported = std::mem::take(&mut self.unsupported);
        Ok(template)
    }

    /// Parse statements until one of `stop_words`, a closing brace, the end of
    /// the template, or (for nested blocks) an `end`.
    fn parse_statements(
        &mut self,
        stop_words: &[&str],
        stop_rbrace: bool,
        end_terminates: bool,
    ) -> Result<Vec<Statement>, TemplateDiagnostic> {
        let mut statements = Vec::new();
        loop {
            let line = self.line();
            let Some(token) = self.next() else {
                return Err(TemplateDiagnostic::new(line, "unexpected end of template"));
            };
            match token.kind {
                TokenKind::RBrace if stop_rbrace => return Ok(statements),
                TokenKind::Word(word) => {
                    let keyword = word.to_ascii_lowercase();
                    if stop_words.contains(&keyword.as_str()) {
                        self.position -= 1;
                        return Ok(statements);
                    }
                    if keyword == "end" {
                        if end_terminates {
                            statements.push(Statement::Terminate);
                            continue;
                        }
                        return Ok(statements);
                    }
                    if keyword == "begin" {
                        return Err(TemplateDiagnostic::new(line, "unexpected begin"));
                    }
                    self.parse_statement(word, line, &mut statements)?;
                }
                TokenKind::LBrace => {
                    self.enter_depth(line)?;
                    let result = self.parse_repeat(&mut statements, line);
                    self.leave_depth();
                    result?;
                }
                other => {
                    return Err(TemplateDiagnostic::new(
                        line,
                        format!("unexpected token {}", other.describe()),
                    ));
                }
            }
        }
    }

    fn parse_repeat(
        &mut self,
        statements: &mut Vec<Statement>,
        line: usize,
    ) -> Result<(), TemplateDiagnostic> {
        let body = self.parse_statements(&[], true, true)?;
        let count = if self.peek_kind() == Some(&TokenKind::LBracket) {
            self.next();
            self.parse_bracket_count(line)?
        } else {
            // A bare { ... } block groups statements and runs once.
            Count::Expr(Expr::Number(1))
        };
        statements.push(Statement::Repeat { body, count, line });
        Ok(())
    }

    fn parse_statement(
        &mut self,
        word: String,
        line: usize,
        statements: &mut Vec<Statement>,
    ) -> Result<(), TemplateDiagnostic> {
        match word.to_ascii_lowercase().as_str() {
            "goto" | "gotoex" => {
                let expression = self.parse_expression()?;
                statements.push(Statement::Goto {
                    expression,
                    relative: word.eq_ignore_ascii_case("goto"),
                    line,
                });
            }
            "move" => {
                let expression = self.parse_expression()?;
                statements.push(Statement::Move { expression, line });
            }
            "section" => {
                let name = self.parse_heading_name("section title")?;
                statements.push(Statement::Section(name));
            }
            "endsection" => statements.push(Statement::EndSection),
            "numbering" => {
                let expression = self.parse_expression()?;
                statements.push(Statement::Numbering { expression, line });
            }
            "ifequal" => statements.push(self.parse_conditional(CondKind::Equal, line)?),
            "ifgreater" => statements.push(self.parse_conditional(CondKind::Greater, line)?),
            "iffound" => statements.push(self.parse_if_found(line)?),
            "if" => statements.push(self.parse_if(line)?),
            "while" => statements.push(self.parse_while(line)?),
            "set" => statements.push(self.parse_assign(line)?),
            "output" | "print" => statements.push(self.parse_output(line)?),
            "struct" => statements.push(self.parse_struct(line)?),
            "union" => statements.push(self.parse_union(line)?),
            "break" => statements.push(Statement::Break),
            "continue" => statements.push(Statement::Continue),
            "read" => {
                // WinHex's own order is `read <name> <count>`; the count-first
                // form `read <count> [title]` is accepted too.
                let count_first = match self.peek_kind() {
                    Some(TokenKind::Word(word)) => parse_number_text(word).is_some(),
                    Some(TokenKind::LParen) => true,
                    _ => false,
                };
                if count_first {
                    let count = self.parse_expression()?;
                    let name = self.parse_title_on_line(line);
                    statements.push(Statement::ReadBytes { count, name, line });
                } else {
                    let name = self.parse_heading_name("read variable name")?;
                    let count = self.parse_expression()?;
                    statements.push(Statement::ReadNamed { name, count, line });
                }
            }
            "readln" => {
                let name = self.parse_heading_name("readln variable name")?;
                statements.push(Statement::ReadLine { name, line });
            }
            "const" => {
                let type_name = self.parse_heading_name("constant type")?;
                let expression = self.parse_expression()?;
                let name = self.parse_title_on_line(line);
                if name.is_empty() {
                    return Err(TemplateDiagnostic::new(
                        line,
                        "const needs a name for the constant",
                    ));
                }
                statements.push(Statement::Const {
                    type_name,
                    name,
                    expression,
                    line,
                });
            }
            "multiple" => {
                let expression = self.parse_expression()?;
                statements.push(Statement::Multiple { expression, line });
            }
            "write" => {
                let data = self.parse_data_operand()?;
                statements.push(Statement::WriteBytes { data, line });
            }
            "find" => {
                let pattern = self.parse_data_operand()?;
                statements.push(Statement::FindBytes { pattern, line });
            }
            "replace" => {
                let pattern = self.parse_data_operand()?;
                let replacement = self.parse_data_operand()?;
                let limit = if self.peek_kind() == Some(&TokenKind::LBracket) {
                    let bracket_line = self.line();
                    self.next();
                    match self.parse_bracket_count(bracket_line)? {
                        Count::Expr(expression) => Some(expression),
                        Count::Unlimited => None,
                    }
                } else {
                    None
                };
                statements.push(Statement::ReplaceBytes {
                    pattern,
                    replacement,
                    limit,
                    line,
                });
            }
            "block" => {
                let start = self.parse_expression()?;
                let end = self.parse_expression()?;
                statements.push(Statement::Block { start, end, line });
            }
            "copy" => statements.push(Statement::CopyBlock { line }),
            "delete" => statements.push(Statement::DeleteBlock { line }),
            "insert" => {
                let data = if self.operand_on_line(line) {
                    Some(self.parse_data_operand()?)
                } else {
                    None
                };
                statements.push(Statement::InsertBytes { data, line });
            }
            "message" => {
                let mut arguments = Vec::new();
                while self.operand_on_line(line) {
                    arguments.push(self.parse_expression()?);
                }
                statements.push(Statement::Message { arguments, line });
            }
            "checksum" => {
                let algorithm = match self.peek_word_lower() {
                    Some(word)
                        if self.peek().map(|token| token.line) == Some(line)
                            && is_checksum_name(&word) =>
                    {
                        self.next();
                        Some(word)
                    }
                    _ => None,
                };
                statements.push(Statement::Checksum { algorithm, line });
            }
            "exitloop" => statements.push(Statement::ExitLoop(line)),
            "exit" => {
                let code = if self.operand_on_line(line)
                    && matches!(
                        self.peek_kind(),
                        Some(TokenKind::Word(_) | TokenKind::LParen)
                    ) {
                    Some(self.parse_expression()?)
                } else {
                    None
                };
                statements.push(match code {
                    Some(code) => Statement::ExitCode {
                        code: Some(code),
                        line,
                    },
                    None => Statement::Exit,
                });
            }
            // Shipped templates contain stray Else/EndIf; ignore them rather
            // than failing the whole template.
            "else" | "endif" | "endwhile" => {}
            _ => self.parse_declaration(word, line, statements)?,
        }
        Ok(())
    }

    fn parse_conditional(
        &mut self,
        kind: CondKind,
        line: usize,
    ) -> Result<Statement, TemplateDiagnostic> {
        let left = self.parse_operand()?;
        let right = self.parse_operand()?;
        self.parse_conditional_tail(kind, line, left, right)
    }

    /// `ifFound` tests whether the last `find` or `replace` succeeded, which
    /// those commands record in `_found`.
    fn parse_if_found(&mut self, line: usize) -> Result<Statement, TemplateDiagnostic> {
        self.parse_conditional_tail(
            CondKind::Equal,
            line,
            Expr::Name("_found".to_string()),
            Expr::Number(1),
        )
    }

    fn parse_conditional_tail(
        &mut self,
        mut kind: CondKind,
        mut line: usize,
        mut left: Expr,
        mut right: Expr,
    ) -> Result<Statement, TemplateDiagnostic> {
        let mut links = Vec::new();
        loop {
            let body = self.parse_statements(&["else", "endif"], false, true)?;
            links.push(Link {
                condition: Some(Condition {
                    kind,
                    left,
                    right,
                    line,
                }),
                body,
            });
            match self.peek_word_lower().as_deref() {
                Some("else") => {
                    self.next();
                    let body = self.parse_statements(
                        &["else", "endif", "ifequal", "ifgreater"],
                        false,
                        true,
                    )?;
                    links.push(Link {
                        condition: None,
                        body,
                    });
                    match self.peek_word_lower().as_deref() {
                        Some("ifequal") => {
                            let token = self.next().expect("peeked token");
                            kind = CondKind::Equal;
                            line = token.line;
                            left = self.parse_operand()?;
                            right = self.parse_operand()?;
                        }
                        Some("ifgreater") => {
                            let token = self.next().expect("peeked token");
                            kind = CondKind::Greater;
                            line = token.line;
                            left = self.parse_operand()?;
                            right = self.parse_operand()?;
                        }
                        Some("endif") => {
                            self.next();
                            break;
                        }
                        // A second else, an end, or anything unrelated:
                        // shipped templates are sloppy about EndIf, so close
                        // the chain and let the caller handle what follows.
                        _ => break,
                    }
                }
                Some("endif") => {
                    self.next();
                    break;
                }
                // `end` stays for the caller; a missing EndIf closes here.
                _ => break,
            }
        }
        Ok(Statement::Conditional(links))
    }

    fn parse_if(&mut self, line: usize) -> Result<Statement, TemplateDiagnostic> {
        let condition = self.parse_expression()?;
        if self.peek_kind() == Some(&TokenKind::LBrace) {
            self.next();
            self.enter_depth(line)?;
            let then_body = self.parse_statements(&[], true, true);
            self.leave_depth();
            let then_body = then_body?;
            let mut else_body = Vec::new();
            if self.peek_word_lower().as_deref() == Some("else") {
                self.next();
                self.expect_lbrace(line)?;
                self.enter_depth(line)?;
                else_body = self.parse_statements(&[], true, true)?;
                self.leave_depth();
            }
            return Ok(Statement::If {
                condition,
                then_body,
                else_body,
                line,
            });
        }
        // Script form: if <expr> ... [else ...] endif
        self.enter_depth(line)?;
        let then_body = self.parse_statements(&["else", "endif"], false, false);
        self.leave_depth();
        let then_body = then_body?;
        let mut else_body = Vec::new();
        if self.peek_word_lower().as_deref() == Some("else") {
            self.next();
            self.enter_depth(line)?;
            else_body = self.parse_statements(&["endif"], false, false)?;
            self.leave_depth();
        }
        if self.peek_word_lower().as_deref() == Some("endif") {
            self.next();
        }
        Ok(Statement::If {
            condition,
            then_body,
            else_body,
            line,
        })
    }

    fn parse_while(&mut self, line: usize) -> Result<Statement, TemplateDiagnostic> {
        let condition = self.parse_expression()?;
        let body = if self.peek_kind() == Some(&TokenKind::LBrace) {
            self.next();
            self.enter_depth(line)?;
            let body = self.parse_statements(&[], true, true);
            self.leave_depth();
            body?
        } else {
            // Script form: while <expr> ... endwhile
            self.enter_depth(line)?;
            let body = self.parse_statements(&["endwhile"], false, false);
            self.leave_depth();
            let body = body?;
            if self.peek_word_lower().as_deref() == Some("endwhile") {
                self.next();
            }
            body
        };
        Ok(Statement::While {
            condition,
            body,
            line,
        })
    }

    /// Whether the next token is on `line` and can start an operand.
    fn operand_on_line(&self, line: usize) -> bool {
        match self.peek() {
            Some(token) => {
                token.line == line
                    && !matches!(&token.kind, TokenKind::Word(word)
                        if is_reserved_word(word) || word.eq_ignore_ascii_case("endwhile"))
            }
            None => false,
        }
    }

    /// An optional title that must share the statement's line, so the next
    /// statement's keyword is never swallowed.
    fn parse_title_on_line(&mut self, line: usize) -> String {
        match self.peek().cloned() {
            Some(Token {
                kind: TokenKind::Quoted(title),
                ..
            }) => {
                self.next();
                title
            }
            Some(Token {
                kind: TokenKind::Word(title),
                line: token_line,
            }) if token_line == line && !is_reserved_word(&title) => {
                self.next();
                title
            }
            _ => String::new(),
        }
    }

    fn parse_assign(&mut self, line: usize) -> Result<Statement, TemplateDiagnostic> {
        let name = match self.next() {
            Some(Token {
                kind: TokenKind::Word(name),
                ..
            })
            | Some(Token {
                kind: TokenKind::Quoted(name),
                ..
            }) => name,
            Some(other) => {
                return Err(TemplateDiagnostic::new(
                    other.line,
                    format!(
                        "expected a variable name after set, found {}",
                        other.kind.describe()
                    ),
                ));
            }
            None => {
                return Err(TemplateDiagnostic::new(
                    line,
                    "expected a variable name after set",
                ));
            }
        };
        match self.next() {
            Some(Token {
                kind: TokenKind::Word(operator),
                ..
            }) if operator == "=" || operator == ":=" => {}
            Some(other) => {
                return Err(TemplateDiagnostic::new(
                    other.line,
                    format!(
                        "expected '=' after set {name:?}, found {}",
                        other.kind.describe()
                    ),
                ));
            }
            None => {
                return Err(TemplateDiagnostic::new(
                    line,
                    format!("expected '=' after set {name:?}"),
                ));
            }
        }
        let expression = self.parse_expression()?;
        Ok(Statement::Assign {
            name,
            expression,
            line,
        })
    }

    fn parse_output(&mut self, line: usize) -> Result<Statement, TemplateDiagnostic> {
        let expression = self.parse_expression()?;
        // A title must be on the same line as the expression, so the next
        // statement's first word is not swallowed.
        let expression_line = self.last_line;
        let name = match self.peek().cloned() {
            Some(Token {
                kind: TokenKind::Quoted(title),
                ..
            }) => {
                self.next();
                title
            }
            Some(Token {
                kind: TokenKind::Word(title),
                line,
            }) if line == expression_line && !is_reserved_word(&title) => {
                self.next();
                title
            }
            _ => String::new(),
        };
        Ok(Statement::Output {
            expression,
            name,
            line,
        })
    }

    fn parse_struct(&mut self, line: usize) -> Result<Statement, TemplateDiagnostic> {
        let name = self.parse_heading_name("struct title")?;
        self.expect_lbrace(line)?;
        self.enter_depth(line)?;
        let body = self.parse_statements(&[], true, true);
        self.leave_depth();
        let statement = Statement::Struct { name, body: body? };
        if self.peek_kind() == Some(&TokenKind::LBracket) {
            let bracket_line = self.line();
            self.next();
            let count = self.parse_bracket_count(bracket_line)?;
            return Ok(Statement::Repeat {
                body: vec![statement],
                count,
                line,
            });
        }
        Ok(statement)
    }

    fn parse_union(&mut self, line: usize) -> Result<Statement, TemplateDiagnostic> {
        let name = self.parse_heading_name("union title")?;
        self.expect_lbrace(line)?;
        self.enter_depth(line)?;
        let body = self.parse_statements(&[], true, true);
        self.leave_depth();
        Ok(Statement::Union { name, body: body? })
    }

    fn expect_lbrace(&mut self, line: usize) -> Result<(), TemplateDiagnostic> {
        match self.next() {
            Some(Token {
                kind: TokenKind::LBrace,
                ..
            }) => Ok(()),
            Some(other) => Err(TemplateDiagnostic::new(
                other.line,
                format!("expected '{{', found {}", other.kind.describe()),
            )),
            None => Err(TemplateDiagnostic::new(line, "expected '{'")),
        }
    }

    fn parse_operand(&mut self) -> Result<Expr, TemplateDiagnostic> {
        self.enter_depth(self.line())?;
        let result = self.parse_operand_inner();
        self.leave_depth();
        result
    }

    fn parse_operand_inner(&mut self) -> Result<Expr, TemplateDiagnostic> {
        let line = self.line();
        let Some(token) = self.next() else {
            return Err(TemplateDiagnostic::new(line, "expected an operand"));
        };
        match token.kind {
            TokenKind::Quoted(text) => Ok(Expr::Quoted(text)),
            TokenKind::Word(word) => {
                if let Some(hex) = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
                    let bytes = parse_hex_text(hex)
                        .map_err(|message| TemplateDiagnostic::new(token.line, message))?;
                    Ok(Expr::HexBytes(bytes))
                } else if let Some(number) = parse_number_text(&word) {
                    Ok(Expr::Number(number))
                } else {
                    Ok(Expr::Name(word))
                }
            }
            TokenKind::Minus => Ok(Expr::Neg(Box::new(self.parse_operand()?))),
            TokenKind::LParen => {
                let expression = self.parse_expression()?;
                self.expect_rparen()?;
                Ok(expression)
            }
            other => Err(TemplateDiagnostic::new(
                token.line,
                format!("expected an operand, found {}", other.describe()),
            )),
        }
    }

    /// A data operand: a lone `0x...` literal stays raw bytes (WinHex hex
    /// notation), everything else is an expression.
    fn parse_data_operand(&mut self) -> Result<Expr, TemplateDiagnostic> {
        let hex_word = match self.peek().cloned() {
            Some(Token {
                kind: TokenKind::Word(word),
                ..
            }) if word.starts_with("0x") || word.starts_with("0X") => Some(word),
            _ => None,
        };
        if let Some(word) = hex_word {
            let next_is_operator = self.tokens.get(self.position + 1).is_some_and(|token| {
                matches!(
                    token.kind,
                    TokenKind::Plus
                        | TokenKind::Minus
                        | TokenKind::Star
                        | TokenKind::Slash
                        | TokenKind::Percent
                        | TokenKind::Amp
                        | TokenKind::Pipe
                        | TokenKind::Caret
                ) || matches!(&token.kind, TokenKind::Word(word) if matches!(
                    word.to_ascii_lowercase().as_str(),
                    "==" | "=" | "!=" | "<>" | "<" | "<=" | ">" | ">=" | "<<" | ">>" | "?"
                ))
            });
            if !next_is_operator {
                self.next();
                let digits = word
                    .strip_prefix("0x")
                    .or_else(|| word.strip_prefix("0X"))
                    .unwrap_or(&word);
                let bytes = parse_hex_text(digits)
                    .map_err(|message| TemplateDiagnostic::new(self.last_line, message))?;
                return Ok(Expr::HexBytes(bytes));
            }
        }
        self.parse_expression()
    }

    fn parse_expression(&mut self) -> Result<Expr, TemplateDiagnostic> {
        self.enter_depth(self.line())?;
        let result = self.parse_ternary();
        self.leave_depth();
        result
    }

    fn parse_ternary(&mut self) -> Result<Expr, TemplateDiagnostic> {
        let condition = self.parse_binary(0)?;
        if self.peek_word_lower().as_deref() == Some("?") {
            self.next();
            let then_value = self.parse_expression()?;
            if self.peek_word_lower().as_deref() != Some(":") {
                return Err(TemplateDiagnostic::new(
                    self.line(),
                    "expected ':' in a conditional expression",
                ));
            }
            self.next();
            let else_value = self.parse_expression()?;
            return Ok(Expr::Ternary(
                Box::new(condition),
                Box::new(then_value),
                Box::new(else_value),
            ));
        }
        Ok(condition)
    }

    fn parse_binary(&mut self, min_precedence: u8) -> Result<Expr, TemplateDiagnostic> {
        let mut left = self.parse_unary()?;
        while let Some((operator, precedence, tokens)) = self.peek_binary_operator() {
            if precedence < min_precedence {
                break;
            }
            for _ in 0..tokens {
                self.next();
            }
            let right = self.parse_binary(precedence + 1)?;
            left = Expr::Binary(Box::new(left), operator, Box::new(right));
        }
        Ok(left)
    }

    fn peek_second(&self) -> Option<&TokenKind> {
        self.tokens.get(self.position + 1).map(|token| &token.kind)
    }

    /// The operator at the cursor, its precedence and how many tokens it
    /// spans (`&&` and `||` arrive as two tokens).
    fn peek_binary_operator(&self) -> Option<(BinOp, u8, usize)> {
        let (operator, precedence, tokens) = match self.peek_kind()? {
            TokenKind::Pipe => {
                if self.peek_second() == Some(&TokenKind::Pipe) {
                    (BinOp::LogicalOr, 0, 2)
                } else {
                    (BinOp::Or, 3, 1)
                }
            }
            TokenKind::Amp => {
                if self.peek_second() == Some(&TokenKind::Amp) {
                    (BinOp::LogicalAnd, 1, 2)
                } else {
                    (BinOp::And, 5, 1)
                }
            }
            TokenKind::Caret => (BinOp::Xor, 4, 1),
            TokenKind::Plus => (BinOp::Add, 7, 1),
            TokenKind::Minus => (BinOp::Sub, 7, 1),
            TokenKind::Star => (BinOp::Mul, 8, 1),
            TokenKind::Slash => (BinOp::Div, 8, 1),
            TokenKind::Percent => (BinOp::Rem, 8, 1),
            // Comparisons are written as words, so `x < 10` needs spaces.
            TokenKind::Word(word) => match word.to_ascii_lowercase().as_str() {
                "==" | "=" => (BinOp::Equal, 2, 1),
                "!=" | "<>" => (BinOp::NotEqual, 2, 1),
                "<" => (BinOp::Less, 2, 1),
                "<=" => (BinOp::LessEqual, 2, 1),
                ">" => (BinOp::Greater, 2, 1),
                ">=" => (BinOp::GreaterEqual, 2, 1),
                "<<" => (BinOp::Shl, 6, 1),
                ">>" => (BinOp::Shr, 6, 1),
                _ => return None,
            },
            _ => return None,
        };
        Some((operator, precedence, tokens))
    }

    fn parse_unary(&mut self) -> Result<Expr, TemplateDiagnostic> {
        self.enter_depth(self.line())?;
        let result = self.parse_unary_inner();
        self.leave_depth();
        result
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, TemplateDiagnostic> {
        match self.peek_kind() {
            Some(TokenKind::Minus) => {
                self.next();
                Ok(Expr::Neg(Box::new(self.parse_unary()?)))
            }
            Some(TokenKind::Plus) => {
                self.next();
                self.parse_unary()
            }
            Some(TokenKind::Word(word)) if word == "!" => {
                self.next();
                Ok(Expr::Not(Box::new(self.parse_unary()?)))
            }
            Some(TokenKind::Word(word)) if word == "~" => {
                // In WinHex template formulas `~` is the repetition counter
                // (e.g. `goto (126+~*25)`), while in scripts `~x` is bitwise
                // not. Follow it with an operand only when one follows.
                self.next();
                if self.starts_operand() {
                    Ok(Expr::BitNot(Box::new(self.parse_unary()?)))
                } else {
                    Ok(Expr::Name("~".to_string()))
                }
            }
            _ => self.parse_primary(),
        }
    }

    /// Whether the next token can start an operand, as opposed to a binary
    /// operator, a closing bracket or the end of the template.
    fn starts_operand(&self) -> bool {
        match self.peek_kind() {
            Some(TokenKind::Word(word)) => !matches!(
                word.to_ascii_lowercase().as_str(),
                "==" | "=" | "!=" | "<>" | "<" | "<=" | ">" | ">=" | "<<" | ">>" | "?" | ":"
            ),
            Some(TokenKind::Quoted(_)) | Some(TokenKind::LParen) => true,
            Some(TokenKind::Minus) | Some(TokenKind::Plus) => true,
            _ => false,
        }
    }

    fn word_operand(text: &str) -> Expr {
        match parse_number_text(text) {
            Some(number) => Expr::Number(number),
            None => Expr::Name(text.to_string()),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, TemplateDiagnostic> {
        let line = self.line();
        let Some(token) = self.next() else {
            return Err(TemplateDiagnostic::new(line, "expected a value"));
        };
        match token.kind {
            TokenKind::Word(word) => {
                // The lexer keeps `!x` and `~x` in one word.
                if let Some(rest) = word.strip_prefix('!')
                    && !rest.is_empty()
                {
                    return Ok(Expr::Not(Box::new(Self::word_operand(rest))));
                }
                if let Some(rest) = word.strip_prefix('~')
                    && !rest.is_empty()
                {
                    return Ok(Expr::BitNot(Box::new(Self::word_operand(rest))));
                }
                if let Some(number) = parse_number_text(&word) {
                    return Ok(Expr::Number(number));
                }
                if self.peek_kind() == Some(&TokenKind::LParen) {
                    self.next();
                    let mut arguments = Vec::new();
                    if self.peek_kind() != Some(&TokenKind::RParen) {
                        loop {
                            arguments.push(self.parse_expression()?);
                            if self.peek_kind() == Some(&TokenKind::Comma) {
                                self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect_rparen()?;
                    return Ok(Expr::Call(word, arguments));
                }
                Ok(Expr::Name(word))
            }
            TokenKind::Quoted(text) => Ok(Expr::Quoted(text)),
            TokenKind::LParen => {
                let expression = self.parse_expression()?;
                self.expect_rparen()?;
                Ok(expression)
            }
            other => Err(TemplateDiagnostic::new(
                token.line,
                format!("expected a value, found {}", other.describe()),
            )),
        }
    }

    fn expect_rparen(&mut self) -> Result<(), TemplateDiagnostic> {
        match self.next() {
            Some(Token {
                kind: TokenKind::RParen,
                ..
            }) => Ok(()),
            Some(other) => Err(TemplateDiagnostic::new(
                other.line,
                format!("expected ')', found {}", other.kind.describe()),
            )),
            None => Err(TemplateDiagnostic::new(self.last_line, "missing ')'")),
        }
    }

    fn parse_bracket_count(&mut self, line: usize) -> Result<Count, TemplateDiagnostic> {
        let mut pieces = Vec::new();
        loop {
            let Some(token) = self.next() else {
                return Err(TemplateDiagnostic::new(line, "missing ']'"));
            };
            match token.kind {
                TokenKind::RBracket => break,
                TokenKind::LBracket => {
                    return Err(TemplateDiagnostic::new(
                        token.line,
                        "nested '[' in a repetition count",
                    ));
                }
                kind => pieces.push(kind),
            }
        }
        if pieces.is_empty() {
            return Err(TemplateDiagnostic::new(line, "empty repetition count"));
        }
        if pieces.len() == 1
            && let TokenKind::Word(word) = &pieces[0]
            && word.eq_ignore_ascii_case("unlimited")
        {
            return Ok(Count::Unlimited);
        }
        if pieces
            .iter()
            .all(|piece| matches!(piece, TokenKind::Word(_) | TokenKind::Quoted(_)))
            && !pieces.iter().any(|piece| match piece {
                TokenKind::Word(word) => matches!(
                    word.to_ascii_lowercase().as_str(),
                    "=" | "==" | "!=" | "<>" | "<" | "<=" | ">" | ">="
                ),
                _ => false,
            })
        {
            let text = pieces
                .iter()
                .map(|piece| match piece {
                    TokenKind::Word(word) => word.clone(),
                    TokenKind::Quoted(text) => text.clone(),
                    _ => String::new(),
                })
                .collect::<Vec<_>>()
                .join(" ");
            return Ok(Count::Expr(match parse_number_text(&text) {
                Some(number) => Expr::Number(number),
                None => Expr::Name(text),
            }));
        }
        let tokens: Vec<Token> = pieces
            .iter()
            .map(|kind| Token {
                kind: kind.clone(),
                line,
            })
            .collect();
        let mut sub = Parser::new(tokens);
        match sub.parse_expression() {
            Ok(expression) if sub.peek().is_none() => Ok(Count::Expr(expression)),
            // WinHex accepts an arbitrary variable name here, and titles may
            // contain parentheses (e.g. char[卷状态(活动)长度]). Keep the text
            // as one name rather than rejecting the template.
            _ => Ok(Count::Expr(Expr::Name(pieces_to_name(&pieces)))),
        }
    }

    fn parse_count_operand(&mut self, what: &str) -> Result<Expr, TemplateDiagnostic> {
        let line = self.line();
        let Some(token) = self.next() else {
            return Err(TemplateDiagnostic::new(line, format!("expected {what}")));
        };
        match token.kind {
            TokenKind::Word(word) => match parse_number_text(&word) {
                Some(number) => Ok(Expr::Number(number)),
                None => Ok(Expr::Name(word)),
            },
            TokenKind::Quoted(text) => Ok(Expr::Name(text)),
            TokenKind::LParen => {
                let expression = self.parse_expression()?;
                self.expect_rparen()?;
                Ok(expression)
            }
            TokenKind::Minus => Ok(Expr::Neg(Box::new(self.parse_count_operand(what)?))),
            other => Err(TemplateDiagnostic::new(
                token.line,
                format!("expected {what}, found {}", other.describe()),
            )),
        }
    }

    fn parse_optional_title(&mut self) -> String {
        match self.peek().cloned() {
            Some(Token {
                kind: TokenKind::Quoted(title),
                ..
            }) => {
                self.next();
                title
            }
            Some(Token {
                kind: TokenKind::Word(title),
                ..
            }) if !is_reserved_word(&title) => {
                self.next();
                title
            }
            // Shipped templates also write a title in parentheses, e.g.
            // (Unused). Only plain words count; an expression like (len*2)
            // is left for its own parser.
            Some(Token {
                kind: TokenKind::LParen,
                ..
            }) => {
                let saved_position = self.position;
                let saved_line = self.last_line;
                self.next();
                let mut pieces = Vec::new();
                loop {
                    match self.next() {
                        Some(Token {
                            kind: TokenKind::RParen,
                            ..
                        }) => break,
                        Some(Token {
                            kind: TokenKind::Word(piece),
                            ..
                        })
                        | Some(Token {
                            kind: TokenKind::Quoted(piece),
                            ..
                        }) => pieces.push(piece),
                        _ => {
                            self.position = saved_position;
                            self.last_line = saved_line;
                            return String::new();
                        }
                    }
                }
                pieces.join(" ")
            }
            _ => String::new(),
        }
    }

    fn parse_declaration(
        &mut self,
        first: String,
        line: usize,
        statements: &mut Vec<Statement>,
    ) -> Result<(), TemplateDiagnostic> {
        let mut word = first;
        let mut big_endian = None;
        let mut base = None;
        let mut code_page = None;
        let mut hidden = false;
        loop {
            match word.to_ascii_lowercase().as_str() {
                "big-endian" => big_endian = Some(true),
                "little-endian" => big_endian = Some(false),
                "hexadecimal" => base = Some(NumberBase::Hexadecimal),
                "decimal" => base = Some(NumberBase::Decimal),
                "octal" => base = Some(NumberBase::Octal),
                "read-only" | "read-write" | "local" => {}
                "hidden" => hidden = true,
                "cp1252" | "ansi" => code_page = Some(TextEncoding::Windows1252),
                "cp437" | "oem" => code_page = Some(TextEncoding::ExtendedAscii),
                "cp037" | "ebcdic" => code_page = Some(TextEncoding::Ebcdic),
                "latin1" => code_page = Some(TextEncoding::Latin1),
                "latin9" => code_page = Some(TextEncoding::Latin9),
                "utf8" => code_page = Some(TextEncoding::Utf8),
                "utf16" | "unicode" | "utf16le" => code_page = Some(TextEncoding::Utf16Le),
                "utf16be" => code_page = Some(TextEncoding::Utf16Be),
                "utf32le" => code_page = Some(TextEncoding::Utf32Le),
                "utf32be" => code_page = Some(TextEncoding::Utf32Be),
                _ => break,
            }
            let Some(token) = self.next() else {
                return Err(TemplateDiagnostic::new(
                    line,
                    "missing type after modifiers",
                ));
            };
            match token.kind {
                TokenKind::Word(next) => word = next,
                other => {
                    return Err(TemplateDiagnostic::new(
                        token.line,
                        format!("expected a type, found {}", other.describe()),
                    ));
                }
            }
        }

        let type_word = word;
        let lower = type_word.to_ascii_lowercase();
        let mut inline_count = None;
        if self.peek_kind() == Some(&TokenKind::LBracket) {
            let bracket_line = self.line();
            self.next();
            inline_count = Some(self.parse_bracket_count(bracket_line)?);
        }

        let kind = match lower.as_str() {
            "int8" => ReadKind::Int {
                signed: true,
                bytes: 1,
            },
            "uint8" | "byte" => ReadKind::Int {
                signed: false,
                bytes: 1,
            },
            "boole8" | "boolean" => ReadKind::Boolean { bytes: 1 },
            "int16" => ReadKind::Int {
                signed: true,
                bytes: 2,
            },
            "uint16" => ReadKind::Int {
                signed: false,
                bytes: 2,
            },
            "boole16" => ReadKind::Boolean { bytes: 2 },
            "int24" => ReadKind::Int {
                signed: true,
                bytes: 3,
            },
            "uint24" => ReadKind::Int {
                signed: false,
                bytes: 3,
            },
            "int32" => ReadKind::Int {
                signed: true,
                bytes: 4,
            },
            "uint32" => ReadKind::Int {
                signed: false,
                bytes: 4,
            },
            "boole32" => ReadKind::Boolean { bytes: 4 },
            "int48" => ReadKind::Int {
                signed: true,
                bytes: 6,
            },
            "uint48" => ReadKind::Int {
                signed: false,
                bytes: 6,
            },
            "int64" => ReadKind::Int {
                signed: true,
                bytes: 8,
            },
            "uint64" => ReadKind::Int {
                signed: false,
                bytes: 8,
            },
            "varint" => ReadKind::VarInt,
            "hex" => ReadKind::Hex(self.take_inline_size(&mut inline_count, line, "hex size")?),
            "char" | "char16" => {
                let wide = lower == "char16";
                // A bare `char` is one character, as in WinHex; a count makes
                // it a string.
                let count = match inline_count.take() {
                    Some(Count::Expr(expression)) => expression,
                    Some(Count::Unlimited) => {
                        return Err(TemplateDiagnostic::new(
                            line,
                            "unlimited is not a valid type size",
                        ));
                    }
                    None => Expr::Number(1),
                };
                ReadKind::Char { count, wide }
            }
            "string" | "string16" => {
                let wide = lower == "string16";
                ReadKind::String {
                    count: self.take_inline_size(&mut inline_count, line, "string size")?,
                    wide,
                }
            }
            "zstring" | "zstring16" => ReadKind::ZString {
                wide: lower == "zstring16",
            },
            "uint_flex" => ReadKind::UintFlex(self.parse_bits_parameter(line)?),
            "bitfield" | "bit_field" => {
                let (high, low) = self.parse_bit_range(line)?;
                ReadKind::BitField { high, low }
            }
            "binary" => {
                let bits = match inline_count.take() {
                    Some(Count::Expr(expression)) => expression,
                    Some(Count::Unlimited) => {
                        return Err(TemplateDiagnostic::new(
                            line,
                            "unlimited is not a valid binary size",
                        ));
                    }
                    None => Expr::Number(8),
                };
                ReadKind::Binary { bits }
            }
            "guid" => ReadKind::Guid,
            "float" | "single" | "real" => ReadKind::Float { bytes: 4 },
            "double" => ReadKind::Float { bytes: 8 },
            "longdouble" | "extended" => ReadKind::Float { bytes: 10 },
            "dosdatetime" => ReadKind::DosDateTime,
            "appledatetime" | "macdatetime" => ReadKind::AppleDateTime,
            "filetime" => ReadKind::FileTime,
            "oletime" | "oledatetime" => ReadKind::OleDateTime,
            "sqltime" | "sqldatetime" => ReadKind::SqlDateTime,
            "unixtime" | "unixdatetime" | "time_t" => ReadKind::UnixDateTime,
            "javatime" | "javadatetime" => ReadKind::JavaDateTime,
            _ => {
                // Unknown type: report it during evaluation and skip the rest
                // of its line so one bad declaration does not cascade.
                self.skip_line(line);
                self.unsupported.push(TemplateDiagnostic::new(
                    line,
                    format!("unsupported command or type {type_word:?}"),
                ));
                statements.push(Statement::Unsupported {
                    line,
                    text: type_word,
                });
                return Ok(());
            }
        };

        let mut array: Option<Count> = inline_count.take();

        let mut name = self.parse_optional_title();
        let (color, comment) = self.parse_hints();
        if self.peek_kind() == Some(&TokenKind::LBracket) {
            let bracket_line = self.line();
            self.next();
            let count = self.parse_bracket_count(bracket_line)?;
            if array.is_some() {
                self.skip_line(line);
                let text = format!(
                    "multi-dimensional array {}",
                    if name.is_empty() { &type_word } else { &name }
                );
                self.unsupported
                    .push(TemplateDiagnostic::new(line, text.clone()));
                statements.push(Statement::Unsupported { line, text });
                return Ok(());
            }
            array = Some(count);
        }
        if name.is_empty() {
            self.anonymous += 1;
            name = format!("_anon_{}", self.anonymous);
        }

        statements.push(Statement::Read(ReadDecl {
            line,
            type_name: type_word,
            kind,
            name,
            big_endian,
            base,
            code_page,
            hidden,
            color,
            comment,
            array,
        }));
        Ok(())
    }

    fn take_inline_size(
        &mut self,
        inline: &mut Option<Count>,
        line: usize,
        what: &str,
    ) -> Result<Expr, TemplateDiagnostic> {
        match inline.take() {
            Some(Count::Expr(expression)) => Ok(expression),
            Some(Count::Unlimited) => Err(TemplateDiagnostic::new(
                line,
                "unlimited is not a valid type size",
            )),
            None => self.parse_count_operand(what),
        }
    }

    /// Optional `color=<name>` and `comment="..."` hints after a field title.
    fn parse_hints(&mut self) -> (Option<String>, Option<String>) {
        let mut color = None;
        let mut comment = None;
        while let Some(Token {
            kind: TokenKind::Word(word),
            ..
        }) = self.peek().cloned()
        {
            let lower = word.to_ascii_lowercase();
            if lower == "color" || lower.starts_with("color=") {
                self.next();
                let value = match lower.strip_prefix("color=") {
                    Some(value) if !value.is_empty() => Some(value.to_string()),
                    _ => self.parse_hint_value(),
                };
                if let Some(value) = value {
                    color = Some(value.to_ascii_lowercase());
                }
                continue;
            }
            if lower == "comment" || lower.starts_with("comment=") {
                self.next();
                let value = match lower.strip_prefix("comment=") {
                    Some(value) if !value.is_empty() => Some(value.to_string()),
                    _ => self.parse_hint_value(),
                };
                if let Some(value) = value {
                    comment = Some(value);
                }
                continue;
            }
            break;
        }
        (color, comment)
    }

    fn parse_hint_value(&mut self) -> Option<String> {
        match self.peek().cloned() {
            Some(Token {
                kind: TokenKind::Word(value),
                ..
            })
            | Some(Token {
                kind: TokenKind::Quoted(value),
                ..
            }) => {
                self.next();
                Some(value)
            }
            _ => None,
        }
    }

    /// A `bitfield` range such as `"7:4"` or a single bit number.
    fn parse_bit_range(&mut self, line: usize) -> Result<(u8, u8), TemplateDiagnostic> {
        let text = match self.next() {
            Some(Token {
                kind: TokenKind::Quoted(text),
                ..
            })
            | Some(Token {
                kind: TokenKind::Word(text),
                ..
            }) => text,
            _ => {
                return Err(TemplateDiagnostic::new(
                    line,
                    "bitfield needs a bit range like \"7:4\"",
                ));
            }
        };
        let parse = |part: &str| -> Result<u8, TemplateDiagnostic> {
            let part = part.trim();
            part.parse::<u8>().map_err(|_| {
                TemplateDiagnostic::new(line, format!("invalid bit number {part:?} in bitfield"))
            })
        };
        let (first, second) = match text.split_once(':') {
            Some((first, second)) => (parse(first)?, parse(second)?),
            None => {
                let bit = parse(&text)?;
                (bit, bit)
            }
        };
        let (high, low) = if first >= second {
            (first, second)
        } else {
            (second, first)
        };
        if high > 31 {
            return Err(TemplateDiagnostic::new(
                line,
                format!("bit {high} is outside the 32-bit range of bitfield"),
            ));
        }
        Ok((high, low))
    }

    fn parse_bits_parameter(&mut self, line: usize) -> Result<Vec<u8>, TemplateDiagnostic> {
        let text = match self.next() {
            Some(Token {
                kind: TokenKind::Quoted(text),
                ..
            })
            | Some(Token {
                kind: TokenKind::Word(text),
                ..
            }) => text,
            _ => {
                return Err(TemplateDiagnostic::new(
                    line,
                    "uint_flex needs a quoted bit list",
                ));
            }
        };
        let mut bits = Vec::new();
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(TemplateDiagnostic::new(
                    line,
                    "empty bit number in uint_flex",
                ));
            }
            let bit: u8 = part.parse().map_err(|_| {
                TemplateDiagnostic::new(line, format!("invalid bit number {part:?} in uint_flex"))
            })?;
            if bit > 31 {
                return Err(TemplateDiagnostic::new(
                    line,
                    format!("bit {bit} is outside the 32-bit range of uint_flex"),
                ));
            }
            bits.push(bit);
        }
        if bits.is_empty() {
            return Err(TemplateDiagnostic::new(line, "empty uint_flex bit list"));
        }
        Ok(bits)
    }

    /// Skip the rest of `line`, keeping bracket groups balanced.
    fn skip_line(&mut self, line: usize) {
        let mut bracket_depth = 0usize;
        while let Some(token) = self.peek() {
            if token.line != line && bracket_depth == 0 {
                break;
            }
            match &token.kind {
                TokenKind::LBrace | TokenKind::RBrace if bracket_depth == 0 => break,
                TokenKind::LBracket => bracket_depth += 1,
                TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
                _ => {}
            }
            self.next();
        }
    }
}

impl WinHexTemplate {
    /// Parse a WinHex/X-Ways `.tpl` source.
    pub fn parse(source: &str) -> Result<Self, TemplateDiagnostic> {
        let source = source.strip_prefix('\u{feff}').unwrap_or(source);
        if source.len() > MAX_TEMPLATE_SOURCE {
            return Err(TemplateDiagnostic::new(
                1,
                format!("template source exceeds {MAX_TEMPLATE_SOURCE} bytes"),
            ));
        }
        Parser::new(lex(source)?).parse_template()
    }

    fn new_state<'a>(&self, data: &'a [u8]) -> EvalState<'a> {
        let start = self.fixed_start.unwrap_or(0);
        let base = if self.hexadecimal {
            NumberBase::Hexadecimal
        } else if self.octal {
            NumberBase::Octal
        } else {
            NumberBase::Decimal
        };
        let mut globals = HashMap::new();
        // Predefined constants (manual, Appendix A). A template may use them
        // like any other variable, and `set` can override them.
        globals.insert("bytes_per_sector".to_string(), Value::Int(512));
        globals.insert("bytes_per_cluster".to_string(), Value::Int(512));
        globals.insert("bytes_per_record".to_string(), Value::Int(512));
        globals.insert("base_offset".to_string(), Value::Int(start as i128));
        globals.insert("_found".to_string(), Value::Int(0));
        globals.insert("_replaced".to_string(), Value::Int(0));
        EvalState {
            data,
            work: None,
            start,
            cursor: start,
            big_endian: self.big_endian,
            base,
            numbering: 0,
            sections: Vec::new(),
            scopes: vec![globals],
            fields: Vec::new(),
            errors: Vec::new(),
            outcome: ScriptOutcome::default(),
            clipboard: Vec::new(),
            block: None,
            edit_bytes: 0,
            loop_budget: MAX_LOOP_ITERATIONS,
            loop_depth: 0,
            version: 0,
            retained: 0,
            record_size: self.multiple_size,
        }
    }

    fn check_requirements(&self, state: &mut EvalState<'_>, data: &[u8]) -> bool {
        for requirement in &self.requires {
            let expected = &requirement.bytes;
            let matches = requirement
                .offset
                .checked_add(expected.len())
                .map(|end| end <= data.len() && data[requirement.offset..end] == expected[..])
                .unwrap_or(false);
            if !matches {
                state.errors.push(format!(
                    "data does not match the template's requires at offset 0x{:X} (expected {})",
                    requirement.offset,
                    format_hex(expected)
                ));
                return false;
            }
        }
        true
    }

    /// Interpret the template over `data`.
    ///
    /// `requires` checks run first: on a mismatch nothing is evaluated and the
    /// error names the offset. Otherwise every statement is executed with
    /// checked positions, and anything that cannot be read or understood is
    /// collected in [`Evaluation::errors`].
    pub fn evaluate(&self, data: &[u8]) -> Evaluation {
        let mut state = self.new_state(data);
        if !self.check_requirements(&mut state, data) {
            return state.finish();
        }
        state.run(&self.body);
        state.finish()
    }

    /// Interpret the template as a script and return its side effects too.
    ///
    /// Edits (`write`, `insert`, `delete`, `replace`) are recorded in
    /// [`ScriptOutcome::edits`] against a private working copy, never applied
    /// to `data` itself.
    pub fn evaluate_script(&self, data: &[u8]) -> ScriptRun {
        let mut state = self.new_state(data);
        if !self.check_requirements(&mut state, data) {
            return state.finish_script();
        }
        state.run(&self.body);
        state.finish_script()
    }

    /// Interpret the script and apply its recorded edits through the
    /// [`Document`] API. The document is only changed when evaluation had no
    /// errors.
    pub fn run_script(&self, document: &mut Document) -> ScriptRun {
        let data = document.bytes().to_vec();
        let mut run = self.evaluate_script(&data);
        if run.evaluation.errors.is_empty()
            && let Err(error) = run.outcome.apply(document)
        {
            run.evaluation.errors.push(error.to_string());
        }
        run
    }
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Int(i128),
    Bytes(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Normal,
    Break,
    Continue,
    Terminate,
    Failed(ReadFailure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadFailure {
    /// The requested bytes are not in the buffer (also used for oversized
    /// fields).
    OutOfData,
    /// The declaration itself could not be resolved (unknown variable,
    /// negative size, division by zero, ...).
    Invalid,
}

struct EvalState<'a> {
    data: &'a [u8],
    /// Working copy for scripts that edit; made on the first edit.
    work: Option<Vec<u8>>,
    start: usize,
    cursor: usize,
    big_endian: bool,
    base: NumberBase,
    numbering: i64,
    sections: Vec<String>,
    /// Variable scopes, outermost first. Fields read from the document go
    /// into the outermost scope so later statements always see them; `set`
    /// updates the nearest binding and otherwise defines a block-local.
    scopes: Vec<HashMap<String, Value>>,
    fields: Vec<EvaluatedField>,
    errors: Vec<String>,
    outcome: ScriptOutcome,
    clipboard: Vec<u8>,
    block: Option<(usize, usize)>,
    /// Inserted bytes recorded so far, bounded by [`MAX_SCRIPT_EDIT_BYTES`].
    edit_bytes: usize,
    /// Iterations left across all loops, so nested loops cannot multiply the
    /// per-loop cap into unbounded work.
    loop_budget: usize,
    /// How many repetitions enclose the current statement.
    loop_depth: usize,
    /// Bumped whenever a variable changes, for loop progress detection.
    version: u64,
    /// Bytes held by field names and values, bounded by [`MAX_RETAINED_BYTES`].
    retained: usize,
    /// The record size for `multiple`, from the header or the body.
    record_size: Option<usize>,
}

fn name_key(name: &str) -> String {
    name.to_lowercase()
}

impl EvalState<'_> {
    fn finish(self) -> Evaluation {
        Evaluation {
            fields: self.fields,
            errors: self.errors,
            record_size: self.record_size,
        }
    }

    fn finish_script(self) -> ScriptRun {
        ScriptRun {
            evaluation: Evaluation {
                fields: self.fields,
                errors: self.errors,
                record_size: self.record_size,
            },
            outcome: self.outcome,
        }
    }

    fn error(&mut self, line: usize, message: impl Into<String>) {
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(format!("line {line}: {}", message.into()));
        } else if self.errors.len() == MAX_ERRORS {
            self.errors.push("further errors omitted".to_string());
        }
    }

    fn expand(&self, name: &str) -> String {
        if name.contains('~') {
            name.replace('~', &self.numbering.to_string())
        } else {
            name.to_string()
        }
    }

    /// The document as the script currently sees it, edits included.
    fn bytes(&self) -> &[u8] {
        self.work.as_deref().unwrap_or(self.data)
    }

    fn lookup_key(&self, key: &str) -> Option<Value> {
        for scope in self.scopes.iter().rev() {
            if let Some(value) = scope.get(key) {
                return Some(value.clone());
            }
        }
        None
    }

    fn lookup(&self, name: &str) -> Option<Value> {
        if name == "~" {
            return Some(Value::Int(i128::from(self.numbering)));
        }
        if let Some(value) = self.lookup_key(&name_key(name)) {
            return Some(value);
        }
        let expanded = self.expand(name);
        if expanded != name {
            return self.lookup_key(&name_key(&expanded));
        }
        None
    }

    /// Define a variable in the outermost scope: document fields stay
    /// visible after the block that read them.
    fn define_global(&mut self, name: &str, value: Value) {
        self.version = self.version.wrapping_add(1);
        if let Some(scope) = self.scopes.first_mut() {
            scope.insert(name_key(name), value);
        }
    }

    /// Update the nearest binding, or define a block-local variable.
    fn assign(&mut self, name: &str, value: Value) {
        self.version = self.version.wrapping_add(1);
        let key = name_key(name);
        for scope in self.scopes.iter_mut().rev() {
            if let Some(slot) = scope.get_mut(&key) {
                *slot = value;
                return;
            }
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(key, value);
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    fn current_section(&self) -> String {
        self.sections.last().cloned().unwrap_or_default()
    }

    fn run(&mut self, statements: &[Statement]) -> Flow {
        for statement in statements {
            let flow = self.exec(statement);
            if flow != Flow::Normal {
                return flow;
            }
        }
        Flow::Normal
    }

    fn exec(&mut self, statement: &Statement) -> Flow {
        match statement {
            Statement::Read(declaration) => self.exec_read(declaration),
            Statement::Move { expression, line } => {
                if let Ok(delta) = self.eval_int(expression, *line) {
                    match (self.cursor as i128).checked_add(delta) {
                        Some(position) => self.set_cursor(position, *line),
                        None => self.error(*line, "position overflow"),
                    }
                }
                Flow::Normal
            }
            Statement::Goto {
                expression,
                relative,
                line,
            } => {
                if let Ok(offset) = self.eval_int(expression, *line) {
                    let base = if *relative { self.start as i128 } else { 0 };
                    match base.checked_add(offset) {
                        Some(position) => self.set_cursor(position, *line),
                        None => self.error(*line, "position overflow"),
                    }
                }
                Flow::Normal
            }
            Statement::Section(name) => {
                let name = self.expand(name);
                self.sections.push(name);
                Flow::Normal
            }
            Statement::EndSection => {
                self.sections.pop();
                Flow::Normal
            }
            Statement::Numbering { expression, line } => {
                if let Ok(value) = self.eval_int(expression, *line) {
                    self.numbering = value.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
                }
                Flow::Normal
            }
            Statement::Repeat { body, count, line } => self.exec_repeat(body, count, *line),
            Statement::Conditional(links) => self.exec_conditional(links),
            Statement::If {
                condition,
                then_body,
                else_body,
                line,
            } => match self.eval_int(condition, *line) {
                Ok(value) if value != 0 => self.run(then_body),
                Ok(_) => self.run(else_body),
                Err(()) => Flow::Normal,
            },
            Statement::While {
                condition,
                body,
                line,
            } => self.exec_while(condition, body, *line),
            Statement::Assign {
                name,
                expression,
                line,
            } => {
                let name = self.expand(name);
                if let Ok(value) = self.eval_value(expression, *line) {
                    self.assign(&name, value);
                }
                Flow::Normal
            }
            Statement::Output {
                expression,
                name,
                line,
            } => self.exec_output(expression, name, *line),
            Statement::Struct { name, body } => {
                let name = self.expand(name);
                self.sections.push(name);
                self.push_scope();
                let flow = self.run(body);
                self.pop_scope();
                self.sections.pop();
                flow
            }
            Statement::Union { name, body } => self.exec_union(name, body),
            Statement::Break => Flow::Break,
            Statement::Continue => Flow::Continue,
            Statement::ExitCode { code, line } => {
                self.outcome.exit_code = match code {
                    Some(expression) => self.eval_int(expression, *line).unwrap_or(0) as i32,
                    None => 0,
                };
                Flow::Terminate
            }
            Statement::ReadBytes { count, name, line } => {
                if self.exec_read_command(count, name, *line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::ReadNamed { name, count, line } => {
                if self.exec_read_command(count, name, *line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::ReadLine { name, line } => {
                if self.exec_read_line(name, *line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::Const {
                type_name,
                name,
                expression,
                line,
            } => {
                self.exec_const(type_name, name, expression, *line);
                Flow::Normal
            }
            Statement::Multiple { expression, line } => {
                self.exec_multiple(expression, *line);
                Flow::Normal
            }
            Statement::WriteBytes { data, line } => {
                if self.exec_write(data, *line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::FindBytes { pattern, line } => {
                if self.exec_find(pattern, *line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::ReplaceBytes {
                pattern,
                replacement,
                limit,
                line,
            } => {
                if self.exec_replace(pattern, replacement, limit.as_ref(), *line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::Block { start, end, line } => {
                if self.exec_block(start, end, *line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::CopyBlock { line } => {
                if self.exec_copy(*line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::DeleteBlock { line } => {
                if self.exec_delete(*line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::InsertBytes { data, line } => {
                if self.exec_insert(data.as_ref(), *line) {
                    Flow::Normal
                } else {
                    Flow::Failed(ReadFailure::Invalid)
                }
            }
            Statement::Message { arguments, line } => {
                self.exec_message(arguments, *line);
                Flow::Normal
            }
            Statement::Checksum { algorithm, line } => {
                self.exec_checksum(algorithm.as_deref(), *line);
                Flow::Normal
            }
            Statement::ExitLoop(line) => {
                if self.loop_depth == 0 {
                    self.error(*line, "exitLoop outside a loop");
                    Flow::Normal
                } else {
                    Flow::Break
                }
            }
            Statement::Exit | Statement::Terminate => Flow::Terminate,
            Statement::Unsupported { line, text } => {
                self.error(*line, format!("unsupported command or type {text:?}"));
                Flow::Normal
            }
        }
    }

    fn set_cursor(&mut self, position: i128, line: usize) {
        if position < 0 {
            self.error(
                line,
                format!("position {position} is before the start of the data"),
            );
        } else if position > usize::MAX as i128 {
            self.error(
                line,
                format!("position {position} exceeds the address space"),
            );
        } else {
            self.cursor = position as usize;
        }
    }

    fn exec_read(&mut self, declaration: &ReadDecl) -> Flow {
        let big_endian = declaration.big_endian.unwrap_or(self.big_endian);
        let base = declaration.base.unwrap_or(self.base);
        let (limit, unlimited) = match &declaration.array {
            None => (1, false),
            Some(count) => self.resolve_limit(count, declaration.line, "array size"),
        };

        let mut index = 0usize;
        while index < limit {
            if declaration.array.is_some() {
                if self.loop_budget == 0 {
                    self.error(
                        declaration.line,
                        "evaluation exceeded the loop iteration budget",
                    );
                    break;
                }
                self.loop_budget -= 1;
            }
            let errors_before = self.errors.len();
            let cursor_before = self.cursor;
            match self.read_element(declaration, index, big_endian, base) {
                Flow::Normal => {}
                Flow::Terminate => return Flow::Terminate,
                Flow::Failed(failure) => {
                    if unlimited && failure == ReadFailure::OutOfData {
                        self.errors.truncate(errors_before);
                    } else {
                        return Flow::Failed(failure);
                    }
                    break;
                }
                Flow::Break => break,
                Flow::Continue => {}
            }
            index += 1;
            if unlimited && self.cursor == cursor_before {
                self.error(declaration.line, "array element does not advance, stopped");
                break;
            }
        }
        if unlimited && index == limit {
            self.error(
                declaration.line,
                format!("array stopped after {MAX_LOOP_ITERATIONS} elements"),
            );
        }
        Flow::Normal
    }

    fn read_element(
        &mut self,
        declaration: &ReadDecl,
        index: usize,
        big_endian: bool,
        base: NumberBase,
    ) -> Flow {
        let offset = self.cursor;
        let len = match self.read_len(&declaration.kind, declaration.line, offset) {
            Ok(len) => len,
            Err(failure) => return Flow::Failed(failure),
        };
        let fits = offset
            .checked_add(len)
            .map(|end| end <= self.bytes().len())
            .unwrap_or(false);
        if !fits {
            let available = self
                .bytes()
                .len()
                .saturating_sub(offset.min(self.bytes().len()));
            self.error(
                declaration.line,
                format!(
                    "{} at 0x{:X} needs {} bytes, only {} available",
                    declaration.name, offset, len, available
                ),
            );
            self.cursor = offset.saturating_add(len);
            return Flow::Failed(ReadFailure::OutOfData);
        }
        let end = offset + len;
        let binary_bits = match &declaration.kind {
            ReadKind::Binary { bits } => self
                .eval_int(bits, declaration.line)
                .ok()
                .and_then(|value| usize::try_from(value).ok()),
            _ => None,
        };
        let (value, stored) = {
            let bytes = &self.bytes()[offset..end];
            decode(declaration, bytes, big_endian, base, binary_bits)
        };
        let base = if declaration.array.is_some() {
            if declaration.name.contains('~') {
                declaration.name.replace('~', &index.to_string())
            } else {
                format!("{}[{}]", declaration.name, index)
            }
        } else {
            declaration.name.clone()
        };
        let name = self.expand(&base);
        let section = self.current_section();
        let stored_len = match &stored {
            Value::Int(_) => 0,
            Value::Bytes(bytes) => bytes.len(),
        };
        self.retained = self
            .retained
            .saturating_add(name.len() + value.len() + section.len() + stored_len);
        if self.retained > MAX_RETAINED_BYTES {
            self.error(
                declaration.line,
                format!("evaluation retained more than {MAX_RETAINED_BYTES} bytes, stopped"),
            );
            return Flow::Terminate;
        }
        if !declaration.hidden {
            self.fields.push(EvaluatedField {
                offset,
                name: name.clone(),
                type_name: declaration.type_name.clone(),
                value,
                section,
                color: declaration.color.clone(),
                comment: declaration.comment.clone(),
            });
        }
        self.define_global(&name, stored);
        self.cursor = end;
        Flow::Normal
    }

    fn read_len(
        &mut self,
        kind: &ReadKind,
        line: usize,
        offset: usize,
    ) -> Result<usize, ReadFailure> {
        match kind {
            ReadKind::Int { bytes, .. } => Ok(*bytes),
            ReadKind::Boolean { bytes } => Ok(*bytes),
            ReadKind::VarInt => self.varint_len(line, offset),
            ReadKind::Hex(expression) => self.resolve_count(expression, line, "hex size"),
            ReadKind::Char { count, wide } | ReadKind::String { count, wide } => {
                let count = self.resolve_count(count, line, "size")?;
                if *wide {
                    count.checked_mul(2).ok_or_else(|| {
                        self.error(line, "size overflow");
                        ReadFailure::Invalid
                    })
                } else {
                    Ok(count)
                }
            }
            ReadKind::ZString { wide } => self.zstring_len(*wide, line, offset),
            ReadKind::UintFlex(_) => Ok(4),
            ReadKind::BitField { .. } => Ok(4),
            ReadKind::Binary { bits } => {
                let bits = self.resolve_count(bits, line, "binary size")?;
                if bits == 0 {
                    self.error(line, "binary size is zero");
                    return Err(ReadFailure::Invalid);
                }
                if bits > MAX_BINARY_BITS {
                    self.error(
                        line,
                        format!("binary size {bits} exceeds the limit of {MAX_BINARY_BITS} bits"),
                    );
                    return Err(ReadFailure::Invalid);
                }
                Ok(bits.div_ceil(8))
            }
            ReadKind::Guid => Ok(16),
            ReadKind::Float { bytes } => Ok(*bytes),
            ReadKind::DosDateTime => Ok(4),
            ReadKind::AppleDateTime => Ok(4),
            ReadKind::FileTime
            | ReadKind::OleDateTime
            | ReadKind::SqlDateTime
            | ReadKind::JavaDateTime => Ok(8),
            ReadKind::UnixDateTime => Ok(4),
        }
    }

    /// Length of a SQLite-style varint: at most 9 bytes, ending at the first
    /// byte without the continuation bit (or at the 9th byte).
    fn varint_len(&mut self, line: usize, offset: usize) -> Result<usize, ReadFailure> {
        for index in 0..9 {
            let Some(&byte) = offset
                .checked_add(index)
                .and_then(|position| self.bytes().get(position))
            else {
                self.error(line, "truncated varint");
                return Err(ReadFailure::OutOfData);
            };
            if index == 8 || byte & 0x80 == 0 {
                return Ok(index + 1);
            }
        }
        Ok(9)
    }

    fn zstring_len(
        &mut self,
        wide: bool,
        line: usize,
        offset: usize,
    ) -> Result<usize, ReadFailure> {
        let unit = if wide { 2 } else { 1 };
        let (available, found) = {
            let document = self.bytes();
            let available = document.len().saturating_sub(offset);
            let max = available.min(MAX_STRING_BYTES);
            let mut len = 0usize;
            let mut found = None;
            while len + unit <= max {
                if document[offset + len..offset + len + unit]
                    .iter()
                    .all(|&byte| byte == 0)
                {
                    found = Some(len + unit);
                    break;
                }
                len += unit;
            }
            (available, found)
        };
        if let Some(len) = found {
            return Ok(len);
        }
        if MAX_STRING_BYTES < available {
            self.error(
                line,
                format!("zstring has no terminator within {MAX_STRING_BYTES} bytes"),
            );
        } else {
            self.error(line, "unterminated zstring");
        }
        Err(ReadFailure::Invalid)
    }

    fn resolve_count(
        &mut self,
        expression: &Expr,
        line: usize,
        what: &str,
    ) -> Result<usize, ReadFailure> {
        match self.eval_int(expression, line) {
            Ok(value) if value < 0 => {
                self.error(line, format!("{what} is negative ({value})"));
                Err(ReadFailure::Invalid)
            }
            Ok(value) if value > usize::MAX as i128 => {
                self.error(line, format!("{what} {value} exceeds the address space"));
                Err(ReadFailure::Invalid)
            }
            Ok(value) => Ok(value as usize),
            Err(()) => Err(ReadFailure::Invalid),
        }
    }

    fn resolve_limit(&mut self, count: &Count, line: usize, what: &str) -> (usize, bool) {
        match count {
            Count::Unlimited => (MAX_LOOP_ITERATIONS, true),
            Count::Expr(expression) => match self.eval_int(expression, line) {
                Ok(value) if value < 0 => {
                    self.error(line, format!("{what} {value} is negative"));
                    (0, false)
                }
                Ok(value) => {
                    let value = value as u128;
                    if value > MAX_LOOP_ITERATIONS as u128 {
                        self.error(
                            line,
                            format!("{what} {value} exceeds the limit of {MAX_LOOP_ITERATIONS}"),
                        );
                        (MAX_LOOP_ITERATIONS, false)
                    } else {
                        (value as usize, false)
                    }
                }
                Err(()) => (0, false),
            },
        }
    }

    fn exec_repeat(&mut self, body: &[Statement], count: &Count, line: usize) -> Flow {
        let (limit, unlimited) = self.resolve_limit(count, line, "repetition count");

        let mut counter = self.numbering;
        let mut iterations = 0usize;
        let mut flow = Flow::Normal;
        self.loop_depth += 1;
        self.push_scope();
        while iterations < limit {
            if self.loop_budget == 0 {
                self.error(line, "evaluation exceeded the loop iteration budget");
                break;
            }
            self.loop_budget -= 1;
            let cursor_before = self.cursor;
            let fields_before = self.fields.len();
            let errors_before = self.errors.len();
            self.numbering = counter;
            match self.run(body) {
                Flow::Normal => {}
                Flow::Break => break,
                Flow::Continue => {}
                Flow::Terminate => {
                    flow = Flow::Terminate;
                    break;
                }
                Flow::Failed(failure) => {
                    if unlimited && failure == ReadFailure::OutOfData {
                        self.errors.truncate(errors_before);
                    } else {
                        flow = Flow::Failed(failure);
                    }
                    break;
                }
            }
            counter = counter.saturating_add(1);
            iterations += 1;
            if unlimited && self.cursor == cursor_before && self.fields.len() == fields_before {
                self.error(line, "loop body does not advance, stopped");
                break;
            }
        }
        if unlimited && iterations == limit {
            self.error(
                line,
                format!("loop stopped after {MAX_LOOP_ITERATIONS} iterations"),
            );
        }
        self.pop_scope();
        self.loop_depth -= 1;
        self.numbering = counter;
        flow
    }

    fn exec_while(&mut self, condition: &Expr, body: &[Statement], line: usize) -> Flow {
        let mut iterations = 0usize;
        let mut flow = Flow::Normal;
        self.loop_depth += 1;
        self.push_scope();
        loop {
            if iterations >= MAX_LOOP_ITERATIONS {
                self.error(
                    line,
                    format!("while loop stopped after {MAX_LOOP_ITERATIONS} iterations"),
                );
                break;
            }
            if self.loop_budget == 0 {
                self.error(line, "evaluation exceeded the loop iteration budget");
                break;
            }
            match self.eval_int(condition, line) {
                Ok(value) if value != 0 => {}
                Ok(_) => break,
                Err(()) => break,
            }
            self.loop_budget -= 1;
            iterations += 1;
            let version = self.version;
            let cursor = self.cursor;
            let stopped = match self.run(body) {
                Flow::Normal | Flow::Continue => false,
                Flow::Break => true,
                Flow::Terminate => {
                    flow = Flow::Terminate;
                    true
                }
                Flow::Failed(failure) => {
                    flow = Flow::Failed(failure);
                    true
                }
            };
            if stopped {
                break;
            }
            if self.version == version && self.cursor == cursor {
                self.error(line, "loop body does not make progress, stopped");
                break;
            }
        }
        self.pop_scope();
        self.loop_depth -= 1;
        flow
    }

    fn exec_output(&mut self, expression: &Expr, name: &str, line: usize) -> Flow {
        let Ok(value) = self.eval_value(expression, line) else {
            return Flow::Normal;
        };
        let rendered = match &value {
            Value::Int(value) => format_int(*value, self.base),
            Value::Bytes(bytes) => {
                if bytes
                    .iter()
                    .all(|&byte| byte == b'\t' || byte == b'\n' || (0x20..0x7F).contains(&byte))
                {
                    format_text(bytes, false, self.big_endian, None)
                } else {
                    format_hex(bytes)
                }
            }
        };
        let name = self.expand(if name.is_empty() { "output" } else { name });
        let section = self.current_section();
        let stored_len = match &value {
            Value::Int(_) => 0,
            Value::Bytes(bytes) => bytes.len(),
        };
        self.retained = self
            .retained
            .saturating_add(name.len() + rendered.len() + section.len() + stored_len);
        if self.retained > MAX_RETAINED_BYTES {
            self.error(
                line,
                format!("evaluation retained more than {MAX_RETAINED_BYTES} bytes, stopped"),
            );
            return Flow::Terminate;
        }
        if !self.push_script_output(&format!("{rendered}\n"), line) {
            return Flow::Failed(ReadFailure::Invalid);
        }
        self.fields.push(EvaluatedField {
            offset: self.cursor,
            name: name.clone(),
            type_name: "output".into(),
            value: rendered,
            section,
            color: None,
            comment: None,
        });
        self.define_global(&name, value);
        Flow::Normal
    }

    fn push_script_output(&mut self, text: &str, line: usize) -> bool {
        if self.outcome.output.len().saturating_add(text.len()) > MAX_SCRIPT_OUTPUT {
            self.error(
                line,
                format!("script output exceeds {MAX_SCRIPT_OUTPUT} bytes"),
            );
            return false;
        }
        self.outcome.output.push_str(text);
        true
    }

    /// Materialize the working copy before the first edit.
    fn ensure_work(&mut self, line: usize) -> bool {
        if self.work.is_none() {
            if self.data.len() > MAX_SCRIPT_DOCUMENT {
                self.error(
                    line,
                    format!("script edits are limited to documents of {MAX_SCRIPT_DOCUMENT} bytes"),
                );
                return false;
            }
            self.work = Some(self.data.to_vec());
        }
        true
    }

    fn record_edit(&mut self, edit: ScriptEdit, line: usize) -> bool {
        if self.outcome.edits.len() >= MAX_SCRIPT_EDITS {
            self.error(
                line,
                format!("script recorded more than {MAX_SCRIPT_EDITS} edits"),
            );
            return false;
        }
        self.edit_bytes = self.edit_bytes.saturating_add(edit.insert.len());
        if self.edit_bytes > MAX_SCRIPT_EDIT_BYTES {
            self.error(
                line,
                format!("script edits insert more than {MAX_SCRIPT_EDIT_BYTES} bytes"),
            );
            return false;
        }
        self.outcome.edits.push(edit);
        true
    }

    fn exec_read_command(&mut self, count: &Expr, name: &str, line: usize) -> bool {
        let count = match self.resolve_count(count, line, "read size") {
            Ok(count) => count,
            Err(_) => return false,
        };
        let offset = self.cursor;
        let length = self.bytes().len();
        let Some(end) = offset.checked_add(count).filter(|&end| end <= length) else {
            self.error(
                line,
                format!("read of {count} bytes at 0x{offset:X} is past the end of the data"),
            );
            return false;
        };
        let bytes = self.bytes()[offset..end].to_vec();
        self.cursor = end;
        let name = if name.is_empty() {
            format!("_read_{offset:X}")
        } else {
            self.expand(name)
        };
        self.assign(&name, Value::Bytes(bytes));
        true
    }

    fn exec_read_line(&mut self, name: &str, line: usize) -> bool {
        let offset = self.cursor;
        let length = self.bytes().len();
        if offset > length {
            self.error(
                line,
                format!("readln at 0x{offset:X} is past the end of the data"),
            );
            return false;
        }
        let rest = &self.bytes()[offset..];
        let count = match rest.iter().position(|&byte| byte == b'\n') {
            Some(index) => index + 1,
            None => rest.len(),
        };
        let bytes = rest[..count].to_vec();
        self.cursor = offset + count;
        let name = if name.is_empty() {
            format!("_read_{offset:X}")
        } else {
            self.expand(name)
        };
        self.assign(&name, Value::Bytes(bytes));
        true
    }

    fn exec_const(&mut self, type_name: &str, name: &str, expression: &Expr, line: usize) {
        let Ok(value) = self.eval_value(expression, line) else {
            return;
        };
        let name = self.expand(name);
        let rendered = render_value(&value, self.base);
        let section = self.current_section();
        let stored_len = match &value {
            Value::Int(_) => 0,
            Value::Bytes(bytes) => bytes.len(),
        };
        self.retained = self
            .retained
            .saturating_add(name.len() + rendered.len() + section.len() + stored_len);
        if self.retained > MAX_RETAINED_BYTES {
            self.error(
                line,
                format!("evaluation retained more than {MAX_RETAINED_BYTES} bytes, stopped"),
            );
            return;
        }
        self.fields.push(EvaluatedField {
            offset: self.cursor,
            name: name.clone(),
            type_name: type_name.to_string(),
            value: rendered,
            section,
            color: None,
            comment: None,
        });
        self.define_global(&name, value);
    }

    fn exec_multiple(&mut self, expression: &Expr, line: usize) {
        let Ok(value) = self.eval_int(expression, line) else {
            return;
        };
        if value < 0 {
            self.error(line, format!("record size {value} is negative"));
        } else if value > usize::MAX as i128 {
            self.error(
                line,
                format!("record size {value} exceeds the address space"),
            );
        } else {
            self.record_size = Some(value as usize);
        }
    }

    fn exec_write(&mut self, data: &Expr, line: usize) -> bool {
        let Ok(value) = self.eval_value(data, line) else {
            return false;
        };
        let bytes = value_bytes(&value);
        if bytes.is_empty() {
            return true;
        }
        if !self.ensure_work(line) {
            return false;
        }
        let offset = self.cursor;
        let length = self.bytes().len();
        let Some(end) = offset.checked_add(bytes.len()).filter(|&end| end <= length) else {
            self.error(
                line,
                format!(
                    "write of {} bytes at 0x{offset:X} is past the end of the data",
                    bytes.len()
                ),
            );
            return false;
        };
        if !self.record_edit(
            ScriptEdit {
                offset,
                remove: bytes.len(),
                insert: bytes.clone(),
            },
            line,
        ) {
            return false;
        }
        if let Some(work) = self.work.as_mut() {
            work[offset..end].copy_from_slice(&bytes);
        }
        self.cursor = end;
        true
    }

    fn exec_find(&mut self, pattern: &Expr, line: usize) -> bool {
        let Ok(value) = self.eval_value(pattern, line) else {
            return false;
        };
        let needle = value_bytes(&value);
        if needle.is_empty() {
            self.error(line, "find needs a non-empty pattern");
            return false;
        }
        match find_subslice(self.bytes(), &needle, self.cursor) {
            Some(offset) => {
                self.cursor = offset;
                self.assign("_found", Value::Int(1));
            }
            None => {
                self.assign("_found", Value::Int(0));
            }
        }
        true
    }

    fn exec_replace(
        &mut self,
        pattern: &Expr,
        replacement: &Expr,
        limit: Option<&Expr>,
        line: usize,
    ) -> bool {
        let Ok(pattern_value) = self.eval_value(pattern, line) else {
            return false;
        };
        let Ok(replacement_value) = self.eval_value(replacement, line) else {
            return false;
        };
        let needle = value_bytes(&pattern_value);
        let insert = value_bytes(&replacement_value);
        if needle.is_empty() {
            self.error(line, "replace needs a non-empty pattern");
            return false;
        }
        let limit = match limit {
            Some(expression) => match self.resolve_count(expression, line, "replace count") {
                Ok(limit) => limit,
                Err(_) => return false,
            },
            None => MAX_SCRIPT_EDITS,
        };
        if !self.ensure_work(line) {
            return false;
        }
        let mut replaced = 0usize;
        while replaced < limit {
            if self.loop_budget == 0 {
                self.error(line, "evaluation exceeded the loop iteration budget");
                return false;
            }
            let Some(offset) = find_subslice(self.bytes(), &needle, self.cursor) else {
                break;
            };
            self.loop_budget -= 1;
            if !self.record_edit(
                ScriptEdit {
                    offset,
                    remove: needle.len(),
                    insert: insert.clone(),
                },
                line,
            ) {
                return false;
            }
            if let Some(work) = self.work.as_mut() {
                work.splice(offset..offset + needle.len(), insert.iter().copied());
            }
            self.cursor = offset.saturating_add(insert.len());
            replaced += 1;
        }
        self.assign("_replaced", Value::Int(replaced as i128));
        self.assign("_found", Value::Int(if replaced > 0 { 1 } else { 0 }));
        true
    }

    fn exec_block(&mut self, start: &Expr, end: &Expr, line: usize) -> bool {
        let Ok(start) = self.eval_int(start, line) else {
            return false;
        };
        let Ok(end) = self.eval_int(end, line) else {
            return false;
        };
        let length = self.bytes().len();
        if start < 0 || end < start || end > length as i128 {
            self.error(
                line,
                format!("invalid block {start}..{end} for {length} bytes"),
            );
            return false;
        }
        self.block = Some((start as usize, end as usize));
        true
    }

    fn exec_copy(&mut self, line: usize) -> bool {
        let Some((start, end)) = self.block else {
            self.error(line, "copy needs a block (use block <start> <end>)");
            return false;
        };
        let length = self.bytes().len();
        let start = start.min(length);
        let end = end.min(length).max(start);
        self.clipboard = self.bytes()[start..end].to_vec();
        true
    }

    fn exec_delete(&mut self, line: usize) -> bool {
        let Some((start, end)) = self.block else {
            self.error(line, "delete needs a block (use block <start> <end>)");
            return false;
        };
        let length = self.bytes().len();
        let start = start.min(length);
        let end = end.min(length).max(start);
        self.block = None;
        if start == end {
            return true;
        }
        if !self.ensure_work(line) {
            return false;
        }
        if !self.record_edit(
            ScriptEdit {
                offset: start,
                remove: end - start,
                insert: Vec::new(),
            },
            line,
        ) {
            return false;
        }
        if let Some(work) = self.work.as_mut() {
            work.drain(start..end);
        }
        self.cursor = start;
        true
    }

    fn exec_insert(&mut self, data: Option<&Expr>, line: usize) -> bool {
        let bytes = match data {
            Some(expression) => match self.eval_value(expression, line) {
                Ok(value) => value_bytes(&value),
                Err(()) => return false,
            },
            None => self.clipboard.clone(),
        };
        if bytes.is_empty() {
            return true;
        }
        if !self.ensure_work(line) {
            return false;
        }
        let offset = self.cursor.min(self.bytes().len());
        if !self.record_edit(
            ScriptEdit {
                offset,
                remove: 0,
                insert: bytes.clone(),
            },
            line,
        ) {
            return false;
        }
        if let Some(work) = self.work.as_mut() {
            work.splice(offset..offset, bytes.iter().copied());
        }
        self.cursor = offset + bytes.len();
        true
    }

    fn exec_message(&mut self, arguments: &[Expr], line: usize) {
        let mut text = String::new();
        for argument in arguments {
            match self.eval_value(argument, line) {
                Ok(value) => text.push_str(&render_value(&value, self.base)),
                Err(()) => return,
            }
        }
        if self.outcome.messages.len() >= MAX_SCRIPT_MESSAGES {
            self.error(
                line,
                format!("script recorded more than {MAX_SCRIPT_MESSAGES} messages"),
            );
            return;
        }
        self.outcome.messages.push(text);
    }

    fn exec_checksum(&mut self, name: Option<&str>, line: usize) {
        let algorithm = match name {
            Some(name) => match checksum_algorithm(name) {
                Some(algorithm) => algorithm,
                None => {
                    self.error(line, format!("unknown checksum algorithm {name:?}"));
                    return;
                }
            },
            None => Algorithm::Crc32,
        };
        let length = self.bytes().len();
        let (start, end) = match self.block {
            Some((start, end)) => {
                let start = start.min(length);
                (start, end.min(length).max(start))
            }
            None => (0, length),
        };
        let digest = algorithm.compute(&self.bytes()[start..end]);
        let text = format!("{}: {digest}\n", algorithm.label());
        if self.push_script_output(&text, line) {
            self.assign("_checksum", Value::Bytes(digest.into_bytes()));
        }
    }

    /// Evaluate every top-level member of a union at the same offset, then
    /// continue after the longest member.
    fn exec_union(&mut self, name: &str, body: &[Statement]) -> Flow {
        let name = self.expand(name);
        self.sections.push(name);
        self.push_scope();
        let start = self.cursor;
        let mut end = start;
        let mut flow = Flow::Normal;
        for statement in body {
            self.cursor = start;
            match self.exec(statement) {
                Flow::Normal => {}
                other => {
                    flow = other;
                    break;
                }
            }
            end = end.max(self.cursor);
        }
        self.cursor = end;
        self.pop_scope();
        self.sections.pop();
        flow
    }

    fn exec_conditional(&mut self, links: &[Link]) -> Flow {
        self.push_scope();
        let mut flow = Flow::Normal;
        for link in links {
            match &link.condition {
                Some(condition) => {
                    if self.eval_condition(condition) {
                        flow = self.run(&link.body);
                        break;
                    }
                }
                None => {
                    flow = self.run(&link.body);
                    if flow != Flow::Normal {
                        break;
                    }
                }
            }
        }
        self.pop_scope();
        flow
    }

    fn eval_condition(&mut self, condition: &Condition) -> bool {
        let left = match self.eval_value(&condition.left, condition.line) {
            Ok(value) => value,
            Err(()) => return false,
        };
        let right = match self.eval_value(&condition.right, condition.line) {
            Ok(value) => value,
            Err(()) => return false,
        };
        let ordering = compare_values(&left, &right);
        match condition.kind {
            CondKind::Equal => ordering == Ordering::Equal,
            CondKind::Greater => ordering == Ordering::Greater,
        }
    }

    fn eval_value(&mut self, expression: &Expr, line: usize) -> Result<Value, ()> {
        match expression {
            Expr::HexBytes(bytes) => Ok(Value::Bytes(bytes.clone())),
            Expr::Quoted(name) => Ok(self
                .lookup(name)
                .unwrap_or_else(|| Value::Bytes(name.as_bytes().to_vec()))),
            Expr::Name(name) => match self.lookup(name) {
                Some(value) => Ok(value),
                None => {
                    self.error(line, format!("unknown variable {name:?}"));
                    Err(())
                }
            },
            Expr::Call(name, arguments) => self.eval_call(name, arguments, line),
            Expr::Ternary(condition, then_value, else_value) => {
                if self.eval_int(condition, line)? != 0 {
                    self.eval_value(then_value, line)
                } else {
                    self.eval_value(else_value, line)
                }
            }
            Expr::Number(_) | Expr::Neg(_) | Expr::Not(_) | Expr::BitNot(_) | Expr::Binary(..) => {
                Ok(Value::Int(self.eval_int(expression, line)?))
            }
        }
    }

    fn eval_call(&mut self, name: &str, arguments: &[Expr], line: usize) -> Result<Value, ()> {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "length" | "len" => {
                if arguments.len() != 1 {
                    self.error(line, format!("{name}() takes one argument"));
                    return Err(());
                }
                let value = self.eval_value(&arguments[0], line)?;
                let length = match value {
                    Value::Int(value) => value.to_string().len(),
                    Value::Bytes(bytes) => bytes.len(),
                };
                Ok(Value::Int(length as i128))
            }
            "hex" => {
                if arguments.len() != 1 {
                    self.error(line, format!("{name}() takes one argument"));
                    return Err(());
                }
                let text = match self.eval_value(&arguments[0], line)? {
                    Value::Int(value) => format!("0x{value:X}"),
                    Value::Bytes(bytes) => format_hex(&bytes),
                };
                Ok(Value::Bytes(text.into_bytes()))
            }
            "concat" => {
                let mut bytes = Vec::new();
                for argument in arguments {
                    match self.eval_value(argument, line)? {
                        Value::Int(value) => bytes.extend_from_slice(value.to_string().as_bytes()),
                        Value::Bytes(value) => bytes.extend_from_slice(&value),
                    }
                }
                Ok(Value::Bytes(bytes))
            }
            "substr" => {
                if arguments.len() != 3 {
                    self.error(line, format!("{name}() takes three arguments"));
                    return Err(());
                }
                let text = match self.eval_value(&arguments[0], line)? {
                    Value::Int(value) => value.to_string(),
                    Value::Bytes(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                };
                let start = self.eval_int(&arguments[1], line)?;
                let length = self.eval_int(&arguments[2], line)?;
                let chars: Vec<char> = text.chars().collect();
                let start = start.clamp(0, chars.len() as i128) as usize;
                let length = length.clamp(0, chars.len() as i128) as usize;
                let end = start.saturating_add(length).min(chars.len());
                Ok(Value::Bytes(
                    chars[start..end].iter().collect::<String>().into_bytes(),
                ))
            }
            "blockstart" | "blockend" | "blocklength" | "blocksize" => {
                let (start, end) = self.block.unwrap_or((0, 0));
                let value = match lower.as_str() {
                    "blockstart" => start,
                    "blockend" => end,
                    _ => end.saturating_sub(start),
                };
                Ok(Value::Int(value as i128))
            }
            _ => {
                self.error(line, format!("unknown function {name:?}"));
                Err(())
            }
        }
    }

    fn eval_int(&mut self, expression: &Expr, line: usize) -> Result<i128, ()> {
        match expression {
            Expr::Number(value) => Ok(*value),
            Expr::HexBytes(bytes) => match bytes_as_int(bytes) {
                Some(value) => Ok(value),
                None => {
                    self.error(line, "hex value is too large for a number");
                    Err(())
                }
            },
            Expr::Quoted(name) | Expr::Name(name) => match self.lookup(name) {
                Some(Value::Int(value)) => Ok(value),
                Some(Value::Bytes(_)) => {
                    self.error(line, format!("variable {name:?} is not numeric"));
                    Err(())
                }
                None => {
                    self.error(line, format!("unknown variable {name:?}"));
                    Err(())
                }
            },
            Expr::Neg(inner) => {
                let value = self.eval_int(inner, line)?;
                value.checked_neg().ok_or_else(|| {
                    self.error(line, "numeric overflow");
                })
            }
            Expr::Not(inner) => {
                let value = self.eval_value(inner, line)?;
                Ok(if value_truthy(&value) { 0 } else { 1 })
            }
            Expr::BitNot(inner) => Ok(!self.eval_int(inner, line)?),
            Expr::Ternary(condition, then_value, else_value) => {
                if self.eval_int(condition, line)? != 0 {
                    self.eval_int(then_value, line)
                } else {
                    self.eval_int(else_value, line)
                }
            }
            Expr::Call(..) => match self.eval_value(expression, line)? {
                Value::Int(value) => Ok(value),
                Value::Bytes(bytes) => bytes_as_int(&bytes).ok_or_else(|| {
                    self.error(line, "value is too large for a number");
                }),
            },
            Expr::Binary(left, operator, right) => match operator {
                BinOp::Equal
                | BinOp::NotEqual
                | BinOp::Less
                | BinOp::LessEqual
                | BinOp::Greater
                | BinOp::GreaterEqual => {
                    let left = self.eval_value(left, line)?;
                    let right = self.eval_value(right, line)?;
                    let ordering = compare_values(&left, &right);
                    let truth = comparison_result(*operator, ordering).unwrap_or(false);
                    Ok(if truth { 1 } else { 0 })
                }
                BinOp::LogicalAnd => {
                    if self.eval_int(left, line)? == 0 {
                        return Ok(0);
                    }
                    Ok(if self.eval_int(right, line)? != 0 {
                        1
                    } else {
                        0
                    })
                }
                BinOp::LogicalOr => {
                    if self.eval_int(left, line)? != 0 {
                        return Ok(1);
                    }
                    Ok(if self.eval_int(right, line)? != 0 {
                        1
                    } else {
                        0
                    })
                }
                BinOp::Add
                | BinOp::Sub
                | BinOp::Mul
                | BinOp::Div
                | BinOp::Rem
                | BinOp::And
                | BinOp::Or
                | BinOp::Xor
                | BinOp::Shl
                | BinOp::Shr => {
                    let left = self.eval_int(left, line)?;
                    let right = self.eval_int(right, line)?;
                    let result = match operator {
                        BinOp::Add => left.checked_add(right),
                        BinOp::Sub => left.checked_sub(right),
                        BinOp::Mul => left.checked_mul(right),
                        BinOp::Div => {
                            if right == 0 {
                                self.error(line, "division by zero");
                                return Err(());
                            }
                            left.checked_div(right)
                        }
                        BinOp::Rem => {
                            if right == 0 {
                                self.error(line, "division by zero");
                                return Err(());
                            }
                            left.checked_rem(right)
                        }
                        BinOp::And => Some(left & right),
                        BinOp::Or => Some(left | right),
                        BinOp::Xor => Some(left ^ right),
                        BinOp::Shl | BinOp::Shr => {
                            let Some(shift) = shift_amount(right) else {
                                self.error(line, format!("shift count {right} is out of range"));
                                return Err(());
                            };
                            let shifted = if *operator == BinOp::Shl {
                                left.checked_shl(shift)
                            } else {
                                left.checked_shr(shift)
                            };
                            Some(shifted.unwrap_or(0))
                        }
                        BinOp::Equal
                        | BinOp::NotEqual
                        | BinOp::Less
                        | BinOp::LessEqual
                        | BinOp::Greater
                        | BinOp::GreaterEqual
                        | BinOp::LogicalAnd
                        | BinOp::LogicalOr => None,
                    };
                    result.ok_or_else(|| {
                        self.error(line, "numeric overflow");
                    })
                }
            },
        }
    }
}

fn decode(
    declaration: &ReadDecl,
    bytes: &[u8],
    big_endian: bool,
    base: NumberBase,
    binary_bits: Option<usize>,
) -> (String, Value) {
    match &declaration.kind {
        ReadKind::Int { signed, .. } => {
            let raw = read_unsigned(bytes, big_endian);
            let value = if *signed {
                sign_extend(raw, bytes.len() * 8)
            } else {
                raw as i128
            };
            (format_int(value, base), Value::Int(value))
        }
        ReadKind::Boolean { .. } => {
            let raw = read_unsigned(bytes, big_endian);
            let text = if raw != 0 { "TRUE" } else { "FALSE" };
            (text.to_string(), Value::Int(raw as i128))
        }
        ReadKind::VarInt => {
            let value = i128::from(decode_varint(bytes));
            (format_int(value, base), Value::Int(value))
        }
        ReadKind::Hex(_) => (format_hex(bytes), Value::Bytes(bytes.to_vec())),
        ReadKind::Char { wide, .. }
        | ReadKind::String { wide, .. }
        | ReadKind::ZString { wide } => (
            format_text(bytes, *wide, big_endian, declaration.code_page),
            Value::Bytes(bytes.to_vec()),
        ),
        ReadKind::UintFlex(bits) => {
            let mut array = [0u8; 4];
            array.copy_from_slice(bytes);
            let value = compose_bits(array, bits) as i128;
            (format_int(value, base), Value::Int(value))
        }
        ReadKind::BitField { high, low } => {
            let mut array = [0u8; 4];
            array.copy_from_slice(bytes);
            let raw = u32::from_le_bytes(array);
            let width = u32::from(*high - *low) + 1;
            let mask = if width >= 32 {
                u32::MAX
            } else {
                ((1u32 << width) - 1) << *low
            };
            let value = i128::from((raw & mask) >> *low);
            (format_int(value, base), Value::Int(value))
        }
        ReadKind::Binary { .. } => (
            format_bits(bytes, binary_bits),
            Value::Bytes(bytes.to_vec()),
        ),
        ReadKind::Guid => (format_guid(bytes), Value::Bytes(bytes.to_vec())),
        ReadKind::Float { bytes: size } => (
            format_float(bytes, *size, big_endian),
            Value::Bytes(bytes.to_vec()),
        ),
        ReadKind::DosDateTime => {
            let (text, value) = format_dos_datetime(bytes, big_endian);
            (text, Value::Int(value))
        }
        ReadKind::AppleDateTime => {
            let raw = read_unsigned(bytes, big_endian) as u32;
            (format_apple_datetime(raw), Value::Int(i128::from(raw)))
        }
        ReadKind::FileTime => {
            let raw = read_unsigned(bytes, big_endian) as u64;
            (format_filetime(raw), Value::Int(i128::from(raw)))
        }
        ReadKind::OleDateTime => {
            let raw = read_unsigned(bytes, big_endian) as u64;
            (
                format_ole_datetime(f64::from_bits(raw)),
                Value::Int(i128::from(raw)),
            )
        }
        ReadKind::SqlDateTime => {
            let days = read_unsigned(&bytes[0..4], big_endian) as u32 as i32;
            let millis = read_unsigned(&bytes[4..8], big_endian) as u32;
            let raw = (u64::from(days as u32) << 32) | u64::from(millis);
            (
                format_sql_datetime(days, millis),
                Value::Int(i128::from(raw)),
            )
        }
        ReadKind::UnixDateTime => {
            let seconds = read_unsigned(bytes, big_endian) as u32 as i32;
            let seconds = i128::from(seconds);
            (
                format_datetime(seconds.div_euclid(86_400), seconds.rem_euclid(86_400)),
                Value::Int(seconds),
            )
        }
        ReadKind::JavaDateTime => {
            let millis = i128::from(read_unsigned(bytes, big_endian) as u64 as i64);
            (
                format_datetime(
                    millis.div_euclid(86_400_000),
                    millis.rem_euclid(86_400_000) / 1000,
                ),
                Value::Int(millis),
            )
        }
    }
}

/// A SQLite-style varint: up to 8 groups of 7 bits, the 9th byte adding 8.
fn decode_varint(bytes: &[u8]) -> u64 {
    let mut value: u64 = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        if index == 8 {
            return (value << 8) | u64::from(byte);
        }
        value = (value << 7) | u64::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            break;
        }
    }
    value
}

fn read_unsigned(bytes: &[u8], big_endian: bool) -> u128 {
    let mut value: u128 = 0;
    if big_endian {
        for &byte in bytes {
            value = (value << 8) | byte as u128;
        }
    } else {
        for (index, &byte) in bytes.iter().enumerate() {
            value |= (byte as u128) << (8 * index);
        }
    }
    value
}

fn sign_extend(value: u128, bits: usize) -> i128 {
    let shift = 128usize.saturating_sub(bits.min(127));
    ((value << shift) as i128) >> shift
}

fn format_int(value: i128, base: NumberBase) -> String {
    match base {
        NumberBase::Decimal => value.to_string(),
        NumberBase::Hexadecimal => {
            if value < 0 {
                format!("-0x{:X}", value.unsigned_abs())
            } else {
                format!("0x{value:X}")
            }
        }
        NumberBase::Octal => {
            if value < 0 {
                format!("-0o{:o}", value.unsigned_abs())
            } else {
                format!("0o{value:o}")
            }
        }
    }
}

fn format_hex(bytes: &[u8]) -> String {
    let shown = bytes.len().min(MAX_DISPLAY_BYTES);
    let mut text = bytes[..shown]
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if bytes.len() > shown {
        text.push_str(" ...");
    }
    text
}

fn format_text(
    bytes: &[u8],
    wide: bool,
    big_endian: bool,
    code_page: Option<TextEncoding>,
) -> String {
    let bytes = &bytes[..bytes.len().min(MAX_DISPLAY_BYTES)];
    let text = match code_page {
        Some(encoding) => encoding.decode(bytes),
        None if wide => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| {
                    if big_endian {
                        u16::from_be_bytes([pair[0], pair[1]])
                    } else {
                        u16::from_le_bytes([pair[0], pair[1]])
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
        }
        None => String::from_utf8_lossy(bytes).into_owned(),
    };
    text.trim_end_matches('\0')
        .chars()
        .map(|c| if c.is_control() { '.' } else { c })
        .collect()
}

fn format_bits(bytes: &[u8], bits: Option<usize>) -> String {
    let shown = &bytes[..bytes.len().min(MAX_DISPLAY_BYTES)];
    let mut text: String = shown.iter().map(|byte| format!("{byte:08b}")).collect();
    if let Some(bits) = bits {
        text.truncate(bits.min(text.len()));
    }
    if bytes.len() > shown.len() {
        text.push_str(" ...");
    }
    text
}

fn format_float(bytes: &[u8], size: usize, big_endian: bool) -> String {
    match size {
        4 => match <[u8; 4]>::try_from(bytes) {
            Ok(array) => {
                let value = if big_endian {
                    f32::from_be_bytes(array)
                } else {
                    f32::from_le_bytes(array)
                };
                format!("{value}")
            }
            Err(_) => format_hex(bytes),
        },
        8 => match <[u8; 8]>::try_from(bytes) {
            Ok(array) => {
                let value = if big_endian {
                    f64::from_be_bytes(array)
                } else {
                    f64::from_le_bytes(array)
                };
                format!("{value}")
            }
            Err(_) => format_hex(bytes),
        },
        10 => format_extended(bytes, big_endian),
        _ => format_hex(bytes),
    }
}

/// x87 80-bit extended precision: a 64-bit mantissa with explicit integer bit
/// and a 15-bit exponent plus sign.
fn format_extended(bytes: &[u8], big_endian: bool) -> String {
    if bytes.len() < 10 {
        return format_hex(bytes);
    }
    let (mantissa, exponent) = if big_endian {
        let exponent = u16::from_be_bytes([bytes[0], bytes[1]]);
        let mantissa = match <[u8; 8]>::try_from(&bytes[2..10]) {
            Ok(array) => u64::from_be_bytes(array),
            Err(_) => 0,
        };
        (mantissa, exponent)
    } else {
        let mantissa = match <[u8; 8]>::try_from(&bytes[0..8]) {
            Ok(array) => u64::from_le_bytes(array),
            Err(_) => 0,
        };
        let exponent = u16::from_le_bytes([bytes[8], bytes[9]]);
        (mantissa, exponent)
    };
    let sign = if exponent & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exponent = exponent & 0x7FFF;
    let value = if exponent == 0 && mantissa == 0 {
        0.0
    } else if exponent == 0x7FFF {
        if mantissa == 0 {
            f64::INFINITY
        } else {
            f64::NAN
        }
    } else {
        mantissa as f64 * 2f64.powi(i32::from(exponent) - 16383 - 63)
    };
    format!("{}", sign * value)
}

fn format_dos_datetime(bytes: &[u8], big_endian: bool) -> (String, i128) {
    let time = read_unsigned(&bytes[0..2], big_endian) as u16;
    let date = read_unsigned(&bytes[2..4], big_endian) as u16;
    let second = u32::from(time & 0x1F) * 2;
    let minute = u32::from((time >> 5) & 0x3F);
    let hour = u32::from((time >> 11) & 0x1F);
    let day = u32::from(date & 0x1F);
    let month = u32::from((date >> 5) & 0x0F);
    let year = 1980 + i128::from(date >> 9);
    let value = (i128::from(date) << 16) | i128::from(time);
    (
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"),
        value,
    )
}

/// Seconds since 1904-01-01, the Mac/HFS+ epoch.
fn format_apple_datetime(value: u32) -> String {
    // Days from 1904-01-01 to 1970-01-01.
    const EPOCH_SECONDS: i128 = 2_082_844_800;
    let seconds = i128::from(value) - EPOCH_SECONDS;
    format_datetime(seconds.div_euclid(86_400), seconds.rem_euclid(86_400))
}

/// 100 ns ticks since 1601-01-01, the Windows FILETIME epoch.
fn format_filetime(value: u64) -> String {
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const TICKS_PER_DAY: u64 = 86_400 * TICKS_PER_SECOND;
    // Days from 1601-01-01 to 1970-01-01.
    const EPOCH_DAYS: i128 = 134_774;
    let days = i128::from(value / TICKS_PER_DAY) - EPOCH_DAYS;
    let remainder = value % TICKS_PER_DAY;
    format_datetime(days, i128::from(remainder / TICKS_PER_SECOND))
}

/// Days as an f64 since 1899-12-30, the OLE Automation date.
fn format_ole_datetime(value: f64) -> String {
    if !value.is_finite() {
        return format!("{value}");
    }
    let total_millis = (value * 86_400_000.0).clamp(-1.0e18, 1.0e18) as i128;
    // Days from 1899-12-30 to 1970-01-01.
    let days = total_millis.div_euclid(86_400_000) - 25_569;
    let seconds = total_millis.rem_euclid(86_400_000) / 1000;
    format_datetime(days, seconds)
}

/// SQL Server datetime: days since 1900-01-01 and milliseconds since midnight.
fn format_sql_datetime(days: i32, millis: u32) -> String {
    // Days from 1900-01-01 to 1970-01-01.
    let days = i128::from(days) - 25_567;
    format_datetime(days, i128::from(millis) / 1000)
}

/// Format days since 1970-01-01 and a second of the day as UTC.
fn format_datetime(days: i128, seconds: i128) -> String {
    let days = days + seconds.div_euclid(86_400);
    let seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds / 3600;
    let minute = (seconds % 3600) / 60;
    let second = seconds % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

/// Proleptic Gregorian date from days since 1970-01-01, after Howard
/// Hinnant's `civil_from_days`, in i128 so extreme timestamps cannot overflow.
fn civil_from_days(days: i128) -> (i128, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn format_guid(bytes: &[u8]) -> String {
    let data1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let data2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let data3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn compose_bits(bytes: [u8; 4], bits: &[u8]) -> u64 {
    let base = u32::from_le_bytes(bytes);
    let mut value = 0u64;
    for &bit in bits {
        value = (value << 1) | u64::from((base >> bit) & 1);
    }
    value
}

fn bytes_as_int(bytes: &[u8]) -> Option<i128> {
    let mut value: i128 = 0;
    for &byte in bytes {
        value = value.checked_mul(256)?.checked_add(byte as i128)?;
    }
    Some(value)
}

fn compare_values(left: &Value, right: &Value) -> Ordering {
    match (left, right) {
        (Value::Int(left), Value::Int(right)) => left.cmp(right),
        (Value::Bytes(left), Value::Bytes(right)) => left.cmp(right),
        (Value::Bytes(bytes), Value::Int(int)) => match bytes_as_int(bytes) {
            Some(value) => value.cmp(int),
            None => Ordering::Greater,
        },
        (Value::Int(int), Value::Bytes(bytes)) => match bytes_as_int(bytes) {
            Some(value) => int.cmp(&value),
            None => Ordering::Less,
        },
    }
}

fn value_truthy(value: &Value) -> bool {
    match value {
        Value::Int(value) => *value != 0,
        Value::Bytes(bytes) => !bytes.is_empty(),
    }
}

fn shift_amount(value: i128) -> Option<u32> {
    if (0..128).contains(&value) {
        Some(value as u32)
    } else {
        None
    }
}

fn value_bytes(value: &Value) -> Vec<u8> {
    match value {
        Value::Int(value) => value.to_string().into_bytes(),
        Value::Bytes(bytes) => bytes.clone(),
    }
}

fn render_value(value: &Value, base: NumberBase) -> String {
    match value {
        Value::Int(value) => format_int(*value, base),
        Value::Bytes(bytes) => {
            if bytes
                .iter()
                .all(|&byte| byte == b'\t' || byte == b'\n' || (0x20..0x7F).contains(&byte))
            {
                String::from_utf8_lossy(bytes).into_owned()
            } else {
                format_hex(bytes)
            }
        }
    }
}

/// Knuth-Morris-Pratt, so a hostile pattern and document cannot make the
/// search quadratic.
fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() {
        return None;
    }
    let mut failure = vec![0usize; needle.len()];
    let mut matched = 0usize;
    for index in 1..needle.len() {
        while matched > 0 && needle[index] != needle[matched] {
            matched = failure[matched - 1];
        }
        if needle[index] == needle[matched] {
            matched += 1;
        }
        failure[index] = matched;
    }
    let mut matched = 0usize;
    for (index, &byte) in haystack.iter().enumerate().skip(from) {
        while matched > 0 && byte != needle[matched] {
            matched = failure[matched - 1];
        }
        if byte == needle[matched] {
            matched += 1;
            if matched == needle.len() {
                return Some(index + 1 - needle.len());
            }
        }
    }
    None
}

fn checksum_algorithm(name: &str) -> Option<Algorithm> {
    match name {
        "crc16" | "crc16xmodem" => Some(Algorithm::Crc16),
        "crc32" | "crc32ieee" => Some(Algorithm::Crc32),
        "adler32" => Some(Algorithm::Adler32),
        "md5" => Some(Algorithm::Md5),
        "sha1" => Some(Algorithm::Sha1),
        "sha256" => Some(Algorithm::Sha256),
        "sha512" => Some(Algorithm::Sha512),
        "sha3_256" => Some(Algorithm::Sha3_256),
        "sha3_512" => Some(Algorithm::Sha3_512),
        "blake2b512" => Some(Algorithm::Blake2b512),
        "ripemd160" => Some(Algorithm::Ripemd160),
        _ => None,
    }
}

fn is_checksum_name(name: &str) -> bool {
    checksum_algorithm(name).is_some()
}
