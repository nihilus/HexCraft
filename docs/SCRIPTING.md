# Scripting with WinHex templates

HexCraft runs WinHex / X-Ways `.tpl` templates with the interpreter in
[`src/winhex_template.rs`](../src/winhex_template.rs). The same language is a
structure viewer and a script language: a **script** is simply a template whose
body uses the script statements (`set`, `while`, `write`, `find`, …). There is no
separate file type, and a template may mix structure reads with script commands.

A source file is an optional header followed by `begin`, the body, and `end`:

```text
template "Name shown in the field table"
applies_to file
begin
    // statements and field reads
end
```

Everything after the matching top-level `end` is ignored.

## Contents

1. [Running a script](#running-a-script)
2. [Source syntax](#source-syntax)
3. [Header directives](#header-directives)
4. [Statement reference](#statement-reference)
5. [Expression reference](#expression-reference)
6. [Variables and scopes](#variables-and-scopes)
7. [The document model](#the-document-model)
8. [Limits](#limits)
9. [Worked examples](#worked-examples)

---

## Running a script

### In the GUI

1. Open the document to interpret.
2. Choose **Tools → Apply structure template…** (window *Structure template*).
3. Select the **WinHex .tpl** radio button.
4. Paste the script into the source box and press **Apply**.

The dialog interprets the script over the whole active document and lists the
evaluated fields (offset, section, type, name, value) with any errors below
them. Clicking an offset jumps to it in the hex view.

The GUI calls `WinHexTemplate::evaluate`, so it displays fields only: script
messages, checksum output and recorded edits are not shown, and no edit is
applied to the document.

### On the command line

```sh
hexcraft-cli template FILE --source SCRIPT.tpl --winhex [--output FILE]
```

`--winhex` selects the WinHex interpreter (`--source` is required; without
`--winhex` the same command reads HexCraft's own template language, see
[CLI.md](CLI.md)). The command prints one line per evaluated field

```text
0xOFFSET  TYPE  NAME  VALUE
```

followed by `error: …` lines, and `--output FILE` also writes the lines (joined
by newlines) to a file. Like the GUI it calls `evaluate`: it is a dry run that
shows what the script read and computed, not what it would change.

### From Rust

The library exposes the full script API:

```rust
use hexcraft::document::Document;
use hexcraft::winhex_template::WinHexTemplate;

let source = std::fs::read_to_string("examples/scripts/carve_zip.tpl")?;
let template = WinHexTemplate::parse(&source)?;
let data = std::fs::read("archive.zip")?;

// Pure evaluation: fields and errors, like the GUI and CLI.
let evaluation = template.evaluate(&data);

// Script evaluation: the same, plus output, messages, edits and exit code.
let run = template.evaluate_script(&data);
print!("{}", run.outcome.output);
for message in &run.outcome.messages {
    println!("message: {message}");
}
println!("exit code: {}", run.outcome.exit_code);

// Apply the recorded edits through the Document API.
let mut document = Document::from_bytes(data);
let run = template.run_script(&mut document);
assert!(run.evaluation.errors.is_empty(), "{:?}", run.evaluation.errors);
std::fs::write("patched.bin", document.bytes())?;
```

`evaluate_script` never modifies its input. `run_script` first evaluates, and
only when there were no errors replays the edits with
`ScriptOutcome::apply(&mut Document)`; a read-only document is rejected there.

---

## Source syntax

The lexer is small and mostly line-agnostic:

- **Comments** start with `//` and run to the end of the line. `/* … */` is not
  a comment: `/` is the division operator.
- **Quoted strings** are `"…"` with **no escape sequences**. The closing quote
  is the first following `"`, so a string cannot contain a quote; a newline is
  allowed inside a string but is discouraged. `//` inside quotes is text.
- **Numbers** are decimal (`512`) or hex (`0x1F8`); a leading `-` is the unary
  minus operator. There is no `0b`/`0o` literal.
- **Words** are everything else, delimited by whitespace and
  `{ } [ ] ( ) , " + - * / % & | ^`. A hyphen stays inside a word only when
  followed by a letter, so `big-endian` and `read-only` are single words while
  `2-1` is subtraction.
- **Keywords are case-insensitive** (`begin`, `Begin`, `BEGIN`; `ifEqual`,
  `ifequal`, `EndIf`). Variable names are case-insensitive too.
- There are **no statement separators**: statements end where their grammar
  ends, not at a newline. Most of the time this is invisible, but keep a
  statement's optional title on the same line (see the notes below).

---

## Header directives

Header directives appear before `begin`, in any order, one per statement. An
unknown header directive is a parse error.

| Directive | Meaning |
|---|---|
| `template "title"` | Template name (also accepts a bare word). |
| `description "text"` | Free-text description, kept as metadata. |
| `applies_to file\|disk\|RAM` (or `appliesto`, `file/disk`) | What the template is meant for; metadata only. |
| `sector-aligned` | The template expects sector-aligned data; metadata only. |
| `requires <offset> "hex"` | Data check, repeatable. `<offset>` is decimal or `0x` hex; the hex string may contain spaces, commas, `-` or `:`. All checks run before the body: on a mismatch nothing is evaluated and one error naming the offset is reported. |
| `fixed_start <offset>` | Interpretation start. The cursor starts here, `goto` is relative to it and `base_offset` is set to it. Default `0`. |
| `big-endian` / `little-endian` | Default byte order (little-endian unless set). |
| `hexadecimal` | Render integer values as `0x…`. |
| `octal` | Render integer values as `0o…` (hexadecimal wins if both are given). |
| `read-only` | Hint that the template only reads. It is stored on the template; edit enforcement comes from the document's own read-only flag. |
| `multiple [size]` | The data is an array of records; `size` (optional) is exposed as `Evaluation::record_size`. The interpreter does not move between records itself. |

---

## Statement reference

Statements are keywords, field declarations or `{ … }` blocks; keywords are
case-insensitive. An unknown word in the body is not a parse error: it becomes
an unsupported statement, reported at evaluation as
`unsupported command or type "…"`, and the rest of the script still runs.

### Reading structure fields

A declaration reads bytes at the cursor and advances it:

```text
[modifiers] <type> [title]
```

optionally followed by `[<count>]` after the type or the title.

- The title is optional; an unnamed field is called `_anon_N`.
- A count next to the type (`uint16[3]`) or after the title (`uint16 "x" [3]`)
  makes an array. Elements are named `x[0]`, `x[1]`, … unless the title contains
  `~`, which is replaced by the element number. `[unlimited]` reads until the
  data ends.
- For `char`, `hex`, `string` and `binary` the bracket next to the type is the
  element size (`char[8]` is one 8-character string), not an array count.
- Multi-dimensional arrays are reported as unsupported.
- Fields read inside a loop keep their last value per name and remain visible
  afterwards.

Types:

| Group | Names | Size |
|---|---|---|
| Signed integers | `int8`, `int16`, `int24`, `int32`, `int48`, `int64` | 1, 2, 3, 4, 6, 8 |
| Unsigned integers | `uint8`/`byte`, `uint16`, `uint24`, `uint32`, `uint48`, `uint64` | 1, 2, 3, 4, 6, 8 |
| Booleans | `boolean`/`boole8`, `boole16`, `boole32` | 1, 2, 4 |
| Variable-length integer | `varint` | 1–9 (SQLite style) |
| Raw bytes | `hex <n>` / `hex[n]` | `n` |
| Characters | `char`, `char[n]`, `char16[n]` | 1 or `n` (×2 wide) |
| Text | `string <n>`, `string16 <n>` | `n` (×2 wide) |
| Zero-terminated text | `zstring`, `zstring16` | up to terminator |
| Bit fields | `uint_flex "7,6,5"`, `bitfield "15:8"` / `bitfield "3"` | 4 |
| Bits | `binary[<bits>]` (default 8) | ⌈bits/8⌉ |
| GUID | `GUID` | 16 |
| Floats | `float`/`single`/`real`, `double`, `longdouble`/`extended` | 4, 8, 10 |
| Dates | `DOSDateTime`, `AppleDateTime`/`macDateTime`, `UNIXDateTime`/`time_t`/`unixTime` | 4 |
| Dates | `FileTime`, `OLEDateTime`/`oleTime`, `SQLDateTime`/`sqlTime`, `JavaDateTime`/`javaTime` | 8 |

Modifiers go before the type:

| Modifier | Effect |
|---|---|
| `big-endian` / `little-endian` | Byte order for this declaration. |
| `hexadecimal` / `decimal` / `octal` | How the value is rendered. |
| `read-only` / `read-write` / `local` | Accepted for compatibility; no effect. |
| `hidden` | Evaluate and store the variable, but do not add a field row. |
| `cp1252`/`ansi`, `cp437`/`oem`, `cp037`/`ebcdic`, `latin1`, `latin9`, `utf8`, `utf16`/`unicode`/`utf16le`, `utf16be`, `utf32le`, `utf32be` | Text decoding for `char`/`string`/`zstring` fields. |

After a title, `color=<name>` and `comment="…"` hints are kept on the field.

### Positioning

| Statement | Effect |
|---|---|
| `goto <expr>` | Cursor = interpretation start (`fixed_start` or 0) + `expr`. |
| `gotoex <expr>` | Cursor = `expr`, absolute from the start of the document. |
| `move <expr>` | Cursor += `expr` (negative moves back). |

All positions are checked: a negative result is an error and the cursor keeps
its previous value; the cursor may point past the end, where the next read
fails.

### Variables

| Statement | Effect |
|---|---|
| `set <name> = <expr>` (`:=` also accepted) | Assign a variable (see [scopes](#variables-and-scopes)). |
| `read <count> [title]` | Read `count` bytes at the cursor into a `Bytes` variable, cursor advances. A title becomes the variable name; without one the name is `_read_<offset hex>`. |
| `read <name> <count>` | WinHex's own order: variable name first, then the count. |
| `readln <name>` | Read through the next `\n` (inclusive) or to the end, into a `Bytes` variable. At the end of the data it returns an empty value without an error (but it is an error if the cursor is already past the end). |
| `const <type> <expr> <name>` | Evaluate `expr`, add a field row of that type at the cursor and define the variable. The cursor does not move. |
| `multiple <expr>` | Set the record size exposed in `Evaluation::record_size`. |

`read` picks the count-first form only when the next token is a number or `(`;
`read len "chunk"` is therefore parsed as name `len`, count `"chunk"`. Write
`read (len) "chunk"` for a computed count-first read.

### Output

| Statement | Effect |
|---|---|
| `output <expr> [title]` (alias `print`) | Render the value, append it plus `\n` to `ScriptOutcome::output`, add a field row of type `output`, and define the variable `title` (default `output`). |
| `message <expr> …` | Render every argument on the same line, concatenate them **without separators**, and append the text to `ScriptOutcome::messages`. |
| `checksum [algorithm]` | Hash the current block, or the whole document when no block is set: `crc16`/`crc16xmodem`, `crc32`/`crc32ieee` (default), `adler32`, `md5`, `sha1`, `sha256`, `sha512`. Appends `LABEL: DIGEST\n` to the output and stores the digest text in `_checksum`. |

A value renders as decimal (or `0x`/`0o` with the matching header directive)
for integers, as text when every byte of a `Bytes` value is printable (tab and
newline count as printable), and as spaced uppercase hex otherwise.

### Control flow

| Statement | Effect |
|---|---|
| `if <expr> { … }` / `if <expr> { … } else { … }` | Run the branch when `expr` is non-zero. |
| `if <expr> … [else …] endif` | The same in WinHex script form. `endif` is optional but without it the body runs to the end of the template. |
| `while <expr> { … }` | Repeat while `expr` is non-zero. |
| `while <expr> … endwhile` | The same in script form. |
| `ifEqual <a> <b>` … `else` … `ifEqual …` … `EndIf` | WinHex conditional chain (see below). |
| `ifGreater <a> <b>` | Chain entry that runs when `a > b`. |
| `ifFound` | Chain entry equivalent to `ifEqual _found 1` (after `find`/`replace`). |
| `break` | Leave the innermost loop (outside a loop it stops the script). |
| `continue` | Next iteration of the innermost loop (outside a loop it stops the script). |
| `exitLoop` | Leave the innermost loop (`WinHex` spelling); outside a loop it is an error and execution continues. |
| `exit [code]` | Set `ScriptOutcome::exit_code` (default 0) and stop. |
| `end` | End the template. Inside a block it stops evaluation of the whole script at run time. |

`if` and `while` conditions use the full expression grammar; `ifEqual` and
`ifGreater` take two *operands* (one number, word, quoted string or hex byte
literal each).

The conditional chain is WinHex's own form: `ifEqual`/`ifGreater` open it,
`else` and further `ifEqual`/`ifGreater` up to one `EndIf` belong to it. The
first true condition runs its body and skips the rest; an `else` body runs when
reached and evaluation continues with the next condition. Stray `else`,
`endif` and `endwhile` words are ignored rather than being parse errors.

### Blocks and repetition

| Statement | Effect |
|---|---|
| `{ … }` | Group statements; runs once. |
| `{ … } [<count>]` | Repeat the block `count` times. `count` is a constant, a previously read field, a formula, or `unlimited`. |
| `section <name>` / `endsection` | Give following fields a section label (nestable, `~` expands). |
| `numbering <expr>` | Set the `~` counter, used in names, sections and expressions. A repetition starts at the current value and increments it per iteration. |
| `struct <title> { … } [count]` | Named section around a block, optionally repeated. |
| `union <title> { … }` | Evaluate every member from the same start offset and continue after the longest one. |

A `[unlimited]` repetition ends at the end of the data (the final short read is
silently dropped), when the body neither moves the cursor nor adds a field, or
when the shared loop budget is exhausted. Use `exitLoop`, `break` or `end` for
an explicit exit condition.

### Searching and editing

| Statement | Effect |
|---|---|
| `find <pattern>` | Search forward from the cursor. On a hit the cursor moves to the match and `_found` = 1; otherwise `_found` = 0 and the cursor stays. |
| `replace <pattern> <replacement> [count]` | Replace up to `count` matches from the cursor (default 65536). Records one edit per match, updates the working copy, sets `_replaced` and `_found`, and leaves the cursor after the last replacement. |
| `block <start> <end>` | Select an absolute, end-exclusive range for `copy`, `delete`, `checksum` and the `block*()` functions. |
| `copy` | Copy the block into the clipboard. |
| `delete` | Remove the block (a recorded edit), clear it and move the cursor to its start. |
| `insert [data]` | Insert `data`, or the clipboard when no data is on the line, at the cursor. |
| `write <data>` | Overwrite `data` at the cursor (same length) and advance the cursor. |

**Data operands.** For `write`, `find`, `replace` and `insert`, a lone `0x…`
token is raw bytes (`write 0x4142` writes `AB`), while anything else is an
expression. An integer result is written as its **decimal text**, not as a
binary value: `set n = 65` then `write n` writes the two bytes `"65"`, whereas
`write 0x41` writes the byte `41`. This also applies to `find` patterns: use a
hex literal or a `Bytes` variable for binary data.

---

## Expression reference

### Values

There are two value types:

- **Int**: a signed 128-bit integer.
- **Bytes**: a byte string.

### Literals

| Form | Meaning |
|---|---|
| `42`, `-7` | Integer (the minus is a unary operator). |
| `0x1F` | Integer in expression context. |
| `0x4142` | Raw bytes in a *data operand* or `ifEqual`/`ifGreater` operand. |
| `"text"` | A variable name if one exists, otherwise the literal bytes of the text. |

The last rule is how `ifEqual "kind" 1` works: `"kind"` is the field named
`kind`. A quoted name that is not defined does not raise an error; it silently
compares as the literal text.

### Operators

From lowest to highest precedence:

| Precedence | Operators | Notes |
|---|---|---|
| 1 | `? :` | Ternary `cond ? then : else`, branches are full expressions. |
| 2 | `\|\|` | Logical or, short-circuit, yields 1 or 0. |
| 3 | `&&` | Logical and, short-circuit, yields 1 or 0. |
| 4 | `==` `=` `!=` `<>` `<` `<=` `>` `>=` | Comparisons, yield 1 or 0. |
| 5 | `\|` | Bitwise or. |
| 6 | `^` | Bitwise xor. |
| 7 | `&` | Bitwise and. |
| 8 | `<<` `>>` | Shifts, count 0–127. |
| 9 | `+` `-` | Addition, subtraction. |
| 10 | `*` `/` `%` | Multiplication, division, remainder. |
| 11 | `-` `+` `!` `~` | Unary minus/plus, logical not, bitwise not. |

Notes:

- Comparison operators are **words**, so they need spaces: `a < b`, not
  `a<b` (that is one name).
- `&&` and `||` are written as two adjacent `&` / `|` tokens; no space is
  needed.
- `!` and `~` are only unary when followed by an operand. `~` alone is the
  numbering counter; `~0` is bitwise not.
- Arithmetic is checked: overflow, division by zero and out-of-range shifts are
  reported as errors and the statement is skipped.
- Comparing `Bytes` with `Int` interprets the bytes as a big-endian integer;
  a byte string too large for that compares as greater.

### Functions

| Function | Arguments | Result |
|---|---|---|
| `length(x)` / `len(x)` | 1 | Byte length of `Bytes`; length of the decimal text of an `Int`. |
| `hex(x)` | 1 | `Bytes`: `0x…` uppercase for an `Int`, spaced hex for `Bytes`. |
| `concat(a, b, …)` | any | Concatenation; integers become decimal text. Result is `Bytes`. |
| `substr(text, start, length)` | 3 | Substring by characters; `text` is treated as text, start/length are clamped. Result is `Bytes`. |
| `blockstart()` | 0 | Start of the current block, or 0. |
| `blockend()` | 0 | End of the current block, or 0. |
| `blocklength()` / `blocksize()` | 0 | `blockend() - blockstart()`. |

Unknown functions are errors.

---

## Variables and scopes

Variables live in a stack of scopes, looked up from the innermost one out and
matched case-insensitively.

Predefined in the outermost scope:

| Name | Value |
|---|---|
| `bytes_per_sector` | 512 |
| `bytes_per_cluster` | 512 |
| `bytes_per_record` | 512 |
| `base_offset` | Interpretation start (`fixed_start` or 0) |
| `_found` | 0; set by `find`/`replace` |
| `_replaced` | 0; set by `replace` |
| `_checksum` | set by `checksum` (not defined before the first one) |

Special names:

- `~` is the numbering counter (`numbering`, repetition index).
- Every field read from the document is stored under its title (or its
  generated name), so later statements can use it.

Every repetition, `while`, `ifEqual`/`ifGreater` chain, `struct` and `union`
runs in a new scope (an `if` block does not: it shares the enclosing scope).
`set` writes to the nearest existing binding; if there is none it creates a
variable in the innermost scope, which disappears when that block ends. To
accumulate across iterations, initialise the variable before the loop:

```text
set total = 0
{ byte "b"  set total = total + b } [4]
output total "sum"
```

Fields read from the document go to the outermost scope, so they stay visible
after the block that read them.

A title may contain spaces (`"File size"`). Such a variable is referenced by
quoting the whole name: `output "File size" "size again"`.

---

## The document model

The interpreter works on a byte buffer with a **cursor**:

- The cursor starts at `fixed_start` (default 0).
- Reads take bytes at the cursor and advance it by the field size. Every
  position is computed with checked arithmetic, and a read only happens when
  all its bytes fit. A short read reports
  `name at 0xOFFSET needs N bytes, only M available` and stops evaluation
  (inside an `[unlimited]` repetition the final read is silently dropped
  instead).
- The cursor can be moved freely (`goto`, `gotoex`, `move`), even past the end;
  the next read then fails.

**Edits** (`write`, `insert`, `delete`, `replace`) never touch the input
buffer. On the first edit a private working copy is made, the edit is recorded
as

```rust
ScriptEdit { offset, remove, insert }
```

(offset in the document as the script sees it at that moment) and the working
copy is updated. Later reads see the modified bytes. `ScriptOutcome::apply`
replays the edits in order through the [`Document`] API
(`Document::replace`), and `WinHexTemplate::run_script` does the same only if
the script produced no errors. Applying to a read-only document is refused.
Edits are limited to documents of at most 64 MiB (`MAX_SCRIPT_DOCUMENT`).

Edits, blocks and `gotoex` use absolute offsets from the beginning of the
document. `fixed_start` shifts the cursor's initial position and the base of
`goto`; it does not change the coordinate system of the other commands.

---

## Limits

Every limit is a constant in `src/winhex_template.rs` and is chosen so hostile
input cannot exhaust memory, time or the stack.

| Constant | Value | Bounds |
|---|---|---|
| `MAX_LOOP_ITERATIONS` | 1,000,000 | One shared iteration budget per evaluation, spent by repetition blocks, array elements, `while` iterations and `replace` matches. A `while` also stops after this many iterations. |
| `MAX_NESTING_DEPTH` | 64 | Parse-time nesting of expressions, parentheses and blocks. |
| `MAX_RETAINED_BYTES` | 64 MiB | Field names, values, sections and stored variables kept in memory. |
| `MAX_ERRORS` | 1,000 | Diagnostics collected before they are summarized. |
| `MAX_DISPLAY_BYTES` | 4,096 | Text and hex rendered per value; the rest is an ellipsis. |
| `MAX_STRING_BYTES` | 8,192 | How far a `zstring` searches for its terminator. |
| `MAX_BINARY_BITS` | 4,096 | Bits in one `binary` field. |
| `MAX_TEMPLATE_SOURCE` | 4 MiB | Source size of one script. |
| `MAX_SCRIPT_EDITS` | 65,536 | Recorded edits (also the default `replace` limit). |
| `MAX_SCRIPT_EDIT_BYTES` | 16 MiB | Bytes inserted by all edits together. |
| `MAX_SCRIPT_OUTPUT` | 1 MiB | Text printed with `output` and `checksum`. |
| `MAX_SCRIPT_MESSAGES` | 1,024 | Messages recorded by `message`. |
| `MAX_SCRIPT_DOCUMENT` | 64 MiB | Document size a script may edit. |

Loop behaviour in detail:

- The iteration budget is shared: nested loops cannot multiply their caps.
  When it runs out the current loop stops with
  `evaluation exceeded the loop iteration budget`.
- A `[unlimited]` repetition stops when its body neither moves the cursor nor
  adds a field (`loop body does not advance, stopped`), so a missing exit
  condition cannot spin forever.
- `while` stops when its body changes neither a variable nor the cursor
  (`loop body does not make progress, stopped`), and after
  `MAX_LOOP_ITERATIONS` iterations.
- An `[unlimited]` array read stops at the end of the data (its final
  out-of-data error is dropped) or when an element does not advance the cursor.

These are run-time errors collected in `Evaluation::errors`; the script keeps
running where the grammar allows recovery and stops where a failed read
propagates.

---

## Worked examples

Runnable copies live in [`examples/scripts/`](../examples/scripts/). Each
example names its sample input and then shows what the evaluation produced:
`output` rows and final field values, plus the `message` text and the recorded
edits where the script makes them (those two are only visible through
`evaluate_script`/`run_script`, not in the GUI or CLI).

### 1. Carving ZIP local headers

[`carve_zip.tpl`](../examples/scripts/carve_zip.tpl) walks a blob with
`find`, reads each ZIP local header and prints the entry name, method and size.

```text
template "Carve ZIP local headers"
applies_to file
read-only
begin
    set entries = 0
    while 1 {
        find 0x504B0304
        if _found == 0 { break }
        section "ZIP entry"
            hex 4 "signature"
            uint16 "version_needed"
            uint16 "flags"
            uint16 "method"
            uint16 "mod_time"
            uint16 "mod_date"
            uint32 "crc32"
            uint32 "compressed_size"
            uint32 "uncompressed_size"
            uint16 "name_length"
            uint16 "extra_length"
            char[name_length] "entry_name"
            move extra_length
        endsection
        output concat("ZIP ", entry_name, " method=", method, " size=", uncompressed_size) "entry"
        set entries = entries + 1
        if entries >= 64 { break }
    }
    output entries "entries"
end
```

Input: a 90-byte blob containing two local headers (`a.txt`, stored, 5
bytes; `b.bin`, method 8, 3 bytes) between junk bytes. Output rows:

```text
ZIP a.txt method=0 size=5
ZIP b.bin method=8 size=3
entries = 2
```

The second header's `entry` row is at the same offset as the final `entries`
row because `output` does not move the cursor.

### 2. Extracting printable strings

[`extract_strings.tpl`](../examples/scripts/extract_strings.tpl) reads one
byte at a time with a hidden `char`, keeps a run of printable bytes and flushes
it on every other byte.

```text
template "Extract printable strings"
applies_to file
read-only
begin
    set run = ""
    set scanned = 0
    {
        hidden char "c"
        set scanned = scanned + 1
        if c >= 0x20 && c < 0x7F {
            set run = concat(run, c)
        } else {
            if length(run) >= 4 {
                output run "string"
            }
            set run = ""
        }
        if scanned >= 1048576 { exitLoop }
    } [unlimited]
    if length(run) >= 4 {
        output run "string"
    }
    output scanned "bytes scanned"
end
```

Input: `hello\0\x01world!!\0AB` (17 bytes). Output:

```text
hello
world!!
bytes scanned = 17
```

The trailing `AB` is flushed but shorter than four bytes, so it is not shown.
Reading stops because the next `char` read is past the end of the data.

### 3. Patching a header field

[`patch_header.tpl`](../examples/scripts/patch_header.tpl) reads a toy header,
overwrites its flags byte and reads it back from the working copy.

```text
template "Patch flags byte"
applies_to file
requires 0 "48 44 52 31"
begin
    section "Header"
        char[4] "magic"
        uint8 "version"
        uint8 "flags"
        uint16 "reserved"
    endsection
    output concat("version ", version, " flags ", hex(flags)) "before"
    gotoex 5
    write 0x80
    gotoex 5
    byte "flags_after"
    output concat("flags now ", hex(flags_after)) "after"
    message "patched offset 5"
end
```

Input: `HDR1 02 2A 34 12`. Output:

```text
before = version 2 flags 0x2A
after  = flags now 0x80
message: patched offset 5
edit: offset 5, remove 1 byte, insert 80
```

The input file is unchanged unless the edit is applied through the
`Document` API; a later read at the same offset already sees `0x80`.

### 4. Walking a FAT directory

[`walk_fat_dir.tpl`](../examples/scripts/walk_fat_dir.tpl) lists 32-byte FAT
directory entries, skipping deleted entries and long-name slots.

```text
template "Walk FAT directory"
applies_to file
begin
    set entries = 0
    {
        uint8 "status"
        if status == 0 { exitLoop }
        if status == 0xE5 {
            move 31
        } else {
            move -1
            char[8] "base_name"
            char[3] "extension"
            uint8 "attributes"
            if attributes == 0x0F {
                move 20
            } else {
                move 14
                uint16 "first_cluster"
                uint32 "size"
                output concat("entry ", base_name, ".", extension, " size ", size) "entry"
            }
        }
        set entries = entries + 1
        if entries >= 512 { exitLoop }
    } [unlimited]
    output entries "entries"
end
```

Input: a 192-byte directory with `README  TXT`, a deleted entry, a long-name
entry, `DATA    BIN` (4096 bytes), a `0x00` terminator and one entry after it.
Output:

```text
entry README  .TXT size 1234
entry DATA    .BIN size 4096
entries = 4
```

The entry after the terminator is not visited; `entries` counts all four
entries seen, including the deleted and long-name ones.

### 5. Checksum report

[`checksum_report.tpl`](../examples/scripts/checksum_report.tpl) checksums a
length-prefixed payload through a block.

```text
template "Checksum report"
applies_to file
begin
    uint32 "payload_length"
    block 4 (4 + payload_length)
    message "payload " blocklength() " bytes at " blockstart()
    checksum crc32
    checksum md5
    checksum sha256
    output _checksum "last digest"
end
```

Input: `08 00 00 00` followed by `12345678` and trailing bytes. Output:

```text
message: payload 8 bytes at 4
CRC-32 (IEEE): 9AE0DAAF
MD5: 25D55AD283AA400AF464C76D713C07AD
SHA-256: EF797C8118F02DFB649607DD5D3F8C7623048C9C063D532CC95C5ED7A898A64F
last digest = EF797C8118F02DFB649607DD5D3F8C7623048C9C063D532CC95C5ED7A898A64F
```

### 6. Find and replace

[`find_and_replace.tpl`](../examples/scripts/find_and_replace.tpl) replaces up
to 16 copies of a marker, one per iteration.

```text
template "Find and replace"
applies_to file
begin
    set hits = 0
    while hits < 16 {
        find 0xDEADBEEF
        if _found == 0 { break }
        replace 0xDEADBEEF 0xCAFEBABE [1]
        if _replaced == 0 { break }
        set hits = hits + 1
    }
    message "replaced " hits " marker(s)"
    output hits "replaced"
end
```

Input: `AA DEADBEEF BB DEADBEEF CC DEADBEEF DD`. Output:

```text
message: replaced 3 marker(s)
replaced = 3
edits: (offset 2, remove 4, insert CAFEBABE)
       (offset 8, remove 4, insert CAFEBABE)
       (offset 14, remove 4, insert CAFEBABE)
```

After applying the edits the document is
`AA CAFEBABE BB CAFEBABE CC CAFEBABE DD`.
