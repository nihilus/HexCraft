//! Byte and text encodings shared by the editor, search and the conversion
//! tool.
//!
//! [`TextEncoding`] is the one encoding enum: the single-byte code pages, the
//! UTF-8/16/32 family in both byte orders, and the helpers to decode, encode,
//! detect and display them. The free functions parse and format hex, base64
//! and percent-escapes for the search and conversion dialogs.
//!
//! Decoding never fails: bytes that do not form a character become
//! [`char::REPLACEMENT_CHARACTER`]. Encoding is split in two: [`TextEncoding::encode`]
//! substitutes `?` for unrepresentable characters (display only), while
//! [`TextEncoding::try_encode`] reports them as [`ParseError::Unencodable`] and
//! is what anything that writes or searches data uses.

use std::fmt;

/// How bytes are read as text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TextEncoding {
    /// ISO-8859-1, one byte per character.
    Latin1,
    /// ISO-8859-15 (Latin-9): Latin-1 with the euro sign and a few others.
    Latin9,
    /// Windows-1252, the "ANSI" code page.
    Windows1252,
    /// DOS code page 437, the classic extended ASCII.
    ExtendedAscii,
    /// EBCDIC, IBM code page 037.
    Ebcdic,
    /// UTF-8, the default: ASCII-compatible, one to four bytes per character.
    #[default]
    Utf8,
    /// UTF-16, little-endian: two-byte code units, surrogate pairs for
    /// characters past U+FFFF.
    Utf16Le,
    /// UTF-16, big-endian.
    Utf16Be,
    /// UTF-32, little-endian: four bytes per character.
    Utf32Le,
    /// UTF-32, big-endian.
    Utf32Be,
}

impl TextEncoding {
    /// Every encoding, in menu order: code pages first, then UTF-8 and the
    /// UTF-16/32 byte orders.
    pub const ALL: [TextEncoding; 10] = [
        TextEncoding::Latin1,
        TextEncoding::Latin9,
        TextEncoding::Windows1252,
        TextEncoding::ExtendedAscii,
        TextEncoding::Ebcdic,
        TextEncoding::Utf8,
        TextEncoding::Utf16Le,
        TextEncoding::Utf16Be,
        TextEncoding::Utf32Le,
        TextEncoding::Utf32Be,
    ];

    /// Name shown in menus, with the code page where there is one.
    pub fn label(self) -> &'static str {
        match self {
            TextEncoding::Latin1 => "Latin-1 (ISO-8859-1)",
            TextEncoding::Latin9 => "Latin-9 (ISO-8859-15)",
            TextEncoding::Windows1252 => "Windows-1252 (ANSI)",
            TextEncoding::ExtendedAscii => "Extended ASCII (CP437)",
            TextEncoding::Ebcdic => "EBCDIC (CP037)",
            TextEncoding::Utf8 => "UTF-8",
            TextEncoding::Utf16Le => "UTF-16 LE",
            TextEncoding::Utf16Be => "UTF-16 BE",
            TextEncoding::Utf32Le => "UTF-32 LE",
            TextEncoding::Utf32Be => "UTF-32 BE",
        }
    }

    /// Whether every byte stands for exactly one character.
    pub fn is_single_byte(self) -> bool {
        self.table().is_some() || self == TextEncoding::Latin1
    }

    fn table(self) -> Option<&'static [u32; 256]> {
        match self {
            TextEncoding::Latin9 => Some(&LATIN9),
            TextEncoding::Windows1252 => Some(&CP1252),
            TextEncoding::ExtendedAscii => Some(&CP437),
            TextEncoding::Ebcdic => Some(&CP037),
            _ => None,
        }
    }

    /// Decode bytes to text, replacing every invalid sequence with U+FFFD.
    ///
    /// Never fails. A leading byte order mark is kept; use
    /// [`Self::decode_text`] to drop it for viewing. An incomplete trailing
    /// sequence decodes to one replacement character.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::encoding::TextEncoding;
    ///
    /// assert_eq!(TextEncoding::Utf8.decode("hé".as_bytes()), "hé");
    /// assert_eq!(TextEncoding::Latin1.decode(&[0xE9]), "é");
    /// ```
    pub fn decode(self, bytes: &[u8]) -> String {
        match self {
            TextEncoding::Latin1 => bytes.iter().map(|&b| b as char).collect(),
            TextEncoding::Latin9
            | TextEncoding::Windows1252
            | TextEncoding::ExtendedAscii
            | TextEncoding::Ebcdic => {
                let table = self.table().expect("single-byte encoding has a table");
                bytes
                    .iter()
                    .map(|&b| {
                        char::from_u32(table[b as usize]).unwrap_or(char::REPLACEMENT_CHARACTER)
                    })
                    .collect()
            }
            TextEncoding::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
            TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
                let units = bytes.chunks_exact(2).map(|pair| match self {
                    TextEncoding::Utf16Be => u16::from_be_bytes([pair[0], pair[1]]),
                    _ => u16::from_le_bytes([pair[0], pair[1]]),
                });
                let mut text: String = std::char::decode_utf16(units)
                    .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect();
                if bytes.len() % 2 == 1 {
                    text.push(char::REPLACEMENT_CHARACTER);
                }
                text
            }
            TextEncoding::Utf32Le | TextEncoding::Utf32Be => {
                let mut text: String = bytes
                    .chunks_exact(4)
                    .map(|chunk| {
                        let value = match self {
                            TextEncoding::Utf32Be => u32::from_be_bytes(chunk.try_into().unwrap()),
                            _ => u32::from_le_bytes(chunk.try_into().unwrap()),
                        };
                        char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER)
                    })
                    .collect();
                if !bytes.len().is_multiple_of(4) {
                    text.push(char::REPLACEMENT_CHARACTER);
                }
                text
            }
        }
    }

    /// Decode the character starting at `offset`, with the number of bytes it
    /// occupies. `None` at or past the end.
    ///
    /// Bytes that do not form a character decode as
    /// [`char::REPLACEMENT_CHARACTER`], as in [`Self::decode`], so walking the
    /// input from the start assigns every byte to exactly one character.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::encoding::TextEncoding;
    ///
    /// assert_eq!(
    ///     TextEncoding::Utf8.char_at("é!".as_bytes(), 0),
    ///     Some(('é', 2))
    /// );
    /// assert_eq!(TextEncoding::Latin1.char_at(&[0xE9], 0), Some(('é', 1)));
    /// assert_eq!(TextEncoding::Utf8.char_at(b"", 0), None);
    /// ```
    pub fn char_at(self, bytes: &[u8], offset: usize) -> Option<(char, usize)> {
        let rest = bytes.get(offset..)?;
        let first = *rest.first()?;
        match self {
            TextEncoding::Latin1 => Some((first as char, 1)),
            TextEncoding::Latin9
            | TextEncoding::Windows1252
            | TextEncoding::ExtendedAscii
            | TextEncoding::Ebcdic => {
                let table = self.table().expect("single-byte encoding has a table");
                Some((
                    char::from_u32(table[first as usize]).unwrap_or(char::REPLACEMENT_CHARACTER),
                    1,
                ))
            }
            TextEncoding::Utf8 => match std::str::from_utf8(rest) {
                Ok(text) => text.chars().next().map(|c| (c, c.len_utf8())),
                Err(error) if error.valid_up_to() > 0 => {
                    let valid = &rest[..error.valid_up_to()];
                    std::str::from_utf8(valid)
                        .ok()
                        .and_then(|text| text.chars().next())
                        .map(|c| (c, c.len_utf8()))
                }
                Err(error) => Some((
                    char::REPLACEMENT_CHARACTER,
                    error.error_len().unwrap_or(rest.len()).max(1),
                )),
            },
            TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
                if rest.len() < 2 {
                    return Some((char::REPLACEMENT_CHARACTER, 1));
                }
                let unit = match self {
                    TextEncoding::Utf16Be => u16::from_be_bytes([rest[0], rest[1]]),
                    _ => u16::from_le_bytes([rest[0], rest[1]]),
                };
                if (0xD800..=0xDBFF).contains(&unit) && rest.len() >= 4 {
                    let low = match self {
                        TextEncoding::Utf16Be => u16::from_be_bytes([rest[2], rest[3]]),
                        _ => u16::from_le_bytes([rest[2], rest[3]]),
                    };
                    if (0xDC00..=0xDFFF).contains(&low) {
                        let value = 0x1_0000
                            + ((u32::from(unit) - 0xD800) << 10)
                            + (u32::from(low) - 0xDC00);
                        return Some((
                            char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER),
                            4,
                        ));
                    }
                }
                let c = std::char::decode_utf16([unit])
                    .next()
                    .and_then(Result::ok)
                    .unwrap_or(char::REPLACEMENT_CHARACTER);
                Some((c, 2))
            }
            TextEncoding::Utf32Le | TextEncoding::Utf32Be => {
                if rest.len() < 4 {
                    return Some((char::REPLACEMENT_CHARACTER, rest.len()));
                }
                let chunk = &rest[..4];
                let value = match self {
                    TextEncoding::Utf32Be => u32::from_be_bytes(chunk.try_into().unwrap()),
                    _ => u32::from_le_bytes(chunk.try_into().unwrap()),
                };
                Some((
                    char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER),
                    4,
                ))
            }
        }
    }

    /// The byte for `c` in a single-byte encoding.
    fn encode_single(self, c: char) -> Option<u8> {
        match self.table() {
            Some(table) => table
                .iter()
                .position(|&value| value == c as u32)
                .map(|byte| byte as u8),
            // Latin-1 is the first 256 code points.
            None => u8::try_from(u32::from(c)).ok(),
        }
    }

    /// [`Self::encode`] that reports the first character the encoding cannot
    /// hold instead of writing `?` for it. Anything that changes or searches
    /// data uses this.
    pub fn try_encode(self, text: &str) -> Result<Vec<u8>, ParseError> {
        if self.is_single_byte()
            && let Some(c) = text.chars().find(|&c| self.encode_single(c).is_none())
        {
            return Err(ParseError::Unencodable(c));
        }
        Ok(self.encode(text))
    }

    /// The bytes of `text`, with `?` for characters a single-byte encoding
    /// lacks. For display only: see [`Self::try_encode`].
    pub fn encode(self, text: &str) -> Vec<u8> {
        match self {
            TextEncoding::Latin1
            | TextEncoding::Latin9
            | TextEncoding::Windows1252
            | TextEncoding::ExtendedAscii
            | TextEncoding::Ebcdic => text
                .chars()
                .map(|c| self.encode_single(c).unwrap_or(b'?'))
                .collect(),
            TextEncoding::Utf8 => text.as_bytes().to_vec(),
            TextEncoding::Utf16Le => text
                .encode_utf16()
                .flat_map(|unit| unit.to_le_bytes())
                .collect(),
            TextEncoding::Utf16Be => text
                .encode_utf16()
                .flat_map(|unit| unit.to_be_bytes())
                .collect(),
            TextEncoding::Utf32Le => text
                .chars()
                .flat_map(|c| (c as u32).to_le_bytes())
                .collect(),
            TextEncoding::Utf32Be => text
                .chars()
                .flat_map(|c| (c as u32).to_be_bytes())
                .collect(),
        }
    }

    /// The byte order mark convention for this encoding, if it has one.
    pub fn bom(self) -> Option<&'static [u8]> {
        match self {
            TextEncoding::Latin1
            | TextEncoding::Latin9
            | TextEncoding::Windows1252
            | TextEncoding::ExtendedAscii
            | TextEncoding::Ebcdic => None,
            TextEncoding::Utf8 => Some(&[0xEF, 0xBB, 0xBF]),
            TextEncoding::Utf16Le => Some(&[0xFF, 0xFE]),
            TextEncoding::Utf16Be => Some(&[0xFE, 0xFF]),
            TextEncoding::Utf32Le => Some(&[0xFF, 0xFE, 0x00, 0x00]),
            TextEncoding::Utf32Be => Some(&[0x00, 0x00, 0xFE, 0xFF]),
        }
    }

    /// Decode for viewing, dropping a leading BOM that belongs to this
    /// encoding. [`Self::decode`] keeps it, for editing and search.
    pub fn decode_text(self, bytes: &[u8]) -> String {
        match self.bom() {
            Some(bom) if bytes.starts_with(bom) => self.decode(&bytes[bom.len()..]),
            _ => self.decode(bytes),
        }
    }

    /// One byte as a display character for the ASCII column: the decoded
    /// character when printable, `.` otherwise.
    pub fn display_byte(self, byte: u8) -> char {
        let c = match self {
            TextEncoding::Latin1 => byte as char,
            TextEncoding::Latin9
            | TextEncoding::Windows1252
            | TextEncoding::ExtendedAscii
            | TextEncoding::Ebcdic => {
                let table = self.table().expect("single-byte encoding has a table");
                char::from_u32(table[byte as usize]).unwrap_or(char::REPLACEMENT_CHARACTER)
            }
            // Multi-byte encodings show the printable ASCII byte; the rest of
            // a sequence is not a character on its own.
            TextEncoding::Utf8
            | TextEncoding::Utf16Le
            | TextEncoding::Utf16Be
            | TextEncoding::Utf32Le
            | TextEncoding::Utf32Be => {
                return printable_ascii(byte);
            }
        };
        display_char(c)
    }

    /// One display character per byte for the ASCII column. Multi-byte
    /// encodings put the decoded character at the first byte of its sequence
    /// and `.` on the continuation bytes, so the column stays aligned with
    /// the hex column for UTF-8, UTF-16 and UTF-32 in both byte orders.
    pub fn display_column(self, bytes: &[u8]) -> Vec<char> {
        match self {
            TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
                let mut out = vec!['.'; bytes.len()];
                let unit_at = |i: usize| match self {
                    TextEncoding::Utf16Be => u16::from_be_bytes([bytes[i], bytes[i + 1]]),
                    _ => u16::from_le_bytes([bytes[i], bytes[i + 1]]),
                };
                let mut i = 0;
                while i + 1 < bytes.len() {
                    let unit = unit_at(i);
                    if (0xD800..=0xDBFF).contains(&unit) && i + 3 < bytes.len() {
                        let low = unit_at(i + 2);
                        if (0xDC00..=0xDFFF).contains(&low) {
                            let value = 0x1_0000
                                + ((u32::from(unit) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            out[i] = display_char(
                                char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER),
                            );
                            i += 4;
                            continue;
                        }
                    }
                    let c = std::char::decode_utf16([unit])
                        .next()
                        .and_then(Result::ok)
                        .unwrap_or(char::REPLACEMENT_CHARACTER);
                    out[i] = display_char(c);
                    i += 2;
                }
                out
            }
            TextEncoding::Utf32Le | TextEncoding::Utf32Be => {
                let mut out = vec!['.'; bytes.len()];
                for (index, chunk) in bytes.chunks_exact(4).enumerate() {
                    let value = match self {
                        TextEncoding::Utf32Be => u32::from_be_bytes(chunk.try_into().unwrap()),
                        _ => u32::from_le_bytes(chunk.try_into().unwrap()),
                    };
                    out[index * 4] = char::from_u32(value).map_or('.', display_char);
                }
                out
            }
            TextEncoding::Utf8 => {
                let mut out = vec!['.'; bytes.len()];
                let mut i = 0;
                while i < bytes.len() {
                    match std::str::from_utf8(&bytes[i..]) {
                        Ok(rest) => {
                            for (offset, c) in rest.char_indices() {
                                out[i + offset] = display_char(c);
                            }
                            break;
                        }
                        Err(error) => {
                            let valid = error.valid_up_to();
                            if valid > 0 {
                                let rest = std::str::from_utf8(&bytes[i..i + valid])
                                    .expect("valid_up_to is valid UTF-8");
                                for (offset, c) in rest.char_indices() {
                                    out[i + offset] = display_char(c);
                                }
                                i += valid;
                            }
                            let skip = error.error_len().unwrap_or(bytes.len() - i).max(1);
                            i += skip;
                        }
                    }
                }
                out
            }
            TextEncoding::Latin1
            | TextEncoding::Latin9
            | TextEncoding::Windows1252
            | TextEncoding::ExtendedAscii
            | TextEncoding::Ebcdic => bytes.iter().map(|&b| self.display_byte(b)).collect(),
        }
    }
}

/// The most characters a full case fold produces.
pub const MAX_CASE_FOLD: usize = 3;

/// The full case fold of one character: one to [`MAX_CASE_FOLD`] characters
/// that stand for it when letter case is ignored.
///
/// Unicode's default case folding maps a character to the form shared by
/// everything that differs from it only in case: `ß`, `ẞ` and `SS` all fold to
/// `ss`, the `ﬁ` ligature to `fi`, and the Greek final sigma `ς` to `σ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaseFold {
    chars: [char; MAX_CASE_FOLD],
    len: u8,
}

impl CaseFold {
    /// The folded characters.
    pub fn as_slice(&self) -> &[char] {
        &self.chars[..usize::from(self.len)]
    }

    fn push(&mut self, c: char) {
        if let Some(slot) = self.chars.get_mut(usize::from(self.len)) {
            *slot = c;
            self.len += 1;
        }
    }
}

impl IntoIterator for CaseFold {
    type Item = char;
    type IntoIter = std::iter::Take<std::array::IntoIter<char, MAX_CASE_FOLD>>;

    fn into_iter(self) -> Self::IntoIter {
        self.chars.into_iter().take(usize::from(self.len))
    }
}

/// The full case fold of `c` (Unicode default case folding, statuses C and F).
///
/// Simple folds are the lowercase mapping, except where Unicode defines
/// another canonical form: the final sigma `ς` folds to `σ`, the micro sign `µ`
/// to Greek mu, the long s `ſ` to `s`, and Cherokee to its capital letters.
/// Characters that fold to several characters come from a table: `ß` and `ẞ`
/// to `ss`, the `ﬁ` ligature to `fi`, `İ` to `i` and a combining dot, `ŉ` to
/// `ʼn`, and the Greek letters with ypogegrammeni to their base letter and `ι`.
///
/// # Example
///
/// ```
/// use hexcraft::encoding::case_fold;
///
/// assert_eq!(case_fold('ß').as_slice(), ['s', 's']);
/// assert_eq!(case_fold('ς').as_slice(), ['σ']);
/// assert_eq!(case_fold('A').as_slice(), ['a']);
/// ```
pub fn case_fold(c: char) -> CaseFold {
    let mut fold = CaseFold {
        chars: ['\0'; MAX_CASE_FOLD],
        len: 0,
    };
    if let Ok(index) = MULTI_FOLDS.binary_search_by_key(&c, |&(source, _)| source) {
        for folded in MULTI_FOLDS[index].1.chars() {
            fold.push(folded);
        }
        return fold;
    }
    let simple = match c {
        // Cherokee folds to its capital letters; the lowercase block and the
        // six added lowercase letters map back into the capital range.
        '\u{13A0}'..='\u{13F5}' => c,
        '\u{AB70}'..='\u{ABBF}' => char::from_u32(u32::from(c) - 0xAB70 + 0x13A0).unwrap_or(c),
        '\u{13F8}'..='\u{13FD}' => char::from_u32(u32::from(c) - 8).unwrap_or(c),
        _ => SINGLE_FOLDS
            .binary_search_by_key(&c, |&(source, _)| source)
            .ok()
            .map(|index| SINGLE_FOLDS[index].1)
            .unwrap_or_else(|| c.to_lowercase().next().unwrap_or(c)),
    };
    fold.push(simple);
    fold
}

/// Multi-character full case folds, sorted by source character.
const MULTI_FOLDS: [(char, &str); 104] = [
    ('\u{00DF}', "ss"),
    ('\u{0130}', "i\u{0307}"),
    ('\u{0149}', "\u{02BC}n"),
    ('\u{01F0}', "j\u{030C}"),
    ('\u{0390}', "\u{03B9}\u{0308}\u{0301}"),
    ('\u{03B0}', "\u{03C5}\u{0308}\u{0301}"),
    ('\u{0587}', "\u{0565}\u{0582}"),
    ('\u{1E96}', "h\u{0331}"),
    ('\u{1E97}', "t\u{0308}"),
    ('\u{1E98}', "w\u{030A}"),
    ('\u{1E99}', "y\u{030A}"),
    ('\u{1E9A}', "a\u{02BE}"),
    ('\u{1E9E}', "ss"),
    ('\u{1F50}', "\u{03C5}\u{0313}"),
    ('\u{1F52}', "\u{03C5}\u{0313}\u{0300}"),
    ('\u{1F54}', "\u{03C5}\u{0313}\u{0301}"),
    ('\u{1F56}', "\u{03C5}\u{0313}\u{0342}"),
    ('\u{1F80}', "\u{1F00}\u{03B9}"),
    ('\u{1F81}', "\u{1F01}\u{03B9}"),
    ('\u{1F82}', "\u{1F02}\u{03B9}"),
    ('\u{1F83}', "\u{1F03}\u{03B9}"),
    ('\u{1F84}', "\u{1F04}\u{03B9}"),
    ('\u{1F85}', "\u{1F05}\u{03B9}"),
    ('\u{1F86}', "\u{1F06}\u{03B9}"),
    ('\u{1F87}', "\u{1F07}\u{03B9}"),
    ('\u{1F88}', "\u{1F00}\u{03B9}"),
    ('\u{1F89}', "\u{1F01}\u{03B9}"),
    ('\u{1F8A}', "\u{1F02}\u{03B9}"),
    ('\u{1F8B}', "\u{1F03}\u{03B9}"),
    ('\u{1F8C}', "\u{1F04}\u{03B9}"),
    ('\u{1F8D}', "\u{1F05}\u{03B9}"),
    ('\u{1F8E}', "\u{1F06}\u{03B9}"),
    ('\u{1F8F}', "\u{1F07}\u{03B9}"),
    ('\u{1F90}', "\u{1F20}\u{03B9}"),
    ('\u{1F91}', "\u{1F21}\u{03B9}"),
    ('\u{1F92}', "\u{1F22}\u{03B9}"),
    ('\u{1F93}', "\u{1F23}\u{03B9}"),
    ('\u{1F94}', "\u{1F24}\u{03B9}"),
    ('\u{1F95}', "\u{1F25}\u{03B9}"),
    ('\u{1F96}', "\u{1F26}\u{03B9}"),
    ('\u{1F97}', "\u{1F27}\u{03B9}"),
    ('\u{1F98}', "\u{1F20}\u{03B9}"),
    ('\u{1F99}', "\u{1F21}\u{03B9}"),
    ('\u{1F9A}', "\u{1F22}\u{03B9}"),
    ('\u{1F9B}', "\u{1F23}\u{03B9}"),
    ('\u{1F9C}', "\u{1F24}\u{03B9}"),
    ('\u{1F9D}', "\u{1F25}\u{03B9}"),
    ('\u{1F9E}', "\u{1F26}\u{03B9}"),
    ('\u{1F9F}', "\u{1F27}\u{03B9}"),
    ('\u{1FA0}', "\u{1F60}\u{03B9}"),
    ('\u{1FA1}', "\u{1F61}\u{03B9}"),
    ('\u{1FA2}', "\u{1F62}\u{03B9}"),
    ('\u{1FA3}', "\u{1F63}\u{03B9}"),
    ('\u{1FA4}', "\u{1F64}\u{03B9}"),
    ('\u{1FA5}', "\u{1F65}\u{03B9}"),
    ('\u{1FA6}', "\u{1F66}\u{03B9}"),
    ('\u{1FA7}', "\u{1F67}\u{03B9}"),
    ('\u{1FA8}', "\u{1F60}\u{03B9}"),
    ('\u{1FA9}', "\u{1F61}\u{03B9}"),
    ('\u{1FAA}', "\u{1F62}\u{03B9}"),
    ('\u{1FAB}', "\u{1F63}\u{03B9}"),
    ('\u{1FAC}', "\u{1F64}\u{03B9}"),
    ('\u{1FAD}', "\u{1F65}\u{03B9}"),
    ('\u{1FAE}', "\u{1F66}\u{03B9}"),
    ('\u{1FAF}', "\u{1F67}\u{03B9}"),
    ('\u{1FB2}', "\u{1F70}\u{03B9}"),
    ('\u{1FB3}', "\u{03B1}\u{03B9}"),
    ('\u{1FB4}', "\u{03AC}\u{03B9}"),
    ('\u{1FB6}', "\u{03B1}\u{0342}"),
    ('\u{1FB7}', "\u{03B1}\u{0342}\u{03B9}"),
    ('\u{1FBC}', "\u{03B1}\u{03B9}"),
    ('\u{1FC2}', "\u{1F74}\u{03B9}"),
    ('\u{1FC3}', "\u{03B7}\u{03B9}"),
    ('\u{1FC4}', "\u{03AE}\u{03B9}"),
    ('\u{1FC6}', "\u{03B7}\u{0342}"),
    ('\u{1FC7}', "\u{03B7}\u{0342}\u{03B9}"),
    ('\u{1FCC}', "\u{03B7}\u{03B9}"),
    ('\u{1FD2}', "\u{03B9}\u{0308}\u{0300}"),
    ('\u{1FD3}', "\u{03B9}\u{0308}\u{0301}"),
    ('\u{1FD6}', "\u{03B9}\u{0342}"),
    ('\u{1FD7}', "\u{03B9}\u{0308}\u{0342}"),
    ('\u{1FE2}', "\u{03C5}\u{0308}\u{0300}"),
    ('\u{1FE3}', "\u{03C5}\u{0308}\u{0301}"),
    ('\u{1FE4}', "\u{03C1}\u{0313}"),
    ('\u{1FE6}', "\u{03C5}\u{0342}"),
    ('\u{1FE7}', "\u{03C5}\u{0308}\u{0342}"),
    ('\u{1FF2}', "\u{1F7C}\u{03B9}"),
    ('\u{1FF3}', "\u{03C9}\u{03B9}"),
    ('\u{1FF4}', "\u{03CE}\u{03B9}"),
    ('\u{1FF6}', "\u{03C9}\u{0342}"),
    ('\u{1FF7}', "\u{03C9}\u{0342}\u{03B9}"),
    ('\u{1FFC}', "\u{03C9}\u{03B9}"),
    ('\u{FB00}', "ff"),
    ('\u{FB01}', "fi"),
    ('\u{FB02}', "fl"),
    ('\u{FB03}', "ffi"),
    ('\u{FB04}', "ffl"),
    ('\u{FB05}', "st"),
    ('\u{FB06}', "st"),
    ('\u{FB13}', "\u{0574}\u{0576}"),
    ('\u{FB14}', "\u{0574}\u{0565}"),
    ('\u{FB15}', "\u{0574}\u{056B}"),
    ('\u{FB16}', "\u{057E}\u{0576}"),
    ('\u{FB17}', "\u{0574}\u{056D}"),
];

/// Simple folds where the lowercase mapping is not the canonical fold, sorted
/// by source character.
const SINGLE_FOLDS: [(char, char); 22] = [
    ('\u{00B5}', '\u{03BC}'),
    ('\u{017F}', '\u{0073}'),
    ('\u{0345}', '\u{03B9}'),
    ('\u{03C2}', '\u{03C3}'),
    ('\u{03D0}', '\u{03B2}'),
    ('\u{03D1}', '\u{03B8}'),
    ('\u{03D5}', '\u{03C6}'),
    ('\u{03D6}', '\u{03C0}'),
    ('\u{03F0}', '\u{03BA}'),
    ('\u{03F1}', '\u{03C1}'),
    ('\u{03F5}', '\u{03B5}'),
    ('\u{1C80}', '\u{0432}'),
    ('\u{1C81}', '\u{0434}'),
    ('\u{1C82}', '\u{043E}'),
    ('\u{1C83}', '\u{0441}'),
    ('\u{1C84}', '\u{0442}'),
    ('\u{1C85}', '\u{0442}'),
    ('\u{1C86}', '\u{044A}'),
    ('\u{1C87}', '\u{0463}'),
    ('\u{1C88}', '\u{A64B}'),
    ('\u{1E9B}', '\u{1E61}'),
    ('\u{1FBE}', '\u{03B9}'),
];

/// `.` for what has no picture: controls, and U+FFFD, which stands for bytes
/// that decode to no character.
fn display_char(c: char) -> char {
    if c.is_control() || c == char::REPLACEMENT_CHARACTER {
        '.'
    } else {
        c
    }
}

/// A byte in a hex search pattern. `mask` says which bits are significant, so
/// `??` is `(0, 0)`, `?F` is `(0x0F, 0x0F)` and `4?` is `(0x40, 0xF0)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BytePattern {
    /// Expected bit values, significant where `mask` is set.
    pub value: u8,
    /// Which bits of `value` are significant; 0 for `??`.
    pub mask: u8,
}

impl BytePattern {
    /// Whether `byte` has the expected bits, `byte & mask == value`.
    pub fn matches(self, byte: u8) -> bool {
        byte & self.mask == self.value
    }
}

/// Why a hex, base64 or percent-escape input could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// No digits at all, only separators.
    Empty,
    /// A hex input with an odd number of nibbles; carries the count.
    OddDigits(usize),
    /// A character that is not a hex digit or separator; carries it.
    InvalidChar(char),
    /// Bad base64, with a reason.
    InvalidBase64(String),
    /// A malformed percent escape, with a reason.
    InvalidEscape(String),
    /// The chosen text encoding has no bytes for this character.
    Unencodable(char),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "the input is empty"),
            ParseError::OddDigits(n) => write!(f, "odd number of hex digits ({n})"),
            ParseError::InvalidChar(c) => write!(f, "invalid character {c:?}"),
            ParseError::InvalidBase64(s) => write!(f, "invalid base64: {s}"),
            ParseError::InvalidEscape(s) => write!(f, "invalid escape: {s}"),
            ParseError::Unencodable(c) => {
                write!(f, "{c:?} does not exist in the chosen character set")
            }
        }
    }
}

impl std::error::Error for ParseError {}

fn hex_value(c: char) -> Option<u8> {
    c.to_digit(16).map(|v| v as u8)
}

/// Iterate the nibbles of a hex string, skipping separators and `0x` prefixes.
fn hex_nibbles(input: &str) -> Result<Vec<(u8, bool)>, ParseError> {
    // (value, is_wildcard) for each nibble.
    let mut nibbles = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' | ',' | ';' | ':' | '-' | '_' => continue,
            '0' if matches!(chars.peek(), Some('x' | 'X')) => {
                chars.next();
            }
            '?' => nibbles.push((0, true)),
            _ => match hex_value(c) {
                Some(v) => nibbles.push((v, false)),
                None => return Err(ParseError::InvalidChar(c)),
            },
        }
    }
    if nibbles.is_empty() {
        return Err(ParseError::Empty);
    }
    if nibbles.len() % 2 != 0 {
        return Err(ParseError::OddDigits(nibbles.len()));
    }
    Ok(nibbles)
}

/// Parse a plain hex string such as `DE AD BE EF`, `deadbeef` or `0xDE,0xAD`.
///
/// Spaces, tabs, line breaks, commas, semicolons, colons, dashes and
/// underscores are skipped, `0x`/`0X` prefixes are accepted per byte, and
/// upper and lower case mix freely. `?` wildcards are not allowed here; use
/// [`parse_hex_pattern`]. Returns [`ParseError::Empty`] for no digits,
/// [`ParseError::OddDigits`] for an odd nibble count and
/// [`ParseError::InvalidChar`] for anything else.
///
/// # Example
///
/// ```
/// use hexcraft::encoding::{format_hex, parse_hex};
///
/// let bytes = parse_hex("DE AD BE EF").unwrap();
/// assert_eq!(bytes, [0xDE, 0xAD, 0xBE, 0xEF]);
/// assert_eq!(format_hex(&bytes, true, " "), "DE AD BE EF");
/// ```
pub fn parse_hex(input: &str) -> Result<Vec<u8>, ParseError> {
    let nibbles = hex_nibbles(input)?;
    Ok(nibbles
        .chunks_exact(2)
        .map(|pair| pair[0].0 << 4 | pair[1].0)
        .collect())
}

/// Parse a hex pattern where `?` matches any nibble.
pub fn parse_hex_pattern(input: &str) -> Result<Vec<BytePattern>, ParseError> {
    let nibbles = hex_nibbles(input)?;
    Ok(nibbles
        .chunks_exact(2)
        .map(|pair| {
            let (hi, hi_wild) = pair[0];
            let (lo, lo_wild) = pair[1];
            let hi_mask = if hi_wild { 0 } else { 0xF0 };
            let lo_mask = if lo_wild { 0 } else { 0x0F };
            BytePattern {
                value: (hi << 4) & hi_mask | lo & lo_mask,
                mask: hi_mask | lo_mask,
            }
        })
        .collect())
}

/// Format bytes as hex, optionally separated (e.g. `DE AD BE EF`).
pub fn format_hex(bytes: &[u8], uppercase: bool, separator: &str) -> String {
    let mut out = String::with_capacity(bytes.len() * (2 + separator.len()));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push_str(separator);
        }
        if uppercase {
            out.push_str(&format!("{b:02X}"));
        } else {
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

/// The character shown in the ASCII column.
pub fn printable_ascii(byte: u8) -> char {
    if byte.is_ascii_graphic() || byte == b' ' {
        byte as char
    } else {
        '.'
    }
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard (RFC 4648) base64 with `+`, `/` and `=` padding.
///
/// # Example
///
/// ```
/// use hexcraft::encoding::{base64_decode, base64_encode};
///
/// assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
/// assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
/// ```
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        out.push(BASE64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(BASE64_ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            BASE64_ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Decode standard base64, ignoring whitespace and anything after `=`.
///
/// Padding is optional. Returns [`ParseError::InvalidBase64`] for a character
/// outside the alphabet or for a leftover single character.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, ParseError> {
    let mut values = Vec::new();
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        if c == '=' {
            break;
        }
        match BASE64_ALPHABET.iter().position(|&a| a as char == c) {
            Some(v) => values.push(v as u8),
            None => return Err(ParseError::InvalidBase64(format!("bad character {c:?}"))),
        }
    }
    if values.len() % 4 == 1 {
        return Err(ParseError::InvalidBase64("truncated input".into()));
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut n = 0u32;
        for (i, v) in chunk.iter().enumerate() {
            n |= u32::from(*v) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// Percent-encode everything outside the RFC 3986 unreserved set.
pub fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decode percent-escapes into bytes, `+` becoming a space.
///
/// A `%` not followed by two hex digits is [`ParseError::InvalidEscape`]. The
/// result is bytes, not text, since an escape may produce any byte.
pub fn url_decode(text: &str) -> Result<Vec<u8>, ParseError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(ParseError::InvalidEscape("truncated % escape".into()));
                }
                let hi = hex_value(bytes[i + 1] as char);
                let lo = hex_value(bytes[i + 2] as char);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => out.push(hi << 4 | lo),
                    _ => {
                        return Err(ParseError::InvalidEscape(format!(
                            "%{}{}",
                            bytes[i + 1] as char,
                            bytes[i + 2] as char
                        )));
                    }
                }
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

// Single-byte code pages, generated from the standard mappings: index is the
// byte, value the Unicode scalar.
/// Windows-1252 (ANSI): byte to Unicode scalar.
pub const CP1252: [u32; 256] = [
    0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000A, 0x000B,
    0x000C, 0x000D, 0x000E, 0x000F, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017,
    0x0018, 0x0019, 0x001A, 0x001B, 0x001C, 0x001D, 0x001E, 0x001F, 0x0020, 0x0021, 0x0022, 0x0023,
    0x0024, 0x0025, 0x0026, 0x0027, 0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0038, 0x0039, 0x003A, 0x003B,
    0x003C, 0x003D, 0x003E, 0x003F, 0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
    0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F, 0x0050, 0x0051, 0x0052, 0x0053,
    0x0054, 0x0055, 0x0056, 0x0057, 0x0058, 0x0059, 0x005A, 0x005B, 0x005C, 0x005D, 0x005E, 0x005F,
    0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006A, 0x006B,
    0x006C, 0x006D, 0x006E, 0x006F, 0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
    0x0078, 0x0079, 0x007A, 0x007B, 0x007C, 0x007D, 0x007E, 0x007F, 0x20AC, 0x0081, 0x201A, 0x0192,
    0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
    0x0153, 0x009D, 0x017E, 0x0178, 0x00A0, 0x00A1, 0x00A2, 0x00A3, 0x00A4, 0x00A5, 0x00A6, 0x00A7,
    0x00A8, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF, 0x00B0, 0x00B1, 0x00B2, 0x00B3,
    0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00BA, 0x00BB, 0x00BC, 0x00BD, 0x00BE, 0x00BF,
    0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB,
    0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D7,
    0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00DF, 0x00E0, 0x00E1, 0x00E2, 0x00E3,
    0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF,
    0x00F0, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7, 0x00F8, 0x00F9, 0x00FA, 0x00FB,
    0x00FC, 0x00FD, 0x00FE, 0x00FF,
];

/// DOS code page 437: byte to Unicode scalar.
pub const CP437: [u32; 256] = [
    0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000A, 0x000B,
    0x000C, 0x000D, 0x000E, 0x000F, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017,
    0x0018, 0x0019, 0x001A, 0x001B, 0x001C, 0x001D, 0x001E, 0x001F, 0x0020, 0x0021, 0x0022, 0x0023,
    0x0024, 0x0025, 0x0026, 0x0027, 0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0038, 0x0039, 0x003A, 0x003B,
    0x003C, 0x003D, 0x003E, 0x003F, 0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
    0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F, 0x0050, 0x0051, 0x0052, 0x0053,
    0x0054, 0x0055, 0x0056, 0x0057, 0x0058, 0x0059, 0x005A, 0x005B, 0x005C, 0x005D, 0x005E, 0x005F,
    0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006A, 0x006B,
    0x006C, 0x006D, 0x006E, 0x006F, 0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
    0x0078, 0x0079, 0x007A, 0x007B, 0x007C, 0x007D, 0x007E, 0x007F, 0x00C7, 0x00FC, 0x00E9, 0x00E2,
    0x00E4, 0x00E0, 0x00E5, 0x00E7, 0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9, 0x00FF, 0x00D6, 0x00DC, 0x00A2,
    0x00A3, 0x00A5, 0x20A7, 0x0192, 0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA,
    0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB, 0x2591, 0x2592, 0x2593, 0x2502,
    0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F, 0x255A, 0x2554, 0x2569, 0x2566,
    0x2560, 0x2550, 0x256C, 0x2567, 0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B,
    0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580, 0x03B1, 0x00DF, 0x0393, 0x03C0,
    0x03A3, 0x03C3, 0x00B5, 0x03C4, 0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248, 0x00B0, 0x2219, 0x00B7, 0x221A,
    0x207F, 0x00B2, 0x25A0, 0x00A0,
];

/// EBCDIC, IBM code page 037: byte to Unicode scalar.
pub const CP037: [u32; 256] = [
    0x0000, 0x0001, 0x0002, 0x0003, 0x009C, 0x0009, 0x0086, 0x007F, 0x0097, 0x008D, 0x008E, 0x000B,
    0x000C, 0x000D, 0x000E, 0x000F, 0x0010, 0x0011, 0x0012, 0x0013, 0x009D, 0x0085, 0x0008, 0x0087,
    0x0018, 0x0019, 0x0092, 0x008F, 0x001C, 0x001D, 0x001E, 0x001F, 0x0080, 0x0081, 0x0082, 0x0083,
    0x0084, 0x000A, 0x0017, 0x001B, 0x0088, 0x0089, 0x008A, 0x008B, 0x008C, 0x0005, 0x0006, 0x0007,
    0x0090, 0x0091, 0x0016, 0x0093, 0x0094, 0x0095, 0x0096, 0x0004, 0x0098, 0x0099, 0x009A, 0x009B,
    0x0014, 0x0015, 0x009E, 0x001A, 0x0020, 0x00A0, 0x00E2, 0x00E4, 0x00E0, 0x00E1, 0x00E3, 0x00E5,
    0x00E7, 0x00F1, 0x00A2, 0x002E, 0x003C, 0x0028, 0x002B, 0x007C, 0x0026, 0x00E9, 0x00EA, 0x00EB,
    0x00E8, 0x00ED, 0x00EE, 0x00EF, 0x00EC, 0x00DF, 0x0021, 0x0024, 0x002A, 0x0029, 0x003B, 0x00AC,
    0x002D, 0x002F, 0x00C2, 0x00C4, 0x00C0, 0x00C1, 0x00C3, 0x00C5, 0x00C7, 0x00D1, 0x00A6, 0x002C,
    0x0025, 0x005F, 0x003E, 0x003F, 0x00F8, 0x00C9, 0x00CA, 0x00CB, 0x00C8, 0x00CD, 0x00CE, 0x00CF,
    0x00CC, 0x0060, 0x003A, 0x0023, 0x0040, 0x0027, 0x003D, 0x0022, 0x00D8, 0x0061, 0x0062, 0x0063,
    0x0064, 0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x00AB, 0x00BB, 0x00F0, 0x00FD, 0x00FE, 0x00B1,
    0x00B0, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F, 0x0070, 0x0071, 0x0072, 0x00AA, 0x00BA,
    0x00E6, 0x00B8, 0x00C6, 0x00A4, 0x00B5, 0x007E, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077, 0x0078,
    0x0079, 0x007A, 0x00A1, 0x00BF, 0x00D0, 0x00DD, 0x00DE, 0x00AE, 0x005E, 0x00A3, 0x00A5, 0x00B7,
    0x00A9, 0x00A7, 0x00B6, 0x00BC, 0x00BD, 0x00BE, 0x005B, 0x005D, 0x00AF, 0x00A8, 0x00B4, 0x00D7,
    0x007B, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047, 0x0048, 0x0049, 0x00AD, 0x00F4,
    0x00F6, 0x00F2, 0x00F3, 0x00F5, 0x007D, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F, 0x0050,
    0x0051, 0x0052, 0x00B9, 0x00FB, 0x00FC, 0x00F9, 0x00FA, 0x00FF, 0x005C, 0x00F7, 0x0053, 0x0054,
    0x0055, 0x0056, 0x0057, 0x0058, 0x0059, 0x005A, 0x00B2, 0x00D4, 0x00D6, 0x00D2, 0x00D3, 0x00D5,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0038, 0x0039, 0x00B3, 0x00DB,
    0x00DC, 0x00D9, 0x00DA, 0x009F,
];

/// ISO-8859-15 (Latin-9): byte to Unicode scalar.
pub const LATIN9: [u32; 256] = [
    0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000A, 0x000B,
    0x000C, 0x000D, 0x000E, 0x000F, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017,
    0x0018, 0x0019, 0x001A, 0x001B, 0x001C, 0x001D, 0x001E, 0x001F, 0x0020, 0x0021, 0x0022, 0x0023,
    0x0024, 0x0025, 0x0026, 0x0027, 0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0038, 0x0039, 0x003A, 0x003B,
    0x003C, 0x003D, 0x003E, 0x003F, 0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
    0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F, 0x0050, 0x0051, 0x0052, 0x0053,
    0x0054, 0x0055, 0x0056, 0x0057, 0x0058, 0x0059, 0x005A, 0x005B, 0x005C, 0x005D, 0x005E, 0x005F,
    0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006A, 0x006B,
    0x006C, 0x006D, 0x006E, 0x006F, 0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
    0x0078, 0x0079, 0x007A, 0x007B, 0x007C, 0x007D, 0x007E, 0x007F, 0x0080, 0x0081, 0x0082, 0x0083,
    0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B, 0x008C, 0x008D, 0x008E, 0x008F,
    0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097, 0x0098, 0x0099, 0x009A, 0x009B,
    0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x00A1, 0x00A2, 0x00A3, 0x20AC, 0x00A5, 0x0160, 0x00A7,
    0x0161, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF, 0x00B0, 0x00B1, 0x00B2, 0x00B3,
    0x017D, 0x00B5, 0x00B6, 0x00B7, 0x017E, 0x00B9, 0x00BA, 0x00BB, 0x0152, 0x0153, 0x0178, 0x00BF,
    0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7, 0x00C8, 0x00C9, 0x00CA, 0x00CB,
    0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D7,
    0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00DF, 0x00E0, 0x00E1, 0x00E2, 0x00E3,
    0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF,
    0x00F0, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7, 0x00F8, 0x00F9, 0x00FA, 0x00FB,
    0x00FC, 0x00FD, 0x00FE, 0x00FF,
];

/// The most bytes [`detect`] inspects; longer input is judged by its start.
pub const MAX_DETECT_BYTES: usize = 64 * 1024;

/// Weighted control-byte share above which input is treated as binary.
///
/// NUL counts three times: text almost never contains it, while it is common
/// in executables, images and compressed data.
const BINARY_CONTROL_PRESSURE: f32 = 0.10;

/// NUL share on one side of the code units that the BOM-less UTF-16 check
/// needs before it trusts an endianness.
const UTF16_ASCII_SHARE: f32 = 0.4;

/// How text-like the UTF-16 decode must look to be accepted.
const UTF16_TEXT_SCORE: f32 = 0.8;

/// Single-byte code pages tried by frequency analysis, the first winning ties.
///
/// Only the ASCII-compatible Latin pages are guessed. CP437 maps most high
/// bytes to letters and symbols, so it outscores them on Western text, and
/// EBCDIC is not ASCII-compatible at all: both stay explicit choices.
const SINGLE_BYTE_CANDIDATES: [TextEncoding; 3] = [
    TextEncoding::Windows1252,
    TextEncoding::Latin1,
    TextEncoding::Latin9,
];

/// How bytes were read as text, with the confidence and the evidence.
#[derive(Clone, Debug, PartialEq)]
pub struct Detection {
    /// The most likely encoding.
    pub encoding: TextEncoding,
    /// How strongly the evidence supports it, from 0.0 (a guess) to 1.0.
    pub confidence: f32,
    /// The observations behind the choice, strongest first.
    pub reasons: Vec<String>,
}

impl Detection {
    fn new(encoding: TextEncoding, confidence: f32) -> Detection {
        Detection {
            encoding,
            confidence: confidence.clamp(0.0, 1.0),
            reasons: Vec::new(),
        }
    }

    fn reason(mut self, reason: impl Into<String>) -> Detection {
        self.reasons.push(reason.into());
        self
    }
}

/// Detect how `bytes` should be read as text.
///
/// The checks run strongest evidence first: a byte order mark, UTF-16
/// without a BOM, binary data, UTF-8 validity, then the single-byte code
/// pages scored by how text-like each one decodes the input. At most
/// [`MAX_DETECT_BYTES`] are inspected. Any input is accepted: the result
/// never panics, and binary data is reported with a confidence of 0.
///
/// # Example
///
/// ```
/// use hexcraft::encoding::{detect, TextEncoding};
///
/// let detection = detect(&[0xEF, 0xBB, 0xBF, b'h', b'i']);
/// assert_eq!(detection.encoding, TextEncoding::Utf8);
/// ```
pub fn detect(bytes: &[u8]) -> Detection {
    let truncated = bytes.len() > MAX_DETECT_BYTES;
    let sample = &bytes[..bytes.len().min(MAX_DETECT_BYTES)];
    let mut detection = detect_sample(sample);
    if truncated {
        detection.reasons.push(format!(
            "only the first {MAX_DETECT_BYTES} bytes were inspected"
        ));
    }
    detection
}

/// Detect and decode: the text and the detection it came from.
///
/// A leading BOM that belongs to the detected encoding is dropped from the
/// text, as [`TextEncoding::decode_text`] does for viewing.
pub fn decode_with_detection(bytes: &[u8]) -> (String, Detection) {
    let detection = detect(bytes);
    let text = detection.encoding.decode_text(bytes);
    (text, detection)
}

fn detect_sample(bytes: &[u8]) -> Detection {
    if bytes.is_empty() {
        return Detection::new(TextEncoding::Utf8, 0.0).reason("the input is empty");
    }
    if let Some(detection) = detect_bom(bytes) {
        return detection;
    }
    if let Some(detection) = detect_utf16_without_bom(bytes) {
        return detection;
    }
    if let Some(detection) = detect_binary(bytes) {
        return detection;
    }
    if let Some(detection) = detect_utf8(bytes) {
        return detection;
    }
    detect_single_byte(bytes)
}

fn detect_bom(bytes: &[u8]) -> Option<Detection> {
    // UTF-32 LE starts with the UTF-16 LE mark, so it is checked first.
    const MARKS: [(TextEncoding, &[u8]); 5] = [
        (TextEncoding::Utf32Le, &[0xFF, 0xFE, 0x00, 0x00]),
        (TextEncoding::Utf32Be, &[0x00, 0x00, 0xFE, 0xFF]),
        (TextEncoding::Utf16Le, &[0xFF, 0xFE]),
        (TextEncoding::Utf16Be, &[0xFE, 0xFF]),
        (TextEncoding::Utf8, &[0xEF, 0xBB, 0xBF]),
    ];
    let (encoding, _) = MARKS.iter().find(|(_, mark)| bytes.starts_with(mark))?;
    Some(Detection::new(*encoding, 0.99).reason(format!(
        "starts with the {} byte order mark",
        encoding.label()
    )))
}

/// UTF-16 without a BOM, from the position of NUL bytes: ASCII-heavy UTF-16
/// puts one zero byte in every code unit, on the high side.
fn detect_utf16_without_bom(bytes: &[u8]) -> Option<Detection> {
    let pairs = bytes.len() / 2;
    if pairs < 2 {
        return None;
    }
    let mut zeros_even = 0usize;
    let mut zeros_odd = 0usize;
    for (index, &byte) in bytes[..pairs * 2].iter().enumerate() {
        if byte == 0 {
            if index % 2 == 0 {
                zeros_even += 1;
            } else {
                zeros_odd += 1;
            }
        }
    }
    let share_even = zeros_even as f32 / pairs as f32;
    let share_odd = zeros_odd as f32 / pairs as f32;
    let (encoding, share, other) = if share_odd >= share_even {
        (TextEncoding::Utf16Le, share_odd, share_even)
    } else {
        (TextEncoding::Utf16Be, share_even, share_odd)
    };
    // Mixed NUL positions mean the zeros are not the high bytes of text.
    if share < UTF16_ASCII_SHARE || other > share / 4.0 {
        return None;
    }
    let score = utf16_text_score(bytes, encoding);
    if score < UTF16_TEXT_SCORE {
        return None;
    }
    let mut detection = Detection::new(encoding, (0.5 + 0.5 * share * score).min(0.99))
        .reason(format!(
            "NUL bytes at {} offsets suggest {}",
            if encoding == TextEncoding::Utf16Le {
                "odd"
            } else {
                "even"
            },
            encoding.label()
        ))
        .reason(format!(
            "{:.0}% of the code units look like text",
            score * 100.0
        ));
    if bytes.len() % 2 == 1 {
        detection
            .reasons
            .push("the trailing odd byte was ignored".into());
    }
    Some(detection)
}

/// How much a UTF-16 decode reads like text, averaged over the code units.
fn utf16_text_score(bytes: &[u8], encoding: TextEncoding) -> f32 {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| match encoding {
            TextEncoding::Utf16Be => u16::from_be_bytes([pair[0], pair[1]]),
            _ => u16::from_le_bytes([pair[0], pair[1]]),
        })
        .collect();
    if units.is_empty() {
        return 0.0;
    }
    let mut total = 0.0f32;
    let mut index = 0;
    while index < units.len() {
        let unit = units[index];
        let (score, step) = match unit {
            0xD800..=0xDBFF => match units.get(index + 1) {
                Some(&low) if (0xDC00..=0xDFFF).contains(&low) => (1.0, 2),
                _ => (0.0, 1),
            },
            0xDC00..=0xDFFF => (0.0, 1),
            _ => (utf16_unit_score(unit), 1),
        };
        total += score * step as f32;
        index += step;
    }
    total / units.len() as f32
}

fn utf16_unit_score(unit: u16) -> f32 {
    match unit {
        0x09 | 0x0A | 0x0D => 1.0,
        0x20..=0x7E => 1.0,
        0x00..=0x08 | 0x0B..=0x1F | 0x7F..=0x9F => 0.1,
        0xA0..=0xD7FF | 0xE000..=0xFFFD => 0.8,
        _ => 0.0, // unpaired surrogates and non-characters
    }
}

fn detect_binary(bytes: &[u8]) -> Option<Detection> {
    let mut pressure = 0.0f32;
    let mut controls = 0usize;
    for &byte in bytes {
        match byte {
            0x00 => {
                pressure += 3.0;
                controls += 1;
            }
            b'\t' | b'\n' | b'\r' | 0x0B | 0x0C => {}
            0x01..=0x1F | 0x7F => {
                pressure += 1.0;
                controls += 1;
            }
            _ => {}
        }
    }
    let ratio = pressure / bytes.len() as f32;
    if ratio <= BINARY_CONTROL_PRESSURE {
        return None;
    }
    Some(Detection::new(TextEncoding::Latin1, 0.0).reason(format!(
        "binary data: {controls} control bytes weigh {:.0}% of the input (limit {:.0}%)",
        ratio * 100.0,
        BINARY_CONTROL_PRESSURE * 100.0
    )))
}

fn detect_utf8(bytes: &[u8]) -> Option<Detection> {
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            let non_ascii = text.chars().filter(|c| !c.is_ascii()).count();
            Some(if non_ascii == 0 {
                Detection::new(TextEncoding::Utf8, 0.7).reason(
                    "all bytes are ASCII, which UTF-8 shares with every ASCII-compatible encoding",
                )
            } else {
                Detection::new(TextEncoding::Utf8, 0.99)
                    .reason(format!("valid UTF-8 with {non_ascii} non-ASCII characters"))
            })
        }
        Err(error) => {
            // An incomplete sequence at the very end is a cut-off UTF-8 text,
            // not necessarily another encoding: writers truncate files.
            if error.error_len().is_none() && error.valid_up_to() > 0 {
                return Some(Detection::new(TextEncoding::Utf8, 0.85).reason(format!(
                    "valid UTF-8 up to a truncated multi-byte sequence at offset {}",
                    error.valid_up_to()
                )));
            }
            None
        }
    }
}

/// One byte decoded in a single-byte code page.
fn single_byte_char(encoding: TextEncoding, byte: u8) -> char {
    match encoding.table() {
        Some(table) => char::from_u32(table[byte as usize]).unwrap_or(char::REPLACEMENT_CHARACTER),
        None => byte as char,
    }
}

/// How text-like one candidate's decode is.
struct LegacyScore {
    /// Mean per-character weight, from 0 (control junk) to 1 (clean text).
    quality: f32,
    /// Bytes that decode to a control character.
    controls: usize,
    /// Bytes that decode to a printable character.
    printable: usize,
}

fn score_single_byte(bytes: &[u8], encoding: TextEncoding) -> LegacyScore {
    let mut total = 0.0f32;
    let mut controls = 0usize;
    let mut printable = 0usize;
    for &byte in bytes {
        let c = single_byte_char(encoding, byte);
        let weight = if c.is_control() {
            controls += 1;
            0.0
        } else if c.is_whitespace() || c.is_alphabetic() {
            printable += 1;
            1.0
        } else if c.is_numeric() {
            printable += 1;
            0.9
        } else if c.is_ascii() {
            printable += 1;
            0.8
        } else {
            printable += 1;
            0.6
        };
        total += weight;
    }
    LegacyScore {
        quality: total / bytes.len() as f32,
        controls,
        printable,
    }
}

/// Legacy code pages by frequency analysis: score every candidate by how
/// text-like its decode is. The confidence combines that quality with how
/// far the winner leads the runner-up, discounted for short input, since
/// these pages overlap a lot.
fn detect_single_byte(bytes: &[u8]) -> Detection {
    let mut best = (
        SINGLE_BYTE_CANDIDATES[0],
        score_single_byte(bytes, SINGLE_BYTE_CANDIDATES[0]),
    );
    let mut second = (SINGLE_BYTE_CANDIDATES[1], 0.0f32);
    for encoding in SINGLE_BYTE_CANDIDATES.into_iter().skip(1) {
        let score = score_single_byte(bytes, encoding);
        if score.quality > best.1.quality {
            second = (best.0, best.1.quality);
            best = (encoding, score);
        } else if score.quality > second.1 {
            second = (encoding, score.quality);
        }
    }
    let (encoding, score) = best;
    let separation = if score.quality > 0.0 {
        ((score.quality - second.1) / score.quality).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let evidence = (bytes.len() as f32 / 16.0).min(1.0);
    let confidence = score.quality * (0.7 + 0.3 * separation) * (0.5 + 0.5 * evidence);
    let mut detection = Detection::new(encoding, confidence).reason(format!(
        "{} of {} bytes decode to printable characters",
        score.printable,
        bytes.len()
    ));
    if score.controls > 0 {
        detection.reasons.push(format!(
            "{} control characters after decoding",
            score.controls
        ));
    }
    if separation < 0.2 {
        detection
            .reasons
            .push(format!("the text fits {} almost as well", second.0.label()));
    }
    detection
}
