//! Read-only PDF structure parser.
//!
//! Parses the object structure, cross-reference sections, trailer, document
//! metadata, embedded files and object streams of a PDF, and decodes stream
//! filters (Flate, ASCIIHex, ASCII85, RunLength, LZW and CCITTFax, chained,
//! with `/DecodeParms` predictors). It extracts AcroForm form fields, page
//! annotations, signature dictionaries with a `/ByteRange` integrity check,
//! and embedded JavaScript. It also reads the `/Encrypt` dictionary of the
//! standard security handler (revisions 2 through 6: RC4-40, RC4-128,
//! AES-128 and AES-256) and decrypts strings and streams with a password. It
//! is deliberately tolerant: objects are found by scanning for `N G obj`
//! markers, so a damaged cross-reference table does not hide them, and
//! malformed pieces are skipped instead of failing the whole document.
//! [`Pdf::recover`] goes further and rebuilds what the damage hid: it
//! reconstructs the cross-reference table from the scanned objects, repairs a
//! missing `%%EOF`, `/Root` or trailer, and reports each repair as a
//! [`PdfWarning`].
//!
//! Nothing here is unbounded: the object count, stream size, decoded size,
//! string length, nesting depth, key-derivation rounds, the `/Prev` chain,
//! the field, annotation, signature and JavaScript counts and the recovery
//! warnings are all capped, and every access is bounds-checked, so hostile
//! input cannot panic the parser.

use crate::checksums::Algorithm;
use crate::encoding::TextEncoding;
use crate::inflate::{self, InflateError};
use crate::luks::Aes;
use sha2::{Digest, Sha384};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fmt::Write as _;

/// How far from the start of the file the `%PDF-` header may sit.
const MAX_HEADER_SEARCH: usize = 1024;
/// Indirect objects kept by the scanner.
const MAX_OBJECTS: usize = 100_000;
/// Cross-reference sections followed through `/Prev` and `/XRefStm`.
const MAX_XREF_CHAIN: usize = 64;
/// Cross-reference entries kept across all sections.
const MAX_XREF_ENTRIES: usize = 200_000;
/// Nesting depth of arrays, dictionaries and references.
const MAX_DEPTH: usize = 64;
/// Bytes kept from one string.
const MAX_STRING: usize = 1024 * 1024;
/// Bytes kept from one name.
const MAX_NAME: usize = 1024;
/// Entries kept in one array or dictionary.
const MAX_ARRAY: usize = 65_536;
const MAX_DICT: usize = 4_096;
/// Bytes kept from one stream.
const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;
/// Bytes produced by decoding one stream.
const MAX_DECODED_STREAM: usize = 64 * 1024 * 1024;
/// Filters applied to one stream.
const MAX_FILTERS: usize = 16;
/// Bytes decoded from all object streams of one document.
const MAX_OBJECT_STREAM_BYTES: usize = 256 * 1024 * 1024;
/// LZW dictionary entries, the most a 12-bit code can address.
const LZW_MAX_ENTRIES: usize = 4096;
/// Zero bits scanned at most while looking for a CCITT end-of-line pattern,
/// or for a `1` bit at a row boundary, so an all-zero stream cannot stall
/// the decoder.
const CCITT_MAX_ZERO_RUN: usize = 2048;
/// Reference hops followed while resolving a value.
const MAX_REF_DEPTH: usize = 16;
/// Depth of the page tree and of the embedded-files name tree.
const MAX_PAGE_TREE_DEPTH: usize = 32;
const MAX_NAME_TREE_DEPTH: usize = 32;
/// Pages counted before giving up.
const MAX_PAGES: usize = 1_000_000;
/// Embedded files collected.
const MAX_EMBEDDED_FILES: usize = 4_096;
/// Items shown by [`PdfValue::summary`].
const MAX_SUMMARY_DEPTH: usize = 3;
const MAX_SUMMARY_ITEMS: usize = 6;
/// Largest text [`Pdf::text`] returns, in bytes.
const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Warnings kept for one document by [`Pdf::recover`], plus one final
/// [`PdfWarning::TooManyWarnings`].
const MAX_WARNINGS: usize = 64;
/// Field-tree nodes kept by [`Pdf::form_fields`].
const MAX_FORM_FIELDS: usize = 4_096;
/// Widget annotations kept across all fields.
const MAX_WIDGETS: usize = 4_096;
/// Annotations kept across all pages by [`Pdf::annotations`].
const MAX_ANNOTATIONS: usize = 8_192;
/// Signatures kept by [`Pdf::signatures`].
const MAX_SIGNATURES: usize = 1_024;
/// Options kept from one field's `/Opt` array.
const MAX_FIELD_OPTIONS: usize = 256;
/// Characters kept from one field, annotation or signature text.
const MAX_TEXT: usize = 16 * 1024;
/// JavaScript actions kept by [`Pdf::javascript_actions`].
const MAX_JAVASCRIPT_ACTIONS: usize = 1_024;
/// Characters kept from one JavaScript script.
const MAX_JAVASCRIPT: usize = 256 * 1024;
/// Characters kept from all JavaScript scripts of one document.
const MAX_JAVASCRIPT_TOTAL: usize = 4 * 1024 * 1024;
/// Pairs kept from one `/ByteRange` array.
const MAX_BYTE_RANGE_PAIRS: usize = 32;
/// Bytes hashed across all signatures of one document.
const MAX_SIGNED_DIGEST_BYTES: usize = 256 * 1024 * 1024;
/// `/Next` and array actions followed from one action.
const MAX_ACTION_DEPTH: usize = 8;
/// Action nodes visited while collecting the JavaScript of one document.
const MAX_JAVASCRIPT_WORK: usize = 100_000;

/// Why a PDF could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PdfError {
    /// The input is empty.
    Empty,
    /// No `%PDF-` header within the first [`MAX_HEADER_SEARCH`] bytes.
    BadHeader,
}

impl fmt::Display for PdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PdfError::Empty => write!(f, "the input is empty"),
            PdfError::BadHeader => {
                write!(f, "no %PDF- header in the first {MAX_HEADER_SEARCH} bytes")
            }
        }
    }
}

impl std::error::Error for PdfError {}

/// A non-fatal problem found while recovering a damaged PDF with
/// [`Pdf::recover`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PdfWarning {
    /// The file does not end with a `%%EOF` marker, as a truncated file
    /// does not.
    MissingEof,
    /// `startxref` is missing (`offset` is `None`) or does not point into the
    /// file (`offset` is the value written there).
    BadStartxref { offset: Option<usize> },
    /// No cross-reference section could be followed.
    MissingXref,
    /// An in-use cross-reference entry did not point at the object it names.
    DamagedXrefEntry { number: u64 },
    /// Cross-reference entries were reconstructed from the scanned objects.
    RebuiltXref { entries: usize },
    /// The trailer has no `/Root`.
    MissingRoot,
    /// `/Root` did not lead to a catalog; a catalog object was used instead.
    WrongRoot,
    /// An object or stream runs past the end of the file.
    Truncated { offset: usize },
    /// An object stream's dictionary was damaged, or it yielded no objects
    /// (truncated, or encrypted without a password).
    DamagedObjectStream { number: u64 },
    /// Further warnings were dropped at the cap.
    TooManyWarnings,
}

impl fmt::Display for PdfWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PdfWarning::MissingEof => write!(f, "the file does not end with %%EOF"),
            PdfWarning::BadStartxref { offset: None } => {
                write!(f, "the file has no startxref offset")
            }
            PdfWarning::BadStartxref {
                offset: Some(offset),
            } => write!(f, "the startxref offset {offset} is outside the file"),
            PdfWarning::MissingXref => write!(f, "no cross-reference section could be read"),
            PdfWarning::DamagedXrefEntry { number } => {
                write!(f, "cross-reference entry {number} points at no object")
            }
            PdfWarning::RebuiltXref { entries } => {
                write!(
                    f,
                    "{entries} cross-reference entries were rebuilt by scanning"
                )
            }
            PdfWarning::MissingRoot => write!(f, "the trailer has no /Root"),
            PdfWarning::WrongRoot => {
                write!(
                    f,
                    "/Root did not lead to a catalog; a catalog object was used"
                )
            }
            PdfWarning::Truncated { offset } => {
                write!(
                    f,
                    "the data at offset {offset} runs past the end of the file"
                )
            }
            PdfWarning::DamagedObjectStream { number } => {
                write!(f, "object stream {number} is damaged or yielded no objects")
            }
            PdfWarning::TooManyWarnings => write!(f, "further warnings were dropped"),
        }
    }
}

/// Record a warning, keeping at most [`MAX_WARNINGS`] plus a final
/// [`PdfWarning::TooManyWarnings`].
fn push_warning(warnings: &mut Vec<PdfWarning>, warning: PdfWarning) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(warning);
    } else if warnings.len() == MAX_WARNINGS {
        warnings.push(PdfWarning::TooManyWarnings);
    }
}

/// A PDF dictionary. Keys are names without the leading slash; the last
/// value of a duplicated key wins.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PdfDict {
    entries: Vec<(String, PdfValue)>,
}

impl PdfDict {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Option<&PdfValue> {
        self.entries
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub fn entries(&self) -> &[(String, PdfValue)] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn set(&mut self, key: String, value: PdfValue) {
        match self.entries.iter_mut().find(|(name, _)| *name == key) {
            Some((_, slot)) => *slot = value,
            None => self.entries.push((key, value)),
        }
    }

    fn set_if_absent(&mut self, key: &str, value: &PdfValue) {
        if self.get(key).is_none() {
            self.set(key.to_string(), value.clone());
        }
    }
}

/// One value of the PDF object language.
#[derive(Clone, Debug, PartialEq)]
pub enum PdfValue {
    Null,
    Boolean(bool),
    Integer(i64),
    Real(f64),
    /// A name, without the leading slash and with `#xx` escapes decoded.
    Name(String),
    /// A literal or hex string, decoded to bytes.
    String(Vec<u8>),
    Array(Vec<PdfValue>),
    Dict(PdfDict),
    Reference {
        number: u64,
        generation: u16,
    },
    /// A stream: its dictionary plus the raw, undecoded data.
    Stream(PdfStream),
}

impl PdfValue {
    /// A short one-line description of the value, for object listings.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        self.write_summary(&mut out, 0);
        out
    }

    fn write_summary(&self, out: &mut String, depth: usize) {
        match self {
            PdfValue::Null => out.push_str("null"),
            PdfValue::Boolean(value) => {
                let _ = write!(out, "{value}");
            }
            PdfValue::Integer(value) => {
                let _ = write!(out, "{value}");
            }
            PdfValue::Real(value) => {
                let _ = write!(out, "{value}");
            }
            PdfValue::Name(name) => {
                out.push('/');
                out.push_str(name);
            }
            PdfValue::String(bytes) => {
                let _ = write!(out, "(string {} bytes)", bytes.len());
            }
            PdfValue::Array(items) => {
                out.push('[');
                if depth >= MAX_SUMMARY_DEPTH {
                    out.push('…');
                } else {
                    for (index, item) in items.iter().take(MAX_SUMMARY_ITEMS).enumerate() {
                        if index > 0 {
                            out.push(' ');
                        }
                        item.write_summary(out, depth + 1);
                    }
                    if items.len() > MAX_SUMMARY_ITEMS {
                        out.push_str(" …");
                    }
                }
                out.push(']');
            }
            PdfValue::Dict(dict) => write_dict_summary(dict, out, depth),
            PdfValue::Reference { number, generation } => {
                let _ = write!(out, "{number} {generation} R");
            }
            PdfValue::Stream(stream) => {
                write_dict_summary(&stream.dict, out, depth);
                let _ = write!(out, " stream {} bytes", stream.data.len());
            }
        }
    }

    /// The integer value, if this is one.
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            PdfValue::Integer(value) => Some(*value),
            _ => None,
        }
    }

    /// The name value, if this is one.
    pub fn as_name(&self) -> Option<&str> {
        match self {
            PdfValue::Name(name) => Some(name),
            _ => None,
        }
    }
}

fn write_dict_summary(dict: &PdfDict, out: &mut String, depth: usize) {
    out.push_str("<<");
    if depth >= MAX_SUMMARY_DEPTH {
        out.push_str(" …");
    } else {
        for (key, value) in dict.entries().iter().take(MAX_SUMMARY_ITEMS) {
            out.push(' ');
            out.push('/');
            out.push_str(key);
            out.push(' ');
            value.write_summary(out, depth + 1);
        }
        if dict.len() > MAX_SUMMARY_ITEMS {
            out.push_str(" …");
        }
    }
    out.push_str(" >>");
}

/// A stream object: its dictionary, the raw data and where the data starts
/// in the file.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfStream {
    pub dict: PdfDict,
    pub data: Vec<u8>,
    pub data_offset: usize,
}

impl PdfStream {
    /// The `/Filter` name (or names, joined by `/`) that would have to be
    /// decoded to get the stream's logical content.
    pub fn filter(&self) -> Option<String> {
        filter_name(&self.dict)
    }

    /// Decode the data by applying every `/Filter` in order, with the
    /// `/DecodeParms` of each.
    ///
    /// `/Filter` and `/DecodeParms` values that are indirect references are
    /// not resolved here; [`Pdf::decode_stream`] resolves them for a stream
    /// of a parsed document.
    pub fn decode(&self) -> Result<Vec<u8>, PdfFilterError> {
        decode_chain(&self.data, &self.dict, &|value| match value {
            PdfValue::Reference { .. } => None,
            other => Some(other.clone()),
        })
    }
}

/// Why a stream's data could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PdfFilterError {
    /// No stream object exists at the embedded file's recorded offset.
    MissingStream,
    /// `/Filter` or `/DecodeParms` is an indirect reference that could not
    /// be resolved.
    UnresolvedReference,
    /// A filter this parser does not decode.
    UnsupportedFilter(String),
    /// The encoded data is malformed or truncated.
    CorruptData {
        filter: &'static str,
        reason: &'static str,
    },
    /// A `/DecodeParms` entry is invalid for its filter.
    BadParams {
        filter: &'static str,
        reason: &'static str,
    },
    /// Decoding would produce more than the output cap.
    OutputLimitExceeded { limit: usize },
}

impl fmt::Display for PdfFilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PdfFilterError::MissingStream => {
                write!(f, "no stream at the embedded file's offset")
            }
            PdfFilterError::UnresolvedReference => {
                write!(
                    f,
                    "an indirect /Filter or /DecodeParms reference is unresolved"
                )
            }
            PdfFilterError::UnsupportedFilter(name) => {
                write!(f, "unsupported stream filter /{name}")
            }
            PdfFilterError::CorruptData { filter, reason } => {
                write!(f, "/{filter} data is corrupt: {reason}")
            }
            PdfFilterError::BadParams { filter, reason } => {
                write!(f, "/{filter} parameters are invalid: {reason}")
            }
            PdfFilterError::OutputLimitExceeded { limit } => {
                write!(f, "decoded stream exceeds the {limit}-byte limit")
            }
        }
    }
}

impl std::error::Error for PdfFilterError {}

/// The encryption method of a PDF crypt filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdfCryptMethod {
    /// No encryption (`/CFM /None`).
    Identity,
    /// RC4 with a per-object key (`/CFM /V2`, and the V1/V2 handlers).
    Rc4,
    /// AES-128 in CBC mode (`/CFM /AESV2`).
    Aes128,
    /// AES-256 in CBC mode (`/CFM /AESV3`).
    Aes256,
}

impl PdfCryptMethod {
    /// A short name for the method, for listings.
    pub fn label(self) -> &'static str {
        match self {
            PdfCryptMethod::Identity => "Identity",
            PdfCryptMethod::Rc4 => "RC4",
            PdfCryptMethod::Aes128 => "AES-128",
            PdfCryptMethod::Aes256 => "AES-256",
        }
    }
}

/// The standard security handler's settings, parsed from a document's
/// `/Encrypt` dictionary.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfEncryption {
    /// `/V`: the encryption algorithm version (1, 2, 4 or 5).
    pub version: i64,
    /// `/R`: the security handler revision (2 through 6).
    pub revision: i64,
    /// Length of the file encryption key in bits.
    pub key_bits: usize,
    /// `/P`: the permission flags.
    pub permissions: i32,
    /// `/EncryptMetadata`: whether metadata strings and streams are
    /// encrypted. Always true for the V1 and V2 handlers.
    pub encrypt_metadata: bool,
    /// Crypt filter that decrypts strings (`/StrF`).
    pub string_method: PdfCryptMethod,
    /// Crypt filter that decrypts streams (`/StmF`).
    pub stream_method: PdfCryptMethod,
    /// Crypt filter for embedded files (`/EFF`).
    pub embedded_file_method: PdfCryptMethod,
    owner_entry: Vec<u8>,
    user_entry: Vec<u8>,
    owner_encrypted_key: Vec<u8>,
    user_encrypted_key: Vec<u8>,
    crypt_filters: Vec<(String, PdfCryptMethod)>,
}

/// Why an encrypted PDF could not be opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PdfEncryptError {
    /// The document has no `/Encrypt` dictionary.
    NotEncrypted,
    /// The `/Encrypt` dictionary is missing an entry or has a value of the
    /// wrong type; the string names the entry.
    BadEncryptDictionary(&'static str),
    /// The security handler is not the standard one.
    UnsupportedHandler(String),
    /// A crypt filter uses a method this parser does not implement.
    UnsupportedCryptFilter(String),
    /// The security handler `/V` version is not implemented.
    UnsupportedVersion(i64),
    /// The security handler `/R` revision is not implemented.
    UnsupportedRevision(i64),
    /// The password does not open the document.
    WrongPassword,
    /// Decrypting would exceed a size or round limit.
    LimitExceeded { limit: usize },
    /// Encrypted data is truncated or has invalid AES padding.
    CorruptData,
}

impl fmt::Display for PdfEncryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PdfEncryptError::NotEncrypted => write!(f, "the document is not encrypted"),
            PdfEncryptError::BadEncryptDictionary(entry) => {
                write!(f, "the /Encrypt dictionary has a bad /{entry} entry")
            }
            PdfEncryptError::UnsupportedHandler(name) => {
                write!(f, "unsupported security handler /{name}")
            }
            PdfEncryptError::UnsupportedCryptFilter(name) => {
                write!(f, "unsupported crypt filter method /{name}")
            }
            PdfEncryptError::UnsupportedVersion(version) => {
                write!(f, "unsupported encryption version /V {version}")
            }
            PdfEncryptError::UnsupportedRevision(revision) => {
                write!(f, "unsupported security handler revision /R {revision}")
            }
            PdfEncryptError::WrongPassword => write!(f, "the password is incorrect"),
            PdfEncryptError::LimitExceeded { limit } => {
                write!(f, "decrypting exceeds the {limit} limit")
            }
            PdfEncryptError::CorruptData => write!(f, "encrypted data is corrupt"),
        }
    }
}

impl std::error::Error for PdfEncryptError {}

/// Document metadata: the trailer's `/Info` dictionary, the catalog's XMP
/// packet, and the document's encryption, repair and layout state.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PdfMetadata {
    /// The resolved `/Info` dictionary, empty when the document has none.
    pub info: PdfDict,
    /// The decoded XMP metadata packet from `/Root /Metadata`, if any.
    pub xmp: Option<Vec<u8>>,
    /// Whether the trailer carries an `/Encrypt` entry.
    pub encrypted: bool,
    /// Whether [`Pdf::recover`] had to repair the document.
    pub recovered: bool,
    /// Whether the file is a linearized PDF.
    pub linearized: bool,
}

impl PdfMetadata {
    pub fn title(&self) -> Option<String> {
        self.info_text("Title")
    }

    pub fn author(&self) -> Option<String> {
        self.info_text("Author")
    }

    pub fn subject(&self) -> Option<String> {
        self.info_text("Subject")
    }

    pub fn keywords(&self) -> Option<String> {
        self.info_text("Keywords")
    }

    pub fn creator(&self) -> Option<String> {
        self.info_text("Creator")
    }

    pub fn producer(&self) -> Option<String> {
        self.info_text("Producer")
    }

    pub fn creation_date(&self) -> Option<String> {
        self.info_text("CreationDate")
    }

    pub fn modification_date(&self) -> Option<String> {
        self.info_text("ModDate")
    }

    fn info_text(&self, key: &str) -> Option<String> {
        self.info.get(key).and_then(value_text)
    }
}

fn filter_name(dict: &PdfDict) -> Option<String> {
    match dict.get("Filter")? {
        PdfValue::Name(name) => Some(name.clone()),
        PdfValue::Array(items) => {
            let names: Vec<&str> = items.iter().filter_map(PdfValue::as_name).collect();
            if names.is_empty() {
                None
            } else {
                Some(names.join("/"))
            }
        }
        _ => None,
    }
}

/// One indirect object found in the file.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfObject {
    pub number: u64,
    pub generation: u16,
    /// Offset of the `N G obj` header.
    pub offset: usize,
    pub value: PdfValue,
}

impl PdfObject {
    /// A short description of the object's value.
    pub fn summary(&self) -> String {
        self.value.summary()
    }

    /// The object's dictionary, also for streams.
    pub fn as_dict(&self) -> Option<&PdfDict> {
        match &self.value {
            PdfValue::Dict(dict) => Some(dict),
            PdfValue::Stream(stream) => Some(&stream.dict),
            _ => None,
        }
    }
}

/// What kind of cross-reference entry this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XrefKind {
    /// A free object slot.
    Free,
    /// An object stored directly at `offset`.
    InUse,
    /// An object inside an object stream. `offset` is the object stream
    /// number and `generation` the index within it.
    Compressed,
}

/// One entry of a cross-reference table or stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XrefEntry {
    pub number: u64,
    pub generation: u16,
    pub offset: u64,
    pub kind: XrefKind,
}

/// An embedded file, described by its name tree entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddedFile {
    pub name: String,
    /// File size: `/Params /Size` when the stream records it, else the raw
    /// stream size in bytes.
    pub size: usize,
    /// Offset of the stream data in the file.
    pub offset: usize,
    /// The `/Filter` that would have to be decoded, if any.
    pub filter: Option<String>,
    /// MIME type from the stream's `/Subtype`, with `#2F` escapes decoded,
    /// for example `text/plain`.
    pub mime_type: Option<String>,
    /// Modification date from `/Params /ModDate`, if present.
    pub modification_date: Option<String>,
    /// MD5 checksum recorded in `/Params /CheckSum`, if present.
    pub checksum: Option<Vec<u8>>,
}

/// A parsed PDF document.
pub struct Pdf {
    version: String,
    header_offset: usize,
    binary_comment: bool,
    objects: Vec<PdfObject>,
    compressed_objects: Vec<PdfObject>,
    trailer: PdfDict,
    xref_entries: Vec<XrefEntry>,
    embedded_files: Vec<EmbeddedFile>,
    signatures: Vec<SignatureInfo>,
    page_count: usize,
    linearized: bool,
    recovered: bool,
    warnings: Vec<PdfWarning>,
}

impl Pdf {
    /// Parse the structure of a PDF held in memory.
    ///
    /// Damaged pieces are skipped rather than failing the document; use
    /// [`Pdf::recover`] to also rebuild what the damage hid.
    pub fn parse(bytes: &[u8]) -> Result<Pdf, PdfError> {
        Pdf::load(bytes, false)
    }

    /// Parse a PDF and repair damaged structure: a broken cross-reference
    /// table is rebuilt from the scanned objects, and a missing `%%EOF`,
    /// trailer or `/Root` is reconstructed.
    ///
    /// Every repair is recorded as a [`PdfWarning`], available from
    /// [`Pdf::warnings`]; [`Pdf::recovered`] tells whether any was needed.
    /// Objects that still parse are always kept, so a truncated file yields
    /// as much of the document as survives.
    pub fn recover(bytes: &[u8]) -> Result<Pdf, PdfError> {
        Pdf::load(bytes, true)
    }

    fn load(bytes: &[u8], repair: bool) -> Result<Pdf, PdfError> {
        let (header_offset, version, binary_comment) = parse_header(bytes)?;
        let mut objects = Vec::new();
        scan_objects(bytes, &mut objects);
        resolve_indirect_lengths(bytes, &mut objects);
        let compressed_objects = expand_object_streams(&objects, repair);
        let mut xref_entries = Vec::new();
        let mut trailer = PdfDict::new();
        parse_xref_chain(bytes, &objects, &mut xref_entries, &mut trailer);
        let mut warnings = Vec::new();
        if repair {
            repair_document(
                bytes,
                &objects,
                &compressed_objects,
                &mut xref_entries,
                &mut trailer,
                &mut warnings,
            );
        }
        // A linearized file starts with its linearization parameter
        // dictionary, before any other object.
        let linearized = objects
            .first()
            .and_then(PdfObject::as_dict)
            .is_some_and(|dict| dict.get("Linearized").is_some());
        let mut pdf = Pdf {
            version,
            header_offset,
            binary_comment,
            objects,
            compressed_objects,
            trailer,
            xref_entries,
            embedded_files: Vec::new(),
            signatures: Vec::new(),
            page_count: 0,
            linearized,
            recovered: repair && !warnings.is_empty(),
            warnings,
        };
        pdf.page_count = pdf.count_pages();
        pdf.embedded_files = pdf.collect_embedded_files();
        pdf.signatures = pdf.collect_signatures(bytes);
        Ok(pdf)
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    /// Offset of the `%PDF-` header, non-zero when the file has leading junk.
    pub fn header_offset(&self) -> usize {
        self.header_offset
    }

    /// Whether the binary comment line follows the header.
    pub fn binary_comment(&self) -> bool {
        self.binary_comment
    }

    /// Whether the document was opened with [`Pdf::recover`] and needed
    /// repair. Always false for [`Pdf::parse`].
    pub fn recovered(&self) -> bool {
        self.recovered
    }

    /// What [`Pdf::recover`] had to repair, in the order found. Empty for
    /// [`Pdf::parse`].
    pub fn warnings(&self) -> &[PdfWarning] {
        &self.warnings
    }

    /// Whether the file is a linearized PDF: its first object is the
    /// linearization parameter dictionary.
    pub fn is_linearized(&self) -> bool {
        self.linearized
    }

    /// Every indirect object found by scanning, in file order. Incremental
    /// updates therefore appear as several objects with the same number;
    /// resolution uses the last definition.
    pub fn objects(&self) -> &[PdfObject] {
        &self.objects
    }

    /// Objects unpacked from object streams (`/Type /ObjStm`), in discovery
    /// order. They are not part of [`Pdf::objects`] because the scan does not
    /// see them, but [`Pdf::object`] resolves them.
    pub fn compressed_objects(&self) -> &[PdfObject] {
        &self.compressed_objects
    }

    /// The merged trailer dictionary, newest cross-reference section first.
    pub fn trailer(&self) -> &PdfDict {
        &self.trailer
    }

    /// The document metadata: the resolved `/Info` dictionary, the decoded
    /// XMP packet of the catalog's `/Metadata` stream, and the document's
    /// encryption, repair and linearization state.
    pub fn metadata(&self) -> PdfMetadata {
        let info = self
            .trailer
            .get("Info")
            .and_then(|value| self.resolve_dict(value))
            .map(|dict| resolve_dict_entries(dict, &|value| self.resolve(value).cloned()))
            .unwrap_or_default();
        let xmp = self
            .catalog()
            .and_then(|catalog| catalog.get("Metadata"))
            .and_then(|value| self.resolve(value))
            .and_then(|value| match value {
                PdfValue::Stream(stream) => Some(stream),
                _ => None,
            })
            .and_then(|stream| self.decode_stream(stream).ok());
        PdfMetadata {
            info,
            xmp,
            encrypted: self.is_encrypted(),
            recovered: self.recovered,
            linearized: self.linearized,
        }
    }

    /// Whether the trailer has an `/Encrypt` entry.
    pub fn is_encrypted(&self) -> bool {
        self.trailer.get("Encrypt").is_some()
    }

    /// The standard security handler settings, when the document has an
    /// `/Encrypt` dictionary.
    pub fn encryption(&self) -> Result<PdfEncryption, PdfEncryptError> {
        self.parse_encryption()
    }

    /// A copy of the document with every encrypted string and stream
    /// decrypted, using the user or owner password.
    ///
    /// The `/Encrypt` entry is removed from the trailer of the returned
    /// document, so it is no longer marked as encrypted and its streams decode
    /// through [`Pdf::decode_stream`] as usual. A password that opens neither
    /// entry returns [`PdfEncryptError::WrongPassword`].
    pub fn decrypt(&self, password: &[u8]) -> Result<Pdf, PdfEncryptError> {
        let encryption = self.parse_encryption()?;
        let file_key = encryption.file_key(&self.file_id(), password)?;
        let encrypt_object = match self.trailer.get("Encrypt") {
            Some(PdfValue::Reference { number, generation }) => Some((*number, *generation)),
            _ => None,
        };
        let mut objects = Vec::with_capacity(self.objects.len());
        for object in &self.objects {
            let mut object = object.clone();
            if encrypt_object != Some((object.number, object.generation)) {
                self.decrypt_object(&encryption, &file_key, &mut object)?;
            }
            objects.push(object);
        }
        // Object streams are encrypted as a whole, so the objects inside them
        // are only available once the streams themselves are decrypted.
        let compressed_objects = expand_object_streams(&objects, self.recovered);
        let mut trailer = self.trailer.clone();
        trailer.entries.retain(|(key, _)| key != "Encrypt");
        let mut pdf = Pdf {
            version: self.version.clone(),
            header_offset: self.header_offset,
            binary_comment: self.binary_comment,
            objects,
            compressed_objects,
            trailer,
            xref_entries: self.xref_entries.clone(),
            embedded_files: Vec::new(),
            signatures: self.signatures.clone(),
            page_count: 0,
            linearized: self.linearized,
            recovered: self.recovered,
            warnings: self.warnings.clone(),
        };
        pdf.page_count = pdf.count_pages();
        pdf.embedded_files = pdf.collect_embedded_files();
        Ok(pdf)
    }

    /// Pages from `/Root /Pages /Count`, or counted from the page tree.
    pub fn page_count(&self) -> usize {
        self.page_count
    }

    /// Embedded files referenced from `/Names /EmbeddedFiles`. After
    /// recovery, filespec objects with an `/EF` entry are salvaged too when
    /// the name tree yields nothing.
    pub fn embedded_files(&self) -> Vec<EmbeddedFile> {
        self.embedded_files.clone()
    }

    /// Every cross-reference entry, newest section first.
    pub fn xref_entries(&self) -> &[XrefEntry] {
        &self.xref_entries
    }

    /// The last definition of an object with this number and generation,
    /// from the scan or from an object stream. A cross-reference entry that
    /// marks the object compressed makes the object-stream copy win.
    pub fn object(&self, number: u64, generation: u16) -> Option<&PdfObject> {
        self.lookup_object(number, generation)
    }

    /// The raw, undecoded bytes of an embedded file's stream.
    pub fn extract<'a>(&'a self, file: &EmbeddedFile) -> Option<&'a [u8]> {
        self.embedded_stream(file)
            .map(|stream| stream.data.as_slice())
    }

    /// The decoded bytes of an embedded file's stream.
    pub fn extract_decoded(&self, file: &EmbeddedFile) -> Result<Vec<u8>, PdfFilterError> {
        let stream = self
            .embedded_stream(file)
            .ok_or(PdfFilterError::MissingStream)?;
        self.decode_stream(stream)
    }

    /// Decode a stream of this document, resolving indirect `/Filter` and
    /// `/DecodeParms` references through the document's objects.
    pub fn decode_stream(&self, stream: &PdfStream) -> Result<Vec<u8>, PdfFilterError> {
        decode_chain(&stream.data, &stream.dict, &|value| {
            self.resolve(value).cloned()
        })
    }

    /// Text shown by the page content streams' text operators (`Tj`, `TJ`,
    /// `'`, `"`), pages in document order, one line per operator.
    ///
    /// Literal and hex strings are decoded as PDF text strings (UTF-16 with
    /// a BOM, Latin-1 otherwise). Decoding is lexical: a font's encoding or
    /// ToUnicode CMap is not applied, and pages without a text layer
    /// (scanned images) yield nothing. The result stops at
    /// [`MAX_TEXT_BYTES`].
    pub fn text_layer(&self) -> String {
        let mut out = String::new();
        for dict in self.page_dicts() {
            if out.len() >= MAX_TEXT_BYTES {
                break;
            }
            let Some(contents) = dict.get("Contents").and_then(|value| self.resolve(value)) else {
                continue;
            };
            let items: Vec<&PdfValue> = match contents {
                PdfValue::Array(items) => items.iter().collect(),
                other => vec![other],
            };
            for value in items {
                if out.len() >= MAX_TEXT_BYTES {
                    break;
                }
                let Some(PdfValue::Stream(stream)) = self.resolve(value) else {
                    continue;
                };
                if let Ok(decoded) = self.decode_stream(stream) {
                    append_content_text(&decoded, &mut out);
                }
            }
        }
        truncate_text(out, MAX_TEXT_BYTES)
    }

    fn embedded_stream(&self, file: &EmbeddedFile) -> Option<&PdfStream> {
        self.objects.iter().find_map(|object| match &object.value {
            PdfValue::Stream(stream) if stream.data_offset == file.offset => Some(stream),
            _ => None,
        })
    }

    fn lookup_object(&self, number: u64, generation: u16) -> Option<&PdfObject> {
        let prefer_compressed = self
            .xref_entries
            .iter()
            .find(|entry| entry.number == number)
            .is_some_and(|entry| entry.kind == XrefKind::Compressed);
        let direct = self
            .objects
            .iter()
            .rev()
            .find(|object| object.number == number && object.generation == generation);
        let compressed = self
            .compressed_objects
            .iter()
            .rev()
            .find(|object| object.number == number && object.generation == generation);
        if prefer_compressed {
            compressed.or(direct)
        } else {
            direct.or(compressed)
        }
    }

    fn resolve<'a>(&'a self, value: &'a PdfValue) -> Option<&'a PdfValue> {
        resolve_with(value, &|number, generation| {
            self.lookup_object(number, generation)
                .map(|object| &object.value)
        })
    }

    fn resolve_dict<'a>(&'a self, value: &'a PdfValue) -> Option<&'a PdfDict> {
        match self.resolve(value)? {
            PdfValue::Dict(dict) => Some(dict),
            PdfValue::Stream(stream) => Some(&stream.dict),
            _ => None,
        }
    }

    fn catalog(&self) -> Option<&PdfDict> {
        if let Some(root) = self.trailer.get("Root")
            && let Some(dict) = self.resolve_dict(root)
        {
            return Some(dict);
        }
        self.objects
            .iter()
            .rev()
            .find_map(|object| match &object.value {
                PdfValue::Dict(dict) if is_type(dict, "Catalog") => Some(dict),
                _ => None,
            })
    }

    fn count_pages(&self) -> usize {
        if let Some(catalog) = self.catalog()
            && let Some(pages) = catalog.get("Pages")
        {
            if let Some(dict) = self.resolve_dict(pages)
                && let Some(PdfValue::Integer(count)) = dict.get("Count")
                && *count >= 0
            {
                return usize::try_from(*count).unwrap_or(MAX_PAGES).min(MAX_PAGES);
            }
            let mut visited = HashSet::new();
            let counted = self.count_kids(pages, &mut visited, 0);
            if counted > 0 {
                return counted;
            }
        }
        self.objects
            .iter()
            .filter(|object| match &object.value {
                PdfValue::Dict(dict) => is_type(dict, "Page"),
                _ => false,
            })
            .count()
            .min(MAX_PAGES)
    }

    fn count_kids(
        &self,
        value: &PdfValue,
        visited: &mut HashSet<(u64, u16)>,
        depth: usize,
    ) -> usize {
        if depth > MAX_PAGE_TREE_DEPTH {
            return 0;
        }
        let resolved = match value {
            PdfValue::Reference { number, generation } => {
                if !visited.insert((*number, *generation)) {
                    return 0;
                }
                match self.lookup_object(*number, *generation) {
                    Some(object) => &object.value,
                    None => return 0,
                }
            }
            other => other,
        };
        let dict = match resolved {
            PdfValue::Dict(dict) => dict,
            PdfValue::Stream(stream) => &stream.dict,
            _ => return 0,
        };
        if is_type(dict, "Page") {
            return 1;
        }
        let mut total = 0;
        if let Some(PdfValue::Array(kids)) = dict.get("Kids") {
            for kid in kids {
                total += self.count_kids(kid, visited, depth + 1);
                if total >= MAX_PAGES {
                    return MAX_PAGES;
                }
            }
        }
        total
    }

    fn collect_embedded_files(&self) -> Vec<EmbeddedFile> {
        let mut files = self.collect_embedded_files_from_tree();
        if files.is_empty() && self.recovered {
            self.salvage_embedded_files(&mut files);
        }
        files
    }

    fn collect_embedded_files_from_tree(&self) -> Vec<EmbeddedFile> {
        let mut files = Vec::new();
        let Some(catalog) = self.catalog() else {
            return files;
        };
        let tree = catalog
            .get("Names")
            .and_then(|value| self.resolve_dict(value))
            .and_then(|names| names.get("EmbeddedFiles"))
            .or_else(|| catalog.get("EmbeddedFiles"));
        let Some(tree) = tree else {
            return files;
        };
        let mut stack = vec![(tree, 0usize)];
        let mut visited: HashSet<(u64, u16)> = HashSet::new();
        while let Some((value, depth)) = stack.pop() {
            if depth > MAX_NAME_TREE_DEPTH || files.len() >= MAX_EMBEDDED_FILES {
                break;
            }
            let node = match value {
                PdfValue::Reference { number, generation } => {
                    if !visited.insert((*number, *generation)) {
                        continue;
                    }
                    match self.lookup_object(*number, *generation) {
                        Some(object) => &object.value,
                        None => continue,
                    }
                }
                other => other,
            };
            let dict = match node {
                PdfValue::Dict(dict) => dict,
                PdfValue::Stream(stream) => &stream.dict,
                _ => continue,
            };
            if let Some(PdfValue::Array(names)) = dict.get("Names") {
                for pair in names.chunks(2) {
                    let key = pair.first().and_then(value_text).unwrap_or_default();
                    if let Some(filespec) = pair.get(1)
                        && let Some(file) = self.embedded_file(&key, filespec)
                    {
                        files.push(file);
                    }
                    if files.len() >= MAX_EMBEDDED_FILES {
                        break;
                    }
                }
            }
            if let Some(PdfValue::Array(kids)) = dict.get("Kids") {
                for kid in kids.iter().rev() {
                    stack.push((kid, depth + 1));
                }
            }
            if dict.get("EF").is_some()
                && let Some(file) = self.embedded_file("", node)
            {
                files.push(file);
            }
        }
        files
    }

    /// Last resort for a recovered document: every filespec object with an
    /// `/EF` entry becomes an embedded file, whether or not a name tree
    /// reaches it.
    fn salvage_embedded_files(&self, files: &mut Vec<EmbeddedFile>) {
        let mut seen: HashSet<String> = HashSet::new();
        for object in self.objects.iter().chain(self.compressed_objects.iter()) {
            if files.len() >= MAX_EMBEDDED_FILES {
                return;
            }
            let Some(dict) = object.as_dict() else {
                continue;
            };
            if !is_type(dict, "Filespec") || dict.get("EF").is_none() {
                continue;
            }
            let key = dict
                .get("UF")
                .or_else(|| dict.get("F"))
                .and_then(value_text)
                .unwrap_or_else(|| format!("{} {} R", object.number, object.generation));
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(file) = self.embedded_file(&key, &PdfValue::Dict(dict.clone())) {
                files.push(file);
            }
        }
    }

    fn embedded_file(&self, key: &str, filespec: &PdfValue) -> Option<EmbeddedFile> {
        let spec = self.resolve_dict(filespec)?;
        let name = ["UF", "F"]
            .iter()
            .find_map(|key| spec.get(key))
            .and_then(|value| self.resolve(value))
            .and_then(value_text)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| key.to_string());
        let ef = spec.get("EF").and_then(|value| self.resolve_dict(value))?;
        let stream_ref = ["UF", "F", "Unix", "DOS", "Mac"]
            .iter()
            .find_map(|key| ef.get(key))?;
        let stream = match self.resolve(stream_ref)? {
            PdfValue::Stream(stream) => stream,
            _ => return None,
        };
        let params = stream
            .dict
            .get("Params")
            .and_then(|value| self.resolve_dict(value));
        let mime_type = stream
            .dict
            .get("Subtype")
            .and_then(PdfValue::as_name)
            .map(str::to_string);
        let declared_size = params
            .and_then(|params| params.get("Size"))
            .and_then(PdfValue::as_integer)
            .and_then(|size| usize::try_from(size).ok());
        let modification_date = params
            .and_then(|params| params.get("ModDate"))
            .and_then(value_text);
        let checksum =
            params
                .and_then(|params| params.get("CheckSum"))
                .and_then(|value| match value {
                    PdfValue::String(bytes) => Some(bytes.clone()),
                    _ => None,
                });
        Some(EmbeddedFile {
            name,
            size: declared_size.unwrap_or(stream.data.len()),
            offset: stream.data_offset,
            filter: filter_name(&stream.dict),
            mime_type,
            modification_date,
            checksum,
        })
    }
}

fn is_type(dict: &PdfDict, name: &str) -> bool {
    matches!(dict.get("Type"), Some(PdfValue::Name(value)) if value == name)
}

fn value_text(value: &PdfValue) -> Option<String> {
    match value {
        PdfValue::String(bytes) => Some(decode_pdf_string(bytes)),
        PdfValue::Name(name) => Some(name.clone()),
        _ => None,
    }
}

/// Decode a PDF text string: UTF-16 with a BOM, Latin-1 otherwise.
fn decode_pdf_string(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) {
        TextEncoding::Utf16Be.decode_text(bytes)
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        TextEncoding::Utf16Le.decode_text(bytes)
    } else {
        TextEncoding::Latin1.decode(bytes)
    }
}

/// Append the strings shown by the text operators of one PDF content stream.
fn append_content_text(content: &[u8], out: &mut String) {
    let mut pending = String::new();
    let mut i = 0usize;
    while i < content.len() && out.len() < MAX_TEXT_BYTES {
        match content[i] {
            b'(' => {
                let (text, next) = content_literal_string(content, i);
                pending.push_str(&text);
                i = next;
            }
            b'<' if content.get(i + 1) != Some(&b'<') => {
                let (text, next) = content_hex_string(content, i);
                pending.push_str(&text);
                i = next;
            }
            b'T' if content.get(i + 1) == Some(&b'j') => {
                out.push_str(&pending);
                out.push('\n');
                pending.clear();
                i += 2;
            }
            b'T' if content.get(i + 1) == Some(&b'J') => {
                out.push_str(&pending);
                out.push('\n');
                pending.clear();
                i += 2;
            }
            b'\'' | b'"' => {
                out.push_str(&pending);
                out.push('\n');
                pending.clear();
                i += 1;
            }
            _ => i += 1,
        }
    }
}

/// One PDF literal string at `start` (its opening paren): the decoded text
/// and the index just past the closing paren.
fn content_literal_string(content: &[u8], start: usize) -> (String, usize) {
    let mut bytes: Vec<u8> = Vec::new();
    let mut depth = 1usize;
    let mut i = start + 1;
    while i < content.len() && depth > 0 && bytes.len() < MAX_STRING {
        match content[i] {
            b'\\' => {
                i += 1;
                match content.get(i) {
                    Some(b'n') => bytes.push(b'\n'),
                    Some(b'r') => bytes.push(b'\r'),
                    Some(b't') => bytes.push(b'\t'),
                    Some(b'b') => bytes.push(8),
                    Some(b'f') => bytes.push(12),
                    Some(b'(') => bytes.push(b'('),
                    Some(b')') => bytes.push(b')'),
                    Some(b'\\') => bytes.push(b'\\'),
                    Some(digit @ b'0'..=b'7') => {
                        let mut value = u32::from(digit - b'0');
                        let mut count = 1;
                        while count < 3 {
                            match content.get(i + 1) {
                                Some(next @ b'0'..=b'7') => {
                                    value = value * 8 + u32::from(next - b'0');
                                    i += 1;
                                    count += 1;
                                }
                                _ => break,
                            }
                        }
                        bytes.push(value as u8);
                    }
                    Some(other) => bytes.push(*other),
                    None => break,
                }
                i += 1;
            }
            b'(' => {
                depth += 1;
                bytes.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    bytes.push(b')');
                }
                i += 1;
            }
            other => {
                bytes.push(other);
                i += 1;
            }
        }
    }
    (decode_pdf_string(&bytes), i)
}

/// One PDF hex string at `start` (its `<`): the decoded text and the index
/// just past the closing `>`.
fn content_hex_string(content: &[u8], start: usize) -> (String, usize) {
    let mut digits: Vec<u8> = Vec::new();
    let mut i = start + 1;
    while i < content.len() && content[i] != b'>' && digits.len() < MAX_STRING * 2 {
        if content[i].is_ascii_hexdigit() {
            digits.push(content[i]);
        }
        i += 1;
    }
    if digits.len() % 2 == 1 {
        digits.push(b'0');
    }
    let bytes: Vec<u8> = digits
        .chunks_exact(2)
        .filter_map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect();
    (decode_pdf_string(&bytes), (i + 1).min(content.len()))
}

/// Cut `text` to `max` bytes on a character boundary, marking the cut.
fn truncate_text(mut text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push('…');
    text
}

// ---------------------------------------------------------------------------
// Forms, annotations, signatures and JavaScript
// ---------------------------------------------------------------------------

/// A rectangle in PDF user space, normalized so `x0 <= x1` and `y0 <= y1`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PdfRect {
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}

impl PdfRect {
    /// The rectangle's width.
    pub fn width(self) -> f64 {
        self.x1 - self.x0
    }

    /// The rectangle's height.
    pub fn height(self) -> f64 {
        self.y1 - self.y0
    }
}

/// The type of a form field, from its `/FT` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormFieldType {
    /// `/Tx`: text.
    Text,
    /// `/Btn`: check box, radio button or push button.
    Button,
    /// `/Ch`: list box or combo box.
    Choice,
    /// `/Sig`: signature.
    Signature,
    /// Another `/FT` name, kept as written.
    Other(String),
}

impl FormFieldType {
    fn from_name(name: &str) -> Self {
        match name {
            "Tx" => FormFieldType::Text,
            "Btn" => FormFieldType::Button,
            "Ch" => FormFieldType::Choice,
            "Sig" => FormFieldType::Signature,
            other => FormFieldType::Other(other.to_string()),
        }
    }

    /// The type's PDF name (`Tx`, `Btn`, `Ch`, `Sig`) or the raw name.
    pub fn name(&self) -> &str {
        match self {
            FormFieldType::Text => "Tx",
            FormFieldType::Button => "Btn",
            FormFieldType::Choice => "Ch",
            FormFieldType::Signature => "Sig",
            FormFieldType::Other(name) => name,
        }
    }
}

/// A form field's value `/V` or default value `/DV`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormValue {
    /// A text string.
    Text(String),
    /// A name, as button states and some choice values are.
    Name(String),
    /// Several strings, as a multi-select choice field has.
    Multiple(Vec<String>),
}

impl FormValue {
    /// The value as one line of text; several strings are joined with `, `.
    pub fn text(&self) -> String {
        match self {
            FormValue::Text(text) | FormValue::Name(text) => text.clone(),
            FormValue::Multiple(items) => items.join(", "),
        }
    }
}

/// A widget annotation of a form field.
#[derive(Clone, Debug, PartialEq)]
pub struct FormWidget {
    /// Zero-based index of the page whose `/Annots` lists the widget, when it
    /// is an indirect object listed there.
    pub page: Option<usize>,
    /// The widget's appearance rectangle `/Rect`.
    pub rect: Option<PdfRect>,
}

/// One node of the AcroForm field tree.
#[derive(Clone, Debug, PartialEq)]
pub struct FormField {
    /// Fully qualified name: the `/T` entries from the root field down,
    /// joined with `.`.
    pub name: String,
    /// The field type, inherited from the parent fields when not set here.
    pub field_type: Option<FormFieldType>,
    /// The field value `/V`.
    pub value: Option<FormValue>,
    /// The default value `/DV`.
    pub default_value: Option<FormValue>,
    /// The field flags `/Ff` as a 32-bit set, 0 when absent.
    pub flags: u32,
    /// The choice options `/Opt`; an `[export display]` pair is joined with
    /// ` = `.
    pub options: Vec<String>,
    /// Widget annotations belonging to the field: its own rectangle when the
    /// field is merged with a widget, and those of its `/Kids`.
    pub widgets: Vec<FormWidget>,
}

/// An annotation from a page's `/Annots` array.
#[derive(Clone, Debug, PartialEq)]
pub struct Annotation {
    /// Zero-based index of the page that lists the annotation.
    pub page: usize,
    /// `/Subtype` (`Widget`, `Text`, `Link`, `Highlight`, `FreeText`, ...),
    /// empty when absent.
    pub subtype: String,
    /// The rectangle `/Rect`.
    pub rect: Option<PdfRect>,
    /// The contents `/Contents`.
    pub contents: Option<String>,
    /// The title `/T`.
    pub title: Option<String>,
    /// For a widget annotation, the fully qualified name of its form field.
    pub field: Option<String>,
    /// The target `/A /URI` of a link annotation.
    pub uri: Option<String>,
}

/// A digest algorithm a signature blob names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureDigest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl SignatureDigest {
    /// The algorithm's name.
    pub fn label(self) -> &'static str {
        match self {
            SignatureDigest::Md5 => "MD5",
            SignatureDigest::Sha1 => "SHA-1",
            SignatureDigest::Sha256 => "SHA-256",
            SignatureDigest::Sha384 => "SHA-384",
            SignatureDigest::Sha512 => "SHA-512",
        }
    }

    fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_MD5 {
            Some(SignatureDigest::Md5)
        } else if oid == OID_SHA1 {
            Some(SignatureDigest::Sha1)
        } else if oid == OID_SHA256 {
            Some(SignatureDigest::Sha256)
        } else if oid == OID_SHA384 {
            Some(SignatureDigest::Sha384)
        } else if oid == OID_SHA512 {
            Some(SignatureDigest::Sha512)
        } else {
            None
        }
    }
}

/// A signature dictionary with its `/ByteRange` integrity check.
#[derive(Clone, Debug, PartialEq)]
pub struct SignatureInfo {
    /// The signer name `/Name`.
    pub signer: Option<String>,
    /// The signing date `/M`, as written.
    pub date: Option<String>,
    /// The reason `/Reason`.
    pub reason: Option<String>,
    /// The location `/Location`.
    pub location: Option<String>,
    /// The signature handler `/Filter`.
    pub filter: Option<String>,
    /// The signature format `/SubFilter`.
    pub sub_filter: Option<String>,
    /// `/ByteRange` as (offset, length) pairs; empty when malformed.
    pub byte_range: Vec<(usize, usize)>,
    /// Whether the ranges start at 0, stay inside the file, do not overlap and
    /// end at its end, leaving a gap for the signature itself.
    pub covers_file: bool,
    /// Bytes the ranges cover.
    pub covered_bytes: usize,
    /// The digest algorithm, when the signature blob names one.
    pub digest_algorithm: Option<SignatureDigest>,
    /// Uppercase hex digest over the covered bytes, when it could be computed.
    pub digest: Option<String>,
    /// Uppercase hex digest the signature records for the signed bytes.
    pub expected_digest: Option<String>,
    /// Whether [`SignatureInfo::digest`] equals
    /// [`SignatureInfo::expected_digest`]; `None` when either is unknown.
    pub digest_matches: Option<bool>,
}

/// One piece of embedded JavaScript and where it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JavaScriptAction {
    /// Where the script was found: `OpenAction`, a `/Names /JavaScript` key,
    /// `Document:<action>`, `Field:<name>:<action>` or
    /// `Annot:<subtype>:<page>[:<action>]`.
    pub name: String,
    /// The script source.
    pub script: String,
}

/// State of one JavaScript extraction: what was found, what was already
/// recorded, and the text and work budgets left.
struct JavaScriptCollector {
    actions: Vec<JavaScriptAction>,
    seen: HashSet<(String, String)>,
    text: usize,
    work: usize,
}

impl JavaScriptCollector {
    fn new() -> Self {
        Self {
            actions: Vec::new(),
            seen: HashSet::new(),
            text: 0,
            work: MAX_JAVASCRIPT_WORK,
        }
    }

    fn is_full(&self) -> bool {
        self.actions.len() >= MAX_JAVASCRIPT_ACTIONS || self.text >= MAX_JAVASCRIPT_TOTAL
    }

    fn take_work(&mut self) -> bool {
        if self.work == 0 {
            return false;
        }
        self.work -= 1;
        true
    }

    /// Record a script once, within the text budget.
    fn push(&mut self, name: String, script: String) {
        if self.text + script.len() > MAX_JAVASCRIPT_TOTAL {
            return;
        }
        if self.seen.insert((name.clone(), script.clone())) {
            self.text += script.len();
            self.actions.push(JavaScriptAction { name, script });
        }
    }
}

/// One field-tree node, as [`Pdf::field_entries_on`] sees it.
struct FieldEntry<'a> {
    dict: &'a PdfDict,
    name: String,
    field_type: Option<&'a str>,
    flags: Option<i64>,
    widgets: Vec<FormWidget>,
    reference: Option<(u64, u16)>,
}

/// A field-tree node whose children are still to be visited.
struct PendingField<'a> {
    value: &'a PdfValue,
    parent_name: String,
    field_type: Option<&'a str>,
    flags: Option<i64>,
    depth: usize,
}

impl Pdf {
    /// Every node of the document's AcroForm field tree, in tree order.
    ///
    /// A node's type `/FT` and flags `/Ff` are inherited from its parents;
    /// its name is the `/T` entries from the root down joined with `.`.
    /// Widget rectangles come from the node's own `/Rect` and from its widget
    /// `/Kids`. Returns an empty list for a document without an AcroForm.
    pub fn form_fields(&self) -> Vec<FormField> {
        self.field_entries()
            .into_iter()
            .map(|entry| FormField {
                name: entry.name,
                field_type: entry.field_type.map(FormFieldType::from_name),
                value: entry.dict.get("V").and_then(|value| self.form_value(value)),
                default_value: entry
                    .dict
                    .get("DV")
                    .and_then(|value| self.form_value(value)),
                flags: entry.flags.map(|flags| flags as u32).unwrap_or(0),
                options: self.form_options(entry.dict),
                widgets: entry.widgets,
            })
            .collect()
    }

    /// Every annotation listed in the `/Annots` array of every page, in page
    /// order: widgets linked to their form field, and text, link, markup,
    /// free-text and stamp annotations with their rectangle and contents.
    pub fn annotations(&self) -> Vec<Annotation> {
        let pages = self.page_dicts();
        let entries = self.field_entries_on(&pages);
        let field_names: HashMap<(u64, u16), String> = entries
            .iter()
            .filter_map(|entry| {
                entry
                    .reference
                    .map(|reference| (reference, entry.name.clone()))
            })
            .collect();
        let mut annotations = Vec::new();
        for (page_index, page) in pages.iter().enumerate() {
            if annotations.len() >= MAX_ANNOTATIONS {
                break;
            }
            let Some(annots) = page.get("Annots").and_then(|value| self.resolve(value)) else {
                continue;
            };
            let PdfValue::Array(annots) = annots else {
                continue;
            };
            for value in annots {
                if annotations.len() >= MAX_ANNOTATIONS {
                    break;
                }
                let Some(dict) = self.resolve_dict(value) else {
                    continue;
                };
                let subtype = dict
                    .get("Subtype")
                    .and_then(|value| self.resolve(value))
                    .and_then(PdfValue::as_name)
                    .unwrap_or_default()
                    .to_string();
                let reference = match value {
                    PdfValue::Reference { number, generation } => Some((*number, *generation)),
                    _ => None,
                };
                let field = if subtype == "Widget" {
                    self.widget_field_name(dict, reference, &field_names)
                } else {
                    None
                };
                annotations.push(Annotation {
                    page: page_index,
                    rect: self.rect(dict.get("Rect")),
                    contents: dict.get("Contents").and_then(|value| self.text(value)),
                    title: dict.get("T").and_then(|value| self.text(value)),
                    field,
                    uri: self.annotation_uri(dict),
                    subtype,
                });
            }
        }
        annotations
    }

    /// Every signature dictionary of the document, with the signer and date it
    /// records, its `/ByteRange` and a basic integrity check: whether the
    /// ranges cover the file and, when the embedded signature blob names a
    /// digest algorithm, whether its digest matches the signed bytes.
    pub fn signatures(&self) -> Vec<SignatureInfo> {
        self.signatures.clone()
    }

    /// Every piece of embedded JavaScript, from `/OpenAction`, the
    /// `/Names /JavaScript` name tree, document, field and annotation
    /// additional actions `/AA`, and field and annotation actions `/A`.
    /// Every piece of embedded JavaScript, from `/OpenAction`, the
    /// `/Names /JavaScript` name tree, document, field and annotation
    /// additional actions `/AA`, and field and annotation actions `/A`.
    pub fn javascript_actions(&self) -> Vec<JavaScriptAction> {
        let mut collector = JavaScriptCollector::new();
        if let Some(catalog) = self.catalog() {
            if let Some(open) = catalog.get("OpenAction") {
                self.collect_javascript(open, "OpenAction", 0, &mut collector);
            }
            if let Some(names) = catalog
                .get("Names")
                .and_then(|value| self.resolve_dict(value))
                && let Some(tree) = names.get("JavaScript")
            {
                self.collect_javascript_name_tree(tree, &mut collector);
            }
            if let Some(aa) = catalog.get("AA").and_then(|value| self.resolve_dict(value)) {
                for (key, value) in aa.entries() {
                    self.collect_javascript(value, &format!("Document:{key}"), 0, &mut collector);
                }
            }
        }
        for entry in &self.field_entries() {
            if let Some(action) = entry.dict.get("A") {
                self.collect_javascript(
                    action,
                    &format!("Field:{}:A", entry.name),
                    0,
                    &mut collector,
                );
            }
            if let Some(aa) = entry
                .dict
                .get("AA")
                .and_then(|value| self.resolve_dict(value))
            {
                for (key, value) in aa.entries() {
                    self.collect_javascript(
                        value,
                        &format!("Field:{}:{key}", entry.name),
                        0,
                        &mut collector,
                    );
                }
            }
        }
        for (page_index, page) in self.page_dicts().iter().enumerate() {
            let Some(annots) = page.get("Annots").and_then(|value| self.resolve(value)) else {
                continue;
            };
            let PdfValue::Array(annots) = annots else {
                continue;
            };
            for value in annots {
                let Some(dict) = self.resolve_dict(value) else {
                    continue;
                };
                let subtype = dict
                    .get("Subtype")
                    .and_then(|value| self.resolve(value))
                    .and_then(PdfValue::as_name)
                    .unwrap_or_default();
                if let Some(action) = dict.get("A") {
                    self.collect_javascript(
                        action,
                        &format!("Annot:{subtype}:{page_index}"),
                        0,
                        &mut collector,
                    );
                }
                if let Some(aa) = dict.get("AA").and_then(|value| self.resolve_dict(value)) {
                    for (key, value) in aa.entries() {
                        self.collect_javascript(
                            value,
                            &format!("Annot:{subtype}:{page_index}:{key}"),
                            0,
                            &mut collector,
                        );
                    }
                }
            }
        }
        collector.actions
    }

    fn collect_javascript(
        &self,
        value: &PdfValue,
        name: &str,
        depth: usize,
        collector: &mut JavaScriptCollector,
    ) {
        if depth > MAX_ACTION_DEPTH || collector.is_full() || !collector.take_work() {
            return;
        }
        let Some(value) = self.resolve(value) else {
            return;
        };
        match value {
            PdfValue::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    self.collect_javascript(
                        item,
                        &format!("{name}[{index}]"),
                        depth + 1,
                        collector,
                    );
                }
            }
            PdfValue::Dict(dict) => {
                if let Some(script) = dict
                    .get("JS")
                    .and_then(|value| self.javascript_script(value))
                {
                    let action_name = match dict.get("Name").and_then(|value| self.text(value)) {
                        Some(js_name) if !js_name.is_empty() => format!("{name}:{js_name}"),
                        _ => name.to_string(),
                    };
                    collector.push(action_name, script);
                }
                if let Some(next) = dict.get("Next") {
                    self.collect_javascript(next, &format!("{name}:Next"), depth + 1, collector);
                }
            }
            _ => {}
        }
    }

    fn collect_javascript_name_tree(&self, tree: &PdfValue, collector: &mut JavaScriptCollector) {
        let mut stack = vec![(tree, 0usize)];
        let mut visited: HashSet<(u64, u16)> = HashSet::new();
        while let Some((value, depth)) = stack.pop() {
            if depth > MAX_NAME_TREE_DEPTH || collector.is_full() {
                break;
            }
            let node = match value {
                PdfValue::Reference { number, generation } => {
                    if !visited.insert((*number, *generation)) {
                        continue;
                    }
                    match self.lookup_object(*number, *generation) {
                        Some(object) => &object.value,
                        None => continue,
                    }
                }
                other => other,
            };
            let dict = match node {
                PdfValue::Dict(dict) => dict,
                PdfValue::Stream(stream) => &stream.dict,
                _ => continue,
            };
            if let Some(PdfValue::Array(names)) = dict.get("Names") {
                for pair in names.chunks(2) {
                    let key = pair
                        .first()
                        .and_then(|value| self.text(value))
                        .unwrap_or_default();
                    if let Some(action) = pair.get(1) {
                        let name = if key.is_empty() {
                            "JavaScript".to_string()
                        } else {
                            key
                        };
                        self.collect_javascript(action, &name, 0, collector);
                    }
                    if collector.is_full() {
                        break;
                    }
                }
            }
            if let Some(PdfValue::Array(kids)) = dict.get("Kids") {
                for kid in kids.iter().rev() {
                    stack.push((kid, depth + 1));
                }
            }
        }
    }

    fn javascript_script(&self, value: &PdfValue) -> Option<String> {
        match self.resolve(value)? {
            PdfValue::String(bytes) => {
                Some(truncate_text(decode_script_bytes(bytes), MAX_JAVASCRIPT))
            }
            PdfValue::Stream(stream) => {
                let data = self.decode_stream(stream).ok()?;
                Some(truncate_text(decode_script_bytes(&data), MAX_JAVASCRIPT))
            }
            PdfValue::Name(name) => Some(name.clone()),
            _ => None,
        }
    }

    fn form_value(&self, value: &PdfValue) -> Option<FormValue> {
        match self.resolve(value)? {
            PdfValue::String(bytes) => Some(FormValue::Text(truncate_text(
                decode_pdf_string(bytes),
                MAX_TEXT,
            ))),
            PdfValue::Name(name) => Some(FormValue::Name(name.clone())),
            PdfValue::Array(items) => Some(FormValue::Multiple(
                items
                    .iter()
                    .take(MAX_FIELD_OPTIONS)
                    .filter_map(|item| self.text(item))
                    .collect(),
            )),
            _ => None,
        }
    }

    fn form_options(&self, dict: &PdfDict) -> Vec<String> {
        let Some(options) = dict.get("Opt").and_then(|value| self.resolve(value)) else {
            return Vec::new();
        };
        let PdfValue::Array(items) = options else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in items.iter().take(MAX_FIELD_OPTIONS) {
            match self.resolve(item) {
                Some(PdfValue::String(bytes)) => {
                    out.push(truncate_text(decode_pdf_string(bytes), MAX_TEXT));
                }
                Some(PdfValue::Name(name)) => out.push(name.clone()),
                Some(PdfValue::Array(pair)) => {
                    let joined: Vec<String> =
                        pair.iter().filter_map(|value| self.text(value)).collect();
                    out.push(truncate_text(joined.join(" = "), MAX_TEXT));
                }
                _ => {}
            }
        }
        out
    }

    /// The AcroForm dictionary of the catalog, if any.
    fn acroform(&self) -> Option<&PdfDict> {
        self.catalog()?
            .get("AcroForm")
            .and_then(|value| self.resolve_dict(value))
    }

    fn field_entries(&self) -> Vec<FieldEntry<'_>> {
        if self.acroform().is_none() {
            return Vec::new();
        }
        let pages = self.page_dicts();
        self.field_entries_on(&pages)
    }

    fn field_entries_on<'a>(&'a self, pages: &[&'a PdfDict]) -> Vec<FieldEntry<'a>> {
        let mut entries = Vec::new();
        let Some(acroform) = self.acroform() else {
            return entries;
        };
        let Some(roots) = acroform.get("Fields").and_then(|value| self.resolve(value)) else {
            return entries;
        };
        let PdfValue::Array(roots) = roots else {
            return entries;
        };
        let widget_pages = self.widget_page_map(pages);
        let mut pending: Vec<PendingField> = roots
            .iter()
            .rev()
            .map(|value| PendingField {
                value,
                parent_name: String::new(),
                field_type: None,
                flags: None,
                depth: 0,
            })
            .collect();
        let mut visited: HashSet<(u64, u16)> = HashSet::new();
        let mut widget_count = 0usize;
        while let Some(PendingField {
            value,
            parent_name,
            field_type,
            flags,
            depth,
        }) = pending.pop()
        {
            if depth > MAX_PAGE_TREE_DEPTH || entries.len() >= MAX_FORM_FIELDS {
                break;
            }
            let (dict, reference) = match value {
                PdfValue::Reference { number, generation } => {
                    if !visited.insert((*number, *generation)) {
                        continue;
                    }
                    match self
                        .lookup_object(*number, *generation)
                        .and_then(PdfObject::as_dict)
                    {
                        Some(dict) => (dict, Some((*number, *generation))),
                        None => continue,
                    }
                }
                PdfValue::Dict(dict) => (dict, None),
                PdfValue::Stream(stream) => (&stream.dict, None),
                _ => continue,
            };
            let partial = dict
                .get("T")
                .and_then(|value| self.text(value))
                .unwrap_or_default();
            let name = match (parent_name.as_str(), partial.as_str()) {
                ("", partial) => partial.to_string(),
                (parent, "") => parent.to_string(),
                (parent, partial) => format!("{parent}.{partial}"),
            };
            let name = truncate_text(name, MAX_TEXT);
            let field_type = dict
                .get("FT")
                .and_then(|value| self.resolve(value))
                .and_then(PdfValue::as_name)
                .or(field_type);
            let flags = match dict.get("Ff").and_then(|value| self.resolve(value)) {
                Some(PdfValue::Integer(value)) => Some(*value),
                _ => flags,
            };
            let mut widgets = Vec::new();
            if let Some(rect) = self.rect(dict.get("Rect"))
                && widget_count < MAX_WIDGETS
            {
                widget_count += 1;
                widgets.push(FormWidget {
                    page: reference.and_then(|reference| widget_pages.get(&reference).copied()),
                    rect: Some(rect),
                });
            }
            if let Some(PdfValue::Array(kids)) = dict.get("Kids") {
                for kid in kids.iter().rev() {
                    let kid_dict = self.resolve_dict(kid);
                    let is_widget = kid_dict.is_some_and(|kid| {
                        is_type(kid, "Widget")
                            || (kid.get("Rect").is_some()
                                && kid.get("T").is_none()
                                && kid.get("Kids").is_none())
                    });
                    if is_widget {
                        if widget_count < MAX_WIDGETS {
                            widget_count += 1;
                            let reference = match kid {
                                PdfValue::Reference { number, generation } => {
                                    Some((*number, *generation))
                                }
                                _ => None,
                            };
                            widgets.push(FormWidget {
                                page: reference
                                    .and_then(|reference| widget_pages.get(&reference).copied()),
                                rect: kid_dict.and_then(|kid| self.rect(kid.get("Rect"))),
                            });
                        }
                    } else if pending.len() < MAX_FORM_FIELDS {
                        pending.push(PendingField {
                            value: kid,
                            parent_name: name.clone(),
                            field_type,
                            flags,
                            depth: depth + 1,
                        });
                    }
                }
            }
            entries.push(FieldEntry {
                dict,
                name,
                field_type,
                flags,
                widgets,
                reference,
            });
        }
        entries
    }

    /// Page index of every indirect object listed in a page's `/Annots`.
    fn widget_page_map(&self, pages: &[&PdfDict]) -> HashMap<(u64, u16), usize> {
        let mut map = HashMap::new();
        for (index, page) in pages.iter().enumerate() {
            let Some(annots) = page.get("Annots").and_then(|value| self.resolve(value)) else {
                continue;
            };
            let PdfValue::Array(annots) = annots else {
                continue;
            };
            for annot in annots {
                if let PdfValue::Reference { number, generation } = annot {
                    map.entry((*number, *generation)).or_insert(index);
                }
            }
        }
        map
    }

    /// Every page dictionary in document order, following the page tree.
    fn page_dicts(&self) -> Vec<&PdfDict> {
        let mut pages = Vec::new();
        if let Some(catalog) = self.catalog()
            && let Some(root) = catalog.get("Pages")
        {
            let mut visited = HashSet::new();
            self.collect_page_dicts(root, &mut visited, 0, &mut pages);
        }
        if pages.is_empty() {
            for object in &self.objects {
                if let PdfValue::Dict(dict) = &object.value
                    && is_type(dict, "Page")
                {
                    pages.push(dict);
                }
            }
        }
        pages.truncate(MAX_PAGES);
        pages
    }

    fn collect_page_dicts<'a>(
        &'a self,
        value: &'a PdfValue,
        visited: &mut HashSet<(u64, u16)>,
        depth: usize,
        pages: &mut Vec<&'a PdfDict>,
    ) {
        if depth > MAX_PAGE_TREE_DEPTH || pages.len() >= MAX_PAGES {
            return;
        }
        let node = match value {
            PdfValue::Reference { number, generation } => {
                if !visited.insert((*number, *generation)) {
                    return;
                }
                match self.lookup_object(*number, *generation) {
                    Some(object) => &object.value,
                    None => return,
                }
            }
            other => other,
        };
        let dict = match node {
            PdfValue::Dict(dict) => dict,
            PdfValue::Stream(stream) => &stream.dict,
            _ => return,
        };
        if is_type(dict, "Page") || dict.get("Kids").is_none() {
            pages.push(dict);
            return;
        }
        if let Some(PdfValue::Array(kids)) = dict.get("Kids") {
            for kid in kids {
                self.collect_page_dicts(kid, visited, depth + 1, pages);
                if pages.len() >= MAX_PAGES {
                    break;
                }
            }
        }
    }

    /// The fully qualified name of a widget annotation's field.
    fn widget_field_name(
        &self,
        dict: &PdfDict,
        reference: Option<(u64, u16)>,
        field_names: &HashMap<(u64, u16), String>,
    ) -> Option<String> {
        if let Some(name) = reference.and_then(|reference| field_names.get(&reference)) {
            return Some(name.clone());
        }
        if let Some(PdfValue::Reference { number, generation }) = dict.get("Parent")
            && let Some(name) = field_names.get(&(*number, *generation))
        {
            return Some(name.clone());
        }
        self.field_name_chain(dict)
    }

    /// The `/T` entries up the `/Parent` chain, joined with `.`.
    fn field_name_chain(&self, dict: &PdfDict) -> Option<String> {
        let mut names = Vec::new();
        let mut current = dict;
        for _ in 0..MAX_PAGE_TREE_DEPTH {
            if let Some(partial) = current.get("T").and_then(|value| self.text(value))
                && !partial.is_empty()
            {
                names.push(partial);
            }
            let Some(parent) = current
                .get("Parent")
                .and_then(|value| self.resolve_dict(value))
            else {
                break;
            };
            current = parent;
        }
        if names.is_empty() {
            return None;
        }
        names.reverse();
        Some(truncate_text(names.join("."), MAX_TEXT))
    }

    fn annotation_uri(&self, dict: &PdfDict) -> Option<String> {
        dict.get("A")
            .and_then(|value| self.resolve_dict(value))?
            .get("URI")
            .and_then(|value| self.text(value))
    }

    /// The text of a value, resolved, truncated to [`MAX_TEXT`].
    fn text(&self, value: &PdfValue) -> Option<String> {
        let value = self.resolve(value)?;
        value_text(value).map(|text| truncate_text(text, MAX_TEXT))
    }

    /// A rectangle from a `/Rect` array of four numbers.
    fn rect(&self, value: Option<&PdfValue>) -> Option<PdfRect> {
        let value = self.resolve(value?)?;
        let PdfValue::Array(items) = value else {
            return None;
        };
        if items.len() < 4 {
            return None;
        }
        let mut numbers = [0.0f64; 4];
        for (slot, item) in numbers.iter_mut().zip(items.iter()) {
            *slot = match self.resolve(item)? {
                PdfValue::Integer(value) => *value as f64,
                PdfValue::Real(value) => *value,
                _ => return None,
            };
        }
        let [x0, y0, x1, y1] = numbers;
        if !(x0.is_finite() && y0.is_finite() && x1.is_finite() && y1.is_finite()) {
            return None;
        }
        Some(PdfRect {
            x0: x0.min(x1),
            y0: y0.min(y1),
            x1: x0.max(x1),
            y1: y0.max(y1),
        })
    }

    fn collect_signatures(&self, bytes: &[u8]) -> Vec<SignatureInfo> {
        let mut candidates: Vec<&PdfDict> = Vec::new();
        let mut seen_references: HashSet<(u64, u16)> = HashSet::new();
        let mut seen_contents: HashSet<&[u8]> = HashSet::new();
        let mut digest_budget = MAX_SIGNED_DIGEST_BYTES;
        for entry in &self.field_entries() {
            if candidates.len() >= MAX_SIGNATURES {
                break;
            }
            let Some(value) = entry.dict.get("V") else {
                continue;
            };
            let reference = match value {
                PdfValue::Reference { number, generation } => Some((*number, *generation)),
                _ => None,
            };
            let Some(dict) = self.resolve_dict(value) else {
                continue;
            };
            if !is_signature_dict(dict) {
                continue;
            }
            if let Some(reference) = reference
                && !seen_references.insert(reference)
            {
                continue;
            }
            if let Some(contents) = signature_contents(dict)
                && !seen_contents.insert(contents)
            {
                continue;
            }
            candidates.push(dict);
        }
        for object in self.objects.iter().chain(self.compressed_objects.iter()) {
            if candidates.len() >= MAX_SIGNATURES {
                break;
            }
            let Some(dict) = object.as_dict() else {
                continue;
            };
            if !is_signature_dict(dict) {
                continue;
            }
            if !seen_references.insert((object.number, object.generation)) {
                continue;
            }
            if let Some(contents) = signature_contents(dict)
                && !seen_contents.insert(contents)
            {
                continue;
            }
            candidates.push(dict);
        }
        candidates
            .into_iter()
            .map(|dict| self.signature_info(dict, bytes, &mut digest_budget))
            .collect()
    }

    fn signature_info(
        &self,
        dict: &PdfDict,
        bytes: &[u8],
        digest_budget: &mut usize,
    ) -> SignatureInfo {
        let byte_range = self.byte_ranges(dict);
        let covered_bytes = byte_range
            .iter()
            .try_fold(0usize, |total, &(_, length)| total.checked_add(length))
            .unwrap_or(usize::MAX);
        let covers_file = byte_range_covers(&byte_range, bytes.len());
        let sub_filter = self.name_entry(dict, "SubFilter");
        let contents = dict
            .get("Contents")
            .and_then(|value| self.resolve(value))
            .and_then(|value| match value {
                PdfValue::String(bytes) => Some(bytes.as_slice()),
                _ => None,
            });
        let blob =
            contents.and_then(|contents| parse_signature_blob(contents, sub_filter.as_deref()));
        let digest_algorithm = blob.as_ref().and_then(|blob| blob.algorithm).or({
            // This format signs with SHA-1 over a PKCS#1 signature, which
            // holds no digest we can read.
            match sub_filter.as_deref() {
                Some("adbe.x509.rsa_sha1") => Some(SignatureDigest::Sha1),
                _ => None,
            }
        });
        let expected_digest = blob
            .as_ref()
            .and_then(|blob| blob.message_digest.as_deref())
            .map(hex_upper);
        let digest = match digest_algorithm {
            Some(algorithm) if covers_file && covered_bytes <= *digest_budget => {
                *digest_budget -= covered_bytes;
                digest_ranges(algorithm, &byte_range, bytes).map(|digest| hex_upper(&digest))
            }
            _ => None,
        };
        let digest_matches = match (&digest, &expected_digest) {
            (Some(digest), Some(expected)) => Some(digest == expected),
            _ => None,
        };
        SignatureInfo {
            signer: self.text_entry(dict, "Name"),
            date: self.text_entry(dict, "M"),
            reason: self.text_entry(dict, "Reason"),
            location: self.text_entry(dict, "Location"),
            filter: self.name_entry(dict, "Filter"),
            sub_filter,
            byte_range,
            covers_file,
            covered_bytes,
            digest_algorithm,
            digest,
            expected_digest,
            digest_matches,
        }
    }

    fn text_entry(&self, dict: &PdfDict, key: &str) -> Option<String> {
        dict.get(key).and_then(|value| self.text(value))
    }

    fn name_entry(&self, dict: &PdfDict, key: &str) -> Option<String> {
        dict.get(key)
            .and_then(|value| self.resolve(value))
            .and_then(PdfValue::as_name)
            .map(str::to_string)
    }

    /// `/ByteRange` as (offset, length) pairs; empty when it is malformed.
    fn byte_ranges(&self, dict: &PdfDict) -> Vec<(usize, usize)> {
        let Some(values) = dict.get("ByteRange").and_then(|value| self.resolve(value)) else {
            return Vec::new();
        };
        let PdfValue::Array(items) = values else {
            return Vec::new();
        };
        let mut numbers = Vec::new();
        for item in items.iter().take(MAX_BYTE_RANGE_PAIRS * 2) {
            match self.resolve(item) {
                Some(PdfValue::Integer(value)) if *value >= 0 => {
                    let Ok(value) = usize::try_from(*value) else {
                        return Vec::new();
                    };
                    numbers.push(value);
                }
                _ => return Vec::new(),
            }
        }
        numbers
            .chunks_exact(2)
            .map(|pair| (pair[0], pair[1]))
            .collect()
    }
}

fn is_signature_dict(dict: &PdfDict) -> bool {
    is_type(dict, "Sig") || dict.get("ByteRange").is_some()
}

fn signature_contents(dict: &PdfDict) -> Option<&[u8]> {
    match dict.get("Contents") {
        Some(PdfValue::String(bytes)) if !bytes.is_empty() => Some(bytes),
        _ => None,
    }
}

/// Whether the ranges start at 0, are sorted, in bounds and non-overlapping,
/// end at `file_len`, and leave a gap for the signature itself.
fn byte_range_covers(ranges: &[(usize, usize)], file_len: usize) -> bool {
    let Some(&(first, _)) = ranges.first() else {
        return false;
    };
    if first != 0 {
        return false;
    }
    let mut end = 0usize;
    for &(offset, length) in ranges {
        let Some(range_end) = offset.checked_add(length) else {
            return false;
        };
        if offset < end || range_end > file_len {
            return false;
        }
        end = range_end;
    }
    end == file_len && ranges.iter().map(|&(_, length)| length).sum::<usize>() < file_len
}

/// Decode JavaScript source: a PDF text string when it has a UTF-16 BOM,
/// UTF-8 when valid, Latin-1 otherwise.
fn decode_script_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_pdf_string(bytes);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => TextEncoding::Latin1.decode(bytes),
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// What a CMS/PKCS#7 signature blob says about the signed bytes.
struct SignatureBlob {
    algorithm: Option<SignatureDigest>,
    message_digest: Option<Vec<u8>>,
}

/// DER tags the signature blob reader understands.
const DER_OCTET_STRING: u8 = 0x04;
const DER_OID: u8 = 0x06;
const DER_SEQUENCE: u8 = 0x30;
const DER_SET: u8 = 0x31;
const DER_CONTEXT_0: u8 = 0xA0;
const DER_CONTEXT_1: u8 = 0xA1;

/// Object identifiers of the digest algorithms and the messageDigest
/// signed attribute, as DER-encoded OID values.
const OID_MD5: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05];
const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

/// Read one DER TLV: its tag byte and value bytes, advancing `pos`.
/// Multi-byte tags, indefinite lengths and lengths over four bytes are
/// rejected; a length that runs past the data yields `None`.
fn der_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*pos)?;
    if tag & 0x1F == 0x1F {
        return None;
    }
    let mut cursor = (*pos).checked_add(1)?;
    let first = *data.get(cursor)?;
    cursor += 1;
    let length = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let mut length = 0usize;
        for _ in 0..count {
            length = length << 8 | usize::from(*data.get(cursor)?);
            cursor += 1;
        }
        length
    };
    let end = cursor.checked_add(length)?;
    let value = data.get(cursor..end)?;
    *pos = end;
    Some((tag, value))
}

/// The first OID inside a DER value, as the digest algorithm identifier holds
/// it.
fn der_first_oid(data: &[u8]) -> Option<&[u8]> {
    match der_tlv(data, &mut 0)? {
        (DER_OID, oid) => Some(oid),
        _ => None,
    }
}

/// The messageDigest attribute value of a signed-attrs set.
fn der_message_digest(attributes: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0;
    while let Some((tag, attribute)) = der_tlv(attributes, &mut pos) {
        if tag != DER_SEQUENCE {
            continue;
        }
        let mut attribute_pos = 0;
        let Some((tag, oid)) = der_tlv(attribute, &mut attribute_pos) else {
            continue;
        };
        if tag != DER_OID || oid != OID_MESSAGE_DIGEST {
            continue;
        }
        let Some((tag, values)) = der_tlv(attribute, &mut attribute_pos) else {
            continue;
        };
        if tag != DER_SET {
            continue;
        }
        let (tag, value) = der_tlv(values, &mut 0)?;
        if tag != DER_OCTET_STRING {
            return None;
        }
        return Some(value.to_vec());
    }
    None
}

/// The eContent OCTET STRING of an encapsulated content info structure.
fn der_econtent_digest(content_info: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0;
    let (tag, _content_type) = der_tlv(content_info, &mut pos)?;
    if tag != DER_OID {
        return None;
    }
    let (tag, explicit) = der_tlv(content_info, &mut pos)?;
    if tag != DER_CONTEXT_0 {
        return None;
    }
    let (tag, digest) = der_tlv(explicit, &mut 0)?;
    if tag != DER_OCTET_STRING {
        return None;
    }
    Some(digest.to_vec())
}

/// Read the digest algorithm and signed message digest from a CMS/PKCS#7
/// signature blob. `/adbe.pkcs7.sha1` blobs carry the SHA-1 digest of the
/// signed bytes as their content instead of a messageDigest attribute.
fn parse_signature_blob(data: &[u8], sub_filter: Option<&str>) -> Option<SignatureBlob> {
    let (tag, content_info) = der_tlv(data, &mut 0)?;
    if tag != DER_SEQUENCE {
        return None;
    }
    let mut pos = 0;
    let (tag, _content_type) = der_tlv(content_info, &mut pos)?;
    if tag != DER_OID {
        return None;
    }
    let (tag, explicit) = der_tlv(content_info, &mut pos)?;
    if tag != DER_CONTEXT_0 {
        return None;
    }
    let (tag, signed_data) = der_tlv(explicit, &mut 0)?;
    if tag != DER_SEQUENCE {
        return None;
    }
    let mut pos = 0;
    let (_tag, _version) = der_tlv(signed_data, &mut pos)?;
    let (_tag, _digest_algorithms) = der_tlv(signed_data, &mut pos)?;
    let (tag, content) = der_tlv(signed_data, &mut pos)?;
    if tag != DER_SEQUENCE {
        return None;
    }
    if sub_filter == Some("adbe.pkcs7.sha1") {
        return Some(SignatureBlob {
            algorithm: Some(SignatureDigest::Sha1),
            message_digest: der_econtent_digest(content),
        });
    }
    let mut next = der_tlv(signed_data, &mut pos)?;
    while matches!(next.0, DER_CONTEXT_0 | DER_CONTEXT_1) {
        next = der_tlv(signed_data, &mut pos)?;
    }
    if next.0 != DER_SET {
        return None;
    }
    let (tag, signer_info) = der_tlv(next.1, &mut 0)?;
    if tag != DER_SEQUENCE {
        return None;
    }
    let mut pos = 0;
    let (_tag, _version) = der_tlv(signer_info, &mut pos)?;
    let (_tag, _issuer) = der_tlv(signer_info, &mut pos)?;
    let (tag, algorithm_id) = der_tlv(signer_info, &mut pos)?;
    if tag != DER_SEQUENCE {
        return None;
    }
    let algorithm = der_first_oid(algorithm_id).and_then(SignatureDigest::from_oid);
    let message_digest = match der_tlv(signer_info, &mut pos) {
        Some((DER_CONTEXT_0, signed_attrs)) => der_message_digest(signed_attrs),
        _ => None,
    };
    Some(SignatureBlob {
        algorithm,
        message_digest,
    })
}

fn hash_ranges<D: Digest>(ranges: &[(usize, usize)], data: &[u8]) -> Option<Vec<u8>> {
    let mut hasher = D::new();
    for &(offset, length) in ranges {
        let end = offset.checked_add(length)?;
        hasher.update(data.get(offset..end)?);
    }
    Some(hasher.finalize().to_vec())
}

fn digest_ranges(
    algorithm: SignatureDigest,
    ranges: &[(usize, usize)],
    data: &[u8],
) -> Option<Vec<u8>> {
    match algorithm {
        SignatureDigest::Md5 => hash_ranges::<md5::Md5>(ranges, data),
        SignatureDigest::Sha1 => hash_ranges::<sha1::Sha1>(ranges, data),
        SignatureDigest::Sha256 => hash_ranges::<sha2::Sha256>(ranges, data),
        SignatureDigest::Sha384 => hash_ranges::<sha2::Sha384>(ranges, data),
        SignatureDigest::Sha512 => hash_ranges::<sha2::Sha512>(ranges, data),
    }
}

// ---------------------------------------------------------------------------
// Lexical layer
// ---------------------------------------------------------------------------

fn is_whitespace(byte: u8) -> bool {
    matches!(byte, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn is_regular(byte: u8) -> bool {
    !is_whitespace(byte) && !is_delimiter(byte)
}

fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|value| value as u8)
}

fn latin1(bytes: &[u8]) -> String {
    TextEncoding::Latin1.decode(bytes)
}

fn skip_ws_comments(bytes: &[u8], pos: &mut usize) {
    while let Some(&byte) = bytes.get(*pos) {
        if is_whitespace(byte) {
            *pos += 1;
        } else if byte == b'%' {
            while let Some(&byte) = bytes.get(*pos) {
                *pos += 1;
                if byte == b'\n' || byte == b'\r' {
                    break;
                }
            }
        } else {
            break;
        }
    }
}

fn skip_spaces(bytes: &[u8], pos: &mut usize) {
    while matches!(bytes.get(*pos).copied(), Some(b' ' | b'\t' | 0)) {
        *pos += 1;
    }
}

fn parse_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut cursor = *pos;
    let mut value: u64 = 0;
    let mut digits = 0;
    while let Some(&byte) = bytes.get(cursor) {
        let Some(digit) = (byte as char).to_digit(10) else {
            break;
        };
        value = value.checked_mul(10)?.checked_add(u64::from(digit))?;
        cursor += 1;
        digits += 1;
        if digits > 20 {
            return None;
        }
    }
    if cursor == *pos {
        return None;
    }
    *pos = cursor;
    Some(value)
}

fn take_keyword_at(bytes: &[u8], pos: &mut usize, keyword: &[u8]) -> bool {
    if !bytes
        .get(*pos..)
        .is_some_and(|rest| rest.starts_with(keyword))
    {
        return false;
    }
    let after = *pos + keyword.len();
    if bytes
        .get(after)
        .is_some_and(|&byte| !is_whitespace(byte) && !is_delimiter(byte))
    {
        return false;
    }
    *pos = after;
    true
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParseError {
    Eof,
    Depth,
    Unexpected(u8),
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self {
            bytes,
            pos: pos.min(bytes.len()),
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        skip_ws_comments(self.bytes, &mut self.pos);
    }

    fn parse_value(&mut self) -> Result<PdfValue, ParseError> {
        if self.depth >= MAX_DEPTH {
            return Err(ParseError::Depth);
        }
        self.skip_ws();
        let Some(byte) = self.peek() else {
            return Err(ParseError::Eof);
        };
        match byte {
            b'/' => self.parse_name().map(PdfValue::Name),
            b'(' => self.parse_literal_string(),
            b'<' => {
                if self.bytes.get(self.pos + 1) == Some(&b'<') {
                    self.parse_dict()
                } else {
                    self.parse_hex_string()
                }
            }
            b'[' => self.parse_array(),
            b']' | b'>' | b')' | b'}' | b'{' => {
                self.pos += 1;
                Err(ParseError::Unexpected(byte))
            }
            b'+' | b'-' | b'.' | b'0'..=b'9' => self.parse_number_or_reference(),
            _ => {
                let word = self.parse_keyword();
                match word.as_slice() {
                    b"true" => Ok(PdfValue::Boolean(true)),
                    b"false" => Ok(PdfValue::Boolean(false)),
                    b"null" => Ok(PdfValue::Null),
                    // Unknown keywords (endobj, stream, ...) are tolerated as null.
                    _ => Ok(PdfValue::Null),
                }
            }
        }
    }

    fn parse_keyword(&mut self) -> Vec<u8> {
        let mut word = Vec::new();
        while let Some(byte) = self.peek() {
            if !is_regular(byte) {
                break;
            }
            if word.len() < MAX_NAME {
                word.push(byte);
            }
            self.pos += 1;
        }
        word
    }

    fn parse_number(&mut self) -> Result<PdfValue, ParseError> {
        let start = self.pos;
        let mut cursor = self.pos;
        if matches!(self.bytes.get(cursor).copied(), Some(b'+' | b'-')) {
            cursor += 1;
        }
        let mut digits = 0usize;
        while matches!(self.bytes.get(cursor).copied(), Some(b'0'..=b'9')) {
            cursor += 1;
            digits += 1;
        }
        let mut has_dot = false;
        if self.bytes.get(cursor) == Some(&b'.') {
            has_dot = true;
            cursor += 1;
            while matches!(self.bytes.get(cursor).copied(), Some(b'0'..=b'9')) {
                cursor += 1;
                digits += 1;
            }
        }
        if digits == 0 {
            return Err(ParseError::Unexpected(
                self.bytes.get(start).copied().unwrap_or(0),
            ));
        }
        self.pos = cursor;
        let text = std::str::from_utf8(&self.bytes[start..cursor]).map_err(|_| ParseError::Eof)?;
        if !has_dot && let Ok(value) = text.parse::<i64>() {
            return Ok(PdfValue::Integer(value));
        }
        Ok(PdfValue::Real(text.parse::<f64>().unwrap_or(0.0)))
    }

    fn parse_number_or_reference(&mut self) -> Result<PdfValue, ParseError> {
        let number = self.parse_number()?;
        if let PdfValue::Integer(first) = number
            && first >= 0
        {
            let save = self.pos;
            self.skip_ws();
            if let Ok(PdfValue::Integer(second)) = self.parse_number()
                && second >= 0
            {
                self.skip_ws();
                if self.peek() == Some(b'R')
                    && self
                        .bytes
                        .get(self.pos + 1)
                        .is_none_or(|&byte| is_whitespace(byte) || is_delimiter(byte))
                {
                    self.pos += 1;
                    return Ok(PdfValue::Reference {
                        number: first as u64,
                        generation: second.min(i64::from(u16::MAX)) as u16,
                    });
                }
            }
            self.pos = save;
        }
        Ok(number)
    }

    fn parse_name(&mut self) -> Result<String, ParseError> {
        self.pos += 1; // '/'
        let mut out = Vec::new();
        while let Some(byte) = self.peek() {
            if !is_regular(byte) {
                break;
            }
            if byte == b'#'
                && let (Some(high), Some(low)) = (
                    self.bytes.get(self.pos + 1).copied(),
                    self.bytes.get(self.pos + 2).copied(),
                )
                && let (Some(high), Some(low)) = (hex_digit(high), hex_digit(low))
            {
                if out.len() < MAX_NAME {
                    out.push(high << 4 | low);
                }
                self.pos += 3;
                continue;
            }
            if out.len() < MAX_NAME {
                out.push(byte);
            }
            self.pos += 1;
        }
        Ok(latin1(&out))
    }

    fn parse_literal_string(&mut self) -> Result<PdfValue, ParseError> {
        self.pos += 1; // '('
        let mut out = Vec::new();
        let mut depth = 1usize;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'\\' => {
                    let Some(escaped) = self.peek() else {
                        break;
                    };
                    self.pos += 1;
                    let byte = match escaped {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'b' => 0x08,
                        b'f' => 0x0C,
                        b'(' | b')' | b'\\' => escaped,
                        b'\r' => {
                            if self.peek() == Some(b'\n') {
                                self.pos += 1;
                            }
                            continue;
                        }
                        b'\n' => continue,
                        b'0'..=b'7' => {
                            let mut value = u32::from(escaped - b'0');
                            for _ in 0..2 {
                                match self.peek() {
                                    Some(next @ b'0'..=b'7') => {
                                        value = value * 8 + u32::from(next - b'0');
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            (value & 0xFF) as u8
                        }
                        other => other,
                    };
                    if out.len() < MAX_STRING {
                        out.push(byte);
                    }
                }
                b'(' => {
                    depth += 1;
                    if out.len() < MAX_STRING {
                        out.push(byte);
                    }
                }
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                    if out.len() < MAX_STRING {
                        out.push(byte);
                    }
                }
                b'\r' => {
                    if self.peek() == Some(b'\n') {
                        self.pos += 1;
                    }
                    if out.len() < MAX_STRING {
                        out.push(b'\n');
                    }
                }
                _ => {
                    if out.len() < MAX_STRING {
                        out.push(byte);
                    }
                }
            }
        }
        Ok(PdfValue::String(out))
    }

    fn parse_hex_string(&mut self) -> Result<PdfValue, ParseError> {
        self.pos += 1; // '<'
        let mut out = Vec::new();
        let mut high: Option<u8> = None;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            if byte == b'>' {
                break;
            }
            let Some(nibble) = hex_digit(byte) else {
                continue;
            };
            match high.take() {
                Some(high) => {
                    if out.len() < MAX_STRING {
                        out.push(high << 4 | nibble);
                    }
                }
                None => high = Some(nibble),
            }
        }
        if let Some(high) = high
            && out.len() < MAX_STRING
        {
            out.push(high << 4);
        }
        Ok(PdfValue::String(out))
    }

    fn parse_array(&mut self) -> Result<PdfValue, ParseError> {
        self.pos += 1; // '['
        self.depth += 1;
        let result = self.parse_array_items();
        self.depth -= 1;
        result
    }

    fn parse_array_items(&mut self) -> Result<PdfValue, ParseError> {
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                None => break,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => {}
            }
            match self.parse_value() {
                Ok(value) => {
                    if items.len() < MAX_ARRAY {
                        items.push(value);
                    }
                }
                Err(_) => break,
            }
        }
        Ok(PdfValue::Array(items))
    }

    fn parse_dict(&mut self) -> Result<PdfValue, ParseError> {
        self.pos += 2; // '<<'
        self.depth += 1;
        let result = self.parse_dict_entries();
        self.depth -= 1;
        result
    }

    fn parse_dict_entries(&mut self) -> Result<PdfValue, ParseError> {
        let mut dict = PdfDict::new();
        loop {
            self.skip_ws();
            match self.peek() {
                None => break,
                Some(b'>') if self.bytes.get(self.pos + 1) == Some(&b'>') => {
                    self.pos += 2;
                    break;
                }
                Some(b'/') => {
                    let Ok(key) = self.parse_name() else {
                        break;
                    };
                    self.skip_ws();
                    match self.parse_value() {
                        Ok(value) => {
                            if dict.len() < MAX_DICT || dict.get(&key).is_some() {
                                dict.set(key, value);
                            }
                        }
                        Err(_) => break,
                    }
                }
                Some(_) => {
                    // Malformed entry: consume one value to make progress.
                    if self.parse_value().is_err() {
                        break;
                    }
                }
            }
        }
        Ok(PdfValue::Dict(dict))
    }

    fn parse_stream_after(&mut self, value: PdfValue) -> Result<PdfValue, ParseError> {
        let PdfValue::Dict(dict) = value else {
            return Ok(value);
        };
        let save = self.pos;
        self.skip_ws();
        if !take_keyword_at(self.bytes, &mut self.pos, b"stream") {
            self.pos = save;
            return Ok(PdfValue::Dict(dict));
        }
        match self.peek() {
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
            }
            Some(b'\n') => self.pos += 1,
            _ => {}
        }
        let data_start = self.pos;
        let mut data_end = None;
        let mut after_endstream = None;
        if let Some(PdfValue::Integer(length)) = dict.get("Length")
            && *length >= 0
        {
            let length = usize::try_from(*length)
                .unwrap_or(MAX_STREAM_BYTES)
                .min(MAX_STREAM_BYTES);
            if let Some(end) = data_start.checked_add(length)
                && end <= self.bytes.len()
            {
                let mut probe = end;
                if self.bytes.get(probe) == Some(&b'\r') {
                    probe += 1;
                }
                if self.bytes.get(probe) == Some(&b'\n') {
                    probe += 1;
                }
                if self
                    .bytes
                    .get(probe..)
                    .is_some_and(|rest| rest.starts_with(b"endstream"))
                {
                    data_end = Some(end);
                    after_endstream = Some(probe + b"endstream".len());
                }
            }
        }
        if data_end.is_none() {
            let limit = data_start
                .saturating_add(MAX_STREAM_BYTES)
                .min(self.bytes.len());
            match find_bytes(&self.bytes[data_start..limit], b"endstream") {
                Some(index) => {
                    let mut end = data_start + index;
                    if end >= 2 && &self.bytes[end - 2..end] == b"\r\n" {
                        end -= 2;
                    } else if end >= 1 && matches!(self.bytes[end - 1], b'\r' | b'\n') {
                        end -= 1;
                    }
                    data_end = Some(end);
                    after_endstream = Some(data_start + index + b"endstream".len());
                }
                None => data_end = Some(limit),
            }
        }
        let data_end = data_end.unwrap_or(data_start);
        let data = self.bytes[data_start..data_end].to_vec();
        self.pos = after_endstream.unwrap_or(data_end);
        Ok(PdfValue::Stream(PdfStream {
            dict,
            data,
            data_offset: data_start,
        }))
    }
}

// ---------------------------------------------------------------------------
// Stream filters
// ---------------------------------------------------------------------------

/// Resolves a value that may be an indirect reference.
type Resolver<'r> = &'r dyn Fn(&PdfValue) -> Option<PdfValue>;

fn decode_chain(
    data: &[u8],
    dict: &PdfDict,
    resolve: Resolver<'_>,
) -> Result<Vec<u8>, PdfFilterError> {
    let filters = filter_chain(dict, resolve)?;
    let mut current = data.to_vec();
    for (name, parms) in filters {
        current = decode_filter(&name, &current, parms.as_ref())?;
    }
    Ok(current)
}

/// The `/Filter` names of a stream in application order, each with its
/// `/DecodeParms` dictionary.
fn filter_chain(
    dict: &PdfDict,
    resolve: Resolver<'_>,
) -> Result<Vec<(String, Option<PdfDict>)>, PdfFilterError> {
    let Some(filter) = dict.get("Filter") else {
        return Ok(Vec::new());
    };
    let filter = resolve(filter).ok_or(PdfFilterError::UnresolvedReference)?;
    let names: Vec<String> = match filter {
        PdfValue::Name(name) => vec![name],
        PdfValue::Array(items) => {
            let mut names = Vec::with_capacity(items.len().min(MAX_ARRAY));
            for item in &items {
                match resolve(item) {
                    Some(PdfValue::Name(name)) => names.push(name),
                    _ => {
                        return Err(PdfFilterError::CorruptData {
                            filter: "Filter",
                            reason: "an array entry is not a name",
                        });
                    }
                }
            }
            names
        }
        _ => {
            return Err(PdfFilterError::CorruptData {
                filter: "Filter",
                reason: "not a name or an array of names",
            });
        }
    };
    if names.len() > MAX_FILTERS {
        return Err(PdfFilterError::CorruptData {
            filter: "Filter",
            reason: "too many filters in the chain",
        });
    }
    let parms: Vec<Option<PdfDict>> = match dict.get("DecodeParms").and_then(resolve) {
        Some(PdfValue::Dict(dict)) => vec![Some(resolve_dict_entries(&dict, resolve))],
        Some(PdfValue::Array(items)) => items
            .iter()
            .map(|item| match resolve(item) {
                Some(PdfValue::Dict(dict)) => Some(resolve_dict_entries(&dict, resolve)),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    Ok(names
        .into_iter()
        .enumerate()
        .map(|(index, name)| (name, parms.get(index).cloned().flatten()))
        .collect())
}

/// A copy of `dict` with every indirect value resolved where possible.
fn resolve_dict_entries(dict: &PdfDict, resolve: Resolver<'_>) -> PdfDict {
    let mut resolved = PdfDict::new();
    for (key, value) in dict.entries() {
        resolved.set(key.clone(), resolve(value).unwrap_or_else(|| value.clone()));
    }
    resolved
}

fn decode_filter(
    name: &str,
    data: &[u8],
    parms: Option<&PdfDict>,
) -> Result<Vec<u8>, PdfFilterError> {
    match name {
        "FlateDecode" | "Fl" => apply_predictor(decode_flate(data)?, parms),
        "LZWDecode" | "LZW" => {
            let early_change = match parms.and_then(|parms| parms.get("EarlyChange")) {
                Some(PdfValue::Integer(value)) => *value != 0,
                _ => true,
            };
            apply_predictor(decode_lzw(data, early_change)?, parms)
        }
        "ASCIIHexDecode" | "AHx" => decode_ascii_hex(data),
        "ASCII85Decode" | "A85" => decode_ascii85(data),
        "RunLengthDecode" | "RL" => decode_run_length(data),
        "CCITTFaxDecode" | "CCF" => decode_ccitt_fax(data, parms),
        other => Err(PdfFilterError::UnsupportedFilter(other.to_string())),
    }
}

fn limit_decoded(data: Vec<u8>) -> Result<Vec<u8>, PdfFilterError> {
    if data.len() > MAX_DECODED_STREAM {
        Err(PdfFilterError::OutputLimitExceeded {
            limit: MAX_DECODED_STREAM,
        })
    } else {
        Ok(data)
    }
}

fn decode_flate(data: &[u8]) -> Result<Vec<u8>, PdfFilterError> {
    match inflate::zlib_decompress(data) {
        Ok(output) => limit_decoded(output),
        Err(InflateError::OutputLimitExceeded { .. }) => Err(PdfFilterError::OutputLimitExceeded {
            limit: MAX_DECODED_STREAM,
        }),
        // Some producers write a wrong Adler-32 trailer or a bare DEFLATE
        // stream; retry the DEFLATE payload without its zlib wrapper.
        Err(_) => {
            let payload = if has_zlib_header(data) {
                &data[2..]
            } else {
                data
            };
            inflate::inflate_with_limit(payload, MAX_DECODED_STREAM).map_err(|_| {
                PdfFilterError::CorruptData {
                    filter: "FlateDecode",
                    reason: "invalid DEFLATE data",
                }
            })
        }
    }
}

/// Whether the first two bytes form a zlib header (RFC 1950).
fn has_zlib_header(data: &[u8]) -> bool {
    match data {
        [cmf, flg, ..] => {
            cmf & 0x0f == 8
                && cmf >> 4 <= 7
                && (u16::from(*cmf) << 8 | u16::from(*flg)) % 31 == 0
                && flg & 0x20 == 0
        }
        _ => false,
    }
}

fn decode_ascii_hex(data: &[u8]) -> Result<Vec<u8>, PdfFilterError> {
    let mut output = Vec::new();
    let mut high: Option<u8> = None;
    for &byte in data {
        if byte == b'>' {
            break;
        }
        if is_whitespace(byte) {
            continue;
        }
        let Some(nibble) = hex_digit(byte) else {
            return Err(PdfFilterError::CorruptData {
                filter: "ASCIIHexDecode",
                reason: "a byte is not a hex digit",
            });
        };
        match high.take() {
            Some(high) => push_decoded(&mut output, &[high << 4 | nibble])?,
            None => high = Some(nibble),
        }
    }
    if let Some(high) = high {
        push_decoded(&mut output, &[high << 4])?;
    }
    Ok(output)
}

fn decode_ascii85(data: &[u8]) -> Result<Vec<u8>, PdfFilterError> {
    let mut output = Vec::new();
    let mut group = [0u8; 5];
    let mut count = 0usize;
    let mut pos = if data.starts_with(b"<~") { 2 } else { 0 };
    while let Some(&byte) = data.get(pos) {
        pos += 1;
        if is_whitespace(byte) {
            continue;
        }
        if byte == b'~' {
            break;
        }
        if byte == b'z' && count == 0 {
            push_decoded(&mut output, &[0; 4])?;
            continue;
        }
        if !(b'!'..=b'u').contains(&byte) {
            return Err(PdfFilterError::CorruptData {
                filter: "ASCII85Decode",
                reason: "a byte is outside '!' through 'u'",
            });
        }
        group[count] = byte - b'!';
        count += 1;
        if count == 5 {
            push_decoded(&mut output, &ascii85_value(&group)?.to_be_bytes())?;
            count = 0;
        }
    }
    if count == 1 {
        return Err(PdfFilterError::CorruptData {
            filter: "ASCII85Decode",
            reason: "a final group of one character",
        });
    }
    if count > 1 {
        for slot in &mut group[count..] {
            *slot = 84;
        }
        push_decoded(
            &mut output,
            &ascii85_value(&group)?.to_be_bytes()[..count - 1],
        )?;
    }
    Ok(output)
}

fn ascii85_value(digits: &[u8]) -> Result<u32, PdfFilterError> {
    let mut value: u32 = 0;
    for &digit in digits {
        value = value
            .checked_mul(85)
            .and_then(|value| value.checked_add(u32::from(digit)))
            .ok_or(PdfFilterError::CorruptData {
                filter: "ASCII85Decode",
                reason: "a group encodes more than 32 bits",
            })?;
    }
    Ok(value)
}

fn decode_run_length(data: &[u8]) -> Result<Vec<u8>, PdfFilterError> {
    let mut output = Vec::new();
    let mut pos = 0usize;
    while let Some(&length) = data.get(pos) {
        pos += 1;
        match length {
            0..=127 => {
                let count = usize::from(length) + 1;
                let Some(chunk) = data.get(pos..pos + count) else {
                    return Err(PdfFilterError::CorruptData {
                        filter: "RunLengthDecode",
                        reason: "a literal run is truncated",
                    });
                };
                push_decoded(&mut output, chunk)?;
                pos += count;
            }
            128 => break,
            _ => {
                let count = 257 - usize::from(length);
                let Some(&byte) = data.get(pos) else {
                    return Err(PdfFilterError::CorruptData {
                        filter: "RunLengthDecode",
                        reason: "a repeated run is truncated",
                    });
                };
                pos += 1;
                if output.len().saturating_add(count) > MAX_DECODED_STREAM {
                    return Err(PdfFilterError::OutputLimitExceeded {
                        limit: MAX_DECODED_STREAM,
                    });
                }
                output.resize(output.len() + count, byte);
            }
        }
    }
    Ok(output)
}

/// The code width LZW uses once the dictionary holds `entries` entries.
/// `EarlyChange` widens the code one entry before it is strictly needed.
fn lzw_code_width(entries: usize, early_change: bool) -> usize {
    let next = entries + usize::from(early_change);
    if next >= 2048 {
        12
    } else if next >= 1024 {
        11
    } else if next >= 512 {
        10
    } else {
        9
    }
}

fn decode_lzw(data: &[u8], early_change: bool) -> Result<Vec<u8>, PdfFilterError> {
    let mut table: Vec<Vec<u8>> = (0..=255u8).map(|byte| vec![byte]).collect();
    table.push(Vec::new()); // 256: clear table
    table.push(Vec::new()); // 257: end of data
    let mut output = Vec::new();
    let mut previous: Option<u16> = None;
    let mut buffer: u32 = 0;
    let mut buffered_bits = 0u32;
    let mut pos = 0usize;
    loop {
        let width = lzw_code_width(table.len(), early_change) as u32;
        while buffered_bits < width {
            let Some(&byte) = data.get(pos) else {
                return Ok(output);
            };
            buffer = buffer << 8 | u32::from(byte);
            buffered_bits += 8;
            pos += 1;
        }
        let code = ((buffer >> (buffered_bits - width)) & ((1u32 << width) - 1)) as u16;
        buffered_bits -= width;
        buffer &= (1u32 << buffered_bits) - 1;
        match code {
            256 => {
                table.truncate(258);
                previous = None;
            }
            257 => break,
            _ => {
                let entry = if usize::from(code) < table.len() {
                    table[usize::from(code)].clone()
                } else if usize::from(code) == table.len() {
                    // KwKwK: the code that is being defined right now.
                    let Some(previous) = previous else {
                        return Err(PdfFilterError::CorruptData {
                            filter: "LZWDecode",
                            reason: "a code refers to a missing table entry",
                        });
                    };
                    let mut entry = table[usize::from(previous)].clone();
                    let Some(&first) = entry.first() else {
                        return Err(PdfFilterError::CorruptData {
                            filter: "LZWDecode",
                            reason: "the previous entry is empty",
                        });
                    };
                    entry.push(first);
                    entry
                } else {
                    return Err(PdfFilterError::CorruptData {
                        filter: "LZWDecode",
                        reason: "a code is past the end of the table",
                    });
                };
                let Some(&first) = entry.first() else {
                    return Err(PdfFilterError::CorruptData {
                        filter: "LZWDecode",
                        reason: "an entry is empty",
                    });
                };
                push_decoded(&mut output, &entry)?;
                if let Some(previous) = previous
                    && table.len() < LZW_MAX_ENTRIES
                {
                    let mut added = table[usize::from(previous)].clone();
                    added.push(first);
                    table.push(added);
                }
                previous = Some(code);
            }
        }
    }
    Ok(output)
}

// ---------------------------------------------------------------------------
// CCITTFaxDecode: ITU-T T.4 (Group 3) and T.6 (Group 4)
// ---------------------------------------------------------------------------

/// White run-length codes of T.4 Tables 1a/1b and the extended makeup
/// codes of Table 3, as `(code, code length, run length)`.
const CCITT_WHITE_CODES: &[(u32, u8, i32)] = &[
    (0b00110101, 8, 0),
    (0b000111, 6, 1),
    (0b0111, 4, 2),
    (0b1000, 4, 3),
    (0b1011, 4, 4),
    (0b1100, 4, 5),
    (0b1110, 4, 6),
    (0b1111, 4, 7),
    (0b10011, 5, 8),
    (0b10100, 5, 9),
    (0b00111, 5, 10),
    (0b01000, 5, 11),
    (0b001000, 6, 12),
    (0b000011, 6, 13),
    (0b110100, 6, 14),
    (0b110101, 6, 15),
    (0b101010, 6, 16),
    (0b101011, 6, 17),
    (0b0100111, 7, 18),
    (0b0001100, 7, 19),
    (0b0001000, 7, 20),
    (0b0010111, 7, 21),
    (0b0000011, 7, 22),
    (0b0000100, 7, 23),
    (0b0101000, 7, 24),
    (0b0101011, 7, 25),
    (0b0010011, 7, 26),
    (0b0100100, 7, 27),
    (0b0011000, 7, 28),
    (0b00000010, 8, 29),
    (0b00000011, 8, 30),
    (0b00011010, 8, 31),
    (0b00011011, 8, 32),
    (0b00010010, 8, 33),
    (0b00010011, 8, 34),
    (0b00010100, 8, 35),
    (0b00010101, 8, 36),
    (0b00010110, 8, 37),
    (0b00010111, 8, 38),
    (0b00101000, 8, 39),
    (0b00101001, 8, 40),
    (0b00101010, 8, 41),
    (0b00101011, 8, 42),
    (0b00101100, 8, 43),
    (0b00101101, 8, 44),
    (0b00000100, 8, 45),
    (0b00000101, 8, 46),
    (0b00001010, 8, 47),
    (0b00001011, 8, 48),
    (0b01010010, 8, 49),
    (0b01010011, 8, 50),
    (0b01010100, 8, 51),
    (0b01010101, 8, 52),
    (0b00100100, 8, 53),
    (0b00100101, 8, 54),
    (0b01011000, 8, 55),
    (0b01011001, 8, 56),
    (0b01011010, 8, 57),
    (0b01011011, 8, 58),
    (0b01001010, 8, 59),
    (0b01001011, 8, 60),
    (0b00110010, 8, 61),
    (0b00110011, 8, 62),
    (0b00110100, 8, 63),
    (0b11011, 5, 64),
    (0b10010, 5, 128),
    (0b010111, 6, 192),
    (0b0110111, 7, 256),
    (0b00110110, 8, 320),
    (0b00110111, 8, 384),
    (0b01100100, 8, 448),
    (0b01100101, 8, 512),
    (0b01101000, 8, 576),
    (0b01100111, 8, 640),
    (0b011001100, 9, 704),
    (0b011001101, 9, 768),
    (0b011010010, 9, 832),
    (0b011010011, 9, 896),
    (0b011010100, 9, 960),
    (0b011010101, 9, 1024),
    (0b011010110, 9, 1088),
    (0b011010111, 9, 1152),
    (0b011011000, 9, 1216),
    (0b011011001, 9, 1280),
    (0b011011010, 9, 1344),
    (0b011011011, 9, 1408),
    (0b010011000, 9, 1472),
    (0b010011001, 9, 1536),
    (0b010011010, 9, 1600),
    (0b011000, 6, 1664),
    (0b010011011, 9, 1728),
    (0b00000001000, 11, 1792),
    (0b00000001100, 11, 1856),
    (0b00000001101, 11, 1920),
    (0b000000010010, 12, 1984),
    (0b000000010011, 12, 2048),
    (0b000000010100, 12, 2112),
    (0b000000010101, 12, 2176),
    (0b000000010110, 12, 2240),
    (0b000000010111, 12, 2304),
    (0b000000011100, 12, 2368),
    (0b000000011101, 12, 2432),
    (0b000000011110, 12, 2496),
    (0b000000011111, 12, 2560),
];

/// Black run-length codes of T.4 Tables 2a/2b and Table 3, in the same
/// `(code, code length, run length)` form.
const CCITT_BLACK_CODES: &[(u32, u8, i32)] = &[
    (0b0000110111, 10, 0),
    (0b010, 3, 1),
    (0b11, 2, 2),
    (0b10, 2, 3),
    (0b011, 3, 4),
    (0b0011, 4, 5),
    (0b0010, 4, 6),
    (0b00011, 5, 7),
    (0b000101, 6, 8),
    (0b000100, 6, 9),
    (0b0000100, 7, 10),
    (0b0000101, 7, 11),
    (0b0000111, 7, 12),
    (0b00000100, 8, 13),
    (0b00000111, 8, 14),
    (0b000011000, 9, 15),
    (0b0000010111, 10, 16),
    (0b0000011000, 10, 17),
    (0b0000001000, 10, 18),
    (0b00001100111, 11, 19),
    (0b00001101000, 11, 20),
    (0b00001101100, 11, 21),
    (0b00000110111, 11, 22),
    (0b00000101000, 11, 23),
    (0b00000010111, 11, 24),
    (0b00000011000, 11, 25),
    (0b000011001010, 12, 26),
    (0b000011001011, 12, 27),
    (0b000011001100, 12, 28),
    (0b000011001101, 12, 29),
    (0b000001101000, 12, 30),
    (0b000001101001, 12, 31),
    (0b000001101010, 12, 32),
    (0b000001101011, 12, 33),
    (0b000011010010, 12, 34),
    (0b000011010011, 12, 35),
    (0b000011010100, 12, 36),
    (0b000011010101, 12, 37),
    (0b000011010110, 12, 38),
    (0b000011010111, 12, 39),
    (0b000001101100, 12, 40),
    (0b000001101101, 12, 41),
    (0b000011011010, 12, 42),
    (0b000011011011, 12, 43),
    (0b000001010100, 12, 44),
    (0b000001010101, 12, 45),
    (0b000001010110, 12, 46),
    (0b000001010111, 12, 47),
    (0b000001100100, 12, 48),
    (0b000001100101, 12, 49),
    (0b000001010010, 12, 50),
    (0b000001010011, 12, 51),
    (0b000000100100, 12, 52),
    (0b000000110111, 12, 53),
    (0b000000111000, 12, 54),
    (0b000000100111, 12, 55),
    (0b000000101000, 12, 56),
    (0b000001011000, 12, 57),
    (0b000001011001, 12, 58),
    (0b000000101011, 12, 59),
    (0b000000101100, 12, 60),
    (0b000001011010, 12, 61),
    (0b000001100110, 12, 62),
    (0b000001100111, 12, 63),
    (0b0000001111, 10, 64),
    (0b000011001000, 12, 128),
    (0b000011001001, 12, 192),
    (0b000001011011, 12, 256),
    (0b000000110011, 12, 320),
    (0b000000110100, 12, 384),
    (0b000000110101, 12, 448),
    (0b0000001101100, 13, 512),
    (0b0000001101101, 13, 576),
    (0b0000001001010, 13, 640),
    (0b0000001001011, 13, 704),
    (0b0000001001100, 13, 768),
    (0b0000001001101, 13, 832),
    (0b0000001110010, 13, 896),
    (0b0000001110011, 13, 960),
    (0b0000001110100, 13, 1024),
    (0b0000001110101, 13, 1088),
    (0b0000001110110, 13, 1152),
    (0b0000001110111, 13, 1216),
    (0b0000001010010, 13, 1280),
    (0b0000001010011, 13, 1344),
    (0b0000001010100, 13, 1408),
    (0b0000001010101, 13, 1472),
    (0b0000001011010, 13, 1536),
    (0b0000001011011, 13, 1600),
    (0b0000001100100, 13, 1664),
    (0b0000001100101, 13, 1728),
    (0b00000001000, 11, 1792),
    (0b00000001100, 11, 1856),
    (0b00000001101, 11, 1920),
    (0b000000010010, 12, 1984),
    (0b000000010011, 12, 2048),
    (0b000000010100, 12, 2112),
    (0b000000010101, 12, 2176),
    (0b000000010110, 12, 2240),
    (0b000000010111, 12, 2304),
    (0b000000011100, 12, 2368),
    (0b000000011101, 12, 2432),
    (0b000000011110, 12, 2496),
    (0b000000011111, 12, 2560),
];

fn ccitt_corrupt(reason: &'static str) -> PdfFilterError {
    PdfFilterError::CorruptData {
        filter: "CCITTFaxDecode",
        reason,
    }
}

fn ccitt_bad_params(reason: &'static str) -> PdfFilterError {
    PdfFilterError::BadParams {
        filter: "CCITTFaxDecode",
        reason,
    }
}

/// The `/DecodeParms` of a CCITTFaxDecode stream, with the defaults of
/// ISO 32000-1 Table 11. `/DamagedRowsBeforeError` is validated but not
/// honoured: a damaged row is always an error here.
struct CcittParams {
    k: i64,
    end_of_line: bool,
    encoded_byte_align: bool,
    columns: usize,
    rows: usize,
    end_of_block: bool,
    black_is_1: bool,
}

impl CcittParams {
    fn parse(parms: Option<&PdfDict>) -> Result<Self, PdfFilterError> {
        let mut params = CcittParams {
            k: 0,
            end_of_line: false,
            encoded_byte_align: false,
            columns: 1728,
            rows: 0,
            end_of_block: true,
            black_is_1: false,
        };
        let Some(parms) = parms else {
            return Ok(params);
        };
        if let Some(value) = parms.get("K") {
            match value {
                PdfValue::Integer(k) => params.k = *k,
                _ => return Err(ccitt_bad_params("K must be an integer")),
            }
        }
        params.end_of_line = ccitt_bool_param(parms, "EndOfLine", params.end_of_line)?;
        params.encoded_byte_align =
            ccitt_bool_param(parms, "EncodedByteAlign", params.encoded_byte_align)?;
        params.end_of_block = ccitt_bool_param(parms, "EndOfBlock", params.end_of_block)?;
        params.black_is_1 = ccitt_bool_param(parms, "BlackIs1", params.black_is_1)?;
        if let Some(value) = parms.get("Columns") {
            match value {
                PdfValue::Integer(columns) if *columns >= 1 => {
                    params.columns = usize::try_from(*columns)
                        .map_err(|_| ccitt_bad_params("Columns is out of range"))?;
                }
                _ => return Err(ccitt_bad_params("Columns must be a positive integer")),
            }
        }
        if let Some(value) = parms.get("Rows") {
            match value {
                PdfValue::Integer(rows) if *rows >= 0 => {
                    params.rows = usize::try_from(*rows)
                        .map_err(|_| ccitt_bad_params("Rows is out of range"))?;
                }
                _ => return Err(ccitt_bad_params("Rows must be a non-negative integer")),
            }
        }
        if let Some(value) = parms.get("DamagedRowsBeforeError") {
            match value {
                PdfValue::Integer(damaged) if *damaged >= 0 => {}
                _ => {
                    return Err(ccitt_bad_params(
                        "DamagedRowsBeforeError must be a non-negative integer",
                    ));
                }
            }
        }
        Ok(params)
    }
}

fn ccitt_bool_param(parms: &PdfDict, key: &str, default: bool) -> Result<bool, PdfFilterError> {
    match parms.get(key) {
        None => Ok(default),
        Some(PdfValue::Boolean(flag)) => Ok(*flag),
        Some(PdfValue::Integer(flag)) => Ok(*flag != 0),
        _ => Err(ccitt_bad_params("a parameter must be a boolean")),
    }
}

#[derive(Clone)]
struct CcittBitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> CcittBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        CcittBitReader { data, bit_pos: 0 }
    }

    fn total_bits(&self) -> usize {
        self.data.len().saturating_mul(8)
    }

    fn remaining(&self) -> usize {
        self.total_bits() - self.bit_pos
    }

    fn at_end(&self) -> bool {
        self.bit_pos >= self.total_bits()
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte = *self.data.get(self.bit_pos / 8)?;
        let bit = (byte >> (7 - (self.bit_pos % 8))) & 1;
        self.bit_pos += 1;
        Some(u32::from(bit))
    }

    fn peek_bits(&self, count: usize) -> u32 {
        let mut value = 0u32;
        for offset in 0..count {
            value <<= 1;
            let pos = self.bit_pos + offset;
            if let Some(byte) = self.data.get(pos / 8) {
                value |= u32::from((byte >> (7 - (pos % 8))) & 1);
            }
        }
        value
    }

    fn consume(&mut self, count: usize) {
        self.bit_pos = (self.bit_pos + count).min(self.total_bits());
    }

    fn align_to_byte(&mut self) {
        self.bit_pos = (self.bit_pos.div_ceil(8) * 8).min(self.total_bits());
    }

    /// The consecutive zero bits at the current position, capped at
    /// [`CCITT_MAX_ZERO_RUN`], and the reader just past the terminating
    /// `1` bit when there is one within the cap.
    fn zero_run(&self) -> (usize, Option<CcittBitReader<'a>>) {
        let mut reader = self.clone();
        let mut zeros = 0usize;
        while zeros < CCITT_MAX_ZERO_RUN {
            match reader.read_bit() {
                Some(0) => zeros += 1,
                Some(_) => return (zeros, Some(reader)),
                None => return (zeros, None),
            }
        }
        (zeros, None)
    }

    /// Consume end-of-line patterns (eleven or more zero bits and a `1`;
    /// the extra zeros are fill or byte-alignment padding) and return
    /// how many were consumed.
    fn skip_eols(&mut self) -> usize {
        let mut count = 0usize;
        loop {
            let (zeros, after) = self.zero_run();
            match (zeros >= 11, after) {
                (true, Some(after)) => {
                    *self = after;
                    count += 1;
                }
                _ => return count,
            }
        }
    }

    /// Whether no `1` bit remains within the next
    /// [`CCITT_MAX_ZERO_RUN`] bits: only final-byte padding, or a
    /// truncated all-zero tail, is left.
    fn at_end_or_zero_padding(&self) -> bool {
        let mut reader = self.clone();
        for _ in 0..self.remaining().min(CCITT_MAX_ZERO_RUN) {
            if reader.read_bit() == Some(1) {
                return false;
            }
        }
        true
    }
}

/// A two-dimensional mode code of T.4 4.2 / T.6.
enum CcittMode {
    Pass,
    Horizontal,
    Vertical(i32),
}

struct CcittFaxDecoder<'a> {
    reader: CcittBitReader<'a>,
    params: CcittParams,
    white_lookup: Vec<(u8, i32)>,
    black_lookup: Vec<(u8, i32)>,
    /// Changing elements of the previous row: even indices change to
    /// black, odd indices to white. Empty for the imaginary all-white
    /// reference row before the first row.
    ref_changes: Vec<u32>,
    output: Vec<u8>,
    rows_decoded: usize,
}

impl<'a> CcittFaxDecoder<'a> {
    fn new(data: &'a [u8], params: CcittParams) -> Self {
        CcittFaxDecoder {
            reader: CcittBitReader::new(data),
            params,
            white_lookup: ccitt_lookup(CCITT_WHITE_CODES, 12),
            black_lookup: ccitt_lookup(CCITT_BLACK_CODES, 13),
            ref_changes: Vec::new(),
            output: Vec::new(),
            rows_decoded: 0,
        }
    }

    fn decode(mut self) -> Result<Vec<u8>, PdfFilterError> {
        if self.params.k < 0 {
            self.decode_group4()?;
        } else {
            self.decode_group3()?;
        }
        Ok(self.output)
    }

    fn rows_done(&self) -> bool {
        self.params.rows > 0 && self.rows_decoded >= self.params.rows
    }

    /// At a row boundary with no meaningful bits left: an end of data
    /// terminates the image unless `/Rows` rows were expected and an
    /// end-of-block pattern was promised.
    fn at_boundary_end(&self) -> Result<bool, PdfFilterError> {
        if !self.reader.at_end_or_zero_padding() {
            return Ok(false);
        }
        if !self.params.end_of_block || self.params.rows == 0 {
            Ok(true)
        } else {
            Err(ccitt_corrupt("truncated data"))
        }
    }

    fn finish_row(&mut self, row: &[u8]) -> Result<(), PdfFilterError> {
        push_decoded(&mut self.output, row)?;
        self.ref_changes = ccitt_row_changes(row, self.params.columns, self.params.black_is_1);
        self.rows_decoded += 1;
        Ok(())
    }

    fn required_bit(&mut self) -> Result<u32, PdfFilterError> {
        self.reader
            .read_bit()
            .ok_or_else(|| ccitt_corrupt("truncated data"))
    }

    fn decode_run(&mut self, black: bool) -> Result<usize, PdfFilterError> {
        let (table, max_bits) = if black {
            (self.black_lookup.as_slice(), 13usize)
        } else {
            (self.white_lookup.as_slice(), 12usize)
        };
        let mut total = 0usize;
        loop {
            if self.reader.at_end() {
                return Err(ccitt_corrupt("truncated data"));
            }
            let (len, value) = table[self.reader.peek_bits(max_bits) as usize];
            if value < 0 {
                return Err(ccitt_corrupt("an invalid code word"));
            }
            let len = usize::from(len);
            if len > self.reader.remaining() {
                return Err(ccitt_corrupt("truncated data"));
            }
            self.reader.consume(len);
            total = total
                .checked_add(value as usize)
                .ok_or_else(|| ccitt_corrupt("a run exceeds the row width"))?;
            if total > self.params.columns {
                return Err(ccitt_corrupt("a run exceeds the row width"));
            }
            if value < 64 {
                return Ok(total);
            }
        }
    }

    fn decode_1d_row(&mut self) -> Result<Vec<u8>, PdfFilterError> {
        let columns = self.params.columns;
        let mut row = vec![0u8; columns.div_ceil(8)];
        let mut x = 0usize;
        let mut is_black = false;
        while x < columns {
            let run = self.decode_run(is_black)?;
            if run > columns - x {
                return Err(ccitt_corrupt("a run exceeds the row width"));
            }
            ccitt_fill_range(&mut row, x, x + run, is_black, self.params.black_is_1);
            x += run;
            is_black = !is_black;
        }
        Ok(row)
    }

    fn decode_mode(&mut self) -> Result<CcittMode, PdfFilterError> {
        if self.required_bit()? == 1 {
            return Ok(CcittMode::Vertical(0));
        }
        if self.required_bit()? == 1 {
            let right = self.required_bit()? == 1;
            return Ok(CcittMode::Vertical(if right { 1 } else { -1 }));
        }
        if self.required_bit()? == 1 {
            return Ok(CcittMode::Horizontal);
        }
        if self.required_bit()? == 1 {
            return Ok(CcittMode::Pass);
        }
        if self.required_bit()? == 1 {
            let right = self.required_bit()? == 1;
            return Ok(CcittMode::Vertical(if right { 2 } else { -2 }));
        }
        if self.required_bit()? == 1 {
            let right = self.required_bit()? == 1;
            return Ok(CcittMode::Vertical(if right { 3 } else { -3 }));
        }
        Err(ccitt_corrupt("an invalid two-dimensional mode code"))
    }

    /// `b1` and `b2` of T.6 for the current coding position `a0` (the
    /// imaginary position -1 at the start of a row) and run colour
    /// `is_black`: the first changing element of the reference row to
    /// the right of `a0` that changes to the opposite colour, and the
    /// next changing element after it. The row width stands in for a
    /// change that does not exist.
    fn b1_b2(&self, a0: i64, is_black: bool) -> (i64, i64) {
        let columns = self.params.columns as i64;
        let mut index = self
            .ref_changes
            .partition_point(|&change| i64::from(change) <= a0);
        if index < self.ref_changes.len() && (index % 2 == 0) != !is_black {
            index += 1;
        }
        let b1 = self
            .ref_changes
            .get(index)
            .map_or(columns, |&change| i64::from(change));
        let b2 = self
            .ref_changes
            .get(index + 1)
            .map_or(columns, |&change| i64::from(change));
        (b1, b2)
    }

    fn decode_2d_row(&mut self) -> Result<Vec<u8>, PdfFilterError> {
        let columns = self.params.columns;
        let columns_i = columns as i64;
        let mut row = vec![0u8; columns.div_ceil(8)];
        let mut a0: i64 = -1;
        let mut is_black = false;
        while a0 < columns_i {
            let a0_eff = a0.max(0) as usize;
            match self.decode_mode()? {
                CcittMode::Pass => {
                    let (_, b2) = self.b1_b2(a0, is_black);
                    ccitt_fill_range(
                        &mut row,
                        a0_eff,
                        b2 as usize,
                        is_black,
                        self.params.black_is_1,
                    );
                    a0 = b2;
                }
                CcittMode::Vertical(offset) => {
                    let (b1, _) = self.b1_b2(a0, is_black);
                    let target = b1 + i64::from(offset);
                    if target < a0_eff as i64 || target > columns_i {
                        return Err(ccitt_corrupt("a vertical code moves outside the row"));
                    }
                    ccitt_fill_range(
                        &mut row,
                        a0_eff,
                        target as usize,
                        is_black,
                        self.params.black_is_1,
                    );
                    a0 = target;
                    is_black = !is_black;
                }
                CcittMode::Horizontal => {
                    let first = self.decode_run(is_black)?;
                    if first > columns - a0_eff {
                        return Err(ccitt_corrupt("a run exceeds the row width"));
                    }
                    ccitt_fill_range(
                        &mut row,
                        a0_eff,
                        a0_eff + first,
                        is_black,
                        self.params.black_is_1,
                    );
                    a0 = (a0_eff + first) as i64;
                    is_black = !is_black;
                    let second = self.decode_run(is_black)?;
                    let a0_now = a0 as usize;
                    if second > columns - a0_now {
                        return Err(ccitt_corrupt("a run exceeds the row width"));
                    }
                    ccitt_fill_range(
                        &mut row,
                        a0_now,
                        a0_now + second,
                        is_black,
                        self.params.black_is_1,
                    );
                    a0 += second as i64;
                    is_black = !is_black;
                }
            }
        }
        Ok(row)
    }

    fn decode_group3(&mut self) -> Result<(), PdfFilterError> {
        let two_dimensional = self.params.k > 0;
        let initial_eols = ccitt_skip_eols_and_tags(&mut self.reader, two_dimensional);
        if self.params.end_of_block && initial_eols >= 6 {
            return Ok(());
        }
        // Producers set EndOfLine wrongly often enough that the presence
        // of an initial end-of-line counts as well; only the explicit
        // parameter makes end-of-line patterns required below.
        let has_eols = initial_eols > 0 || self.params.end_of_line;
        loop {
            if self.rows_done() || self.at_boundary_end()? {
                return Ok(());
            }
            let is_2d = if two_dimensional {
                match self.reader.read_bit() {
                    Some(1) => false,
                    Some(_) => true,
                    None => return Err(ccitt_corrupt("truncated data")),
                }
            } else {
                false
            };
            let row = if is_2d {
                self.decode_2d_row()
            } else {
                self.decode_1d_row()
            }?;
            self.finish_row(&row)?;
            if self.rows_done() {
                return Ok(());
            }
            if self.params.encoded_byte_align && !has_eols {
                self.reader.align_to_byte();
            }
            let eol_count = ccitt_skip_eols_and_tags(&mut self.reader, two_dimensional);
            if self.params.end_of_block && eol_count >= 6 {
                return Ok(());
            }
            if eol_count == 0 && self.params.end_of_line && !self.reader.at_end_or_zero_padding() {
                return Err(ccitt_corrupt("a required end-of-line is missing"));
            }
        }
    }

    fn decode_group4(&mut self) -> Result<(), PdfFilterError> {
        loop {
            if self.rows_done() {
                return Ok(());
            }
            // Two end-of-line patterns at a row boundary are the
            // end-of-facsimile-block; a single one is tolerated.
            if self.reader.skip_eols() >= 2 {
                return Ok(());
            }
            if self.at_boundary_end()? {
                return Ok(());
            }
            let row = self.decode_2d_row()?;
            self.finish_row(&row)?;
            if self.rows_done() {
                return Ok(());
            }
            if self.params.encoded_byte_align {
                self.reader.align_to_byte();
            }
        }
    }
}

fn decode_ccitt_fax(data: &[u8], parms: Option<&PdfDict>) -> Result<Vec<u8>, PdfFilterError> {
    let params = CcittParams::parse(parms)?;
    let row_bytes = params
        .columns
        .checked_add(7)
        .map(|columns| columns / 8)
        .ok_or(PdfFilterError::OutputLimitExceeded {
            limit: MAX_DECODED_STREAM,
        })?;
    if row_bytes > MAX_DECODED_STREAM {
        return Err(PdfFilterError::OutputLimitExceeded {
            limit: MAX_DECODED_STREAM,
        });
    }
    if params.rows > 0 {
        let expected =
            row_bytes
                .checked_mul(params.rows)
                .ok_or(PdfFilterError::OutputLimitExceeded {
                    limit: MAX_DECODED_STREAM,
                })?;
        if expected > MAX_DECODED_STREAM {
            return Err(PdfFilterError::OutputLimitExceeded {
                limit: MAX_DECODED_STREAM,
            });
        }
    }
    CcittFaxDecoder::new(data, params).decode()
}

/// A lookup by the next `max_bits` bits, replicated over every suffix
/// of each code, with `-1` where no code matches.
fn ccitt_lookup(codes: &[(u32, u8, i32)], max_bits: u8) -> Vec<(u8, i32)> {
    let mut table = vec![(0u8, -1i32); 1usize << max_bits];
    for &(code, len, value) in codes {
        let shift = u32::from(max_bits - len);
        let start = code << shift;
        for suffix in 0..(1u32 << shift) {
            table[(start | suffix) as usize] = (len, value);
        }
    }
    table
}

/// Set the sample bits of pixels `[start, end)` of one packed row.
/// Unused bits past the row width stay zero.
fn ccitt_fill_range(row: &mut [u8], start: usize, end: usize, is_black: bool, black_is_1: bool) {
    if start >= end {
        return;
    }
    let byte_value: u8 = if is_black == black_is_1 { 0xff } else { 0x00 };
    let first = start / 8;
    let last = (end - 1) / 8;
    if first == last {
        let end_in_byte = end % 8;
        let mask = if end_in_byte == 0 {
            0xffu8 >> (start % 8)
        } else {
            (0xffu8 >> (start % 8)) & (0xffu8 << (8 - end_in_byte))
        };
        row[first] = (row[first] & !mask) | (byte_value & mask);
        return;
    }
    let first_mask = 0xffu8 >> (start % 8);
    row[first] = (row[first] & !first_mask) | (byte_value & first_mask);
    for byte in &mut row[first + 1..last] {
        *byte = byte_value;
    }
    if end.is_multiple_of(8) {
        row[last] = byte_value;
    } else {
        let last_mask = 0xffu8 << (8 - (end % 8));
        row[last] = (row[last] & !last_mask) | (byte_value & last_mask);
    }
}

/// The changing elements of a packed row, for use as the reference row
/// of the next two-dimensional row.
fn ccitt_row_changes(row: &[u8], columns: usize, black_is_1: bool) -> Vec<u32> {
    let mut changes = Vec::new();
    let mut previous_black = false;
    for x in 0..columns {
        let bit = (row[x / 8] >> (7 - (x % 8))) & 1 != 0;
        let is_black = bit == black_is_1;
        if is_black != previous_black {
            changes.push(x as u32);
            previous_black = is_black;
        }
    }
    changes
}

/// Consume end-of-line patterns after a Group 3 row. In two-dimensional
/// data an end-of-line may be followed by a tag bit belonging to the
/// next row; tag bits followed by further end-of-lines are consumed as
/// part of a return-to-control sequence, which is how the count of
/// six is reached.
fn ccitt_skip_eols_and_tags(reader: &mut CcittBitReader<'_>, two_dimensional: bool) -> usize {
    let mut count = reader.skip_eols();
    if !two_dimensional {
        return count;
    }
    while count > 0 {
        let mut next = reader.clone();
        if next.read_bit() != Some(1) {
            break;
        }
        let following = next.skip_eols();
        if following == 0 {
            if count >= 6 {
                *reader = next;
            }
            break;
        }
        *reader = next;
        count += following;
    }
    count
}

fn push_decoded(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PdfFilterError> {
    if output.len().saturating_add(bytes.len()) > MAX_DECODED_STREAM {
        return Err(PdfFilterError::OutputLimitExceeded {
            limit: MAX_DECODED_STREAM,
        });
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn param_usize(parms: &PdfDict, key: &str, default: usize) -> Result<usize, PdfFilterError> {
    match parms.get(key) {
        None => Ok(default),
        Some(PdfValue::Integer(value)) if *value >= 0 => {
            Ok(usize::try_from(*value).unwrap_or(usize::MAX))
        }
        _ => Err(PdfFilterError::BadParams {
            filter: "DecodeParms",
            reason: "a parameter is not a non-negative integer",
        }),
    }
}

fn apply_predictor(data: Vec<u8>, parms: Option<&PdfDict>) -> Result<Vec<u8>, PdfFilterError> {
    let Some(parms) = parms else {
        return Ok(data);
    };
    let predictor = param_usize(parms, "Predictor", 1)?;
    if predictor <= 1 {
        return Ok(data);
    }
    let colors = param_usize(parms, "Colors", 1)?.max(1);
    let bits = param_usize(parms, "BitsPerComponent", 8)?;
    let columns = param_usize(parms, "Columns", 1)?.max(1);
    if !matches!(bits, 1 | 2 | 4 | 8 | 16) {
        return Err(PdfFilterError::BadParams {
            filter: "DecodeParms",
            reason: "BitsPerComponent must be 1, 2, 4, 8 or 16",
        });
    }
    let row_bits = columns
        .checked_mul(colors)
        .and_then(|value| value.checked_mul(bits))
        .ok_or(PdfFilterError::BadParams {
            filter: "DecodeParms",
            reason: "the row size overflows",
        })?;
    let row_bytes = row_bits.div_ceil(8);
    if row_bytes == 0 || row_bytes > MAX_DECODED_STREAM {
        return Err(PdfFilterError::BadParams {
            filter: "DecodeParms",
            reason: "the row size is out of range",
        });
    }
    let bytes_per_pixel = (colors * bits).div_ceil(8).max(1);
    match predictor {
        2 => tiff_predictor(&data, row_bytes, colors, bits),
        10..=15 => png_predictor(&data, row_bytes, bytes_per_pixel),
        _ => Err(PdfFilterError::BadParams {
            filter: "DecodeParms",
            reason: "unsupported Predictor",
        }),
    }
}

fn png_predictor(
    data: &[u8],
    row_bytes: usize,
    bytes_per_pixel: usize,
) -> Result<Vec<u8>, PdfFilterError> {
    let mut output = Vec::with_capacity(data.len());
    let mut previous = vec![0u8; row_bytes];
    let mut pos = 0usize;
    while pos < data.len() {
        let filter = data[pos];
        pos += 1;
        let Some(row) = data.get(pos..pos + row_bytes) else {
            return Err(PdfFilterError::CorruptData {
                filter: "DecodeParms",
                reason: "a PNG predictor row is truncated",
            });
        };
        pos += row_bytes;
        let mut decoded = row.to_vec();
        match filter {
            0 => {}
            1 => {
                for index in bytes_per_pixel..row_bytes {
                    decoded[index] = decoded[index].wrapping_add(decoded[index - bytes_per_pixel]);
                }
            }
            2 => {
                for index in 0..row_bytes {
                    decoded[index] = decoded[index].wrapping_add(previous[index]);
                }
            }
            3 => {
                for index in 0..row_bytes {
                    let left = if index >= bytes_per_pixel {
                        u16::from(decoded[index - bytes_per_pixel])
                    } else {
                        0
                    };
                    let up = u16::from(previous[index]);
                    decoded[index] = decoded[index].wrapping_add(((left + up) / 2) as u8);
                }
            }
            4 => {
                for index in 0..row_bytes {
                    let left = if index >= bytes_per_pixel {
                        decoded[index - bytes_per_pixel]
                    } else {
                        0
                    };
                    let up = previous[index];
                    let up_left = if index >= bytes_per_pixel {
                        previous[index - bytes_per_pixel]
                    } else {
                        0
                    };
                    decoded[index] = decoded[index].wrapping_add(paeth(left, up, up_left));
                }
            }
            _ => {
                return Err(PdfFilterError::CorruptData {
                    filter: "DecodeParms",
                    reason: "an invalid PNG predictor filter type",
                });
            }
        }
        output.extend_from_slice(&decoded);
        previous = decoded;
    }
    Ok(output)
}

fn tiff_predictor(
    data: &[u8],
    row_bytes: usize,
    colors: usize,
    bits: usize,
) -> Result<Vec<u8>, PdfFilterError> {
    if bits != 8 {
        return Err(PdfFilterError::BadParams {
            filter: "DecodeParms",
            reason: "the TIFF predictor needs 8-bit components",
        });
    }
    let mut output = Vec::with_capacity(data.len());
    for row in data.chunks(row_bytes) {
        let start = output.len();
        output.extend_from_slice(row);
        for index in colors..row.len() {
            output[start + index] =
                output[start + index].wrapping_add(output[start + index - colors]);
        }
    }
    Ok(output)
}

fn paeth(left: u8, up: u8, up_left: u8) -> u8 {
    let estimate = i32::from(left) + i32::from(up) - i32::from(up_left);
    let left_distance = (estimate - i32::from(left)).abs();
    let up_distance = (estimate - i32::from(up)).abs();
    let up_left_distance = (estimate - i32::from(up_left)).abs();
    if left_distance <= up_distance && left_distance <= up_left_distance {
        left
    } else if up_distance <= up_left_distance {
        up
    } else {
        up_left
    }
}

// ---------------------------------------------------------------------------
// Indirect objects
// ---------------------------------------------------------------------------

/// Follow references through `lookup`, giving up on cycles and after
/// [`MAX_REF_DEPTH`] hops.
fn resolve_with<'a>(
    value: &'a PdfValue,
    lookup: &dyn Fn(u64, u16) -> Option<&'a PdfValue>,
) -> Option<&'a PdfValue> {
    let mut current = value;
    let mut seen: HashSet<(u64, u16)> = HashSet::new();
    for _ in 0..MAX_REF_DEPTH {
        match current {
            PdfValue::Reference { number, generation } => {
                if !seen.insert((*number, *generation)) {
                    return None;
                }
                current = lookup(*number, *generation)?;
            }
            other => return Some(other),
        }
    }
    None
}

/// Resolve a value against the scanned objects only, for the xref chain and
/// object streams that are read before a [`Pdf`] exists.
fn resolve_in_objects<'a>(objects: &'a [PdfObject], value: &'a PdfValue) -> Option<&'a PdfValue> {
    resolve_with(value, &|number, generation| {
        objects
            .iter()
            .rev()
            .find(|object| object.number == number && object.generation == generation)
            .map(|object| &object.value)
    })
}

fn parse_object_body(bytes: &[u8], value_start: usize) -> Option<(PdfValue, usize)> {
    let mut parser = Parser::new(bytes, value_start);
    let value = parser.parse_value().ok()?;
    let value = parser.parse_stream_after(value).ok()?;
    Some((value, parser.pos))
}

/// Read `N G obj` header numbers ending just before the `obj` keyword.
fn parse_object_header(bytes: &[u8], obj: usize) -> Option<(u64, u16, usize)> {
    let mut cursor = obj;
    while cursor > 0 && is_whitespace(bytes[cursor - 1]) {
        cursor -= 1;
    }
    if cursor == obj {
        return None;
    }
    let gen_end = cursor;
    while cursor > 0 && bytes[cursor - 1].is_ascii_digit() && gen_end - cursor < 20 {
        cursor -= 1;
    }
    if cursor == gen_end {
        return None;
    }
    let generation = std::str::from_utf8(&bytes[cursor..gen_end])
        .ok()?
        .parse::<u32>()
        .ok()?
        .min(u32::from(u16::MAX)) as u16;
    let mut number_end = cursor;
    while number_end > 0 && is_whitespace(bytes[number_end - 1]) {
        number_end -= 1;
    }
    if number_end == cursor {
        return None;
    }
    let num_end = number_end;
    while number_end > 0 && bytes[number_end - 1].is_ascii_digit() && num_end - number_end < 20 {
        number_end -= 1;
    }
    if number_end == num_end {
        return None;
    }
    if number_end > 0
        && !is_whitespace(bytes[number_end - 1])
        && !is_delimiter(bytes[number_end - 1])
    {
        return None;
    }
    let number = std::str::from_utf8(&bytes[number_end..num_end])
        .ok()?
        .parse()
        .ok()?;
    Some((number, generation, number_end))
}

fn scan_objects(bytes: &[u8], objects: &mut Vec<PdfObject>) {
    let mut index = 0;
    while index + 3 <= bytes.len() && objects.len() < MAX_OBJECTS {
        if &bytes[index..index + 3] != b"obj" {
            index += 1;
            continue;
        }
        let before_ok =
            index == 0 || is_whitespace(bytes[index - 1]) || is_delimiter(bytes[index - 1]);
        let after_ok = bytes
            .get(index + 3)
            .is_none_or(|&byte| is_whitespace(byte) || is_delimiter(byte));
        if !before_ok || !after_ok {
            index += 1;
            continue;
        }
        let Some((number, generation, header_start)) = parse_object_header(bytes, index) else {
            index += 1;
            continue;
        };
        match parse_object_body(bytes, index + 3) {
            Some((value, end)) => {
                objects.push(PdfObject {
                    number,
                    generation,
                    offset: header_start,
                    value,
                });
                index = end.max(index + 3);
            }
            None => index += 1,
        }
    }
}

/// Replace stream data found by searching for `endstream` with the exact
/// range an indirect `/Length` names, once that object has been scanned.
fn resolve_indirect_lengths(bytes: &[u8], objects: &mut [PdfObject]) {
    for index in 0..objects.len() {
        let pending = match &objects[index].value {
            PdfValue::Stream(stream) => match stream.dict.get("Length") {
                Some(PdfValue::Reference { number, generation }) => {
                    Some((stream.data_offset, *number, *generation))
                }
                _ => None,
            },
            _ => None,
        };
        let Some((data_offset, number, generation)) = pending else {
            continue;
        };
        let length = match objects
            .iter()
            .rev()
            .find(|object| object.number == number && object.generation == generation)
            .map(|object| &object.value)
        {
            Some(PdfValue::Integer(length)) => *length,
            _ => continue,
        };
        if length < 0 {
            continue;
        }
        let length = usize::try_from(length)
            .unwrap_or(MAX_STREAM_BYTES)
            .min(MAX_STREAM_BYTES);
        let Some(end) = data_offset.checked_add(length) else {
            continue;
        };
        if end > bytes.len() {
            continue;
        }
        if let PdfValue::Stream(stream) = &mut objects[index].value {
            stream.data = bytes[data_offset..end].to_vec();
        }
    }
}

/// Unpack the objects stored in `/Type /ObjStm` streams: `/N` header pairs of
/// object number and offset, then the object bodies starting at `/First`.
///
/// With `salvage`, a stream that lacks the `/Type` but has plausible `/N` and
/// `/First` entries is unpacked too, for object streams whose dictionary was
/// damaged.
fn expand_object_streams(objects: &[PdfObject], salvage: bool) -> Vec<PdfObject> {
    let mut contained = Vec::new();
    let mut decoded_bytes = 0usize;
    // Later definitions win, as in `Pdf::lookup_object`, but in O(1) so a
    // document with many object streams stays linear.
    let index: HashMap<(u64, u16), &PdfValue> = objects
        .iter()
        .map(|object| ((object.number, object.generation), &object.value))
        .collect();
    for object in objects {
        if contained.len() >= MAX_OBJECTS || decoded_bytes >= MAX_OBJECT_STREAM_BYTES {
            break;
        }
        let PdfValue::Stream(stream) = &object.value else {
            continue;
        };
        let typed = is_type(&stream.dict, "ObjStm");
        if !typed
            && (!salvage || stream.dict.get("N").is_none() || stream.dict.get("First").is_none())
        {
            continue;
        }
        let Ok(data) = decode_chain(&stream.data, &stream.dict, &|value| {
            resolve_with(value, &|number, generation| {
                index.get(&(number, generation)).copied()
            })
            .cloned()
        }) else {
            continue;
        };
        decoded_bytes = decoded_bytes.saturating_add(data.len());
        if decoded_bytes > MAX_OBJECT_STREAM_BYTES {
            break;
        }
        let count = match stream.dict.get("N") {
            Some(PdfValue::Integer(count)) if *count >= 0 => usize::try_from(*count)
                .unwrap_or(MAX_OBJECTS)
                .min(MAX_OBJECTS),
            _ => continue,
        };
        let first = match stream.dict.get("First") {
            Some(PdfValue::Integer(first)) if *first >= 0 => match usize::try_from(*first) {
                Ok(first) => first,
                Err(_) => continue,
            },
            _ => continue,
        };
        let mut pos = 0usize;
        let mut pairs: Vec<(u64, usize)> = Vec::new();
        for _ in 0..count {
            let Some(number) = parse_u64(&data, &mut pos) else {
                break;
            };
            skip_ws_comments(&data, &mut pos);
            let Some(offset) = parse_u64(&data, &mut pos) else {
                break;
            };
            skip_ws_comments(&data, &mut pos);
            let Ok(offset) = usize::try_from(offset) else {
                break;
            };
            pairs.push((number, offset));
            if pairs.len() >= MAX_OBJECTS - contained.len() {
                break;
            }
        }
        for (number, offset) in pairs {
            if contained.len() >= MAX_OBJECTS {
                break;
            }
            let Some(start) = first.checked_add(offset) else {
                continue;
            };
            if start >= data.len() {
                continue;
            }
            let mut parser = Parser::new(&data, start);
            if let Ok(value) = parser.parse_value() {
                contained.push(PdfObject {
                    number,
                    generation: 0,
                    offset: object.offset,
                    value,
                });
            }
        }
    }
    contained
}

fn parse_object_at(bytes: &[u8], offset: usize) -> Option<PdfObject> {
    let mut pos = offset;
    skip_ws_comments(bytes, &mut pos);
    let number = parse_u64(bytes, &mut pos)?;
    skip_ws_comments(bytes, &mut pos);
    let generation = parse_u64(bytes, &mut pos)?;
    skip_ws_comments(bytes, &mut pos);
    if !take_keyword_at(bytes, &mut pos, b"obj") {
        return None;
    }
    let (value, _) = parse_object_body(bytes, pos)?;
    Some(PdfObject {
        number,
        generation: generation.min(u64::from(u16::MAX)) as u16,
        offset,
        value,
    })
}

// ---------------------------------------------------------------------------
// Cross-reference sections and trailer
// ---------------------------------------------------------------------------

#[derive(Default)]
struct XrefSection {
    entries: Vec<XrefEntry>,
    trailer: PdfDict,
    prev: Option<usize>,
    xrefstm: Option<usize>,
}

fn dict_offset(dict: &PdfDict, key: &str) -> Option<usize> {
    match dict.get(key) {
        Some(PdfValue::Integer(value)) if *value >= 0 => usize::try_from(*value).ok(),
        _ => None,
    }
}

fn parse_xref_table(bytes: &[u8], pos: &mut usize) -> Vec<XrefEntry> {
    let mut entries = Vec::new();
    while entries.len() < MAX_XREF_ENTRIES {
        skip_ws_comments(bytes, pos);
        if bytes
            .get(*pos..)
            .is_some_and(|rest| rest.starts_with(b"trailer"))
        {
            break;
        }
        let Some(first) = parse_u64(bytes, pos) else {
            break;
        };
        skip_ws_comments(bytes, pos);
        let Some(count) = parse_u64(bytes, pos) else {
            break;
        };
        let count = count.min(MAX_XREF_ENTRIES as u64) as usize;
        let mut parsed = 0;
        while parsed < count {
            skip_ws_comments(bytes, pos);
            let Some(offset) = parse_u64(bytes, pos) else {
                break;
            };
            skip_ws_comments(bytes, pos);
            let Some(generation) = parse_u64(bytes, pos) else {
                break;
            };
            skip_spaces(bytes, pos);
            let kind = match bytes.get(*pos) {
                Some(b'n') => {
                    *pos += 1;
                    XrefKind::InUse
                }
                Some(b'f') => {
                    *pos += 1;
                    XrefKind::Free
                }
                _ => break,
            };
            entries.push(XrefEntry {
                number: first.saturating_add(parsed as u64),
                generation: generation.min(u64::from(u16::MAX)) as u16,
                offset,
                kind,
            });
            parsed += 1;
        }
        if parsed < count {
            break;
        }
    }
    entries
}

fn read_field(row: &[u8], cursor: &mut usize, width: usize) -> u64 {
    let mut value = 0u64;
    for _ in 0..width {
        let Some(&byte) = row.get(*cursor) else {
            return value;
        };
        value = value << 8 | u64::from(byte);
        *cursor += 1;
    }
    value
}

fn decode_xref_stream(dict: &PdfDict, data: &[u8]) -> Vec<XrefEntry> {
    let widths: Vec<usize> = match dict.get("W") {
        Some(PdfValue::Array(items)) => items
            .iter()
            .filter_map(|value| match value {
                PdfValue::Integer(width) if *width >= 0 => usize::try_from(*width).ok(),
                _ => None,
            })
            .collect(),
        _ => return Vec::new(),
    };
    if widths.len() < 3 || widths[0] > 8 || widths[1] > 8 || widths[2] > 8 {
        return Vec::new();
    }
    let (w0, w1, w2) = (widths[0], widths[1], widths[2]);
    let Some(row_size) = w0.checked_add(w1).and_then(|size| size.checked_add(w2)) else {
        return Vec::new();
    };
    if row_size == 0 {
        return Vec::new();
    }
    let index: Vec<u64> = match dict.get("Index") {
        Some(PdfValue::Array(items)) => items
            .iter()
            .filter_map(|value| match value {
                PdfValue::Integer(number) if *number >= 0 => u64::try_from(*number).ok(),
                _ => None,
            })
            .collect(),
        _ => match dict.get("Size") {
            Some(PdfValue::Integer(size)) if *size >= 0 => vec![0, *size as u64],
            _ => return Vec::new(),
        },
    };
    let mut entries = Vec::new();
    let mut data_pos: usize = 0;
    for pair in index.chunks(2) {
        if pair.len() < 2 {
            break;
        }
        let (start, count) = (pair[0], pair[1]);
        for item in 0..count {
            if data_pos.saturating_add(row_size) > data.len() || entries.len() >= MAX_XREF_ENTRIES {
                return entries;
            }
            let row = &data[data_pos..data_pos + row_size];
            data_pos += row_size;
            let mut cursor = 0;
            let type_field = read_field(row, &mut cursor, w0);
            let kind = if w0 == 0 { 1 } else { type_field };
            let field2 = read_field(row, &mut cursor, w1);
            let field3 = read_field(row, &mut cursor, w2);
            let kind = match kind {
                0 => XrefKind::Free,
                1 => XrefKind::InUse,
                2 => XrefKind::Compressed,
                _ => continue,
            };
            entries.push(XrefEntry {
                number: start.saturating_add(item),
                generation: field3.min(u64::from(u16::MAX)) as u16,
                offset: field2,
                kind,
            });
        }
    }
    entries
}

fn parse_xref_section(bytes: &[u8], offset: usize, objects: &[PdfObject]) -> Option<XrefSection> {
    if offset >= bytes.len() {
        return None;
    }
    let mut pos = offset;
    skip_ws_comments(bytes, &mut pos);
    if bytes
        .get(pos..)
        .is_some_and(|rest| rest.starts_with(b"xref"))
    {
        pos += 4;
        let entries = parse_xref_table(bytes, &mut pos);
        skip_ws_comments(bytes, &mut pos);
        let trailer = if take_keyword_at(bytes, &mut pos, b"trailer") {
            let mut parser = Parser::new(bytes, pos);
            match parser.parse_value() {
                Ok(PdfValue::Dict(dict)) => dict,
                _ => PdfDict::new(),
            }
        } else {
            PdfDict::new()
        };
        return Some(XrefSection {
            entries,
            prev: dict_offset(&trailer, "Prev"),
            xrefstm: dict_offset(&trailer, "XRefStm"),
            trailer,
        });
    }
    let object = parse_object_at(bytes, pos)?;
    let PdfValue::Stream(stream) = object.value else {
        return None;
    };
    if !is_type(&stream.dict, "XRef") {
        return None;
    }
    let data = decode_chain(&stream.data, &stream.dict, &|value| {
        resolve_in_objects(objects, value).cloned()
    })
    .unwrap_or_default();
    let entries = decode_xref_stream(&stream.dict, &data);
    Some(XrefSection {
        entries,
        prev: dict_offset(&stream.dict, "Prev"),
        xrefstm: None,
        trailer: stream.dict,
    })
}

fn follow_xref_chain(
    bytes: &[u8],
    start: usize,
    objects: &[PdfObject],
) -> Option<(Vec<XrefEntry>, PdfDict)> {
    let mut pending = vec![start];
    let mut visited: HashSet<usize> = HashSet::new();
    let mut sections = 0;
    let mut entries = Vec::new();
    let mut trailer = PdfDict::new();
    while let Some(offset) = pending.pop() {
        if sections >= MAX_XREF_CHAIN || !visited.insert(offset) {
            continue;
        }
        let Some(section) = parse_xref_section(bytes, offset, objects) else {
            continue;
        };
        sections += 1;
        entries.extend(section.entries);
        for (key, value) in section.trailer.entries() {
            trailer.set_if_absent(key, value);
        }
        if let Some(prev) = section.prev {
            pending.push(prev);
        }
        if let Some(stm) = section.xrefstm {
            pending.push(stm);
        }
    }
    if sections == 0 {
        None
    } else {
        Some((entries, trailer))
    }
}

fn find_startxref(bytes: &[u8]) -> Option<usize> {
    let position = rfind_bytes(bytes, b"startxref")?;
    let mut pos = position + b"startxref".len();
    skip_ws_comments(bytes, &mut pos);
    let offset = parse_u64(bytes, &mut pos)?;
    usize::try_from(offset)
        .ok()
        .filter(|offset| *offset < bytes.len())
}

fn find_last_xref_keyword(bytes: &[u8]) -> Option<usize> {
    let mut search_end = bytes.len();
    while let Some(position) = rfind_bytes(&bytes[..search_end], b"xref") {
        let before_ok = position == 0
            || is_whitespace(bytes[position - 1])
            || is_delimiter(bytes[position - 1]);
        let after_ok = bytes
            .get(position + 4)
            .is_none_or(|&byte| is_whitespace(byte) || is_delimiter(byte));
        if before_ok && after_ok {
            return Some(position);
        }
        search_end = position;
    }
    None
}

fn find_last_trailer(bytes: &[u8]) -> Option<PdfDict> {
    let position = rfind_bytes(bytes, b"trailer")?;
    let mut parser = Parser::new(bytes, position + b"trailer".len());
    match parser.parse_value() {
        Ok(PdfValue::Dict(dict)) => Some(dict),
        _ => None,
    }
}

fn parse_xref_chain(
    bytes: &[u8],
    objects: &[PdfObject],
    entries: &mut Vec<XrefEntry>,
    trailer: &mut PdfDict,
) {
    let mut starts = Vec::new();
    if let Some(start) = find_startxref(bytes) {
        starts.push(start);
    }
    if let Some(start) = find_last_xref_keyword(bytes)
        && !starts.contains(&start)
    {
        starts.push(start);
    }
    if let Some(object) = objects.iter().rev().find(
        |object| matches!(&object.value, PdfValue::Stream(stream) if is_type(&stream.dict, "XRef")),
    ) {
        starts.push(object.offset);
    }
    for start in starts {
        if let Some((chain_entries, chain_trailer)) = follow_xref_chain(bytes, start, objects) {
            *entries = chain_entries;
            *trailer = chain_trailer;
            return;
        }
    }
    if let Some(fallback) = find_last_trailer(bytes) {
        *trailer = fallback;
    }
}

// ---------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------

/// Repair a damaged document: validate the cross-reference table, rebuild it
/// from the scanned objects when it is broken, and make the trailer point at
/// a catalog. Every repair is recorded in `warnings`.
fn repair_document(
    bytes: &[u8],
    objects: &[PdfObject],
    compressed: &[PdfObject],
    entries: &mut Vec<XrefEntry>,
    trailer: &mut PdfDict,
    warnings: &mut Vec<PdfWarning>,
) {
    warn_missing_eof(bytes, warnings);
    warn_bad_startxref(bytes, warnings);
    warn_truncated_streams(bytes, objects, warnings);
    // Without the password an encrypted object stream cannot be decoded, so
    // its failure says nothing about the stream's health.
    if trailer.get("Encrypt").is_none() {
        warn_damaged_object_streams(objects, compressed, warnings);
    }
    repair_xref(bytes, objects, entries, trailer, warnings);
    repair_root(objects, trailer, warnings);
}

fn warn_missing_eof(bytes: &[u8], warnings: &mut Vec<PdfWarning>) {
    // The final section is truncated when its `startxref` has no `%%EOF`
    // after it, even if an earlier section ended properly.
    let eof = rfind_bytes(bytes, b"%%EOF");
    let startxref = rfind_bytes(bytes, b"startxref");
    let missing = match (eof, startxref) {
        (None, _) => true,
        (Some(eof), Some(startxref)) => startxref > eof,
        (Some(_), None) => false,
    };
    if missing {
        push_warning(warnings, PdfWarning::MissingEof);
    }
}

fn warn_bad_startxref(bytes: &[u8], warnings: &mut Vec<PdfWarning>) {
    let Some(position) = rfind_bytes(bytes, b"startxref") else {
        push_warning(warnings, PdfWarning::BadStartxref { offset: None });
        return;
    };
    let mut pos = position + b"startxref".len();
    skip_ws_comments(bytes, &mut pos);
    let offset = parse_u64(bytes, &mut pos).and_then(|offset| usize::try_from(offset).ok());
    match offset {
        Some(offset) if offset < bytes.len() => {}
        offset => push_warning(warnings, PdfWarning::BadStartxref { offset }),
    }
}

/// A stream whose declared `/Length` runs past the end of the file was cut
/// short by truncation.
fn warn_truncated_streams(bytes: &[u8], objects: &[PdfObject], warnings: &mut Vec<PdfWarning>) {
    for object in objects {
        let PdfValue::Stream(stream) = &object.value else {
            continue;
        };
        let Some(PdfValue::Integer(length)) = stream.dict.get("Length") else {
            continue;
        };
        if *length < 0 {
            continue;
        }
        let Ok(length) = usize::try_from(*length) else {
            continue;
        };
        let Some(end) = stream.data_offset.checked_add(length) else {
            continue;
        };
        if end > bytes.len() {
            push_warning(
                warnings,
                PdfWarning::Truncated {
                    offset: stream.data_offset,
                },
            );
        }
    }
}

/// An object stream that yielded no unpacked objects was damaged, encrypted
/// without a password, or truncated; one that was unpacked without a
/// `/Type /ObjStm` had a damaged dictionary.
fn warn_damaged_object_streams(
    objects: &[PdfObject],
    compressed: &[PdfObject],
    warnings: &mut Vec<PdfWarning>,
) {
    let unpacked: HashSet<usize> = compressed.iter().map(|object| object.offset).collect();
    for object in objects {
        let PdfValue::Stream(stream) = &object.value else {
            continue;
        };
        let typed = is_type(&stream.dict, "ObjStm");
        let looks_like_stream =
            stream.dict.get("N").is_some() && stream.dict.get("First").is_some();
        if !typed && !looks_like_stream {
            continue;
        }
        let yielded = unpacked.contains(&object.offset);
        if (typed && !yielded) || (!typed && yielded) {
            push_warning(
                warnings,
                PdfWarning::DamagedObjectStream {
                    number: object.number,
                },
            );
        }
    }
}

/// Whether an in-use entry points at an `N G obj` header for its object.
fn xref_target_valid(bytes: &[u8], entry: &XrefEntry) -> bool {
    let Ok(offset) = usize::try_from(entry.offset) else {
        return false;
    };
    if offset >= bytes.len() {
        return false;
    }
    // A header is a few dozen bytes; the window keeps a hostile offset that
    // lands in a huge comment from costing a scan of the whole file.
    let window = &bytes[offset..offset.saturating_add(128).min(bytes.len())];
    let mut pos = 0;
    skip_ws_comments(window, &mut pos);
    match parse_u64(window, &mut pos) {
        Some(number) if number == entry.number => {}
        _ => return false,
    }
    skip_ws_comments(window, &mut pos);
    match parse_u64(window, &mut pos) {
        Some(generation) if generation == u64::from(entry.generation) => {}
        _ => return false,
    }
    skip_ws_comments(window, &mut pos);
    take_keyword_at(window, &mut pos, b"obj")
}

/// Whether the trailer's `/Size` is smaller than an object found by the
/// scan that no cross-reference entry lists.
fn trailer_size_misses_objects(
    trailer: &PdfDict,
    entries: &[XrefEntry],
    objects: &[PdfObject],
) -> bool {
    let Some(PdfValue::Integer(size)) = trailer.get("Size") else {
        return false;
    };
    let Ok(size) = u64::try_from(*size) else {
        return false;
    };
    let listed: HashSet<u64> = entries.iter().map(|entry| entry.number).collect();
    objects
        .iter()
        .any(|object| object.number >= size && !listed.contains(&object.number))
}

/// One entry per object number found by the scan, the last definition
/// winning, sorted by number and led by the free object 0.
fn rebuild_xref(objects: &[PdfObject]) -> Vec<XrefEntry> {
    let mut by_number: HashMap<u64, XrefEntry> = HashMap::new();
    for object in objects {
        by_number.insert(
            object.number,
            XrefEntry {
                number: object.number,
                generation: object.generation,
                offset: object.offset as u64,
                kind: XrefKind::InUse,
            },
        );
    }
    let mut entries: Vec<XrefEntry> = by_number.into_values().collect();
    entries.sort_by_key(|entry| entry.number);
    if !entries.iter().any(|entry| entry.number == 0) {
        entries.insert(
            0,
            XrefEntry {
                number: 0,
                generation: u16::MAX,
                offset: 0,
                kind: XrefKind::Free,
            },
        );
    }
    entries.truncate(MAX_XREF_ENTRIES);
    entries
}

fn repair_xref(
    bytes: &[u8],
    objects: &[PdfObject],
    entries: &mut Vec<XrefEntry>,
    trailer: &mut PdfDict,
    warnings: &mut Vec<PdfWarning>,
) {
    let mut damaged: HashSet<u64> = HashSet::new();
    for entry in entries.iter() {
        if entry.kind != XrefKind::InUse || xref_target_valid(bytes, entry) {
            continue;
        }
        if damaged.insert(entry.number) {
            push_warning(
                warnings,
                PdfWarning::DamagedXrefEntry {
                    number: entry.number,
                },
            );
        }
    }
    let size_misses = trailer_size_misses_objects(trailer, entries, objects);
    if entries.is_empty() {
        push_warning(warnings, PdfWarning::MissingXref);
    }
    if !entries.is_empty() && damaged.is_empty() && !size_misses {
        return;
    }
    let rebuilt = rebuild_xref(objects);
    let listed: HashSet<u64> = entries
        .iter()
        .filter(|entry| !damaged.contains(&entry.number))
        .map(|entry| entry.number)
        .collect();
    let added = rebuilt
        .iter()
        .filter(|entry| !listed.contains(&entry.number))
        .count();
    entries.retain(|entry| !damaged.contains(&entry.number));
    entries.extend(
        rebuilt
            .into_iter()
            .filter(|entry| !listed.contains(&entry.number)),
    );
    entries.truncate(MAX_XREF_ENTRIES);
    if added > 0 {
        push_warning(warnings, PdfWarning::RebuiltXref { entries: added });
    }
    if let Some(highest) = objects.iter().map(|object| object.number).max() {
        let size = highest.saturating_add(1);
        let current = match trailer.get("Size") {
            Some(PdfValue::Integer(current)) if *current >= 0 => u64::try_from(*current).ok(),
            _ => None,
        };
        if current.is_none_or(|current| current < size) {
            let size = i64::try_from(size).unwrap_or(i64::MAX);
            trailer.set("Size".to_string(), PdfValue::Integer(size));
        }
    }
}

fn repair_root(objects: &[PdfObject], trailer: &mut PdfDict, warnings: &mut Vec<PdfWarning>) {
    let root_ok = trailer
        .get("Root")
        .and_then(|value| resolve_in_objects(objects, value))
        .and_then(|value| match value {
            PdfValue::Dict(dict) => Some(dict),
            PdfValue::Stream(stream) => Some(&stream.dict),
            _ => None,
        })
        .is_some_and(|dict| is_type(dict, "Catalog") || dict.get("Pages").is_some());
    if root_ok {
        return;
    }
    let had_root = trailer.get("Root").is_some();
    let catalog = objects
        .iter()
        .rev()
        .find(|object| matches!(&object.value, PdfValue::Dict(dict) if is_type(dict, "Catalog")))
        .or_else(|| {
            objects.iter().rev().find(
                |object| matches!(&object.value, PdfValue::Dict(dict) if dict.get("Pages").is_some()),
            )
        });
    if let Some(catalog) = catalog {
        trailer.set(
            "Root".to_string(),
            PdfValue::Reference {
                number: catalog.number,
                generation: catalog.generation,
            },
        );
    }
    push_warning(
        warnings,
        if had_root {
            PdfWarning::WrongRoot
        } else {
            PdfWarning::MissingRoot
        },
    );
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

fn parse_header(bytes: &[u8]) -> Result<(usize, String, bool), PdfError> {
    if bytes.is_empty() {
        return Err(PdfError::Empty);
    }
    let window = &bytes[..bytes.len().min(MAX_HEADER_SEARCH)];
    let offset = find_bytes(window, b"%PDF-").ok_or(PdfError::BadHeader)?;
    let mut pos = offset + b"%PDF-".len();
    let version_start = pos;
    while pos < bytes.len()
        && (bytes[pos].is_ascii_digit() || bytes[pos] == b'.')
        && pos - version_start < 8
    {
        pos += 1;
    }
    if pos == version_start {
        return Err(PdfError::BadHeader);
    }
    let version = latin1(&bytes[version_start..pos]);

    // The binary comment line is the header line's successor: `%` followed
    // by at least four bytes above 0x7F.
    let mut line_end = offset;
    while line_end < bytes.len() && !matches!(bytes[line_end], b'\r' | b'\n') {
        line_end += 1;
    }
    let mut next = line_end;
    while next < bytes.len() && matches!(bytes[next], b'\r' | b'\n') {
        next += 1;
    }
    let binary_comment = bytes.get(next) == Some(&b'%')
        && bytes
            .get(next + 1..next + 5)
            .is_some_and(|tail| tail.len() == 4 && tail.iter().all(|&byte| byte >= 0x80));
    Ok((offset, version, binary_comment))
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

/// The padding every legacy password is completed with (Algorithm 2, step a).
const PASSWORD_PADDING: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];
/// Password bytes the R5 and R6 handlers use; longer passwords are cut.
const MAX_PASSWORD: usize = 127;
/// Rounds of MD5 in the R3/R4 key derivation.
const R4_KEY_ROUNDS: usize = 50;
/// Rounds the R6 hash loop always runs.
const R6_MIN_ROUNDS: usize = 64;
/// Hard cap on the R6 hash loop; its own stop condition ends it earlier.
const MAX_R6_ROUNDS: usize = 1024;
/// Crypt filters read from one `/CF` dictionary.
const MAX_CRYPT_FILTERS: usize = 64;

fn pad_password(password: &[u8]) -> [u8; 32] {
    let mut padded = [0u8; 32];
    let taken = password.len().min(32);
    padded[..taken].copy_from_slice(&password[..taken]);
    padded[taken..].copy_from_slice(&PASSWORD_PADDING[..32 - taken]);
    padded
}

/// RC4 with `key`; the same operation encrypts and decrypts.
fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut state = [0u8; 256];
    for (index, byte) in state.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + usize::from(state[i]) + usize::from(key[i % key.len()])) & 0xFF;
        state.swap(i, j);
    }
    let mut output = Vec::with_capacity(data.len());
    let (mut i, mut j) = (0usize, 0usize);
    for &byte in data {
        i = (i + 1) & 0xFF;
        j = (j + usize::from(state[i])) & 0xFF;
        state.swap(i, j);
        let key_byte = state[(usize::from(state[i]) + usize::from(state[j])) & 0xFF];
        output.push(byte ^ key_byte);
    }
    output
}

/// SHA-384, which [`Algorithm`] does not offer, for the R6 hash loop.
fn sha384(data: &[u8]) -> Vec<u8> {
    Sha384::digest(data).to_vec()
}

/// The R6 hash (Algorithm 2.B): SHA-256 first, then a loop that re-encrypts
/// the password, hash and user entry with AES-128 and hashes the result with
/// SHA-256, SHA-384 or SHA-512 until the stop condition holds.
fn r6_hash(password: &[u8], salt: &[u8], user_entry: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(password.len() + salt.len() + user_entry.len());
    input.extend_from_slice(password);
    input.extend_from_slice(salt);
    input.extend_from_slice(user_entry);
    let mut k = Algorithm::Sha256.raw(&input);
    let unit_len = password.len() + k.len() + user_entry.len();
    let mut rounds = 0usize;
    loop {
        let mut k1 = Vec::with_capacity(unit_len.saturating_mul(64));
        for _ in 0..64 {
            k1.extend_from_slice(password);
            k1.extend_from_slice(&k);
            k1.extend_from_slice(user_entry);
        }
        let Ok(aes) = Aes::new(&k[..16]) else {
            return k[..32].to_vec();
        };
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&k[16..32]);
        if aes.encrypt_cbc(&iv, &mut k1).is_err() {
            return k[..32].to_vec();
        }
        // The first 16 bytes as a big-endian integer modulo 3; 256 is 1 mod 3,
        // so the byte sum has the same remainder.
        let selector = k1[..16]
            .iter()
            .map(|&byte| usize::from(byte))
            .sum::<usize>()
            % 3;
        k = match selector {
            0 => Algorithm::Sha256.raw(&k1),
            1 => sha384(&k1),
            _ => Algorithm::Sha512.raw(&k1),
        };
        rounds += 1;
        let last = usize::from(k1.last().copied().unwrap_or(0));
        if (rounds >= R6_MIN_ROUNDS && last <= rounds - 32) || rounds >= MAX_R6_ROUNDS {
            break;
        }
    }
    k.truncate(32);
    k
}

/// The key of one object (Algorithm 1): the file key extended with the
/// object and generation numbers, and `sAlT` for AES, then MD5.
fn object_key(file_key: &[u8], number: u64, generation: u16, method: PdfCryptMethod) -> Vec<u8> {
    match method {
        PdfCryptMethod::Identity => Vec::new(),
        PdfCryptMethod::Aes256 => file_key.to_vec(),
        PdfCryptMethod::Rc4 | PdfCryptMethod::Aes128 => {
            let mut material = file_key.to_vec();
            material.extend_from_slice(&(number as u32).to_le_bytes()[..3]);
            material.extend_from_slice(&generation.to_le_bytes());
            if method == PdfCryptMethod::Aes128 {
                material.extend_from_slice(b"sAlT");
            }
            let digest = Algorithm::Md5.raw(&material);
            digest[..(file_key.len() + 5).min(16)].to_vec()
        }
    }
}

/// AES-CBC with a 16-byte IV prefix and PKCS#7 padding.
fn decrypt_aes_cbc(key: &[u8], data: &[u8]) -> Result<Vec<u8>, PdfEncryptError> {
    if data.len() < 16 || !(data.len() - 16).is_multiple_of(16) {
        return Err(PdfEncryptError::CorruptData);
    }
    let aes = Aes::new(key).map_err(|_| PdfEncryptError::CorruptData)?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&data[..16]);
    let mut payload = data[16..].to_vec();
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    aes.decrypt_cbc(&iv, &mut payload)
        .map_err(|_| PdfEncryptError::CorruptData)?;
    let padding = usize::from(*payload.last().ok_or(PdfEncryptError::CorruptData)?);
    if padding == 0 || padding > 16 || padding > payload.len() {
        return Err(PdfEncryptError::CorruptData);
    }
    if payload[payload.len() - padding..]
        .iter()
        .any(|&byte| usize::from(byte) != padding)
    {
        return Err(PdfEncryptError::CorruptData);
    }
    payload.truncate(payload.len() - padding);
    Ok(payload)
}

fn decrypt_data(
    key: &[u8],
    method: PdfCryptMethod,
    data: &[u8],
) -> Result<Vec<u8>, PdfEncryptError> {
    match method {
        PdfCryptMethod::Identity => Ok(data.to_vec()),
        PdfCryptMethod::Rc4 => Ok(rc4(key, data)),
        PdfCryptMethod::Aes128 => {
            let mut short = [0u8; 16];
            let taken = key.len().min(16);
            short[..taken].copy_from_slice(&key[..taken]);
            decrypt_aes_cbc(&short, data)
        }
        PdfCryptMethod::Aes256 => {
            if key.len() != 32 {
                return Err(PdfEncryptError::BadEncryptDictionary("Length"));
            }
            decrypt_aes_cbc(key, data)
        }
    }
}

impl PdfEncryption {
    /// Derive and verify the file encryption key from a user or owner
    /// password.
    fn file_key(&self, id0: &[u8], password: &[u8]) -> Result<Vec<u8>, PdfEncryptError> {
        if self.version == 5 {
            self.file_key_aes256(password)
        } else {
            self.file_key_legacy(id0, password)
        }
    }

    fn key_len(&self) -> usize {
        (self.key_bits / 8).clamp(5, 16)
    }

    fn file_key_legacy(&self, id0: &[u8], password: &[u8]) -> Result<Vec<u8>, PdfEncryptError> {
        if let Some(key) = self.check_user_password(password, id0) {
            return Ok(key);
        }
        let recovered = self.user_password_from_owner(password);
        if let Some(key) = self.check_user_password(&recovered, id0) {
            return Ok(key);
        }
        Err(PdfEncryptError::WrongPassword)
    }

    /// Algorithm 2: MD5 over the padded password, O, P, the file ID and,
    /// for R4 with cleartext metadata, four 0xFF bytes; 50 more MD5 rounds
    /// for R3 and later.
    fn legacy_file_key(&self, password: &[u8], id0: &[u8]) -> Vec<u8> {
        let mut material = Vec::with_capacity(32 + self.owner_entry.len() + id0.len() + 8);
        material.extend_from_slice(&pad_password(password));
        material.extend_from_slice(self.owner_entry.get(..32).unwrap_or(&self.owner_entry));
        material.extend_from_slice(&(self.permissions as u32).to_le_bytes());
        material.extend_from_slice(id0);
        if self.revision >= 4 && !self.encrypt_metadata {
            material.extend_from_slice(&[0xFF; 4]);
        }
        let mut digest = Algorithm::Md5.raw(&material);
        let length = self.key_len();
        if self.revision >= 3 {
            for _ in 0..R4_KEY_ROUNDS {
                digest = Algorithm::Md5.raw(&digest[..length]);
            }
        }
        digest[..length].to_vec()
    }

    /// The U value (Algorithms 4 and 5) a key would produce, for comparison
    /// with the dictionary's `/U`.
    fn legacy_user_entry(&self, key: &[u8], id0: &[u8]) -> Vec<u8> {
        if self.revision == 2 {
            return rc4(key, &PASSWORD_PADDING);
        }
        let mut material = Vec::with_capacity(32 + id0.len());
        material.extend_from_slice(&PASSWORD_PADDING);
        material.extend_from_slice(id0);
        let digest = Algorithm::Md5.raw(&material);
        let mut value = rc4(key, &digest);
        for round in 1..=19u8 {
            let round_key: Vec<u8> = key.iter().map(|byte| byte ^ round).collect();
            value = rc4(&round_key, &value);
        }
        value
    }

    fn check_user_password(&self, password: &[u8], id0: &[u8]) -> Option<Vec<u8>> {
        let key = self.legacy_file_key(password, id0);
        let computed = self.legacy_user_entry(&key, id0);
        let compare = if self.revision == 2 { 32 } else { 16 };
        if computed.len() < compare || self.user_entry.len() < compare {
            return None;
        }
        if computed[..compare] == self.user_entry[..compare] {
            Some(key)
        } else {
            None
        }
    }

    /// Recover the padded user password from `/O` with the owner password.
    fn user_password_from_owner(&self, owner_password: &[u8]) -> Vec<u8> {
        let mut digest = Algorithm::Md5.raw(&pad_password(owner_password));
        if self.revision >= 3 {
            for _ in 0..R4_KEY_ROUNDS {
                digest = Algorithm::Md5.raw(&digest);
            }
        }
        let key = &digest[..self.key_len().min(digest.len())];
        let mut value = self
            .owner_entry
            .get(..32)
            .unwrap_or(&self.owner_entry)
            .to_vec();
        if self.revision == 2 {
            return rc4(key, &value);
        }
        for round in (0..=19u8).rev() {
            let round_key: Vec<u8> = key.iter().map(|byte| byte ^ round).collect();
            value = rc4(&round_key, &value);
        }
        value
    }

    /// The R5/R6 password hash, with the user entry mixed in for the owner
    /// password.
    fn password_hash(&self, password: &[u8], salt: &[u8], user_entry: &[u8]) -> Vec<u8> {
        if self.revision >= 6 {
            return r6_hash(password, salt, user_entry);
        }
        let mut input = Vec::with_capacity(password.len() + salt.len() + user_entry.len());
        input.extend_from_slice(password);
        input.extend_from_slice(salt);
        input.extend_from_slice(user_entry);
        Algorithm::Sha256.raw(&input)
    }

    /// Algorithm 3.2a: check the user entry, then the owner entry, and
    /// unwrap the file key from `/UE` or `/OE`.
    fn file_key_aes256(&self, password: &[u8]) -> Result<Vec<u8>, PdfEncryptError> {
        let password = &password[..password.len().min(MAX_PASSWORD)];
        let user = self
            .user_entry
            .get(..48)
            .ok_or(PdfEncryptError::BadEncryptDictionary("U"))?;
        let owner = self
            .owner_entry
            .get(..48)
            .ok_or(PdfEncryptError::BadEncryptDictionary("O"))?;
        if self.password_hash(password, &user[32..40], &[]).as_slice() == &user[..32] {
            let intermediate = self.password_hash(password, &user[40..48], &[]);
            return self.unwrap_file_key(&intermediate, &self.user_encrypted_key, "UE");
        }
        if self
            .password_hash(password, &owner[32..40], user)
            .as_slice()
            == &owner[..32]
        {
            let intermediate = self.password_hash(password, &owner[40..48], user);
            return self.unwrap_file_key(&intermediate, &self.owner_encrypted_key, "OE");
        }
        Err(PdfEncryptError::WrongPassword)
    }

    fn unwrap_file_key(
        &self,
        intermediate: &[u8],
        encrypted: &[u8],
        entry: &'static str,
    ) -> Result<Vec<u8>, PdfEncryptError> {
        if intermediate.len() != 32 || encrypted.len() != 32 {
            return Err(PdfEncryptError::BadEncryptDictionary(entry));
        }
        let aes =
            Aes::new(intermediate).map_err(|_| PdfEncryptError::BadEncryptDictionary(entry))?;
        let mut key = encrypted.to_vec();
        aes.decrypt_cbc(&[0u8; 16], &mut key)
            .map_err(|_| PdfEncryptError::BadEncryptDictionary(entry))?;
        Ok(key)
    }
}

/// The method a named crypt filter selects.
fn crypt_filter_named(
    name: &str,
    filters: &[(String, PdfCryptMethod)],
) -> Result<PdfCryptMethod, PdfEncryptError> {
    if name == "Identity" {
        return Ok(PdfCryptMethod::Identity);
    }
    filters
        .iter()
        .find(|(filter, _)| filter == name)
        .map(|(_, method)| *method)
        .ok_or(PdfEncryptError::BadEncryptDictionary("CF"))
}

impl Pdf {
    fn parse_encryption(&self) -> Result<PdfEncryption, PdfEncryptError> {
        let encrypt = self
            .trailer
            .get("Encrypt")
            .ok_or(PdfEncryptError::NotEncrypted)?;
        let dict = self
            .resolve_dict(encrypt)
            .ok_or(PdfEncryptError::BadEncryptDictionary("Encrypt"))?;
        let filter = match dict.get("Filter").and_then(|value| self.resolve(value)) {
            Some(PdfValue::Name(name)) => name.clone(),
            None => "Standard".to_string(),
            Some(_) => return Err(PdfEncryptError::BadEncryptDictionary("Filter")),
        };
        if filter != "Standard" {
            return Err(PdfEncryptError::UnsupportedHandler(filter));
        }
        let version = self
            .encryption_integer(dict, "V")?
            .ok_or(PdfEncryptError::BadEncryptDictionary("V"))?;
        if !matches!(version, 1 | 2 | 4 | 5) {
            return Err(PdfEncryptError::UnsupportedVersion(version));
        }
        let revision = self
            .encryption_integer(dict, "R")?
            .ok_or(PdfEncryptError::BadEncryptDictionary("R"))?;
        if !(2..=6).contains(&revision) {
            return Err(PdfEncryptError::UnsupportedRevision(revision));
        }
        let owner_entry = self
            .encryption_bytes(dict, "O")?
            .ok_or(PdfEncryptError::BadEncryptDictionary("O"))?;
        let user_entry = self
            .encryption_bytes(dict, "U")?
            .ok_or(PdfEncryptError::BadEncryptDictionary("U"))?;
        let permissions = self
            .encryption_integer(dict, "P")?
            .ok_or(PdfEncryptError::BadEncryptDictionary("P"))? as i32;
        let encrypt_metadata = match dict
            .get("EncryptMetadata")
            .and_then(|value| self.resolve(value))
        {
            Some(PdfValue::Boolean(flag)) => *flag,
            _ => true,
        };
        // The V1 and V2 handlers have no metadata exemption.
        let encrypt_metadata = encrypt_metadata || version < 4;
        let declared = self.encryption_integer(dict, "Length")?;
        let key_bits = match version {
            1 => 40usize,
            5 => 256usize,
            _ => {
                let bits = match declared {
                    Some(bits) => bits,
                    None if version == 4 => self
                        .crypt_filter_length(dict, "StmF")?
                        .map(|bytes| bytes.saturating_mul(8))
                        .unwrap_or(128),
                    None => 40,
                };
                if bits < 40 || bits % 8 != 0 {
                    return Err(PdfEncryptError::BadEncryptDictionary("Length"));
                }
                usize::try_from(bits.min(128)).unwrap_or(40)
            }
        };
        let mut crypt_filters: Vec<(String, PdfCryptMethod)> = Vec::new();
        if let Some(cf) = dict.get("CF").and_then(|value| self.resolve_dict(value)) {
            for (name, value) in cf.entries().iter().take(MAX_CRYPT_FILTERS) {
                let Some(entry) = self.resolve_dict(value) else {
                    continue;
                };
                let method = self.crypt_filter_method(entry)?;
                crypt_filters.push((name.clone(), method));
            }
        }
        let (string_method, stream_method, embedded_file_method) = if version <= 2 {
            (
                PdfCryptMethod::Rc4,
                PdfCryptMethod::Rc4,
                PdfCryptMethod::Rc4,
            )
        } else {
            let identity = PdfCryptMethod::Identity;
            let string_method = self.named_crypt_filter(dict, "StrF", &crypt_filters, identity)?;
            let stream_method = self.named_crypt_filter(dict, "StmF", &crypt_filters, identity)?;
            let embedded_file_method =
                self.named_crypt_filter(dict, "EFF", &crypt_filters, stream_method)?;
            let normalize = |method: PdfCryptMethod| match (version, method) {
                // V5 is defined for AES-256; some producers still write AESV2.
                (5, PdfCryptMethod::Aes128) => PdfCryptMethod::Aes256,
                (_, method) => method,
            };
            (
                normalize(string_method),
                normalize(stream_method),
                normalize(embedded_file_method),
            )
        };
        if version == 5
            && [string_method, stream_method, embedded_file_method].contains(&PdfCryptMethod::Rc4)
        {
            return Err(PdfEncryptError::UnsupportedCryptFilter("V2".to_string()));
        }
        let (owner_encrypted_key, user_encrypted_key) = if version == 5 {
            (
                self.encryption_bytes(dict, "OE")?
                    .ok_or(PdfEncryptError::BadEncryptDictionary("OE"))?,
                self.encryption_bytes(dict, "UE")?
                    .ok_or(PdfEncryptError::BadEncryptDictionary("UE"))?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        Ok(PdfEncryption {
            version,
            revision,
            key_bits,
            permissions,
            encrypt_metadata,
            string_method,
            stream_method,
            embedded_file_method,
            owner_entry,
            user_entry,
            owner_encrypted_key,
            user_encrypted_key,
            crypt_filters,
        })
    }

    fn encryption_integer(
        &self,
        dict: &PdfDict,
        key: &'static str,
    ) -> Result<Option<i64>, PdfEncryptError> {
        match dict.get(key) {
            None => Ok(None),
            Some(value) => match self.resolve(value) {
                Some(PdfValue::Integer(number)) => Ok(Some(*number)),
                Some(PdfValue::Real(number)) => Ok(Some(*number as i64)),
                _ => Err(PdfEncryptError::BadEncryptDictionary(key)),
            },
        }
    }

    fn encryption_bytes(
        &self,
        dict: &PdfDict,
        key: &'static str,
    ) -> Result<Option<Vec<u8>>, PdfEncryptError> {
        match dict.get(key) {
            None => Ok(None),
            Some(value) => match self.resolve(value) {
                Some(PdfValue::String(bytes)) => Ok(Some(bytes.clone())),
                _ => Err(PdfEncryptError::BadEncryptDictionary(key)),
            },
        }
    }

    fn crypt_filter_method(&self, entry: &PdfDict) -> Result<PdfCryptMethod, PdfEncryptError> {
        let cfm = match entry.get("CFM").and_then(|value| self.resolve(value)) {
            Some(PdfValue::Name(name)) => name.clone(),
            None => return Ok(PdfCryptMethod::Identity),
            Some(_) => return Err(PdfEncryptError::BadEncryptDictionary("CFM")),
        };
        match cfm.as_str() {
            "None" => Ok(PdfCryptMethod::Identity),
            "V2" => Ok(PdfCryptMethod::Rc4),
            "AESV2" => Ok(PdfCryptMethod::Aes128),
            "AESV3" => Ok(PdfCryptMethod::Aes256),
            other => Err(PdfEncryptError::UnsupportedCryptFilter(other.to_string())),
        }
    }

    fn named_crypt_filter(
        &self,
        dict: &PdfDict,
        key: &'static str,
        filters: &[(String, PdfCryptMethod)],
        default: PdfCryptMethod,
    ) -> Result<PdfCryptMethod, PdfEncryptError> {
        let name = match dict.get(key).and_then(|value| self.resolve(value)) {
            Some(PdfValue::Name(name)) => name.as_str(),
            None => return Ok(default),
            Some(_) => return Err(PdfEncryptError::BadEncryptDictionary(key)),
        };
        crypt_filter_named(name, filters)
    }

    fn crypt_filter_length(
        &self,
        dict: &PdfDict,
        key: &str,
    ) -> Result<Option<i64>, PdfEncryptError> {
        let Some(cf) = dict.get("CF").and_then(|value| self.resolve_dict(value)) else {
            return Ok(None);
        };
        let Some(name) = dict
            .get(key)
            .and_then(|value| self.resolve(value))
            .and_then(PdfValue::as_name)
        else {
            return Ok(None);
        };
        let Some(entry) = cf.get(name).and_then(|value| self.resolve_dict(value)) else {
            return Ok(None);
        };
        match entry.get("Length").and_then(|value| self.resolve(value)) {
            Some(PdfValue::Integer(bytes)) if *bytes > 0 => Ok(Some(*bytes)),
            _ => Ok(None),
        }
    }

    fn file_id(&self) -> Vec<u8> {
        match self.trailer.get("ID").and_then(|value| self.resolve(value)) {
            Some(PdfValue::Array(items)) => match items.first() {
                Some(PdfValue::String(bytes)) => bytes.clone(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn decrypt_object(
        &self,
        encryption: &PdfEncryption,
        file_key: &[u8],
        object: &mut PdfObject,
    ) -> Result<(), PdfEncryptError> {
        let number = object.number;
        let generation = object.generation;
        match &mut object.value {
            PdfValue::Stream(stream) => {
                // Cross-reference streams are never encrypted.
                if is_type(&stream.dict, "XRef") {
                    return Ok(());
                }
                let crypt_filter = self.take_crypt_filter(&mut stream.dict)?;
                self.decrypt_dict(encryption, file_key, number, generation, &mut stream.dict)?;
                let method = match crypt_filter {
                    Some(name) => crypt_filter_named(&name, &encryption.crypt_filters)?,
                    None if is_type(&stream.dict, "EmbeddedFile") => {
                        encryption.embedded_file_method
                    }
                    None => encryption.stream_method,
                };
                if is_type(&stream.dict, "Metadata") && !encryption.encrypt_metadata {
                    return Ok(());
                }
                decrypt_in_place(file_key, number, generation, method, &mut stream.data)
            }
            PdfValue::Dict(dict) => {
                self.decrypt_dict(encryption, file_key, number, generation, dict)
            }
            value => self.decrypt_value(encryption, file_key, number, generation, value),
        }
    }

    fn decrypt_value(
        &self,
        encryption: &PdfEncryption,
        file_key: &[u8],
        number: u64,
        generation: u16,
        value: &mut PdfValue,
    ) -> Result<(), PdfEncryptError> {
        match value {
            PdfValue::String(bytes) => decrypt_in_place(
                file_key,
                number,
                generation,
                encryption.string_method,
                bytes,
            ),
            PdfValue::Array(items) => {
                for item in items {
                    self.decrypt_value(encryption, file_key, number, generation, item)?;
                }
                Ok(())
            }
            PdfValue::Dict(dict) => {
                self.decrypt_dict(encryption, file_key, number, generation, dict)
            }
            _ => Ok(()),
        }
    }

    fn decrypt_dict(
        &self,
        encryption: &PdfEncryption,
        file_key: &[u8],
        number: u64,
        generation: u16,
        dict: &mut PdfDict,
    ) -> Result<(), PdfEncryptError> {
        for (_, value) in dict.entries.iter_mut() {
            self.decrypt_value(encryption, file_key, number, generation, value)?;
        }
        Ok(())
    }

    /// The crypt filter named by a stream's explicit `/Crypt` filter, if any.
    /// The `/Crypt` entry and its `/DecodeParms` are dropped from the chain so
    /// the remaining filters decode the decrypted data.
    fn take_crypt_filter(&self, dict: &mut PdfDict) -> Result<Option<String>, PdfEncryptError> {
        let filter = match dict.get("Filter") {
            Some(value) => match self.resolve(value) {
                Some(value) => value.clone(),
                None => return Ok(None),
            },
            None => return Ok(None),
        };
        let index = match &filter {
            PdfValue::Name(name) if name == "Crypt" => 0,
            PdfValue::Array(items) => match items.iter().position(
                |item| matches!(self.resolve(item), Some(PdfValue::Name(name)) if name == "Crypt"),
            ) {
                Some(index) => index,
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
        let parms = match dict
            .get("DecodeParms")
            .and_then(|value| self.resolve(value))
        {
            Some(PdfValue::Dict(parms)) if index == 0 => Some(parms),
            Some(PdfValue::Array(items)) => {
                items.get(index).and_then(|item| match self.resolve(item) {
                    Some(PdfValue::Dict(parms)) => Some(parms),
                    _ => None,
                })
            }
            _ => None,
        };
        let name = parms
            .and_then(|parms| parms.get("Name"))
            .and_then(|value| self.resolve(value))
            .and_then(PdfValue::as_name)
            .unwrap_or("Identity")
            .to_string();
        match filter {
            PdfValue::Name(_) => {
                dict.entries.retain(|(key, _)| key != "Filter");
            }
            PdfValue::Array(mut items) => {
                if index < items.len() {
                    items.remove(index);
                }
                let value = if items.len() == 1 {
                    items[0].clone()
                } else {
                    PdfValue::Array(items)
                };
                dict.set("Filter".to_string(), value);
            }
            _ => return Ok(Some(name)),
        }
        let parms = dict.get("DecodeParms").map(|value| {
            self.resolve(value)
                .cloned()
                .unwrap_or_else(|| value.clone())
        });
        match parms {
            Some(PdfValue::Array(mut items)) => {
                if index < items.len() {
                    items.remove(index);
                }
                dict.set("DecodeParms".to_string(), PdfValue::Array(items));
            }
            Some(PdfValue::Dict(_)) if index == 0 => {
                dict.entries.retain(|(key, _)| key != "DecodeParms");
            }
            _ => {}
        }
        Ok(Some(name))
    }
}

fn decrypt_in_place(
    file_key: &[u8],
    number: u64,
    generation: u16,
    method: PdfCryptMethod,
    data: &mut Vec<u8>,
) -> Result<(), PdfEncryptError> {
    if method == PdfCryptMethod::Identity || data.is_empty() {
        return Ok(());
    }
    if data.len() > MAX_STREAM_BYTES {
        return Err(PdfEncryptError::LimitExceeded {
            limit: MAX_STREAM_BYTES,
        });
    }
    let key = object_key(file_key, number, generation, method);
    *data = decrypt_data(&key, method, data)?;
    Ok(())
}
