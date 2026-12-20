//! WinHex-compatible programmatic API over the document model.
//!
//! The surface follows the `whxapi` DLL as documented by WinHex and wrapped by
//! `kcherenkov/WinHex`: [`WinHexApi::init`], [`WinHexApi::open`],
//! [`WinHexApi::read`], [`WinHexApi::find`], [`WinHexApi::convert`] and the
//! rest keep WinHex's semantics, while the C out-parameters become Rust
//! return values. Several files stay open at once, each with its own position
//! and block; [`WinHexApi::next_obj`] cycles the active one.
//!
//! This implementation is self-contained where the reference API needs the
//! WinHex application. There is no evaluation mode, so [`WinHexApi::init`]
//! always answers 1, and the `InPlace` and `Image` open flags are accepted but
//! have no effect (`ReadOnly` is honoured). The clipboard is an internal
//! buffer, filled by [`WinHexApi::copy`] and [`WinHexApi::cut`] and readable
//! through [`WinHexApi::clipboard`]; `paste` and `write_clipboard` take the
//! bytes to put into the file as an argument.
//!
//! Every method that returns `false` leaves a description in
//! [`WinHexApi::get_last_error`]. The `Option` accessors return `None` when the
//! API is not initialized or no file is open.
//!
//! # Typed facade
//!
//! The same operations are also available in typed form:
//! [`WinHexApi::read_block`], [`WinHexApi::write_block`],
//! [`WinHexApi::get_position`]/[`WinHexApi::set_position`],
//! [`WinHexApi::get_selection`]/[`WinHexApi::set_selection`],
//! [`WinHexApi::search`]/[`WinHexApi::search_all`], [`WinHexApi::checksum`],
//! [`WinHexApi::convert_data`], [`WinHexApi::message`],
//! [`WinHexApi::set_clipboard`] and [`WinHexApi::get_file_info`]. They return
//! [`Result`] with a typed [`WinHexError`], bounds-check every offset, and
//! record each call in [`WinHexApi::call_log`].
//!
//! The `WHX_` calls themselves are available in typed form too:
//! [`WinHexApi::get_byte`]/[`WinHexApi::set_byte`],
//! [`WinHexApi::get_block`], [`WinHexApi::get_current_document_info`],
//! [`WinHexApi::find_first`]/[`WinHexApi::find_next`],
//! [`WinHexApi::replace_all`], [`WinHexApi::get_checksum`],
//! [`WinHexApi::get_string`]/[`WinHexApi::set_string`],
//! [`WinHexApi::get_file_size`],
//! [`WinHexApi::get_edit_mode`]/[`WinHexApi::set_edit_mode`],
//! [`WinHexApi::save_file`], [`WinHexApi::undo`]/[`WinHexApi::redo`],
//! [`WinHexApi::get_selection_size`],
//! [`WinHexApi::cut_to_clipboard`]/[`WinHexApi::copy_to_clipboard`]/
//! [`WinHexApi::paste_from_clipboard`] and [`WinHexApi::get_version`].
//! [`EditMode`] decides whether the typed byte edits overwrite or insert.
//!
//! # Search options
//!
//! [`FindOptions`] carries WinHex's flags. Matching is done here rather than
//! through [`crate::search`] because WinHex combines byte wildcards (`?`
//! stands for one byte) with case folding, whole words, a block restriction
//! and Unicode expansion, which no single [`crate::search::Pattern`] models.
//! `Unicode` matches the needle as UTF-16LE Latin-1 text: each byte `b`
//! becomes `b, 0`, and `?` still matches one byte. `SaveAllPos` stores every
//! match of the last search in [`WinHexApi::saved_positions`].
//!
//! [`WinHexApi::find`] returns whether a match was found, while the native
//! `WHX_Find` bool only reports that the search completed;
//! [`WinHexApi::was_found`] carries the match result in both cases.
//!
//! # Encryption
//!
//! `encrypt`/`decrypt` use the 128-bit Pukall Cipher 1 (PC1), the legacy
//! algorithm behind WinHex's encryption. As in WinHex, the 1-16 byte key is
//! digested with PSCHF under WinHex's fixed key to obtain the actual PC1
//! key, so the output interoperates with WinHex's Encrypt/Decrypt command.

use crate::app::{MAX_DEVICE_BYTES, is_pseudo_path};
use crate::checksums;
use crate::document::Document;
use crate::encoding::{self, TextEncoding};
use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

pub use crate::checksums::Algorithm as ChecksumAlgorithm;

/// Largest string [`WinHexApi::get_string`] decodes and
/// [`WinHexApi::set_string`] encodes. Keeps a hostile or accidental length
/// from turning into an unbounded allocation.
pub const MAX_STRING_BYTES: usize = 64 * 1024 * 1024;

/// `WHX_OpenEx` flag: open read-only instead of the default edit mode.
pub const OPEN_READ_ONLY: i32 = 0x0001;
/// `WHX_OpenEx` flag: in-place editing. Accepted, but there are no temporary
/// files to bypass in this implementation, so it has no effect.
pub const OPEN_IN_PLACE: i32 = 0x0002;
/// `WHX_OpenEx` flag: treat the file as an image. Accepted and ignored; image
/// formats are handled by the caller.
pub const OPEN_IMAGE: i32 = 0x0004;

/// API state as reported by [`WinHexApi::get_status`], using the numeric codes
/// [`WinHexApi::init`] returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum WinHexStatus {
    /// No successful [`WinHexApi::init`] yet.
    NotInitialized = 0,
    /// Initialized and fully usable.
    Ready = 1,
    /// Initialized in evaluation mode. This implementation is never limited,
    /// so it never reports this state, but the value is kept for callers that
    /// switch on WinHex's codes.
    Evaluation = 2,
}

impl WinHexStatus {
    /// The numeric code WinHex uses.
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// The values `WHX_GetStatus` reports through its out-parameters, adapted to
/// Rust.
///
/// There is no WinHex installation behind this API, so
/// [`install_path`](Self::install_path) is always `None`; the version fields
/// describe this library instead of WinHex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinHexStatusInfo {
    /// WinHex's installation directory. Always `None`: this is not WinHex.
    pub install_path: Option<String>,
    /// Major version of the library implementing the API.
    pub version: i32,
    /// Minor version of the library implementing the API.
    pub sub_version: i32,
}

/// Version of the library answering the API, as [`WinHexApi::get_version`]
/// reports it. Parsed from the crate version; unparsable parts become 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApiVersion {
    pub major: i32,
    pub minor: i32,
    pub patch: i32,
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Typed error of the `Result`-based API calls.
///
/// The older `bool`-returning calls keep WinHex's convention of a message in
/// [`WinHexApi::get_last_error`]; the typed calls return this instead and also
/// store it in [`WinHexApi::last_error_kind`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WinHexError {
    /// [`WinHexApi::init`] has not succeeded.
    NotInitialized,
    /// No file or disk is open.
    NoActiveObject,
    /// A range is not fully inside the active file. A `length` of 0 means a
    /// single offset was outside it.
    OutOfBounds { offset: u64, length: u64, size: u64 },
    /// The active file is opened read-only.
    ReadOnly,
    /// An argument is malformed or unsupported.
    InvalidArgument(String),
    /// The searched data is not in the active file.
    NotFound,
    /// An operating-system error.
    Io(String),
}

impl fmt::Display for WinHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WinHexError::NotInitialized => write!(f, "the API is not initialized"),
            WinHexError::NoActiveObject => write!(f, "no file or disk is open"),
            WinHexError::OutOfBounds {
                offset,
                length,
                size,
            } => {
                if *length == 0 {
                    write!(f, "offset {offset} is past the end of the {size}-byte file")
                } else {
                    write!(
                        f,
                        "range {offset}..{} ({length} byte(s)) is outside the {size}-byte file",
                        offset.saturating_add(*length)
                    )
                }
            }
            WinHexError::ReadOnly => write!(f, "the active file is read-only"),
            WinHexError::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            WinHexError::NotFound => write!(f, "pattern not found"),
            WinHexError::Io(message) => write!(f, "I/O error: {message}"),
        }
    }
}

impl std::error::Error for WinHexError {}

/// One call of the typed API surface, kept in [`WinHexApi::call_log`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRecord {
    /// Name of the method, e.g. `"read_block"`.
    pub call: &'static str,
    /// One-line rendering of the arguments.
    pub arguments: String,
    /// `Ok` or the typed error the call returned.
    pub result: Result<(), WinHexError>,
}

/// An inclusive byte selection, WinHex's block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub start: u64,
    pub end: u64,
}

impl Selection {
    /// A selection from two offsets in either order.
    pub fn new(start: u64, end: u64) -> Self {
        Self {
            start: start.min(end),
            end: start.max(end),
        }
    }

    /// Number of selected bytes, saturating at `u64::MAX`.
    #[allow(clippy::len_without_is_empty)] // a selection is never empty
    pub fn len(self) -> u64 {
        self.end.saturating_sub(self.start).saturating_add(1)
    }

    pub fn contains(self, offset: u64) -> bool {
        offset >= self.start && offset <= self.end
    }
}

/// How typed edits change the active file, WinHex's edit mode.
///
/// [`WinHexApi::set_byte`] and [`WinHexApi::set_string`] honour it;
/// the `bool`-returning [`WinHexApi::write`] and the typed
/// [`WinHexApi::write_block`] always overwrite, as they did before the mode
/// existed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EditMode {
    /// Replace the bytes at the offset.
    #[default]
    Overwrite,
    /// Insert before the byte at the offset, shifting the rest of the file.
    Insert,
}

impl EditMode {
    /// Both modes, in WinHex's order.
    pub const ALL: [EditMode; 2] = [EditMode::Overwrite, EditMode::Insert];

    /// Short lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            EditMode::Overwrite => "overwrite",
            EditMode::Insert => "insert",
        }
    }

    /// The numeric code WinHex uses: 0 overwrite, 1 insert.
    pub fn code(self) -> i32 {
        match self {
            EditMode::Overwrite => 0,
            EditMode::Insert => 1,
        }
    }

    /// The mode for a WinHex code, `None` for anything outside 0..=1.
    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(EditMode::Overwrite),
            1 => Some(EditMode::Insert),
            _ => None,
        }
    }
}

/// Metadata of the active file, as [`WinHexApi::get_file_info`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// Base name, or `"untitled"` without a path.
    pub name: String,
    /// Full path, when the document has one.
    pub path: Option<PathBuf>,
    pub size: u64,
    pub read_only: bool,
    /// Whether the document has unsaved changes.
    pub dirty: bool,
    pub position: u64,
    /// The selection (block), inclusive.
    pub selection: Option<Selection>,
    /// Index of the active object and how many are open.
    pub object_index: usize,
    pub object_count: usize,
}

/// A data format WinHex's Convert call understands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataFormat {
    Binary,
    HexAscii,
    Base64,
    Ansi,
    Ebcdic,
    Ibm,
}

impl DataFormat {
    /// Every format supported by [`WinHexApi::convert_data`].
    pub const ALL: [DataFormat; 6] = [
        DataFormat::Binary,
        DataFormat::HexAscii,
        DataFormat::Base64,
        DataFormat::Ansi,
        DataFormat::Ebcdic,
        DataFormat::Ibm,
    ];

    /// The name WinHex uses for the format.
    pub fn name(self) -> &'static str {
        match self {
            DataFormat::Binary => "Binary",
            DataFormat::HexAscii => "HexASCII",
            DataFormat::Base64 => "Base64",
            DataFormat::Ansi => "ANSI",
            DataFormat::Ebcdic => "EBCDIC",
            DataFormat::Ibm => "IBM",
        }
    }

    /// Parse a format name, case-insensitively.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "binary" => Some(DataFormat::Binary),
            "hexascii" | "hex" => Some(DataFormat::HexAscii),
            "base64" => Some(DataFormat::Base64),
            "ansi" => Some(DataFormat::Ansi),
            "ebcdic" => Some(DataFormat::Ebcdic),
            "ibm" => Some(DataFormat::Ibm),
            _ => None,
        }
    }
}

/// Options for [`WinHexApi::find`] and [`WinHexApi::replace`], matching the
/// strings WinHex accepts (`"MatchCase"`, `"MatchWord"`, `"Down"`, `"Up"`,
/// `"BlockOnly"`, `"SaveAllPos"`, `"Wildcards"`, `"Unicode"`).
///
/// The default searches the whole file top-down, case-insensitively, without
/// wildcards or Unicode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FindOptions {
    pub match_case: bool,
    pub match_word: bool,
    pub down: bool,
    pub up: bool,
    pub block_only: bool,
    pub save_all_pos: bool,
    pub wildcards: bool,
    pub unicode: bool,
}

/// One open file, with its own position and block.
#[derive(Debug, Default)]
struct ApiObject {
    doc: Document,
    /// Current position, kept in `0..=doc.len()`.
    pos: u64,
    /// Inclusive block borders, normalized low..=high.
    block: Option<(u64, u64)>,
    /// Start of the last match, so a repeated find skips it.
    last_match: Option<u64>,
    /// Overwrite or insert for the next typed byte edit.
    edit_mode: EditMode,
}

/// A byte of a compiled search needle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NeedleByte {
    /// The wildcard `?`: any byte.
    Any,
    Literal(u8),
}

/// State of the WinHex-compatible API.
///
/// ```no_run
/// use hexcraft::winhex_api::WinHexApi;
///
/// let mut api = WinHexApi::new();
/// assert_eq!(api.init(1), 1);
/// assert!(api.open("/tmp/example.bin"));
/// let mut buffer = [0u8; 4];
/// assert!(api.read(&mut buffer));
/// api.done();
/// ```
#[derive(Debug, Default)]
pub struct WinHexApi {
    initialized: bool,
    api_version: i32,
    objects: Vec<ApiObject>,
    active: usize,
    clipboard: Vec<u8>,
    last_error: String,
    feedback_level: i32,
    was_found: bool,
    was_found_ex: usize,
    saved_positions: Vec<u64>,
    /// Needle and options of the last [`WinHexApi::find_first`], for
    /// [`WinHexApi::find_next`].
    find_state: Option<(Vec<u8>, FindOptions)>,
    /// Calls of the typed surface, oldest first.
    call_log: Vec<CallRecord>,
    /// Typed error of the most recent failing typed call.
    last_error_kind: Option<WinHexError>,
    /// Message output of the typed surface.
    messages: Vec<String>,
}

impl WinHexApi {
    /// An uninitialized API. Call [`Self::init`] before using it.
    pub fn new() -> Self {
        Self::default()
    }

    // ----- lifecycle -----------------------------------------------------

    /// Initialize the API. `api_version` must be 1; the return value follows
    /// WinHex: 1 for success, -2 for a wrong API version. Calling it again
    /// while initialized is harmless and returns 1.
    pub fn init(&mut self, api_version: i32) -> i32 {
        if api_version != 1 {
            self.last_error = format!("unsupported API version {api_version}; expected 1");
            return -2;
        }
        self.initialized = true;
        self.api_version = api_version;
        1
    }

    /// Release everything: closes all files and forgets the clipboard and
    /// search state.
    pub fn done(&mut self) -> bool {
        self.objects.clear();
        self.active = 0;
        self.clipboard.clear();
        self.saved_positions.clear();
        self.was_found = false;
        self.was_found_ex = 0;
        self.find_state = None;
        self.feedback_level = 0;
        self.api_version = 0;
        self.call_log.clear();
        self.last_error_kind = None;
        self.messages.clear();
        self.initialized = false;
        true
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Current API state, with WinHex's numeric codes. For the installation
    /// path and version numbers `WHX_GetStatus` also reports, see
    /// [`Self::get_status_info`].
    pub fn get_status(&self) -> WinHexStatus {
        if self.initialized {
            WinHexStatus::Ready
        } else {
            WinHexStatus::NotInitialized
        }
    }

    /// The out-parameters of `WHX_GetStatus`: no installation path (this is
    /// not WinHex) and this library's own version from `CARGO_PKG_VERSION`,
    /// so a caller can tell what it is talking to. [`Self::get_status`] gives
    /// the initialization state.
    pub fn get_status_info(&self) -> WinHexStatusInfo {
        let (version, sub_version) = library_version();
        WinHexStatusInfo {
            install_path: None,
            version,
            sub_version,
        }
    }

    // ----- objects -------------------------------------------------------

    /// Open a file, making it the active object.
    pub fn open(&mut self, path: impl AsRef<Path>) -> bool {
        self.open_ex(path, 0)
    }

    /// Open a file with `WHX_OpenEx` flags ([`OPEN_READ_ONLY`],
    /// [`OPEN_IN_PLACE`], [`OPEN_IMAGE`]). Devices and pseudo files are read
    /// bounded and read-only, like the editor does.
    pub fn open_ex(&mut self, path: impl AsRef<Path>, param: i32) -> bool {
        if !self.ensure_init() {
            return false;
        }
        let path = path.as_ref();
        match load_path(path) {
            Ok((bytes, bounded)) => {
                let mut doc = Document::from_bytes(bytes);
                doc.set_path(Some(path.to_path_buf()));
                if bounded || param & OPEN_READ_ONLY != 0 {
                    doc.set_read_only(true);
                }
                self.push_object(ApiObject {
                    doc,
                    pos: 0,
                    block: None,
                    last_match: None,
                    edit_mode: EditMode::default(),
                });
                true
            }
            Err(error) => self.fail(format!("cannot open {}: {error}", path.display())),
        }
    }

    /// Create (or overwrite) a file of `size` zero bytes and open it. As in
    /// WinHex, `size` must be at least 1 and fit in an `int`.
    pub fn create(&mut self, path: impl AsRef<Path>, size: u64) -> bool {
        if !self.ensure_init() {
            return false;
        }
        if size == 0 || size > i32::MAX as u64 {
            return self.fail(format!(
                "WinHex cannot create a file of {size} bytes (allowed: 1..={})",
                i32::MAX
            ));
        }
        let path = path.as_ref();
        let Ok(len) = usize::try_from(size) else {
            return self.fail(format!(
                "cannot create a file of {size} bytes on this platform"
            ));
        };
        if is_pseudo_path(path) || std::fs::metadata(path).is_ok_and(|meta| !meta.is_file()) {
            return self.fail(format!("refusing to write to {}", path.display()));
        }
        let bytes = vec![0u8; len];
        if let Err(error) = crate::fileio::write_file(path, &bytes) {
            return self.fail(format!("cannot create {}: {error}", path.display()));
        }
        let mut doc = Document::from_bytes(bytes);
        doc.set_path(Some(path.to_path_buf()));
        self.push_object(ApiObject {
            doc,
            pos: 0,
            block: None,
            last_match: None,
            edit_mode: EditMode::default(),
        });
        true
    }

    /// Close the active file, discarding unsaved changes.
    pub fn close(&mut self) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        self.objects.remove(self.active);
        if self.objects.is_empty() {
            self.active = 0;
        } else if self.active >= self.objects.len() {
            self.active = self.objects.len() - 1;
        }
        true
    }

    /// Close every open file, discarding unsaved changes.
    pub fn close_all(&mut self) -> bool {
        if !self.ensure_init() {
            return false;
        }
        self.objects.clear();
        self.active = 0;
        true
    }

    /// Make the next open file active, cycling at the end.
    pub fn next_obj(&mut self) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        self.active = (self.active + 1) % self.objects.len();
        true
    }

    /// Save the active file under its current name.
    pub fn save(&mut self) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        let result = self.objects[self.active].doc.save();
        let name = self.objects[self.active].doc.file_name();
        match result {
            Ok(()) => true,
            Err(error) => self.fail(format!("cannot save {name}: {error}")),
        }
    }

    /// Save the active file under a new name, which becomes its name.
    pub fn save_as(&mut self, path: impl AsRef<Path>) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        let path = path.as_ref();
        if is_pseudo_path(path) || std::fs::metadata(path).is_ok_and(|meta| !meta.is_file()) {
            return self.fail(format!("refusing to write to {}", path.display()));
        }
        match self.objects[self.active].doc.save_as(path) {
            Ok(()) => true,
            Err(error) => self.fail(format!("cannot save as {}: {error}", path.display())),
        }
    }

    /// Save every open file that has changes. Read-only objects are skipped;
    /// the first failure is reported and the rest are still attempted.
    pub fn save_all(&mut self) -> bool {
        if !self.ensure_init() {
            return false;
        }
        let mut first_error: Option<String> = None;
        for object in &mut self.objects {
            if object.doc.is_read_only() {
                continue;
            }
            if let Err(error) = object.doc.save()
                && first_error.is_none()
            {
                first_error = Some(format!("cannot save {}: {error}", object.doc.file_name()));
            }
        }
        match first_error {
            Some(error) => self.fail(error),
            None => true,
        }
    }

    /// The number of open files.
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    // ----- position and data ---------------------------------------------

    /// Total size of the active file.
    pub fn size(&self) -> Option<u64> {
        self.active_object().map(|object| object.doc.len() as u64)
    }

    /// Alias of [`Self::size`] under the name `WHX_GetSize` uses.
    pub fn get_size(&self) -> Option<u64> {
        self.size()
    }

    /// Current position in the active file.
    pub fn current_pos(&self) -> Option<u64> {
        self.active_object().map(|object| object.pos)
    }

    /// Move the position to `offset`, which may be the end of the file.
    pub fn goto(&mut self, offset: i64) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if offset < 0 {
            return self.fail(format!("cannot go to negative offset {offset}"));
        }
        let offset = offset as u64;
        let len = self.objects[self.active].doc.len() as u64;
        if offset > len {
            return self.fail(format!(
                "offset {offset} is past the end of the file ({len} bytes)"
            ));
        }
        self.objects[self.active].pos = offset;
        true
    }

    /// Move the position by `distance` bytes, forward or backward.
    pub fn move_by(&mut self, distance: i64) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        let target = i128::from(self.objects[self.active].pos) + i128::from(distance);
        let len = i128::from(self.objects[self.active].doc.len() as u64);
        if target < 0 {
            return self.fail(format!(
                "cannot move {distance} bytes from the start of the file"
            ));
        }
        if target > len {
            return self.fail(format!(
                "cannot move {distance} bytes: past the end of the file"
            ));
        }
        self.objects[self.active].pos = target as u64;
        true
    }

    /// Read into `buffer` at the position, then advance by its length. Fails
    /// (without moving) when the file does not hold that many bytes.
    pub fn read(&mut self, buffer: &mut [u8]) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        let pos = self.objects[self.active].pos;
        let len = self.objects[self.active].doc.len() as u64;
        let count = buffer.len() as u64;
        if pos.checked_add(count).is_none_or(|end| end > len) {
            return self.fail(format!(
                "cannot read {count} byte(s) at offset {pos}: the file is {len} bytes"
            ));
        }
        let start = pos as usize;
        let end = start + buffer.len();
        buffer.copy_from_slice(&self.objects[self.active].doc.bytes()[start..end]);
        self.objects[self.active].pos = pos + count;
        true
    }

    /// Overwrite at the position (in overwrite mode), then advance by the
    /// length written. The file grows when writing past its end.
    pub fn write(&mut self, data: &[u8]) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        if data.is_empty() {
            return true;
        }
        let pos = self.objects[self.active].pos as usize;
        self.objects[self.active].doc.overwrite(pos, data);
        self.objects[self.active].pos += data.len() as u64;
        true
    }

    // ----- block and clipboard -------------------------------------------

    /// The active block as inclusive `(start, end)` offsets.
    pub fn block(&self) -> Option<(u64, u64)> {
        self.active_object().and_then(|object| object.block)
    }

    /// Set the block borders. `(-1, -1)` clears the block, as in WinHex.
    pub fn set_block(&mut self, ofs1: i64, ofs2: i64) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if ofs1 == -1 && ofs2 == -1 {
            self.objects[self.active].block = None;
            return true;
        }
        if ofs1 < 0 || ofs2 < 0 {
            return self.fail("block offsets must both be non-negative, or both -1 to clear");
        }
        let len = self.objects[self.active].doc.len() as u64;
        if len == 0 {
            return self.fail("cannot set a block in an empty file");
        }
        let (first, second) = (ofs1 as u64, ofs2 as u64);
        if first >= len || second >= len {
            return self.fail(format!(
                "block offset {} is past the end of the file ({len} bytes)",
                first.max(second)
            ));
        }
        self.objects[self.active].block = Some((first.min(second), first.max(second)));
        true
    }

    /// The internal clipboard, as filled by [`Self::copy`] and [`Self::cut`].
    pub fn clipboard(&self) -> &[u8] {
        &self.clipboard
    }

    /// Copy the block into the clipboard. Without a block, the byte at the
    /// position is copied, like WinHex's Edit > Copy.
    pub fn copy(&mut self) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        let bytes = {
            let object = &self.objects[self.active];
            match object.block {
                Some((start, end)) => {
                    Some(object.doc.bytes()[start as usize..=end as usize].to_vec())
                }
                None => object.doc.get(object.pos as usize).map(|byte| vec![byte]),
            }
        };
        match bytes {
            Some(bytes) => {
                self.clipboard = bytes;
                true
            }
            None => self.fail("no block is defined and the position is past the end of the file"),
        }
    }

    /// Write the block (or the byte at the position) to a new file, without
    /// touching the clipboard and without opening the file.
    pub fn copy_into_new_file(&mut self, path: impl AsRef<Path>) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        let bytes = {
            let object = &self.objects[self.active];
            match object.block {
                Some((start, end)) => {
                    Some(object.doc.bytes()[start as usize..=end as usize].to_vec())
                }
                None => object.doc.get(object.pos as usize).map(|byte| vec![byte]),
            }
        };
        let Some(bytes) = bytes else {
            return self.fail("no block is defined and the position is past the end of the file");
        };
        let path = path.as_ref();
        match crate::fileio::write_file(path, bytes) {
            Ok(()) => true,
            Err(error) => self.fail(format!("cannot write {}: {error}", path.display())),
        }
    }

    /// Cut the block out of the file and into the clipboard.
    pub fn cut(&mut self) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        let Some((start, end)) = self.objects[self.active].block else {
            return self.fail("no block is defined");
        };
        let bytes = self.objects[self.active].doc.bytes()[start as usize..=end as usize].to_vec();
        self.clipboard = bytes;
        self.delete_block(start, end)
    }

    /// Remove the block from the file, leaving the clipboard alone.
    pub fn remove(&mut self) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        let Some((start, end)) = self.objects[self.active].block else {
            return self.fail("no block is defined");
        };
        self.delete_block(start, end)
    }

    /// Insert `data` at the position, leaving the position unchanged. This is
    /// the `WHX_Paste` operation with the clipboard contents supplied by the
    /// caller.
    pub fn paste(&mut self, data: &[u8]) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if data.is_empty() {
            return self.fail("nothing to paste");
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        let pos = self.objects[self.active].pos as usize;
        self.objects[self.active].doc.insert(pos, data);
        let inserted = data.len() as u64;
        if let Some((start, end)) = &mut self.objects[self.active].block {
            if *start as usize >= pos {
                *start += inserted;
            }
            if *end as usize >= pos {
                *end += inserted;
            }
        }
        self.clamp_active();
        true
    }

    /// Overwrite at the position with `data`, leaving the position unchanged.
    /// This is `WHX_WriteClipboard` with the clipboard contents supplied by
    /// the caller.
    pub fn write_clipboard(&mut self, data: &[u8]) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        if data.is_empty() {
            return true;
        }
        let pos = self.objects[self.active].pos as usize;
        self.objects[self.active].doc.overwrite(pos, data);
        self.clamp_active();
        true
    }

    // ----- search --------------------------------------------------------

    /// Whether the last [`Self::find`] or [`Self::replace`] actually found
    /// the data.
    pub fn was_found(&self) -> bool {
        self.was_found
    }

    /// Number of occurrences found by [`Self::find`] (0 or 1) or replaced by
    /// [`Self::replace`].
    pub fn was_found_ex(&self) -> usize {
        self.was_found_ex
    }

    /// Match positions saved by the last search with `save_all_pos`, ascending.
    pub fn saved_positions(&self) -> &[u64] {
        &self.saved_positions
    }

    /// Find `needle` from the current position and move there on success.
    /// Returns whether a match was found; a repeated find skips the match the
    /// position already sits on.
    pub fn find(&mut self, needle: &[u8], options: &FindOptions) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        self.was_found = false;
        self.was_found_ex = 0;
        self.saved_positions.clear();
        if needle.is_empty() {
            return self.fail("the search pattern is empty");
        }
        let compiled = compile_needle(needle, options);
        let (base, end) = match self.search_window(options.block_only) {
            Ok(window) => window,
            Err(error) => return self.fail(error),
        };
        if end - base < compiled.len() {
            return self.not_found();
        }
        let last_start = end - compiled.len();

        if options.save_all_pos {
            let bytes = self.objects[self.active].doc.bytes();
            let positions: Vec<u64> = (base..=last_start)
                .filter(|&at| needle_matches(bytes, at, &compiled, options))
                .map(|at| at as u64)
                .collect();
            self.saved_positions = positions;
        }

        let pos = self.objects[self.active].pos as usize;
        let backward = options.up && !options.down;
        let last_match = self.objects[self.active].last_match;
        let forward_start = if backward {
            None
        } else {
            let mut start = pos.max(base);
            if last_match == Some(start as u64) {
                start += 1;
            }
            (start <= last_start).then_some(start)
        };
        let backward_start = if backward {
            let mut start = pos.min(last_start);
            if last_match == Some(start as u64) {
                start = match start.checked_sub(1) {
                    Some(previous) => previous,
                    None => return self.not_found(),
                };
            }
            (start >= base).then_some(start)
        } else {
            None
        };

        let hit = {
            let bytes = self.objects[self.active].doc.bytes();
            match (forward_start, backward_start) {
                (Some(start), _) => {
                    (start..=last_start).find(|&at| needle_matches(bytes, at, &compiled, options))
                }
                (_, Some(start)) => (base..=start)
                    .rev()
                    .find(|&at| needle_matches(bytes, at, &compiled, options)),
                _ => None,
            }
        };

        match hit {
            Some(at) => {
                let object = &mut self.objects[self.active];
                object.pos = at as u64;
                object.last_match = Some(at as u64);
                self.was_found = true;
                self.was_found_ex = 1;
                true
            }
            None => self.not_found(),
        }
    }

    /// Replace every occurrence of `needle` (searching from the start of the
    /// file, or of the block with `block_only`) and return the count.
    pub fn replace(&mut self, needle: &[u8], replacement: &[u8], options: &FindOptions) -> usize {
        if !self.ensure_init() || !self.ensure_active() {
            return 0;
        }
        self.was_found = false;
        self.was_found_ex = 0;
        self.saved_positions.clear();
        if needle.is_empty() {
            self.last_error = "the search pattern is empty".to_string();
            return 0;
        }
        if self.objects[self.active].doc.is_read_only() {
            self.last_error = "the active file is read-only".to_string();
            return 0;
        }
        let compiled = compile_needle(needle, options);
        let (base, end) = match self.search_window(options.block_only) {
            Ok(window) => window,
            Err(error) => {
                self.last_error = error;
                return 0;
            }
        };
        if end - base < compiled.len() {
            self.last_error = "pattern not found".to_string();
            return 0;
        }
        let last_start = end - compiled.len();

        let hits: Vec<usize> = {
            let bytes = self.objects[self.active].doc.bytes();
            let mut hits = Vec::new();
            let mut at = base;
            while at <= last_start {
                if needle_matches(bytes, at, &compiled, options) {
                    hits.push(at);
                    at += compiled.len();
                } else {
                    at += 1;
                }
            }
            hits
        };
        if hits.is_empty() {
            self.objects[self.active].last_match = None;
            self.last_error = "pattern not found".to_string();
            return 0;
        }
        let expanded = expand_replacement(replacement, options);
        let edits: Vec<(Range<usize>, Vec<u8>)> = hits
            .iter()
            .map(|&at| (at..at + compiled.len(), expanded.clone()))
            .collect();
        self.objects[self.active].doc.replace_many(&edits);
        self.objects[self.active].pos = hits[0] as u64;
        self.objects[self.active].last_match = Some(hits[0] as u64);
        self.was_found = true;
        self.was_found_ex = hits.len();
        self.clamp_active();
        hits.len()
    }

    // ----- conversion ----------------------------------------------------

    /// Convert the whole active file between WinHex formats.
    ///
    /// Supported pairs (case-insensitive): `Binary` <-> `HexASCII`,
    /// `HexASCII` <-> `Base64`, `Binary` <-> `Base64`, and `ANSI` <->
    /// `EBCDIC` (with `IBM` as an alias for `EBCDIC`). Anything else fails
    /// with a message in the last error.
    pub fn convert(&mut self, src_format: &str, dst_format: &str) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        let src = normalize_format(src_format);
        let dst = normalize_format(dst_format);
        let input = self.objects[self.active].doc.bytes().to_vec();
        let output = match convert_bytes(&src, &dst, &input) {
            Ok(output) => output,
            Err(error) => return self.fail(error),
        };
        let len = self.objects[self.active].doc.len();
        self.objects[self.active].doc.replace(0..len, &output);
        self.clamp_active();
        true
    }

    // ----- encryption ----------------------------------------------------

    /// Encrypt the file (or the block) with WinHex PC1. `algorithm` must be
    /// 1, as in WinHex; `key` is at most 16 bytes and is digested with PSCHF
    /// to the actual PC1 key, exactly as WinHex does.
    pub fn encrypt(&mut self, key: &[u8], algorithm: i32) -> bool {
        self.crypt(key, algorithm, false)
    }

    /// Decrypt the file (or the block) with PC1. See [`Self::encrypt`].
    pub fn decrypt(&mut self, key: &[u8], algorithm: i32) -> bool {
        self.crypt(key, algorithm, true)
    }

    fn crypt(&mut self, key: &[u8], algorithm: i32, decrypt: bool) -> bool {
        if !self.ensure_init() || !self.ensure_active() {
            return false;
        }
        if algorithm != 1 {
            return self.fail(format!(
                "unsupported encryption algorithm {algorithm}; PC1 is algorithm 1"
            ));
        }
        if key.is_empty() {
            return self.fail("the encryption key is empty");
        }
        if key.len() > 16 {
            return self.fail(format!(
                "the encryption key is {} bytes; at most 16 are supported",
                key.len()
            ));
        }
        if self.objects[self.active].doc.is_read_only() {
            return self.fail("the active file is read-only");
        }
        let mut expanded = match crate::pc1::winhex_key(key) {
            Ok(derived) => derived,
            Err(error) => return self.fail(error.to_string()),
        };
        let (start, end) = match self.objects[self.active].block {
            Some((start, end)) => (start as usize, end as usize + 1),
            None => (0, self.objects[self.active].doc.len()),
        };
        if start == end {
            return self.fail("there is no data to process");
        }
        let mut data = self.objects[self.active].doc.bytes()[start..end].to_vec();
        crate::pc1::crypt_128(&mut expanded, &mut data, decrypt);
        self.objects[self.active].doc.replace(start..end, &data);
        true
    }

    // ----- object info ---------------------------------------------------

    /// Name of the active file, including its path, or `None` when nothing is
    /// open.
    pub fn get_cur_obj_name(&self) -> Option<String> {
        let object = self.active_object()?;
        Some(match object.doc.path() {
            Some(path) => path.display().to_string(),
            None => object.doc.file_name(),
        })
    }

    // ----- messages and errors -------------------------------------------

    /// Feedback level: 0 shows everything, 1 suppresses message boxes,
    /// 2 suppresses progress windows, 3 suppresses both. There is no UI here,
    /// so the level is only stored.
    pub fn set_feedback_level(&mut self, level: i32) -> bool {
        if !self.ensure_init() {
            return false;
        }
        if !(0..=3).contains(&level) {
            return self.fail(format!("feedback level {level} is not in 0..=3"));
        }
        self.feedback_level = level;
        true
    }

    pub fn feedback_level(&self) -> i32 {
        self.feedback_level
    }

    /// The last error message, empty when none has been set.
    pub fn get_last_error(&self) -> &str {
        &self.last_error
    }

    /// Set the message [`Self::get_last_error`] returns; an empty string
    /// clears it.
    pub fn set_last_error(&mut self, message: &str) -> bool {
        self.last_error = message.to_string();
        true
    }

    // ----- typed facade ---------------------------------------------------

    /// The call log of the typed surface, oldest first.
    pub fn call_log(&self) -> &[CallRecord] {
        &self.call_log
    }

    /// Drop every recorded call.
    pub fn clear_call_log(&mut self) {
        self.call_log.clear();
    }

    /// Typed error of the most recent failing typed call, if any.
    pub fn last_error_kind(&self) -> Option<&WinHexError> {
        self.last_error_kind.as_ref()
    }

    /// The active document, for read-only inspection.
    pub fn document(&self) -> Option<&Document> {
        self.active_object().map(|object| &object.doc)
    }

    /// The current position.
    pub fn get_position(&mut self) -> Result<u64, WinHexError> {
        let result = self
            .ensure_active_typed()
            .map(|()| self.objects[self.active].pos);
        self.finish_typed("get_position", String::new(), result)
    }

    /// Move the position to `offset`; the end of the file is allowed.
    pub fn set_position(&mut self, offset: u64) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            let size = self.active_size()?;
            if offset > size {
                return Err(WinHexError::OutOfBounds {
                    offset,
                    length: 0,
                    size,
                });
            }
            self.objects[self.active].pos = offset;
            Ok(())
        })();
        self.finish_typed("set_position", format!("offset={offset}"), result)
    }

    /// The selection (block), if one is set.
    pub fn get_selection(&mut self) -> Result<Option<Selection>, WinHexError> {
        self.selection_as("get_selection")
    }

    /// `WHX_GetBlock`: the selection in the inclusive form WinHex's block uses.
    pub fn get_block(&mut self) -> Result<Option<Selection>, WinHexError> {
        self.selection_as("get_block")
    }

    fn selection_as(&mut self, call: &'static str) -> Result<Option<Selection>, WinHexError> {
        let result = self.ensure_active_typed().map(|()| {
            self.objects[self.active]
                .block
                .map(|(start, end)| Selection { start, end })
        });
        self.finish_typed(call, String::new(), result)
    }

    /// Set the inclusive selection; both ends must be inside the file.
    pub fn set_selection(&mut self, start: u64, end: u64) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            let size = self.active_size()?;
            let selection = Selection::new(start, end);
            if size == 0 || selection.end >= size {
                return Err(WinHexError::OutOfBounds {
                    offset: selection.start,
                    length: selection.len(),
                    size,
                });
            }
            self.objects[self.active].block = Some((selection.start, selection.end));
            Ok(())
        })();
        self.finish_typed("set_selection", format!("start={start}, end={end}"), result)
    }

    /// Clear the selection.
    pub fn clear_selection(&mut self) -> Result<(), WinHexError> {
        let result = self.ensure_active_typed().map(|()| {
            self.objects[self.active].block = None;
        });
        self.finish_typed("clear_selection", String::new(), result)
    }

    /// Read `length` bytes at `offset` without moving the position.
    pub fn read_block(&mut self, offset: u64, length: usize) -> Result<Vec<u8>, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            let (start, end) = self.checked_range(offset, length as u64)?;
            Ok(self.objects[self.active].doc.bytes()[start..end].to_vec())
        })();
        self.finish_typed(
            "read_block",
            format!("offset={offset}, length={length}"),
            result,
        )
    }

    /// Overwrite `data` at `offset` without moving the position and without
    /// growing the file: the whole range must already exist.
    pub fn write_block(&mut self, offset: u64, data: &[u8]) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            let (start, _) = self.checked_range(offset, data.len() as u64)?;
            if !data.is_empty() {
                self.objects[self.active].doc.overwrite(start, data);
            }
            Ok(())
        })();
        self.finish_typed(
            "write_block",
            format!("offset={offset}, length={}", data.len()),
            result,
        )
    }

    /// Find the next match from the position and move there. This is
    /// [`Self::find`] with a typed result.
    pub fn search(&mut self, needle: &[u8], options: &FindOptions) -> Result<u64, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.validate_search(needle, options)?;
            if !self.find(needle, options) {
                return Err(WinHexError::NotFound);
            }
            Ok(self.objects[self.active].pos)
        })();
        self.finish_typed("search", search_arguments(needle, options), result)
    }

    /// Every match position in the search window, ascending, without moving
    /// the position. An empty vector means no match.
    pub fn search_all(
        &mut self,
        needle: &[u8],
        options: &FindOptions,
    ) -> Result<Vec<u64>, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.validate_search(needle, options)?;
            let (base, end) = self
                .search_window(options.block_only)
                .map_err(WinHexError::InvalidArgument)?;
            let compiled = compile_needle(needle, options);
            if end - base < compiled.len() {
                return Ok(Vec::new());
            }
            let last_start = end - compiled.len();
            let bytes = self.objects[self.active].doc.bytes();
            Ok((base..=last_start)
                .filter(|&at| needle_matches(bytes, at, &compiled, options))
                .map(|at| at as u64)
                .collect())
        })();
        self.finish_typed("search_all", search_arguments(needle, options), result)
    }

    /// Checksum of the selection, or of the whole file without one.
    pub fn checksum(&mut self, algorithm: ChecksumAlgorithm) -> Result<String, WinHexError> {
        self.checksum_as("checksum", algorithm)
    }

    /// `WHX_GetChecksum`: [`Self::checksum`] under the name the native API uses.
    pub fn get_checksum(&mut self, algorithm: ChecksumAlgorithm) -> Result<String, WinHexError> {
        self.checksum_as("get_checksum", algorithm)
    }

    fn checksum_as(
        &mut self,
        call: &'static str,
        algorithm: ChecksumAlgorithm,
    ) -> Result<String, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            let data = self.selection_or_file()?;
            Ok(algorithm.compute(data))
        })();
        self.finish_typed(call, format!("algorithm={}", algorithm.label()), result)
    }

    /// Every supported checksum of the selection, or of the whole file.
    pub fn checksum_all(&mut self) -> Result<Vec<(ChecksumAlgorithm, String)>, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            let data = self.selection_or_file()?;
            Ok(checksums::checksums(data))
        })();
        self.finish_typed("checksum_all", String::new(), result)
    }

    /// Convert the whole file between typed data formats.
    pub fn convert_data(&mut self, src: DataFormat, dst: DataFormat) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            let input = self.objects[self.active].doc.bytes().to_vec();
            let output = convert_bytes(
                &normalize_format(src.name()),
                &normalize_format(dst.name()),
                &input,
            )
            .map_err(WinHexError::InvalidArgument)?;
            let len = self.objects[self.active].doc.len();
            self.objects[self.active].doc.replace(0..len, &output);
            self.clamp_active();
            Ok(())
        })();
        self.finish_typed("convert_data", format!("{src:?} -> {dst:?}"), result)
    }

    /// Append a message to the message output.
    pub fn message(&mut self, text: impl Into<String>) -> Result<(), WinHexError> {
        let text = text.into();
        let result = self.ensure_initialized_typed().map(|()| {
            self.messages.push(text.clone());
        });
        self.finish_typed("message", format!("text={text:?}"), result)
    }

    /// The message output, oldest first.
    pub fn messages(&self) -> &[String] {
        &self.messages
    }

    /// Drop the message output.
    pub fn clear_messages(&mut self) {
        self.messages.clear();
    }

    /// Replace the internal clipboard.
    pub fn set_clipboard(&mut self, data: &[u8]) -> Result<(), WinHexError> {
        let result = self.ensure_initialized_typed().map(|()| {
            self.clipboard = data.to_vec();
        });
        self.finish_typed("set_clipboard", format!("{} byte(s)", data.len()), result)
    }

    /// The internal clipboard.
    pub fn get_clipboard(&mut self) -> Result<Vec<u8>, WinHexError> {
        let result = self
            .ensure_initialized_typed()
            .map(|()| self.clipboard.clone());
        self.finish_typed("get_clipboard", String::new(), result)
    }

    /// Empty the internal clipboard.
    pub fn clear_clipboard(&mut self) -> Result<(), WinHexError> {
        let result = self.ensure_initialized_typed().map(|()| {
            self.clipboard.clear();
        });
        self.finish_typed("clear_clipboard", String::new(), result)
    }

    /// Insert the internal clipboard at the position.
    pub fn paste_clipboard(&mut self) -> Result<(), WinHexError> {
        self.paste_clipboard_as("paste_clipboard")
    }

    /// `WHX_PasteFromClipboard`: [`Self::paste_clipboard`] under the name the
    /// native API uses.
    pub fn paste_from_clipboard(&mut self) -> Result<(), WinHexError> {
        self.paste_clipboard_as("paste_from_clipboard")
    }

    fn paste_clipboard_as(&mut self, call: &'static str) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            let data = self.clipboard.clone();
            if data.is_empty() {
                return Err(WinHexError::InvalidArgument(
                    "the clipboard is empty".to_string(),
                ));
            }
            self.paste(&data)
                .then_some(())
                .ok_or_else(|| WinHexError::InvalidArgument("pasting failed".to_string()))
        })();
        self.finish_typed(call, String::new(), result)
    }

    /// Overwrite at the position with the internal clipboard.
    pub fn write_from_clipboard(&mut self) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            let data = self.clipboard.clone();
            self.write_clipboard(&data)
                .then_some(())
                .ok_or_else(|| WinHexError::InvalidArgument("writing failed".to_string()))
        })();
        self.finish_typed("write_from_clipboard", String::new(), result)
    }

    /// Name, size, flags, position and selection of the active file.
    pub fn get_file_info(&mut self) -> Result<FileInfo, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.file_info()
        })();
        self.finish_typed("get_file_info", String::new(), result)
    }

    /// `WHX_GetCurrentDocumentInfo`: the same snapshot as
    /// [`Self::get_file_info`]. The edit mode, which WinHex also reports here,
    /// is available through [`Self::get_edit_mode`].
    pub fn get_current_document_info(&mut self) -> Result<FileInfo, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.file_info()
        })();
        self.finish_typed("get_current_document_info", String::new(), result)
    }

    fn file_info(&self) -> Result<FileInfo, WinHexError> {
        let object = self
            .objects
            .get(self.active)
            .ok_or(WinHexError::NoActiveObject)?;
        Ok(FileInfo {
            name: object.doc.file_name(),
            path: object.doc.path().map(Path::to_path_buf),
            size: object.doc.len() as u64,
            read_only: object.doc.is_read_only(),
            dirty: object.doc.is_dirty(),
            position: object.pos,
            selection: object.block.map(|(start, end)| Selection { start, end }),
            object_index: self.active,
            object_count: self.objects.len(),
        })
    }

    // ----- documented WHX calls ------------------------------------------

    /// `WHX_GetByte`: the byte at `offset`.
    pub fn get_byte(&mut self, offset: u64) -> Result<u8, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            let (start, _) = self.checked_range(offset, 1)?;
            Ok(self.objects[self.active].doc.bytes()[start])
        })();
        self.finish_typed("get_byte", format!("offset={offset}"), result)
    }

    /// `WHX_SetByte`: put `value` at `offset`.
    ///
    /// In [`EditMode::Overwrite`] the byte at `offset` must exist. In
    /// [`EditMode::Insert`] the byte is inserted before `offset`, which may be
    /// the end of the file, and the rest of the file shifts.
    pub fn set_byte(&mut self, offset: u64, value: u8) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            match self.objects[self.active].edit_mode {
                EditMode::Overwrite => {
                    let (start, _) = self.checked_range(offset, 1)?;
                    let changed = self.objects[self.active].doc.overwrite(start, &[value]);
                    self.check_edit(changed)?;
                }
                EditMode::Insert => {
                    let start = self.checked_insert_offset(offset)?;
                    let changed = self.objects[self.active].doc.insert(start, &[value]);
                    self.check_edit(changed)?;
                }
            }
            self.clamp_active();
            Ok(())
        })();
        self.finish_typed(
            "set_byte",
            format!("offset={offset}, value=0x{value:02X}"),
            result,
        )
    }

    /// `WHX_GetString`: decode `length` bytes at `offset` with `encoding`.
    ///
    /// Decoding never fails: bytes that do not form a character become
    /// replacement characters. `length` is capped at [`MAX_STRING_BYTES`] and
    /// the range must be inside the file.
    pub fn get_string(
        &mut self,
        offset: u64,
        length: usize,
        encoding: TextEncoding,
    ) -> Result<String, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            if length > MAX_STRING_BYTES {
                return Err(WinHexError::InvalidArgument(format!(
                    "length {length} exceeds the {MAX_STRING_BYTES}-byte string limit"
                )));
            }
            let (start, end) = self.checked_range(offset, length as u64)?;
            Ok(encoding.decode(&self.objects[self.active].doc.bytes()[start..end]))
        })();
        self.finish_typed(
            "get_string",
            format!("offset={offset}, length={length}, encoding={encoding:?}"),
            result,
        )
    }

    /// `WHX_SetString`: write `text` at `offset` with `encoding`, returning
    /// how many bytes were written.
    ///
    /// Overwrite mode requires the whole range to exist; insert mode inserts
    /// at `offset` (which may be the end) and shifts the rest. The encoded
    /// text is capped at [`MAX_STRING_BYTES`]; a character the encoding cannot
    /// hold is an [`WinHexError::InvalidArgument`].
    pub fn set_string(
        &mut self,
        offset: u64,
        text: &str,
        encoding: TextEncoding,
    ) -> Result<usize, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            if text.len() > MAX_STRING_BYTES {
                return Err(WinHexError::InvalidArgument(format!(
                    "the text is {} bytes, over the {MAX_STRING_BYTES}-byte limit",
                    text.len()
                )));
            }
            let encoded = encoding.try_encode(text).map_err(|error| {
                WinHexError::InvalidArgument(format!("cannot encode the text: {error}"))
            })?;
            if encoded.len() > MAX_STRING_BYTES {
                return Err(WinHexError::InvalidArgument(format!(
                    "the encoded text is {} bytes, over the {MAX_STRING_BYTES}-byte limit",
                    encoded.len()
                )));
            }
            match self.objects[self.active].edit_mode {
                EditMode::Overwrite => {
                    let (start, _) = self.checked_range(offset, encoded.len() as u64)?;
                    let changed = self.objects[self.active].doc.overwrite(start, &encoded);
                    self.check_edit(changed)?;
                }
                EditMode::Insert => {
                    let start = self.checked_insert_offset(offset)?;
                    let changed = self.objects[self.active].doc.insert(start, &encoded);
                    self.check_edit(changed)?;
                }
            }
            self.clamp_active();
            Ok(encoded.len())
        })();
        self.finish_typed(
            "set_string",
            format!(
                "offset={offset}, {} char(s), encoding={encoding:?}",
                text.chars().count()
            ),
            result,
        )
    }

    /// `WHX_GetFileSize`: size of the active file in bytes.
    pub fn get_file_size(&mut self) -> Result<u64, WinHexError> {
        let result = self.ensure_active_typed().and_then(|()| self.active_size());
        self.finish_typed("get_file_size", String::new(), result)
    }

    /// `WHX_GetEditMode`: whether typed byte edits overwrite or insert.
    pub fn get_edit_mode(&mut self) -> Result<EditMode, WinHexError> {
        let result = self
            .ensure_active_typed()
            .map(|()| self.objects[self.active].edit_mode);
        self.finish_typed("get_edit_mode", String::new(), result)
    }

    /// `WHX_SetEditMode`: choose overwrite or insert for typed byte edits.
    pub fn set_edit_mode(&mut self, mode: EditMode) -> Result<(), WinHexError> {
        let result = self.ensure_active_typed().map(|()| {
            self.objects[self.active].edit_mode = mode;
        });
        self.finish_typed("set_edit_mode", format!("mode={}", mode.label()), result)
    }

    /// `WHX_FindFirst`: find `needle` at or after the position and remember
    /// the search for [`Self::find_next`].
    ///
    /// Unlike a bare [`Self::find`], the byte at the position may match: a
    /// new search starts fresh instead of skipping the last hit.
    pub fn find_first(&mut self, needle: &[u8], options: &FindOptions) -> Result<u64, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.validate_search(needle, options)?;
            self.find_state = Some((needle.to_vec(), *options));
            self.objects[self.active].last_match = None;
            if !self.find(needle, options) {
                return Err(WinHexError::NotFound);
            }
            Ok(self.objects[self.active].pos)
        })();
        self.finish_typed("find_first", search_arguments(needle, options), result)
    }

    /// `WHX_FindNext`: continue the search started by [`Self::find_first`].
    ///
    /// Fails with [`WinHexError::InvalidArgument`] before any
    /// [`Self::find_first`], and with [`WinHexError::NotFound`] once the last
    /// match has been reached; the search state is kept, so further calls keep
    /// failing instead of restarting.
    pub fn find_next(&mut self) -> Result<u64, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            let (needle, options) = self.find_state.clone().ok_or_else(|| {
                WinHexError::InvalidArgument(
                    "no search in progress; call find_first first".to_string(),
                )
            })?;
            if !self.find(&needle, &options) {
                return Err(WinHexError::NotFound);
            }
            Ok(self.objects[self.active].pos)
        })();
        let arguments = match &self.find_state {
            Some((needle, _)) => format!("needle={} byte(s)", needle.len()),
            None => String::new(),
        };
        self.finish_typed("find_next", arguments, result)
    }

    /// `WHX_ReplaceAll`: replace every occurrence and return the count.
    ///
    /// Fails with [`WinHexError::NotFound`] when the pattern is absent; the
    /// position moves to the first replacement and the block, if any, is kept
    /// consistent with the edit.
    pub fn replace_all(
        &mut self,
        needle: &[u8],
        replacement: &[u8],
        options: &FindOptions,
    ) -> Result<usize, WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            self.validate_search(needle, options)?;
            let count = self.replace(needle, replacement, options);
            if count == 0 {
                return Err(WinHexError::NotFound);
            }
            Ok(count)
        })();
        self.finish_typed("replace_all", search_arguments(needle, options), result)
    }

    /// `WHX_SaveFile`: save the active file under its current name.
    pub fn save_file(&mut self) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            self.objects[self.active]
                .doc
                .save()
                .map_err(|error| WinHexError::Io(error.to_string()))
        })();
        self.finish_typed("save_file", String::new(), result)
    }

    /// `WHX_Undo`: undo the last edit of the active file.
    pub fn undo(&mut self) -> Result<(), WinHexError> {
        self.history_step(true)
    }

    /// `WHX_Redo`: redo the last undone edit of the active file.
    pub fn redo(&mut self) -> Result<(), WinHexError> {
        self.history_step(false)
    }

    fn history_step(&mut self, undo: bool) -> Result<(), WinHexError> {
        let call: &'static str = if undo { "undo" } else { "redo" };
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            let available = {
                let doc = &self.objects[self.active].doc;
                if undo { doc.can_undo() } else { doc.can_redo() }
            };
            if !available {
                return Err(WinHexError::InvalidArgument(format!("nothing to {call}")));
            }
            let changed = {
                let doc = &mut self.objects[self.active].doc;
                if undo { doc.undo() } else { doc.redo() }
            };
            if changed.is_none() {
                let reason = self.objects[self.active]
                    .doc
                    .last_error()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("cannot {call}"));
                return Err(WinHexError::Io(reason));
            }
            self.clamp_active();
            Ok(())
        })();
        self.finish_typed(call, String::new(), result)
    }

    /// `WHX_GetSelectionSize`: number of selected bytes, 0 without a block.
    pub fn get_selection_size(&mut self) -> Result<u64, WinHexError> {
        let result = self.ensure_active_typed().map(|()| {
            self.objects[self.active]
                .block
                .map(|(start, end)| Selection { start, end }.len())
                .unwrap_or(0)
        });
        self.finish_typed("get_selection_size", String::new(), result)
    }

    /// `WHX_Cut`: move the block into the clipboard and remove it from the
    /// file.
    pub fn cut_to_clipboard(&mut self) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            self.ensure_writable_typed()?;
            let Some((start, end)) = self.objects[self.active].block else {
                return Err(WinHexError::InvalidArgument(
                    "no block is defined".to_string(),
                ));
            };
            let bytes = self.block_bytes(start, end)?;
            self.clipboard = bytes;
            self.delete_block(start, end);
            Ok(())
        })();
        self.finish_typed("cut_to_clipboard", String::new(), result)
    }

    /// `WHX_CopyToClipboard`: copy the block, or the byte at the position
    /// without one, into the clipboard.
    pub fn copy_to_clipboard(&mut self) -> Result<(), WinHexError> {
        let result = (|| {
            self.ensure_active_typed()?;
            let copied = match self.objects[self.active].block {
                Some((start, end)) => self.block_bytes(start, end)?,
                None => {
                    let pos = self.objects[self.active].pos;
                    let byte = self.objects[self.active].doc.get(pos as usize).ok_or(
                        WinHexError::OutOfBounds {
                            offset: pos,
                            length: 1,
                            size: self.objects[self.active].doc.len() as u64,
                        },
                    )?;
                    vec![byte]
                }
            };
            self.clipboard = copied;
            Ok(())
        })();
        self.finish_typed("copy_to_clipboard", String::new(), result)
    }

    /// `WHX_GetVersion`: version of the library implementing the API.
    pub fn get_version(&mut self) -> Result<ApiVersion, WinHexError> {
        let result = self
            .ensure_initialized_typed()
            .map(|()| library_version_full());
        self.finish_typed("get_version", String::new(), result)
    }

    // ----- helpers -------------------------------------------------------

    fn push_object(&mut self, object: ApiObject) {
        self.objects.push(object);
        self.active = self.objects.len() - 1;
    }

    fn active_object(&self) -> Option<&ApiObject> {
        if !self.initialized {
            return None;
        }
        self.objects.get(self.active)
    }

    fn ensure_init(&mut self) -> bool {
        if self.initialized {
            true
        } else {
            self.fail("the API is not initialized")
        }
    }

    fn ensure_active(&mut self) -> bool {
        if self.objects.is_empty() {
            self.fail("no file or disk is open")
        } else {
            true
        }
    }

    fn fail(&mut self, message: impl Into<String>) -> bool {
        self.last_error = message.into();
        false
    }

    fn not_found(&mut self) -> bool {
        self.was_found = false;
        self.was_found_ex = 0;
        // Keep last_match: a repeated find at the same position must keep
        // skipping the match the position sits on. Edits clear it instead.
        self.fail("pattern not found")
    }

    /// Usable search window: the whole file, or the block. Returns inclusive
    /// start and exclusive end.
    fn search_window(&self, block_only: bool) -> Result<(usize, usize), String> {
        let object = &self.objects[self.active];
        if object.doc.is_empty() {
            return Err("the active file is empty".to_string());
        }
        if block_only {
            match object.block {
                Some((start, end)) => Ok((start as usize, end as usize + 1)),
                None => Err("no block is defined".to_string()),
            }
        } else {
            Ok((0, object.doc.len()))
        }
    }

    /// Delete an inclusive block and leave the position at its start.
    fn delete_block(&mut self, start: u64, end: u64) -> bool {
        let range = start as usize..end as usize + 1;
        self.objects[self.active].doc.delete(range);
        self.objects[self.active].block = None;
        self.objects[self.active].pos = start;
        self.clamp_active();
        true
    }

    /// Keep the position and block inside the current file size.
    fn clamp_active(&mut self) {
        let object = &mut self.objects[self.active];
        let len = object.doc.len() as u64;
        if object.pos > len {
            object.pos = len;
        }
        if let Some((start, end)) = object.block {
            if len == 0 || start >= len {
                object.block = None;
            } else {
                object.block = Some((start, end.min(len - 1)));
            }
        }
    }

    // ----- typed helpers --------------------------------------------------

    fn finish_typed<T>(
        &mut self,
        call: &'static str,
        arguments: String,
        result: Result<T, WinHexError>,
    ) -> Result<T, WinHexError> {
        if let Err(error) = &result {
            self.last_error = error.to_string();
            self.last_error_kind = Some(WinHexError::clone(error));
        }
        self.call_log.push(CallRecord {
            call,
            arguments,
            result: result.as_ref().map(|_| ()).map_err(WinHexError::clone),
        });
        result
    }

    fn ensure_initialized_typed(&self) -> Result<(), WinHexError> {
        if self.initialized {
            Ok(())
        } else {
            Err(WinHexError::NotInitialized)
        }
    }

    fn ensure_active_typed(&self) -> Result<(), WinHexError> {
        self.ensure_initialized_typed()?;
        self.objects
            .get(self.active)
            .map(|_| ())
            .ok_or(WinHexError::NoActiveObject)
    }

    fn ensure_writable_typed(&self) -> Result<(), WinHexError> {
        let object = self
            .objects
            .get(self.active)
            .ok_or(WinHexError::NoActiveObject)?;
        if object.doc.is_read_only() {
            Err(WinHexError::ReadOnly)
        } else {
            Ok(())
        }
    }

    fn active_size(&self) -> Result<u64, WinHexError> {
        self.objects
            .get(self.active)
            .map(|object| object.doc.len() as u64)
            .ok_or(WinHexError::NoActiveObject)
    }

    /// Bounds-check `offset..offset + length` against the active file.
    fn checked_range(&self, offset: u64, length: u64) -> Result<(usize, usize), WinHexError> {
        let size = self.active_size()?;
        let out_of_bounds = WinHexError::OutOfBounds {
            offset,
            length,
            size,
        };
        let end = offset
            .checked_add(length)
            .ok_or_else(|| out_of_bounds.clone())?;
        if offset > size || end > size {
            return Err(out_of_bounds);
        }
        match (usize::try_from(offset), usize::try_from(end)) {
            (Ok(start), Ok(end)) => Ok((start, end)),
            _ => Err(WinHexError::OutOfBounds {
                offset,
                length,
                size,
            }),
        }
    }

    /// Check an insertion point: anywhere up to and including the end.
    fn checked_insert_offset(&self, offset: u64) -> Result<usize, WinHexError> {
        let size = self.active_size()?;
        if offset > size {
            return Err(WinHexError::OutOfBounds {
                offset,
                length: 0,
                size,
            });
        }
        usize::try_from(offset).map_err(|_| WinHexError::OutOfBounds {
            offset,
            length: 0,
            size,
        })
    }

    /// The bytes of an inclusive block, bounds-checked.
    fn block_bytes(&self, start: u64, end: u64) -> Result<Vec<u8>, WinHexError> {
        let object = self
            .objects
            .get(self.active)
            .ok_or(WinHexError::NoActiveObject)?;
        object
            .doc
            .bytes()
            .get(start as usize..=end as usize)
            .map(<[u8]>::to_vec)
            .ok_or(WinHexError::OutOfBounds {
                offset: start,
                length: end.saturating_sub(start).saturating_add(1),
                size: object.doc.len() as u64,
            })
    }

    /// Turn a `Document` edit result into a typed error, keeping "nothing
    /// changed" a success when the backing reported no failure.
    fn check_edit(&mut self, changed: bool) -> Result<(), WinHexError> {
        if changed {
            return Ok(());
        }
        match self.objects[self.active].doc.take_error() {
            Some(error) => Err(WinHexError::Io(error.to_string())),
            None => Ok(()),
        }
    }

    /// The selected bytes, or the whole file.
    fn selection_or_file(&self) -> Result<&[u8], WinHexError> {
        let object = self
            .objects
            .get(self.active)
            .ok_or(WinHexError::NoActiveObject)?;
        match object.block {
            Some((start, end)) => object.doc.bytes().get(start as usize..=end as usize).ok_or(
                WinHexError::OutOfBounds {
                    offset: start,
                    length: end.saturating_sub(start).saturating_add(1),
                    size: object.doc.len() as u64,
                },
            ),
            None => Ok(object.doc.bytes()),
        }
    }

    fn validate_search(&self, needle: &[u8], options: &FindOptions) -> Result<(), WinHexError> {
        let object = self
            .objects
            .get(self.active)
            .ok_or(WinHexError::NoActiveObject)?;
        if needle.is_empty() {
            return Err(WinHexError::InvalidArgument(
                "the search pattern is empty".to_string(),
            ));
        }
        if object.doc.is_empty() {
            return Err(WinHexError::NotFound);
        }
        if options.block_only && object.block.is_none() {
            return Err(WinHexError::InvalidArgument(
                "no block is defined".to_string(),
            ));
        }
        Ok(())
    }
}

/// One-line argument rendering shared by the typed search calls.
fn search_arguments(needle: &[u8], options: &FindOptions) -> String {
    format!(
        "needle={} byte(s), block_only={}",
        needle.len(),
        options.block_only
    )
}

fn normalize_format(format: &str) -> String {
    format.trim().to_ascii_lowercase()
}

/// The full version from the package version, unparsable parts becoming 0.
fn library_version_full() -> ApiVersion {
    let mut parts = env!("CARGO_PKG_VERSION").split('.');
    let mut next = || parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
    ApiVersion {
        major: next(),
        minor: next(),
        patch: next(),
    }
}

/// Major and minor version from the package version, `(0, 0)` if it does not
/// parse.
fn library_version() -> (i32, i32) {
    let version = library_version_full();
    (version.major, version.minor)
}

/// Read a path the way the editor does: regular files whole, devices and
/// pseudo files bounded and read-only. Returns the bytes and whether the
/// source was bounded.
fn load_path(path: &Path) -> std::io::Result<(Vec<u8>, bool)> {
    let metadata = std::fs::metadata(path)?;
    if metadata.is_file() && !is_pseudo_path(path) {
        return std::fs::read(path).map(|bytes| (bytes, false));
    }
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_DEVICE_BYTES).read_to_end(&mut bytes)?;
    Ok((bytes, true))
}

fn convert_bytes(src: &str, dst: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    let text = || String::from_utf8_lossy(input);
    match (src, dst) {
        ("hexascii", "binary") => {
            encoding::parse_hex(&text()).map_err(|error| format!("HexASCII input: {error}"))
        }
        ("binary", "hexascii") => Ok(encoding::format_hex(input, true, " ").into_bytes()),
        ("hexascii", "base64") => {
            let bytes =
                encoding::parse_hex(&text()).map_err(|error| format!("HexASCII input: {error}"))?;
            Ok(encoding::base64_encode(&bytes).into_bytes())
        }
        ("base64", "hexascii") => {
            let bytes = encoding::base64_decode(&text())
                .map_err(|error| format!("Base64 input: {error}"))?;
            Ok(encoding::format_hex(&bytes, true, " ").into_bytes())
        }
        ("binary", "base64") => Ok(encoding::base64_encode(input).into_bytes()),
        ("base64", "binary") => {
            encoding::base64_decode(&text()).map_err(|error| format!("Base64 input: {error}"))
        }
        ("ansi", "ebcdic") | ("ansi", "ibm") => {
            let decoded = TextEncoding::Windows1252.decode(input);
            TextEncoding::Ebcdic
                .try_encode(&decoded)
                .map_err(|error| format!("EBCDIC output: {error}"))
        }
        ("ebcdic", "ansi") | ("ibm", "ansi") => {
            let decoded = TextEncoding::Ebcdic.decode(input);
            TextEncoding::Windows1252
                .try_encode(&decoded)
                .map_err(|error| format!("ANSI output: {error}"))
        }
        _ => Err(format!(
            "conversion from {} to {} is not supported",
            src.to_ascii_uppercase(),
            dst.to_ascii_uppercase()
        )),
    }
}

fn compile_needle(needle: &[u8], options: &FindOptions) -> Vec<NeedleByte> {
    let mut compiled: Vec<NeedleByte> = needle
        .iter()
        .map(|&byte| {
            if options.wildcards && byte == b'?' {
                NeedleByte::Any
            } else {
                NeedleByte::Literal(byte)
            }
        })
        .collect();
    if options.unicode {
        let mut expanded = Vec::with_capacity(compiled.len() * 2);
        for item in compiled {
            expanded.push(item);
            expanded.push(NeedleByte::Literal(0));
        }
        compiled = expanded;
    }
    compiled
}

/// The replacement as it is written: UTF-16LE when the Unicode option is on,
/// matching how the needle is expanded.
fn expand_replacement(replacement: &[u8], options: &FindOptions) -> Vec<u8> {
    if options.unicode {
        replacement.iter().flat_map(|&byte| [byte, 0]).collect()
    } else {
        replacement.to_vec()
    }
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn needle_matches(
    haystack: &[u8],
    at: usize,
    needle: &[NeedleByte],
    options: &FindOptions,
) -> bool {
    let end = at.saturating_add(needle.len());
    let Some(window) = haystack.get(at..end) else {
        return false;
    };
    let matched = needle
        .iter()
        .zip(window)
        .all(|(expected, &actual)| match expected {
            NeedleByte::Any => true,
            NeedleByte::Literal(byte) => {
                if options.match_case {
                    actual == *byte
                } else {
                    actual.eq_ignore_ascii_case(byte)
                }
            }
        });
    if !matched {
        return false;
    }
    if options.match_word {
        let before_is_word = at > 0 && is_word_byte(haystack[at - 1]);
        let after_is_word = end < haystack.len() && is_word_byte(haystack[end]);
        if before_is_word || after_is_word {
            return false;
        }
    }
    true
}
