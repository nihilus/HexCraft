//! The Rust equivalent of the X-Ways X-Tension API.
//!
//! An [`Extension`] is a small program with the X-Tension lifecycle
//! [`Extension::init`], [`Extension::prepare`], [`Extension::run`] and
//! [`Extension::finalize`] that edits a [`Document`] and reports what it did
//! through the output channels of [`ExtensionContext`]: text in
//! [`ExtensionContext::output`], structured [`Finding`]s, [`Artifact`]s and
//! the modified document itself.
//!
//! The remaining X-Tension callbacks have defaulted counterparts too:
//! [`Extension::process_item`]/[`Extension::process_item_ex`] return an
//! [`ItemAction`] (continue, skip or stop),
//! [`Extension::prepare_search`]/[`Extension::process_search_hit`] drive a
//! search, [`Extension::view`] renders into a [`Viewer`], and
//! [`Extension::sector_io_init`]/[`Extension::sector_io`] read evidence through
//! the read-only [`SectorSource`] seam while [`Extension::file_io`] reads the
//! active document in bounded pieces.
//!
//! Extensions are found by name through an [`ExtensionRegistry`], the same way
//! X-Ways loads X-Tensions from its list. The registry grants each extension
//! exactly the [`Capability`]s it declares for the duration of a run, and can
//! run one extension from a command line or every registered extension in
//! order, with one [`ExtensionResult`] per extension. During a run an
//! extension can call the host through [`HostApi`], implemented in-process by
//! [`InProcessHost`].
//!
//! Two built-ins are provided: [`StripNuls`] removes every `0x00` byte and
//! [`XorBytes`] XORs the document with a repeating hex key.

use crate::document::Document;
use crate::encoding;
use std::ops::Range;

/// Largest artifact one extension run may attach.
pub const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
/// Most artifacts one extension run may attach.
pub const MAX_ARTIFACTS: usize = 1024;
/// Largest buffer the sector and file I/O callbacks serve in one request.
pub const MAX_IO_BYTES: usize = 64 * 1024 * 1024;

/// A host capability an extension may request.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Capability {
    /// Read the document bytes.
    ReadDocument,
    /// Modify the document.
    WriteDocument,
    /// Append text to the output channel.
    EmitText,
    /// Report structured findings.
    ReportFindings,
    /// Attach named artifacts to the result.
    ProduceArtifact,
}

impl Capability {
    /// Every capability, in declaration order.
    pub const ALL: [Capability; 5] = [
        Capability::ReadDocument,
        Capability::WriteDocument,
        Capability::EmitText,
        Capability::ReportFindings,
        Capability::ProduceArtifact,
    ];

    /// Short lowercase name, as used in errors.
    pub fn label(self) -> &'static str {
        match self {
            Capability::ReadDocument => "read-document",
            Capability::WriteDocument => "write-document",
            Capability::EmitText => "emit-text",
            Capability::ReportFindings => "report-findings",
            Capability::ProduceArtifact => "produce-artifact",
        }
    }
}

/// One structured finding an extension reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Offset in the document the finding refers to, when it has one.
    pub offset: Option<u64>,
    /// Short category, e.g. `"string"` or `"checksum"`.
    pub kind: String,
    /// Human-readable description.
    pub message: String,
}

/// One named blob an extension attaches to its result, e.g. a carved file or
/// a report. Artifacts are kept in memory by the host, not written to the
/// evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// Unique name within one run.
    pub name: String,
    /// The artifact's bytes.
    pub data: Vec<u8>,
}

impl Artifact {
    /// Size of the artifact in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// What an extension wants the host to do after one item or search hit, the
/// return value of the `XT_ProcessItem*` and `XT_ProcessSearchHit` callbacks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ItemAction {
    /// Keep going with the next item or hit.
    #[default]
    Continue,
    /// Skip this one and keep going.
    Skip,
    /// Stop processing.
    Stop,
}

impl ItemAction {
    /// Every action, in order.
    pub const ALL: [ItemAction; 3] = [ItemAction::Continue, ItemAction::Skip, ItemAction::Stop];

    pub fn label(self) -> &'static str {
        match self {
            ItemAction::Continue => "continue",
            ItemAction::Skip => "skip",
            ItemAction::Stop => "stop",
        }
    }

    /// Whether processing goes on after this action.
    pub fn continues(self) -> bool {
        !matches!(self, ItemAction::Stop)
    }
}

/// One item the host processes, the argument of the `XT_ProcessItem` and
/// `XT_ProcessItemEx` callbacks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Item {
    /// Name or path of the item.
    pub name: String,
    /// Where the item starts in the active document, when it maps to one.
    pub offset: Option<u64>,
    /// Size in bytes, when known.
    pub size: Option<u64>,
    /// Flags the host attaches to the item.
    pub flags: u32,
}

/// The search the host is about to run, handed to `XT_PrepareSearch`.
///
/// The extension may adjust the pattern and options in place before the
/// search starts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchQuery {
    /// The pattern to look for.
    pub pattern: Vec<u8>,
    /// Whether matching is case-sensitive.
    pub match_case: bool,
    /// Additional option words, as `FindOptions` would name them.
    pub options: Vec<String>,
}

/// One match reported to `XT_ProcessSearchHit`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchHit {
    /// Offset of the match in the document.
    pub offset: u64,
    /// Length of the match in bytes.
    pub length: u64,
}

/// The text buffer `XT_View` renders into.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Viewer {
    lines: Vec<String>,
}

impl Viewer {
    /// Append one line.
    pub fn push_line(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
    }

    /// The lines rendered so far.
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// The rendering as one string, lines separated by `\n`.
    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    /// Drop everything rendered so far.
    pub fn clear(&mut self) {
        self.lines.clear();
    }
}

/// One request served through `XT_SectorIO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectorRequest {
    /// First sector to read.
    pub first_sector: u64,
    /// Number of sectors to read.
    pub count: u64,
    /// Whether untranslated raw sectors are wanted.
    pub raw: bool,
}

/// Read-only access to the sectors of the evidence, the `XT_SectorIO` seam.
///
/// There is deliberately no write method: nothing an extension does through a
/// `SectorSource` can change the evidence.
pub trait SectorSource {
    /// Bytes per sector.
    fn sector_size(&self) -> usize;

    /// Number of readable sectors.
    fn sector_count(&self) -> u64;

    /// Read `count` sectors starting at `first`.
    fn read_sectors(&mut self, first: u64, count: u64) -> Result<Vec<u8>, String>;
}

/// A [`SectorSource`] over the bytes of a [`Document`], read-only.
#[derive(Clone, Debug)]
pub struct DocumentSectors<'a> {
    document: &'a Document,
    sector_size: usize,
}

impl<'a> DocumentSectors<'a> {
    /// Sectors of `sector_size` bytes over `document`. Sizes that are 0 or not
    /// a power of two are rejected.
    pub fn new(document: &'a Document, sector_size: usize) -> Result<Self, String> {
        if sector_size == 0 || !sector_size.is_power_of_two() {
            return Err(format!(
                "sector size {sector_size} is not a positive power of two"
            ));
        }
        Ok(Self {
            document,
            sector_size,
        })
    }
}

impl SectorSource for DocumentSectors<'_> {
    fn sector_size(&self) -> usize {
        self.sector_size
    }

    fn sector_count(&self) -> u64 {
        (self.document.len() / self.sector_size) as u64
    }

    fn read_sectors(&mut self, first: u64, count: u64) -> Result<Vec<u8>, String> {
        let length = count
            .checked_mul(self.sector_size as u64)
            .and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or_else(|| format!("{count} sector(s) do not fit in memory"))?;
        if length > MAX_IO_BYTES {
            return Err(format!(
                "{length} bytes requested, over the {MAX_IO_BYTES}-byte I/O limit"
            ));
        }
        let end_sector = first
            .checked_add(count)
            .ok_or_else(|| format!("sector range {first}+{count} overflows"))?;
        if end_sector > self.sector_count() {
            return Err(format!(
                "sectors {first}..{end_sector} are outside the {} readable sector(s)",
                self.sector_count()
            ));
        }
        let start = (first as usize) * self.sector_size;
        let end = start + length;
        self.document
            .bytes()
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| format!("sectors {first}..{end_sector} are outside the document"))
    }
}

/// One request served through `XT_FileIO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileRequest {
    /// Offset in the active document.
    pub offset: u64,
    /// Bytes to read.
    pub length: usize,
}

/// What a `XT_FileIO` read returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileResponse {
    pub data: Vec<u8>,
    /// The request reached past the end and was shortened.
    pub truncated: bool,
}

/// One runnable extension.
pub trait Extension {
    /// Unique name used to look the extension up.
    fn name(&self) -> &str;

    /// One line describing what it does.
    fn description(&self) -> &str {
        ""
    }

    /// Capabilities the extension needs. The registry grants exactly these
    /// while it runs the extension; a context built by hand is unrestricted
    /// until [`ExtensionContext::grant`] is called.
    fn capabilities(&self) -> &[Capability] {
        &Capability::ALL
    }

    /// Called once before [`Self::run`]. Failing here skips the run.
    fn init(&self, _context: &mut ExtensionContext) -> Result<(), String> {
        Ok(())
    }

    /// `XT_Prepare`: called after [`Self::init`] and before [`Self::run`].
    /// Failing here skips the run, and [`Self::finalize`] still runs.
    fn prepare(&self, _context: &mut ExtensionContext) -> Result<(), String> {
        Ok(())
    }

    /// Run against `context`, editing its document and appending to its
    /// output. An error stops the run and is returned to the caller.
    fn run(&self, context: &mut ExtensionContext) -> Result<(), String>;

    /// Called once after the run, also when the run failed, for cleanup.
    fn finalize(&self, _context: &mut ExtensionContext) -> Result<(), String> {
        Ok(())
    }

    /// `XT_ProcessItem`: called by a host for each item it processes. The
    /// returned [`ItemAction`] says whether the host continues.
    fn process_item(
        &self,
        _context: &mut ExtensionContext,
        _item: &Item,
    ) -> Result<ItemAction, String> {
        Ok(ItemAction::Continue)
    }

    /// `XT_ProcessItemEx`: the extended item callback. The default delegates
    /// to [`Self::process_item`].
    fn process_item_ex(
        &self,
        context: &mut ExtensionContext,
        item: &Item,
    ) -> Result<ItemAction, String> {
        self.process_item(context, item)
    }

    /// `XT_PrepareSearch`: called before the host starts a search. The query
    /// may be adjusted in place; an error cancels the search.
    fn prepare_search(
        &self,
        _context: &mut ExtensionContext,
        _query: &mut SearchQuery,
    ) -> Result<(), String> {
        Ok(())
    }

    /// `XT_ProcessSearchHit`: called for each search hit.
    fn process_search_hit(
        &self,
        _context: &mut ExtensionContext,
        _hit: &SearchHit,
    ) -> Result<ItemAction, String> {
        Ok(ItemAction::Continue)
    }

    /// `XT_View`: called when the host asks for a viewer rendering.
    fn view(&self, _context: &mut ExtensionContext, _viewer: &mut Viewer) -> Result<(), String> {
        Ok(())
    }

    /// `XT_SectorIOInit`: called once with the read-only sector source.
    fn sector_io_init(&self, _source: &mut dyn SectorSource) -> Result<(), String> {
        Ok(())
    }

    /// `XT_SectorIO`: serve one sector read. The default reads the requested
    /// sectors unchanged from the source.
    fn sector_io(
        &self,
        source: &mut dyn SectorSource,
        request: &SectorRequest,
    ) -> Result<Vec<u8>, String> {
        source.read_sectors(request.first_sector, request.count)
    }

    /// `XT_FileIO`: serve one read of the active document. The default reads
    /// the requested bytes, shortened at the end of the document.
    fn file_io(
        &self,
        context: &mut ExtensionContext,
        request: &FileRequest,
    ) -> Result<FileResponse, String> {
        context.require_capability(Capability::ReadDocument)?;
        file_read(&context.document, request)
    }
}

/// Bounded read behind the default `XT_FileIO`: never past the document, at
/// most [`MAX_IO_BYTES`].
fn file_read(document: &Document, request: &FileRequest) -> Result<FileResponse, String> {
    if request.length > MAX_IO_BYTES {
        return Err(format!(
            "{} bytes requested, over the {MAX_IO_BYTES}-byte I/O limit",
            request.length
        ));
    }
    let size = document.len() as u64;
    let start = request.offset.min(size);
    let end = request
        .offset
        .saturating_add(request.length as u64)
        .min(size);
    let truncated = end < request.offset.saturating_add(request.length as u64);
    let data = document
        .bytes()
        .get(start as usize..end as usize)
        .ok_or_else(|| format!("range {start}..{end} is outside the {size}-byte document"))?
        .to_vec();
    Ok(FileResponse { data, truncated })
}

/// What an extension gets to work with.
#[derive(Clone, Debug, Default)]
pub struct ExtensionContext {
    pub document: Document,
    /// Arguments after the extension name, as the caller passed them.
    pub arguments: Vec<String>,
    /// Text the extension writes for the caller.
    pub output: String,
    /// Structured findings the extension reported.
    pub findings: Vec<Finding>,
    /// Artifacts the extension attached.
    artifacts: Vec<Artifact>,
    /// Current selection as a half-open range, when one is set.
    selection: Option<Range<u64>>,
    /// Capabilities granted for the current run; `None` means unrestricted.
    granted: Option<Vec<Capability>>,
}

impl ExtensionContext {
    pub fn new(document: Document) -> Self {
        Self {
            document,
            ..Self::default()
        }
    }

    pub fn with_arguments(document: Document, arguments: Vec<String>) -> Self {
        Self {
            document,
            arguments,
            ..Self::default()
        }
    }

    pub fn output(&self) -> &str {
        &self.output
    }

    /// Findings reported so far, oldest first.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Artifacts attached so far, oldest first.
    pub fn artifacts(&self) -> &[Artifact] {
        &self.artifacts
    }

    /// The current selection, as a half-open range.
    pub fn selection(&self) -> Option<Range<u64>> {
        self.selection.clone()
    }

    /// Set or clear the selection, keeping it inside the document. An empty
    /// range clears it.
    fn set_selection(&mut self, selection: Option<Range<u64>>) -> Result<(), String> {
        let Some(range) = selection else {
            self.selection = None;
            return Ok(());
        };
        if range.start > range.end {
            return Err(format!(
                "selection {}..{} ends before it starts",
                range.start, range.end
            ));
        }
        if range.start == range.end {
            self.selection = None;
            return Ok(());
        }
        let size = self.document.len() as u64;
        if range.end > size {
            return Err(format!(
                "selection {}..{} is outside the {size}-byte document",
                range.start, range.end
            ));
        }
        self.selection = Some(range);
        Ok(())
    }

    /// Keep the selection inside the document after an edit.
    fn clamp_selection(&mut self) {
        let size = self.document.len() as u64;
        if let Some(range) = &mut self.selection {
            if range.start >= size {
                self.selection = None;
            } else if range.end > size {
                range.end = size;
            }
        }
    }

    /// Attach a named artifact, if [`Capability::ProduceArtifact`] was
    /// granted. Size and count are capped by [`MAX_ARTIFACT_BYTES`] and
    /// [`MAX_ARTIFACTS`].
    pub fn report_artifact(&mut self, name: impl Into<String>, data: &[u8]) -> Result<(), String> {
        self.require_capability(Capability::ProduceArtifact)?;
        let name = name.into();
        if name.is_empty() {
            return Err("the artifact name is empty".to_string());
        }
        if data.len() > MAX_ARTIFACT_BYTES {
            return Err(format!(
                "the artifact is {} bytes, over the {MAX_ARTIFACT_BYTES}-byte limit",
                data.len()
            ));
        }
        if self.artifacts.len() >= MAX_ARTIFACTS {
            return Err(format!("at most {MAX_ARTIFACTS} artifacts fit in one run"));
        }
        self.artifacts.push(Artifact {
            name,
            data: data.to_vec(),
        });
        Ok(())
    }

    /// Restrict what the extension may do. The registry does this before a run.
    pub fn grant(&mut self, capabilities: impl IntoIterator<Item = Capability>) {
        self.granted = Some(capabilities.into_iter().collect());
    }

    /// Lift any restriction, the default for a context built by hand.
    pub fn grant_all(&mut self) {
        self.granted = None;
    }

    /// The granted capabilities, or `None` when unrestricted.
    pub fn granted_capabilities(&self) -> Option<&[Capability]> {
        self.granted.as_deref()
    }

    pub fn has_capability(&self, capability: Capability) -> bool {
        match &self.granted {
            None => true,
            Some(capabilities) => capabilities.contains(&capability),
        }
    }

    /// Check that `capability` was granted.
    pub fn require_capability(&self, capability: Capability) -> Result<(), String> {
        if self.has_capability(capability) {
            Ok(())
        } else {
            Err(format!("missing capability {}", capability.label()))
        }
    }

    /// The document, if [`Capability::ReadDocument`] was granted.
    pub fn read_document(&self) -> Result<&Document, String> {
        self.require_capability(Capability::ReadDocument)?;
        Ok(&self.document)
    }

    /// The document for editing, if [`Capability::WriteDocument`] was granted.
    pub fn document_mut(&mut self) -> Result<&mut Document, String> {
        self.require_capability(Capability::WriteDocument)?;
        Ok(&mut self.document)
    }

    /// Append text to the output channel, if [`Capability::EmitText`] was
    /// granted.
    pub fn emit(&mut self, text: impl AsRef<str>) -> Result<(), String> {
        self.require_capability(Capability::EmitText)?;
        self.output.push_str(text.as_ref());
        Ok(())
    }

    /// Append one line to the output channel.
    pub fn emit_line(&mut self, text: impl AsRef<str>) -> Result<(), String> {
        self.emit(format!("{}\n", text.as_ref()))
    }

    /// Record a finding, if [`Capability::ReportFindings`] was granted.
    pub fn report_finding(
        &mut self,
        offset: Option<u64>,
        kind: impl Into<String>,
        message: impl Into<String>,
    ) -> Result<(), String> {
        self.require_capability(Capability::ReportFindings)?;
        self.findings.push(Finding {
            offset,
            kind: kind.into(),
            message: message.into(),
        });
        Ok(())
    }
}

/// The services an extension can call while it runs, the Rust counterpart of
/// the `XWF_*` host functions.
///
/// [`InProcessHost`] implements it over an [`ExtensionContext`], enforcing
/// the capabilities granted for the run.
pub trait HostApi {
    /// The active document, for reading.
    fn document(&self) -> Result<&Document, String>;

    /// Size of the active document in bytes.
    fn document_len(&self) -> Result<u64, String> {
        self.document().map(|document| document.len() as u64)
    }

    /// `length` bytes at `offset`, bounds-checked and capped at
    /// [`MAX_IO_BYTES`].
    fn read(&mut self, offset: u64, length: usize) -> Result<Vec<u8>, String>;

    /// Overwrite `data` at `offset`; the whole range must already exist.
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), String>;

    /// Replace the half-open `range` with `data`.
    fn replace(&mut self, range: Range<u64>, data: &[u8]) -> Result<(), String>;

    /// The current selection, as a half-open range.
    fn selection(&self) -> Option<Range<u64>>;

    /// Set the selection; an empty range clears it.
    fn set_selection(&mut self, range: Range<u64>) -> Result<(), String>;

    /// Clear the selection.
    fn clear_selection(&mut self) -> Result<(), String>;

    /// Append one message line to the output.
    fn message(&mut self, text: &str) -> Result<(), String>;

    /// Report a structured finding.
    fn finding(&mut self, offset: Option<u64>, kind: &str, message: &str) -> Result<(), String>;

    /// Attach a named artifact.
    fn artifact(&mut self, name: &str, data: &[u8]) -> Result<(), String>;
}

/// An in-process [`HostApi`] over an [`ExtensionContext`] and its
/// [`Document`], enforcing the context's granted capabilities.
///
/// ```no_run
/// use hexcraft::document::Document;
/// use hexcraft::xtension::{ExtensionContext, HostApi, InProcessHost};
///
/// let mut context = ExtensionContext::new(Document::from_bytes(b"abc".to_vec()));
/// let mut host = InProcessHost::new(&mut context);
/// assert_eq!(host.read(0, 2).unwrap(), b"ab");
/// host.write(0, b"X").unwrap();
/// ```
#[derive(Debug)]
pub struct InProcessHost<'a> {
    context: &'a mut ExtensionContext,
}

impl<'a> InProcessHost<'a> {
    pub fn new(context: &'a mut ExtensionContext) -> Self {
        Self { context }
    }
}

impl HostApi for InProcessHost<'_> {
    fn document(&self) -> Result<&Document, String> {
        self.context.require_capability(Capability::ReadDocument)?;
        Ok(&self.context.document)
    }

    fn read(&mut self, offset: u64, length: usize) -> Result<Vec<u8>, String> {
        self.context.require_capability(Capability::ReadDocument)?;
        read_document_range(&self.context.document, offset, length)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        self.context.require_capability(Capability::WriteDocument)?;
        let size = self.context.document.len() as u64;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| format!("range {offset}+{} overflows", data.len()))?;
        if offset > size || end > size {
            return Err(format!(
                "range {offset}..{end} is outside the {size}-byte document"
            ));
        }
        let (start, end) = (offset as usize, end as usize);
        let document = &mut self.context.document;
        if document.is_read_only() {
            return Err("the document is read-only".to_string());
        }
        let changed = document.replace(start..end, data);
        check_document_edit(document, changed)?;
        self.context.clamp_selection();
        Ok(())
    }

    fn replace(&mut self, range: Range<u64>, data: &[u8]) -> Result<(), String> {
        self.context.require_capability(Capability::WriteDocument)?;
        let size = self.context.document.len() as u64;
        if range.start > range.end || range.end > size {
            return Err(format!(
                "range {}..{} is outside the {size}-byte document",
                range.start, range.end
            ));
        }
        let (start, end) = (range.start as usize, range.end as usize);
        let document = &mut self.context.document;
        if document.is_read_only() {
            return Err("the document is read-only".to_string());
        }
        let changed = document.replace(start..end, data);
        check_document_edit(document, changed)?;
        self.context.clamp_selection();
        Ok(())
    }

    fn selection(&self) -> Option<Range<u64>> {
        self.context.selection()
    }

    fn set_selection(&mut self, range: Range<u64>) -> Result<(), String> {
        self.context.set_selection(Some(range))
    }

    fn clear_selection(&mut self) -> Result<(), String> {
        self.context.set_selection(None)
    }

    fn message(&mut self, text: &str) -> Result<(), String> {
        self.context.emit_line(text)
    }

    fn finding(&mut self, offset: Option<u64>, kind: &str, message: &str) -> Result<(), String> {
        self.context.report_finding(offset, kind, message)
    }

    fn artifact(&mut self, name: &str, data: &[u8]) -> Result<(), String> {
        self.context.report_artifact(name, data)
    }
}

/// Bounds-checked read from a document, at most [`MAX_IO_BYTES`].
fn read_document_range(document: &Document, offset: u64, length: usize) -> Result<Vec<u8>, String> {
    if length > MAX_IO_BYTES {
        return Err(format!(
            "{length} bytes requested, over the {MAX_IO_BYTES}-byte I/O limit"
        ));
    }
    let size = document.len() as u64;
    let end = offset
        .checked_add(length as u64)
        .ok_or_else(|| format!("range {offset}+{length} overflows"))?;
    if offset > size || end > size {
        return Err(format!(
            "range {offset}..{end} is outside the {size}-byte document"
        ));
    }
    let (start, end) = (offset as usize, end as usize);
    document
        .bytes()
        .get(start..end)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| format!("range {start}..{end} is outside the document"))
}

/// A `Document` edit result as a `Result`, keeping "nothing changed" a
/// success when the backing reported no failure.
fn check_document_edit(document: &mut Document, changed: bool) -> Result<(), String> {
    if changed {
        return Ok(());
    }
    match document.take_error() {
        Some(error) => Err(format!("the edit failed: {error}")),
        None => Ok(()),
    }
}

/// A command line split into an extension name and its arguments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommandLine {
    pub extension: String,
    pub arguments: Vec<String>,
}

impl CommandLine {
    /// Split `line` with shell-like quoting. An empty line names no extension.
    pub fn parse(line: &str) -> Self {
        let mut tokens = split_command_line(line);
        if tokens.is_empty() {
            return Self::default();
        }
        let extension = tokens.remove(0);
        Self {
            extension,
            arguments: tokens,
        }
    }

    /// Build a command line from an argument vector, the first item being the
    /// extension name.
    pub fn from_arguments(arguments: &[String]) -> Self {
        let mut arguments = arguments.to_vec();
        if arguments.is_empty() {
            return Self::default();
        }
        let extension = arguments.remove(0);
        Self {
            extension,
            arguments,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.extension.is_empty()
    }
}

/// Split a command line into words the way a POSIX shell does for the simple
/// cases: whitespace separates words, single quotes keep everything literal,
/// double quotes keep everything but allow `\"` and `\\`, and a backslash
/// outside quotes escapes the next character.
///
/// Malformed input is tolerated rather than rejected: an unterminated quote
/// ends at the end of the line, and a trailing backslash is dropped.
pub fn split_command_line(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    }
                } else {
                    current.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    started = true;
                }
                '\\' => {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                        started = true;
                    }
                }
                c if c.is_whitespace() => {
                    if started {
                        words.push(std::mem::take(&mut current));
                        started = false;
                    }
                }
                c => {
                    current.push(c);
                    started = true;
                }
            },
        }
    }
    if started {
        words.push(current);
    }
    words
}

/// One step of the extension lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Init,
    Run,
    Finalize,
}

impl Phase {
    /// Every phase, in the order they are called.
    pub const ALL: [Phase; 3] = [Phase::Init, Phase::Run, Phase::Finalize];

    pub fn label(self) -> &'static str {
        match self {
            Phase::Init => "init",
            Phase::Run => "run",
            Phase::Finalize => "finalize",
        }
    }
}

/// How one lifecycle phase ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PhaseOutcome {
    Ok,
    Failed(String),
    /// The phase was not called because an earlier phase failed.
    Skipped,
}

/// The outcome of one lifecycle phase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhaseReport {
    pub phase: Phase,
    pub outcome: PhaseOutcome,
}

/// Everything one extension produced during a registry run.
#[derive(Clone, Debug)]
pub struct ExtensionResult {
    pub name: String,
    /// One report per lifecycle phase, in call order.
    pub phases: Vec<PhaseReport>,
    /// Text the extension appended during this run.
    pub output: String,
    /// Findings the extension reported during this run.
    pub findings: Vec<Finding>,
    /// Artifacts the extension attached during this run.
    pub artifacts: Vec<Artifact>,
    /// The document after the run, when the extension changed it.
    pub document: Option<Document>,
}

impl ExtensionResult {
    /// Whether every called phase succeeded.
    pub fn succeeded(&self) -> bool {
        self.error().is_none()
    }

    /// The first phase error, if any.
    pub fn error(&self) -> Option<&str> {
        self.phases.iter().find_map(|report| match &report.outcome {
            PhaseOutcome::Failed(error) => Some(error.as_str()),
            PhaseOutcome::Ok | PhaseOutcome::Skipped => None,
        })
    }

    /// The outcome of one phase, if it was part of the run.
    pub fn phase(&self, phase: Phase) -> Option<&PhaseOutcome> {
        self.phases
            .iter()
            .find(|report| report.phase == phase)
            .map(|report| &report.outcome)
    }

    /// Whether the extension changed the document.
    pub fn modified(&self) -> bool {
        self.document.is_some()
    }
}

/// Extensions registered by name, in registration order.
#[derive(Default)]
pub struct ExtensionRegistry {
    extensions: Vec<Box<dyn Extension>>,
}

impl ExtensionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an extension. Returns `false` (and keeps the existing one)
    /// when the name is already taken.
    pub fn register(&mut self, extension: Box<dyn Extension>) -> bool {
        if self
            .extensions
            .iter()
            .any(|existing| existing.name() == extension.name())
        {
            return false;
        }
        self.extensions.push(extension);
        true
    }

    /// Register several extensions, skipping duplicate names. Returns how
    /// many were added.
    pub fn register_all(
        &mut self,
        extensions: impl IntoIterator<Item = Box<dyn Extension>>,
    ) -> usize {
        let mut registered = 0;
        for extension in extensions {
            if self.register(extension) {
                registered += 1;
            }
        }
        registered
    }

    pub fn names(&self) -> Vec<&str> {
        self.extensions
            .iter()
            .map(|extension| extension.name())
            .collect()
    }

    /// Name and description of every registered extension.
    pub fn describe(&self) -> Vec<(&str, &str)> {
        self.extensions
            .iter()
            .map(|extension| (extension.name(), extension.description()))
            .collect()
    }

    pub fn get(&self, name: &str) -> Option<&dyn Extension> {
        self.extensions
            .iter()
            .find(|extension| extension.name() == name)
            .map(|extension| extension.as_ref())
    }

    /// Run the extension called `name` through its full lifecycle. An unknown
    /// name is an error, and an extension's own error is passed through
    /// unchanged.
    pub fn run(&self, name: &str, context: &mut ExtensionContext) -> Result<(), String> {
        let result = self.run_with_lifecycle(name, context)?;
        match result.error() {
            Some(error) => Err(error.to_string()),
            None => Ok(()),
        }
    }

    /// Run one extension through init, prepare, run and finalize and report
    /// each phase. Finalize still runs when init, prepare or run failed, for
    /// cleanup. A prepare failure is reported as the Run phase.
    pub fn run_with_lifecycle(
        &self,
        name: &str,
        context: &mut ExtensionContext,
    ) -> Result<ExtensionResult, String> {
        let extension = self
            .get(name)
            .ok_or_else(|| format!("unknown extension {name:?}"))?;
        Ok(self.run_extension(extension, context))
    }

    /// Run every registered extension in registration order on the same
    /// context, collecting one result per extension. A failure does not stop
    /// the following extensions.
    pub fn run_all(&self, context: &mut ExtensionContext) -> Vec<ExtensionResult> {
        self.extensions
            .iter()
            .map(|extension| self.run_extension(extension.as_ref(), context))
            .collect()
    }

    /// Parse `line` as `name arguments...` and run that extension, replacing
    /// the context arguments with the parsed ones.
    pub fn run_command_line(
        &self,
        line: &str,
        context: &mut ExtensionContext,
    ) -> Result<ExtensionResult, String> {
        let command = CommandLine::parse(line);
        if command.is_empty() {
            return Err("the command line names no extension".to_string());
        }
        context.arguments = command.arguments;
        self.run_with_lifecycle(&command.extension, context)
    }

    fn run_extension(
        &self,
        extension: &dyn Extension,
        context: &mut ExtensionContext,
    ) -> ExtensionResult {
        let output_start = context.output.len();
        let findings_start = context.findings.len();
        let artifacts_start = context.artifacts.len();
        let before = context.document.clone();
        let previous_grant = context.granted.clone();
        context.grant(extension.capabilities().iter().copied());

        let mut phases = Vec::with_capacity(Phase::ALL.len());
        let init = extension.init(context);
        let init_ok = init.is_ok();
        phases.push(PhaseReport {
            phase: Phase::Init,
            outcome: phase_outcome(init),
        });
        if init_ok {
            match extension.prepare(context) {
                Ok(()) => {
                    let run = extension.run(context);
                    phases.push(PhaseReport {
                        phase: Phase::Run,
                        outcome: phase_outcome(run),
                    });
                }
                Err(error) => phases.push(PhaseReport {
                    phase: Phase::Run,
                    outcome: PhaseOutcome::Failed(error),
                }),
            }
        } else {
            phases.push(PhaseReport {
                phase: Phase::Run,
                outcome: PhaseOutcome::Skipped,
            });
        }
        let finalize = extension.finalize(context);
        phases.push(PhaseReport {
            phase: Phase::Finalize,
            outcome: phase_outcome(finalize),
        });

        context.granted = previous_grant;
        let changed = context.document.bytes() != before.bytes();
        ExtensionResult {
            name: extension.name().to_string(),
            phases,
            output: context
                .output
                .get(output_start..)
                .map(str::to_string)
                .unwrap_or_else(|| context.output.clone()),
            findings: context
                .findings
                .get(findings_start..)
                .map(<[Finding]>::to_vec)
                .unwrap_or_else(|| context.findings.clone()),
            artifacts: context
                .artifacts
                .get(artifacts_start..)
                .map(<[Artifact]>::to_vec)
                .unwrap_or_else(|| context.artifacts.clone()),
            document: changed.then(|| context.document.clone()),
        }
    }
}

fn phase_outcome(result: Result<(), String>) -> PhaseOutcome {
    match result {
        Ok(()) => PhaseOutcome::Ok,
        Err(error) => PhaseOutcome::Failed(error),
    }
}

/// Remove every `0x00` byte from the document.
pub struct StripNuls;

impl Extension for StripNuls {
    fn name(&self) -> &str {
        "strip-nuls"
    }

    fn description(&self) -> &str {
        "Remove every 0x00 byte from the document"
    }

    fn capabilities(&self) -> &[Capability] {
        &[
            Capability::ReadDocument,
            Capability::WriteDocument,
            Capability::EmitText,
        ]
    }

    fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
        let stripped: Vec<u8> = context
            .document
            .bytes()
            .iter()
            .copied()
            .filter(|&byte| byte != 0)
            .collect();
        let removed = context.document.len() - stripped.len();
        if removed == 0 {
            context.emit("no NUL bytes found")?;
            return Ok(());
        }
        let len = context.document.len();
        context.document_mut()?.replace(0..len, &stripped);
        context.emit(format!("removed {removed} NUL byte(s)"))
    }
}

/// XOR the document with a repeating key given as hex, e.g. `"FF 00 A5"`.
pub struct XorBytes;

impl Extension for XorBytes {
    fn name(&self) -> &str {
        "xor-bytes"
    }

    fn description(&self) -> &str {
        "XOR the document with a repeating hex key, e.g. \"FF 00 A5\""
    }

    fn capabilities(&self) -> &[Capability] {
        &[
            Capability::ReadDocument,
            Capability::WriteDocument,
            Capability::EmitText,
        ]
    }

    fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
        let key = context
            .arguments
            .first()
            .ok_or_else(|| "xor-bytes needs a hex key argument".to_string())?;
        let key = encoding::parse_hex(key).map_err(|error| format!("xor-bytes key: {error}"))?;
        if key.is_empty() {
            return Err("xor-bytes key is empty".to_string());
        }
        let mut bytes = context.document.bytes().to_vec();
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte ^= key[index % key.len()];
        }
        let len = context.document.len();
        context.document_mut()?.replace(0..len, &bytes);
        context.emit(format!("XORed {len} byte(s) with a {}-byte key", key.len()))
    }
}
