//! X-Ways Forensics X-Tension host API (pure-Rust).
//!
//! This module exposes a host-side surface inspired by the X-Tension API:
//! extensions register by name, advertise a [`PluginManifest`], receive a host
//! context with read-only access to evidence bytes and case metadata, and
//! report findings/artifacts back to the host. Reporting is checked against
//! the capabilities an extension declares: one without
//! [`Capability::ReportFinding`] or [`Capability::EmitArtifact`] gets a typed
//! [`XwfError::MissingCapability`] instead. It complements [`crate::xtension`],
//! which provides the in-memory document-editing extension trait.

use crate::xtension::{Extension, ExtensionContext};
use std::fmt;

/// A host capability an extension may request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Capability {
    ReadEvidence,
    ReadCase,
    ReportFinding,
    EmitArtifact,
}

impl Capability {
    /// Every capability, in declaration order.
    pub const ALL: [Capability; 4] = [
        Capability::ReadEvidence,
        Capability::ReadCase,
        Capability::ReportFinding,
        Capability::EmitArtifact,
    ];

    /// Short lowercase name, as used in manifests and reports.
    pub fn label(self) -> &'static str {
        match self {
            Capability::ReadEvidence => "read-evidence",
            Capability::ReadCase => "read-case",
            Capability::ReportFinding => "report-finding",
            Capability::EmitArtifact => "emit-artifact",
        }
    }
}

/// Metadata describing an extension: its name, version, author and the
/// capabilities it requests from the host.
///
/// A manifest is declarative. [`XwfExtension::capabilities`] is what the host
/// grants for a run, and the host refuses a finding or artifact when that
/// grant is missing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub author: String,
    pub requested_capabilities: Vec<Capability>,
}

impl PluginManifest {
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        author: impl Into<String>,
        requested_capabilities: impl IntoIterator<Item = Capability>,
    ) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            author: author.into(),
            requested_capabilities: requested_capabilities.into_iter().collect(),
        }
    }

    /// Whether the manifest asks for `capability`.
    pub fn requests(&self, capability: Capability) -> bool {
        self.requested_capabilities.contains(&capability)
    }
}

/// A finding reported by an extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub offset: Option<u64>,
    pub kind: String,
    pub message: String,
}

/// A named artifact emitted by an extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub name: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// Read-only evidence view exposed to extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceView {
    pub name: String,
    pub bytes: Vec<u8>,
}

impl EvidenceView {
    pub fn new(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            bytes,
        }
    }

    pub fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Read at most `len` bytes from `offset`. Out-of-range reads return an empty slice.
    pub fn read(&self, offset: u64, len: usize) -> &[u8] {
        let start = offset as usize;
        if start >= self.bytes.len() || len == 0 {
            return &[];
        }
        let end = start.saturating_add(len).min(self.bytes.len());
        &self.bytes[start..end]
    }
}

/// One evidence item as listed in the case metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceInfo {
    pub name: String,
    pub size: u64,
}

impl EvidenceInfo {
    pub fn new(name: impl Into<String>, size: u64) -> Self {
        Self {
            name: name.into(),
            size,
        }
    }
}

/// Case metadata exposed to an extension: the evidence list, the offset the
/// examiner selected, and whether the case is read-only.
///
/// A read-only case refuses changes through [`HostContext::select_offset`]
/// and [`HostContext::record_evidence`]. Reporting findings and emitting
/// artifacts stay allowed: they add to the run's output, not to the case.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaseMetadata {
    /// Evidence items in the case, in load order.
    pub evidence: Vec<EvidenceInfo>,
    /// Offset selected in the evidence view, if any.
    pub selected_offset: Option<u64>,
    /// Whether the case is opened read-only.
    pub read_only: bool,
}

impl CaseMetadata {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_evidence(mut self, evidence: EvidenceInfo) -> Self {
        self.add_evidence(evidence);
        self
    }

    pub fn with_selected_offset(mut self, offset: u64) -> Self {
        self.selected_offset = Some(offset);
        self
    }

    /// Mark the case read-only.
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The evidence names in load order.
    pub fn evidence_names(&self) -> Vec<&str> {
        self.evidence
            .iter()
            .map(|item| item.name.as_str())
            .collect()
    }

    /// Add an evidence item, replacing one with the same name.
    pub fn add_evidence(&mut self, evidence: EvidenceInfo) {
        match self
            .evidence
            .iter_mut()
            .find(|item| item.name == evidence.name)
        {
            Some(existing) => *existing = evidence,
            None => self.evidence.push(evidence),
        }
    }
}

/// Host context passed to an XWF-style extension.
///
/// A context built by hand is unrestricted. [`XwfHost::run`] grants an
/// extension only the capabilities it declares, for the duration of the run,
/// so [`HostContext::report_finding`] and [`HostContext::emit_artifact`]
/// return [`XwfError::MissingCapability`] when the extension did not ask for
/// them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostContext {
    pub case_name: String,
    pub evidence: Option<EvidenceView>,
    pub findings: Vec<Finding>,
    pub artifacts: Vec<Artifact>,
    pub log: Vec<String>,
    /// Evidence list, selected offset and read-only flag of the case.
    pub case: CaseMetadata,
    /// Capabilities granted for the current run; `None` means unrestricted.
    granted_capabilities: Option<Vec<Capability>>,
}

impl HostContext {
    pub fn new(case_name: impl Into<String>) -> Self {
        Self {
            case_name: case_name.into(),
            ..Self::default()
        }
    }

    /// Attach evidence and list it in the case metadata.
    pub fn with_evidence(mut self, evidence: EvidenceView) -> Self {
        self.case
            .add_evidence(EvidenceInfo::new(evidence.name.clone(), evidence.len()));
        self.evidence = Some(evidence);
        self
    }

    /// Replace the case metadata.
    pub fn with_case_metadata(mut self, case: CaseMetadata) -> Self {
        self.case = case;
        self
    }

    pub fn case_metadata(&self) -> &CaseMetadata {
        &self.case
    }

    /// Evidence items in the case, in load order.
    pub fn evidence_list(&self) -> &[EvidenceInfo] {
        &self.case.evidence
    }

    /// Offset the examiner selected in the evidence view, if any.
    pub fn selected_offset(&self) -> Option<u64> {
        self.case.selected_offset
    }

    pub fn is_read_only(&self) -> bool {
        self.case.read_only
    }

    /// Move the selected offset. Refused when the case is read-only.
    pub fn select_offset(&mut self, offset: u64) -> Result<(), XwfError> {
        self.ensure_writable()?;
        self.case.selected_offset = Some(offset);
        Ok(())
    }

    /// Add an evidence item to the case metadata. Refused when the case is
    /// read-only.
    pub fn record_evidence(&mut self, evidence: EvidenceInfo) -> Result<(), XwfError> {
        self.ensure_writable()?;
        self.case.add_evidence(evidence);
        Ok(())
    }

    fn ensure_writable(&self) -> Result<(), XwfError> {
        if self.case.read_only {
            Err(XwfError::ReadOnly)
        } else {
            Ok(())
        }
    }

    /// Restrict what the extension may report. The host does this before a run.
    pub fn grant(&mut self, capabilities: impl IntoIterator<Item = Capability>) {
        self.granted_capabilities = Some(capabilities.into_iter().collect());
    }

    /// Lift any restriction, the default for a context built by hand.
    pub fn grant_all(&mut self) {
        self.granted_capabilities = None;
    }

    /// The granted capabilities, or `None` when unrestricted.
    pub fn granted_capabilities(&self) -> Option<&[Capability]> {
        self.granted_capabilities.as_deref()
    }

    pub fn has_capability(&self, capability: Capability) -> bool {
        match &self.granted_capabilities {
            None => true,
            Some(capabilities) => capabilities.contains(&capability),
        }
    }

    fn require(&self, capability: Capability) -> Result<(), XwfError> {
        if self.has_capability(capability) {
            Ok(())
        } else {
            Err(XwfError::MissingCapability(capability))
        }
    }

    /// Record a finding. Requires [`Capability::ReportFinding`].
    pub fn report_finding(
        &mut self,
        offset: Option<u64>,
        kind: impl Into<String>,
        message: impl Into<String>,
    ) -> Result<(), XwfError> {
        self.require(Capability::ReportFinding)?;
        self.findings.push(Finding {
            offset,
            kind: kind.into(),
            message: message.into(),
        });
        Ok(())
    }

    /// Record a named artifact. Requires [`Capability::EmitArtifact`].
    pub fn emit_artifact(
        &mut self,
        name: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<(), XwfError> {
        self.require(Capability::EmitArtifact)?;
        self.artifacts.push(Artifact {
            name: name.into(),
            content_type: content_type.into(),
            bytes,
        });
        Ok(())
    }

    pub fn log(&mut self, message: impl Into<String>) {
        self.log.push(message.into());
    }
}

/// Result of running one extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunReport {
    pub extension: String,
    pub findings: usize,
    pub artifacts: usize,
    pub log: Vec<String>,
}

/// XWF-style extension.
pub trait XwfExtension {
    fn name(&self) -> &str;
    fn description(&self) -> &str {
        ""
    }
    fn capabilities(&self) -> &[Capability] {
        &[Capability::ReadEvidence, Capability::ReportFinding]
    }
    /// Metadata for this extension. The default carries the extension's name
    /// and declared capabilities; override it to add a version and author.
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new(self.name(), "", "", self.capabilities().iter().copied())
    }
    fn run(&self, host: &mut HostContext) -> Result<(), XwfError>;
}

/// Host/extension error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XwfError {
    UnknownExtension(String),
    MissingEvidence,
    MissingCapability(Capability),
    /// The case is read-only, so its metadata cannot be changed.
    ReadOnly,
    Failed(String),
}

impl fmt::Display for XwfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownExtension(name) => write!(f, "unknown XWF extension {name:?}"),
            Self::MissingEvidence => write!(f, "no evidence loaded"),
            Self::MissingCapability(cap) => write!(f, "missing capability {cap:?}"),
            Self::ReadOnly => write!(f, "the case is read-only"),
            Self::Failed(msg) => write!(f, "extension failed: {msg}"),
        }
    }
}

impl std::error::Error for XwfError {}

/// Registry and runner for XWF extensions.
#[derive(Default)]
pub struct XwfHost {
    extensions: Vec<Box<dyn XwfExtension>>,
}

impl XwfHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, extension: Box<dyn XwfExtension>) -> bool {
        if self.extensions.iter().any(|e| e.name() == extension.name()) {
            return false;
        }
        self.extensions.push(extension);
        true
    }

    pub fn names(&self) -> Vec<&str> {
        self.extensions.iter().map(|e| e.name()).collect()
    }

    pub fn describe(&self) -> Vec<(&str, &str)> {
        self.extensions
            .iter()
            .map(|e| (e.name(), e.description()))
            .collect()
    }

    pub fn get(&self, name: &str) -> Option<&dyn XwfExtension> {
        self.extensions
            .iter()
            .find(|e| e.name() == name)
            .map(|e| e.as_ref())
    }

    /// Manifest of every registered extension, in registration order.
    pub fn manifests(&self) -> Vec<PluginManifest> {
        self.extensions.iter().map(|e| e.manifest()).collect()
    }

    /// Manifest of one extension, if it is registered.
    pub fn manifest(&self, name: &str) -> Option<PluginManifest> {
        self.get(name).map(|extension| extension.manifest())
    }

    /// Run one extension with exactly the capabilities it declares.
    pub fn run(&self, name: &str, host: &mut HostContext) -> Result<RunReport, XwfError> {
        let ext = self
            .get(name)
            .ok_or_else(|| XwfError::UnknownExtension(name.to_string()))?;
        let granted = host.granted_capabilities.clone();
        host.grant(ext.capabilities().iter().copied());
        let result = ext.run(host);
        host.granted_capabilities = granted;
        result?;
        Ok(RunReport {
            extension: name.to_string(),
            findings: host.findings.len(),
            artifacts: host.artifacts.len(),
            log: host.log.clone(),
        })
    }
}

/// Built-in: reports printable ASCII strings of a minimum length.
pub struct AsciiStringFinder {
    pub min_len: usize,
}
impl Default for AsciiStringFinder {
    fn default() -> Self {
        Self { min_len: 4 }
    }
}
impl XwfExtension for AsciiStringFinder {
    fn name(&self) -> &str {
        "ascii-strings"
    }
    fn description(&self) -> &str {
        "Find printable ASCII strings in evidence"
    }
    fn run(&self, host: &mut HostContext) -> Result<(), XwfError> {
        let evidence = host.evidence.as_ref().ok_or(XwfError::MissingEvidence)?;
        let mut start: Option<usize> = None;
        let mut hits: Vec<(u64, String)> = Vec::new();
        let bytes = &evidence.bytes;
        let total = evidence.len();
        for i in 0..=bytes.len() {
            let printable = bytes
                .get(i)
                .map(|b| (0x20..=0x7e).contains(b))
                .unwrap_or(false);
            match (start, printable) {
                (None, true) => start = Some(i),
                (Some(s), false) => {
                    if i - s >= self.min_len {
                        let text = String::from_utf8_lossy(&bytes[s..i]).to_string();
                        hits.push((s as u64, text));
                    }
                    start = None;
                }
                _ => {}
            }
        }
        for (offset, text) in hits {
            host.report_finding(Some(offset), "string", text)?;
        }
        host.log(format!("scanned {total} bytes"));
        Ok(())
    }
}

/// Built-in: reports file signatures found in evidence.
pub struct SignatureFinder;
impl XwfExtension for SignatureFinder {
    fn name(&self) -> &str {
        "signatures"
    }
    fn description(&self) -> &str {
        "Find common file signatures in evidence"
    }
    fn run(&self, host: &mut HostContext) -> Result<(), XwfError> {
        let evidence = host.evidence.as_ref().ok_or(XwfError::MissingEvidence)?;
        let sigs: &[(&[u8], &str)] = &[
            (b"\x89PNG\r\n\x1a\n", "png"),
            (b"\xff\xd8\xff", "jpeg"),
            (b"PK\x03\x04", "zip"),
            (b"%PDF", "pdf"),
            (b"Rar!\x1A\x07", "rar"),
            (b"7z\xBC\xAF\x27\x1C", "7z"),
        ];
        let mut hits: Vec<(u64, &'static str)> = Vec::new();
        for (sig, name) in sigs {
            let mut pos = 0usize;
            while pos + sig.len() <= evidence.bytes.len() {
                if &evidence.bytes[pos..pos + sig.len()] == *sig {
                    hits.push((pos as u64, *name));
                }
                pos += 1;
            }
        }
        for (offset, name) in hits {
            host.report_finding(Some(offset), "signature", name.to_string())?;
        }
        Ok(())
    }
}

/// ZIP local file header, the start of a carved archive.
const ZIP_LOCAL_HEADER: &[u8] = b"PK\x03\x04";
/// ZIP end-of-central-directory record, the end of a carved archive.
const ZIP_EOCD: &[u8] = b"PK\x05\x06";
/// Fixed part of the end record; a trailing comment follows it.
const ZIP_EOCD_MIN_LEN: usize = 22;
/// PDF header, the start of a carved document.
const PDF_HEADER: &[u8] = b"%PDF-";
/// PDF end-of-file marker.
const PDF_EOF: &[u8] = b"%%EOF";

/// Built-in sample: carves embedded ZIP and PDF files into artifacts.
///
/// A ZIP runs from its first local file header to the end-of-central-directory
/// record, including the archive comment. A PDF runs from its `%PDF-` header
/// to the last `%%EOF` before the next PDF header. Every boundary is
/// bounds-checked: a truncated or malformed container is skipped.
pub struct ArtifactCarver;

impl XwfExtension for ArtifactCarver {
    fn name(&self) -> &str {
        "carve-artifacts"
    }
    fn description(&self) -> &str {
        "Carve embedded ZIP and PDF files into artifacts"
    }
    fn capabilities(&self) -> &[Capability] {
        &[Capability::ReadEvidence, Capability::EmitArtifact]
    }
    fn run(&self, host: &mut HostContext) -> Result<(), XwfError> {
        let carved: Vec<(usize, &'static str, &'static str, Vec<u8>)> = {
            let evidence = host.evidence.as_ref().ok_or(XwfError::MissingEvidence)?;
            carve_embedded(&evidence.bytes)
                .into_iter()
                .filter_map(|(start, end, extension, content_type)| {
                    let bytes = evidence.bytes.get(start..end)?.to_vec();
                    Some((start, extension, content_type, bytes))
                })
                .collect()
        };
        let count = carved.len();
        for (offset, extension, content_type, bytes) in carved {
            host.emit_artifact(
                format!("carved-{offset:08x}.{extension}"),
                content_type,
                bytes,
            )?;
        }
        host.log(format!("carved {count} embedded file(s)"));
        Ok(())
    }
}

/// Carve embedded ZIP and PDF containers, sorted by offset.
fn carve_embedded(bytes: &[u8]) -> Vec<(usize, usize, &'static str, &'static str)> {
    let mut carved = Vec::new();
    for start in find_all(bytes, ZIP_LOCAL_HEADER) {
        if let Some(end) = zip_end(bytes, start) {
            carved.push((start, end, "zip", "application/zip"));
        }
    }
    for start in find_all(bytes, PDF_HEADER) {
        if let Some(end) = pdf_end(bytes, start) {
            carved.push((start, end, "pdf", "application/pdf"));
        }
    }
    carved.sort_by_key(|&(start, end, _, _)| (start, end));
    carved
}

/// Offsets of every occurrence of `needle` in `haystack`.
fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    if needle.is_empty() || needle.len() > haystack.len() {
        return found;
    }
    for (offset, window) in haystack.windows(needle.len()).enumerate() {
        if window == needle {
            found.push(offset);
        }
    }
    found
}

/// End offset of the ZIP starting at `start`: just past the end record and
/// its comment. The first end record that fits in the evidence wins.
fn zip_end(bytes: &[u8], start: usize) -> Option<usize> {
    let search = bytes.get(start..)?;
    for relative in find_all(search, ZIP_EOCD) {
        let eocd = start.checked_add(relative)?;
        let comment_length = eocd.checked_add(20)?;
        let low = *bytes.get(comment_length)?;
        let high = *bytes.get(comment_length.checked_add(1)?)?;
        let end = eocd
            .checked_add(ZIP_EOCD_MIN_LEN)?
            .checked_add(usize::from(u16::from_le_bytes([low, high])))?;
        if end <= bytes.len() {
            return Some(end);
        }
    }
    None
}

/// End offset of the PDF starting at `start`: just past the last end-of-file
/// marker before the next PDF header.
fn pdf_end(bytes: &[u8], start: usize) -> Option<usize> {
    let after_header = start.checked_add(PDF_HEADER.len())?;
    let next_header = find_all(bytes.get(after_header..)?, PDF_HEADER)
        .first()
        .copied()
        .map(|relative| after_header + relative)
        .unwrap_or(bytes.len());
    let limit = next_header.min(bytes.len()).max(after_header);
    let region = bytes.get(start..limit)?;
    let relative = find_all(region, PDF_EOF).last().copied()?;
    start.checked_add(relative)?.checked_add(PDF_EOF.len())
}

/// Adapter: run a legacy [`crate::xtension::Extension`] through the XWF host.
pub struct DocumentExtensionAdapter<E: Extension> {
    inner: E,
}
impl<E: Extension> DocumentExtensionAdapter<E> {
    pub fn new(inner: E) -> Self {
        Self { inner }
    }
}
impl<E: Extension> XwfExtension for DocumentExtensionAdapter<E> {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn description(&self) -> &str {
        self.inner.description()
    }
    fn capabilities(&self) -> &[Capability] {
        &[Capability::ReadEvidence, Capability::EmitArtifact]
    }
    fn run(&self, host: &mut HostContext) -> Result<(), XwfError> {
        let bytes = host
            .evidence
            .as_ref()
            .map(|e| e.bytes.clone())
            .unwrap_or_default();
        let mut ctx = ExtensionContext::new(crate::document::Document::from_bytes(bytes));
        self.inner.run(&mut ctx).map_err(XwfError::Failed)?;
        host.emit_artifact(
            "document.bin",
            "application/octet-stream",
            ctx.document.bytes().to_vec(),
        )?;
        if !ctx.output.is_empty() {
            host.log(ctx.output);
        }
        Ok(())
    }
}

/// Convenience: a host preloaded with built-in extensions.
pub fn default_host() -> XwfHost {
    let mut host = XwfHost::new();
    host.register(Box::new(AsciiStringFinder::default()));
    host.register(Box::new(SignatureFinder));
    host
}
