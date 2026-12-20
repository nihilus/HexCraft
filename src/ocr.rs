//! OCR support through an external Tesseract executable.
//!
//! Tesseract is run in TSV, hOCR, ALTO or plain-text mode and its bounded
//! output is parsed into words, lines and one text block. The module never
//! decodes an image itself: an input is accepted only when its magic bytes
//! name a supported image format, so an arbitrary file is not handed to the
//! external program. Multi-page TIFF inputs are kept apart by Tesseract's
//! page numbers, and the TIFF directory chain can be counted without decoding
//! pixels. Commands have a deadline, output is read with a hard cap, a missing
//! executable is a typed error, temporary images are removed on every path,
//! and a malformed output row or tag is skipped rather than fatal.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Largest Tesseract output accepted, in bytes.
pub const MAX_OCR_OUTPUT_BYTES: usize = 1024 * 1024;

/// Default deadline for one Tesseract invocation.
pub const OCR_TIMEOUT: Duration = Duration::from_secs(30);

/// Largest diagnostic text kept from stderr, in bytes.
const MAX_STDERR_BYTES: usize = 64 * 1024;
/// Longest stderr excerpt put into an error message, in characters.
const MAX_ERROR_STDERR_CHARS: usize = 2048;
/// Bytes read to sniff an image signature.
const HEADER_BYTES: usize = 32;
/// Columns in a Tesseract TSV row.
const TSV_FIELDS: usize = 12;
/// The TSV level that carries words.
const WORD_LEVEL: u32 = 5;
/// Most TIFF directories walked when counting pages.
const MAX_TIFF_PAGES: u32 = 4096;

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Output mode passed to Tesseract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OcrFormat {
    /// Tab-separated word boxes (`tsv`).
    #[default]
    Tsv,
    /// hOCR HTML (`hocr`).
    Hocr,
    /// ALTO XML (`alto`).
    Alto,
    /// Plain text, with no output config argument.
    Text,
}

impl OcrFormat {
    fn config(self) -> Option<&'static str> {
        match self {
            OcrFormat::Tsv => Some("tsv"),
            OcrFormat::Hocr => Some("hocr"),
            OcrFormat::Alto => Some("alto"),
            OcrFormat::Text => None,
        }
    }
}

/// Tesseract page segmentation modes (`--psm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSegMode {
    /// Orientation and script detection only.
    OsdOnly,
    /// Automatic segmentation with orientation and script detection.
    AutoWithOsd,
    /// Automatic segmentation without orientation detection.
    AutoOnly,
    /// Fully automatic segmentation (Tesseract's default).
    Auto,
    /// One column of text of variable sizes.
    SingleColumn,
    /// One uniform block of vertically aligned text.
    VerticalBlock,
    /// One uniform block of text.
    SingleBlock,
    /// One text line.
    SingleLine,
    /// One word.
    SingleWord,
    /// One word in a circle.
    CircleWord,
    /// One character.
    SingleChar,
    /// Sparse text in no particular order.
    SparseText,
    /// Sparse text with orientation and script detection.
    SparseTextWithOsd,
    /// One raw line, bypassing Tesseract-specific hacks.
    RawLine,
}

impl PageSegMode {
    /// The numeric value Tesseract expects after `--psm`.
    pub fn value(self) -> u8 {
        match self {
            PageSegMode::OsdOnly => 0,
            PageSegMode::AutoWithOsd => 1,
            PageSegMode::AutoOnly => 2,
            PageSegMode::Auto => 3,
            PageSegMode::SingleColumn => 4,
            PageSegMode::VerticalBlock => 5,
            PageSegMode::SingleBlock => 6,
            PageSegMode::SingleLine => 7,
            PageSegMode::SingleWord => 8,
            PageSegMode::CircleWord => 9,
            PageSegMode::SingleChar => 10,
            PageSegMode::SparseText => 11,
            PageSegMode::SparseTextWithOsd => 12,
            PageSegMode::RawLine => 13,
        }
    }

    /// The mode with this numeric value, as passed after `--psm`.
    pub fn from_value(value: u8) -> Option<Self> {
        Some(match value {
            0 => PageSegMode::OsdOnly,
            1 => PageSegMode::AutoWithOsd,
            2 => PageSegMode::AutoOnly,
            3 => PageSegMode::Auto,
            4 => PageSegMode::SingleColumn,
            5 => PageSegMode::VerticalBlock,
            6 => PageSegMode::SingleBlock,
            7 => PageSegMode::SingleLine,
            8 => PageSegMode::SingleWord,
            9 => PageSegMode::CircleWord,
            10 => PageSegMode::SingleChar,
            11 => PageSegMode::SparseText,
            12 => PageSegMode::SparseTextWithOsd,
            13 => PageSegMode::RawLine,
            _ => return None,
        })
    }
}

/// One word from the TSV output.
#[derive(Clone, Debug, PartialEq)]
pub struct OcrWord {
    pub level: u32,
    pub page: u32,
    pub block: u32,
    pub paragraph: u32,
    pub line: u32,
    pub word: u32,
    pub left: u32,
    pub top: u32,
    pub width: u32,
    pub height: u32,
    pub conf: f64,
    pub text: String,
}

impl OcrWord {
    /// The word's bounding box as `(left, top, width, height)`, in pixels.
    pub fn bbox(&self) -> (u32, u32, u32, u32) {
        (self.left, self.top, self.width, self.height)
    }

    /// The x coordinate just past the word's right edge.
    pub fn right(&self) -> u32 {
        self.left.saturating_add(self.width)
    }

    /// The y coordinate just past the word's bottom edge.
    pub fn bottom(&self) -> u32 {
        self.top.saturating_add(self.height)
    }
}

/// The words of one TSV line, with the line's bounding box.
#[derive(Clone, Debug, PartialEq)]
pub struct OcrLine {
    pub page: u32,
    pub block: u32,
    pub paragraph: u32,
    pub line: u32,
    pub left: u32,
    pub top: u32,
    pub width: u32,
    pub height: u32,
    pub conf: f64,
    pub text: String,
    pub words: Vec<OcrWord>,
}

impl OcrLine {
    /// The line's bounding box as `(left, top, width, height)`, in pixels.
    pub fn bbox(&self) -> (u32, u32, u32, u32) {
        (self.left, self.top, self.width, self.height)
    }

    /// The x coordinate just past the line's right edge.
    pub fn right(&self) -> u32 {
        self.left.saturating_add(self.width)
    }

    /// The y coordinate just past the line's bottom edge.
    pub fn bottom(&self) -> u32 {
        self.top.saturating_add(self.height)
    }
}

/// Everything read from one image.
#[derive(Clone, Debug, PartialEq)]
pub struct OcrResult {
    pub text: String,
    pub lines: Vec<OcrLine>,
    pub words: Vec<OcrWord>,
    /// Mean confidence over words with a non-negative confidence.
    pub mean_confidence: Option<f64>,
}

impl OcrResult {
    /// Number of distinct pages in the parsed lines. Tesseract numbers the
    /// pages of a multi-page TIFF from 1; plain text without page markup
    /// counts as one page, and no lines count as zero.
    pub fn page_count(&self) -> u32 {
        let mut pages: Vec<u32> = self.lines.iter().map(|line| line.page).collect();
        pages.sort_unstable();
        pages.dedup();
        u32::try_from(pages.len()).unwrap_or(u32::MAX)
    }

    /// The lines of one page, in order.
    pub fn lines_on_page(&self, page: u32) -> impl Iterator<Item = &OcrLine> {
        self.lines.iter().filter(move |line| line.page == page)
    }

    /// The words of one page, in order.
    pub fn words_on_page(&self, page: u32) -> impl Iterator<Item = &OcrWord> {
        self.words.iter().filter(move |word| word.page == page)
    }
}

/// A Tesseract invocation configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OcrEngine {
    pub program: PathBuf,
    pub languages: String,
    /// Arguments placed before the final `tsv` config, such as `--psm 6`.
    pub extra_args: Vec<String>,
}

impl Default for OcrEngine {
    /// The `TESSERACT` environment variable when set, else `tesseract`.
    fn default() -> Self {
        let program = std::env::var_os("TESSERACT")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("tesseract"));
        OcrEngine {
            program,
            languages: "eng".to_string(),
            extra_args: Vec::new(),
        }
    }
}

impl OcrEngine {
    /// Find a working Tesseract, preferring `TESSERACT` over `tesseract`.
    pub fn detect() -> Option<OcrEngine> {
        let mut candidates = Vec::new();
        if let Some(value) = std::env::var_os("TESSERACT").filter(|value| !value.is_empty()) {
            candidates.push(PathBuf::from(value));
        }
        candidates.push(PathBuf::from("tesseract"));
        for program in candidates {
            let engine = OcrEngine {
                program,
                ..OcrEngine::default()
            };
            if engine.version_works() {
                return Some(engine);
            }
        }
        None
    }

    fn version_works(&self) -> bool {
        let mut command = Command::new(&self.program);
        command.arg("--version");
        run_command(command, MAX_STDERR_BYTES, MAX_STDERR_BYTES, OCR_TIMEOUT)
            .map(|output| output.success && !output.timed_out)
            .unwrap_or(false)
    }

    /// Replace the language list (`-l`).
    pub fn with_languages(mut self, languages: impl Into<String>) -> Self {
        self.languages = languages.into();
        self
    }

    /// Set the page segmentation mode, replacing an earlier `--psm` (with
    /// either `--psm N` or `--psm=N`) in [`OcrEngine::extra_args`].
    pub fn with_page_segmentation(mut self, mode: PageSegMode) -> Self {
        let mut kept = Vec::with_capacity(self.extra_args.len() + 2);
        let mut skip_next = false;
        for arg in self.extra_args.drain(..) {
            if skip_next {
                skip_next = false;
                continue;
            }
            if arg == "--psm" {
                skip_next = true;
                continue;
            }
            if arg.starts_with("--psm=") {
                continue;
            }
            kept.push(arg);
        }
        kept.push("--psm".to_string());
        kept.push(mode.value().to_string());
        self.extra_args = kept;
        self
    }

    /// Recognize an image file after checking that its magic bytes are an
    /// image format Tesseract understands.
    pub fn recognize_file(&self, image: &Path) -> Result<OcrResult, OcrError> {
        self.recognize_image_file(image)
    }

    /// Recognize an image file in TSV mode, refusing non-image content.
    pub fn recognize_image_file(&self, image: &Path) -> Result<OcrResult, OcrError> {
        self.recognize_image_file_with_timeout(image, OcrFormat::Tsv, OCR_TIMEOUT)
    }

    /// Recognize an image file in the chosen output format.
    pub fn recognize_image_file_as(
        &self,
        image: &Path,
        format: OcrFormat,
    ) -> Result<OcrResult, OcrError> {
        self.recognize_image_file_with_timeout(image, format, OCR_TIMEOUT)
    }

    /// Recognize an image file with an explicit output format and deadline.
    pub fn recognize_image_file_with_timeout(
        &self,
        image: &Path,
        format: OcrFormat,
        timeout: Duration,
    ) -> Result<OcrResult, OcrError> {
        let mut file = File::open(image).map_err(|source| OcrError::Io {
            action: "open",
            path: image.to_path_buf(),
            source,
        })?;
        let mut header = [0u8; HEADER_BYTES];
        let read = file.read(&mut header).map_err(|source| OcrError::Io {
            action: "read",
            path: image.to_path_buf(),
            source,
        })?;
        if read == 0 {
            return Err(OcrError::EmptyInput(image.to_path_buf()));
        }
        if !is_image(&header[..read]) {
            return Err(OcrError::NonImage(image.to_path_buf()));
        }
        self.run_tesseract(image, format, timeout)
    }

    /// Recognize an image file as TSV (word boxes and confidences).
    pub fn recognize_tsv_file(&self, image: &Path) -> Result<OcrResult, OcrError> {
        self.recognize_image_file_as(image, OcrFormat::Tsv)
    }

    /// Recognize an image file as hOCR.
    pub fn recognize_hocr_file(&self, image: &Path) -> Result<OcrResult, OcrError> {
        self.recognize_image_file_as(image, OcrFormat::Hocr)
    }

    /// Recognize an image file as ALTO.
    pub fn recognize_alto_file(&self, image: &Path) -> Result<OcrResult, OcrError> {
        self.recognize_image_file_as(image, OcrFormat::Alto)
    }

    /// Recognize an image file as plain text.
    pub fn recognize_text_file(&self, image: &Path) -> Result<OcrResult, OcrError> {
        self.recognize_image_file_as(image, OcrFormat::Text)
    }

    /// Recognize image bytes in TSV mode. The bytes are written to a unique
    /// temporary file, which is removed on every return path.
    pub fn recognize_bytes(&self, bytes: &[u8]) -> Result<OcrResult, OcrError> {
        self.recognize_bytes_with_timeout(bytes, OcrFormat::Tsv, OCR_TIMEOUT)
    }

    /// Recognize image bytes in the chosen output format.
    pub fn recognize_bytes_as(
        &self,
        bytes: &[u8],
        format: OcrFormat,
    ) -> Result<OcrResult, OcrError> {
        self.recognize_bytes_with_timeout(bytes, format, OCR_TIMEOUT)
    }

    /// Recognize image bytes with an explicit output format and deadline.
    pub fn recognize_bytes_with_timeout(
        &self,
        bytes: &[u8],
        format: OcrFormat,
        timeout: Duration,
    ) -> Result<OcrResult, OcrError> {
        if bytes.is_empty() {
            return Err(OcrError::EmptyInput(PathBuf::from("<bytes>")));
        }
        if !is_image(bytes) {
            return Err(OcrError::NotAnImage);
        }
        let temp = write_temp_image(bytes)?;
        self.run_tesseract(&temp.path, format, timeout)
    }

    fn run_tesseract(
        &self,
        image: &Path,
        format: OcrFormat,
        timeout: Duration,
    ) -> Result<OcrResult, OcrError> {
        let mut command = Command::new(&self.program);
        command.arg(image).arg("stdout");
        let languages = self.languages.trim();
        if !languages.is_empty() {
            command.arg("-l").arg(languages);
        }
        for arg in &self.extra_args {
            command.arg(arg);
        }
        if let Some(config) = format.config() {
            command.arg(config);
        }

        let output = run_command(command, MAX_OCR_OUTPUT_BYTES, MAX_STDERR_BYTES, timeout)
            .map_err(|source| {
                if source.kind() == io::ErrorKind::NotFound {
                    OcrError::ProgramNotFound(self.program.clone())
                } else {
                    OcrError::Io {
                        action: "run",
                        path: self.program.clone(),
                        source,
                    }
                }
            })?;
        if output.timed_out {
            return Err(OcrError::Timeout {
                program: self.program.clone(),
                timeout,
            });
        }
        if output.stdout_truncated {
            return Err(OcrError::OutputTooLarge {
                limit: MAX_OCR_OUTPUT_BYTES,
            });
        }
        if !output.success {
            return Err(OcrError::CommandFailed {
                program: self.program.clone(),
                status: output.code,
                stderr: stderr_excerpt(&output.stderr),
            });
        }
        if output.stdout.iter().all(u8::is_ascii_whitespace) {
            return Err(OcrError::EmptyOutput);
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_output(&text, format))
    }
}

/// Convenience wrapper around [`OcrEngine::recognize_image_file`].
pub fn ocr_file(engine: &OcrEngine, image: &Path) -> Result<OcrResult, OcrError> {
    engine.recognize_image_file(image)
}

/// Whether `bytes` start with the signature of an image Tesseract can read.
pub fn is_image(bytes: &[u8]) -> bool {
    if bytes.starts_with(PNG_SIGNATURE) {
        return true;
    }
    if bytes.starts_with(&[0xFF, 0xD8]) {
        return true;
    }
    if bytes.starts_with(b"II\x2A\x00") || bytes.starts_with(b"MM\x00\x2A") {
        return true;
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return true;
    }
    if bytes.starts_with(b"BM") {
        return true;
    }
    bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
}

/// Count the pages (image file directories) in a classic TIFF image.
///
/// Returns `None` when `bytes` is not a little- or big-endian TIFF header or a
/// directory is truncated. The walk stops after [`MAX_TIFF_PAGES`]
/// directories, so a malformed next offset cannot loop forever.
pub fn tiff_page_count(bytes: &[u8]) -> Option<u32> {
    let header = bytes.get(..2)?;
    let little_endian = if header == b"II" {
        true
    } else if header == b"MM" {
        false
    } else {
        return None;
    };
    if read_tiff_u16(bytes, 2, little_endian)? != 42 {
        return None;
    }
    let mut offset = read_tiff_u32(bytes, 4, little_endian)? as usize;
    let mut pages = 0u32;
    while offset != 0 && pages < MAX_TIFF_PAGES {
        let entries = read_tiff_u16(bytes, offset, little_endian)? as usize;
        let entries_end = offset
            .checked_add(2)?
            .checked_add(entries.checked_mul(12)?)?;
        let next = read_tiff_u32(bytes, entries_end, little_endian)? as usize;
        pages += 1;
        offset = next;
    }
    (pages > 0).then_some(pages)
}

/// Whether `bytes` is a TIFF image with more than one page.
pub fn is_multi_page_image(bytes: &[u8]) -> bool {
    tiff_page_count(bytes).is_some_and(|pages| pages > 1)
}

fn read_tiff_u16(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(if little_endian {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

fn read_tiff_u32(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let raw: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(if little_endian {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

/// Parse Tesseract hOCR output: one `ocr_line` span per line, with each
/// `ocrx_word` span's bounding box and `x_wconf` confidence carried onto the
/// word. A word without a confidence gets `-1.0`, as in TSV.
pub fn parse_hocr(output: &str) -> OcrResult {
    let mut lines: Vec<OcrLine> = Vec::new();
    let mut words: Vec<OcrWord> = Vec::new();
    let mut current: Option<usize> = None;
    for raw in output.lines() {
        if has_class(raw, "ocr_line") {
            let (page, block, paragraph, line) = parse_hocr_line_id(raw);
            let (left, top, width, height) = hocr_bbox(raw).unwrap_or((0, 0, 0, 0));
            lines.push(OcrLine {
                page,
                block,
                paragraph,
                line,
                left,
                top,
                width,
                height,
                conf: -1.0,
                text: String::new(),
                words: Vec::new(),
            });
            current = Some(lines.len() - 1);
            continue;
        }
        let Some(text) = hocr_word_text(raw) else {
            continue;
        };
        let (left, top, width, height) = hocr_bbox(raw).unwrap_or((0, 0, 0, 0));
        let conf = hocr_confidence(raw).unwrap_or(-1.0);
        let (page, block, paragraph, line, word_number) =
            match current.and_then(|index| lines.get(index)) {
                Some(line) => (
                    line.page,
                    line.block,
                    line.paragraph,
                    line.line,
                    line.words.len() as u32 + 1,
                ),
                None => (0, 0, 0, 0, words.len() as u32 + 1),
            };
        let word = OcrWord {
            level: WORD_LEVEL,
            page,
            block,
            paragraph,
            line,
            word: word_number,
            left,
            top,
            width,
            height,
            conf,
            text,
        };
        if let Some(line) = current.and_then(|index| lines.get_mut(index)) {
            append_word(line, &word);
            line.conf = mean_confidence(&line.words).unwrap_or(-1.0);
        }
        words.push(word);
    }
    let text = lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let mean_confidence = mean_confidence(&words);
    OcrResult {
        text,
        lines,
        words,
        mean_confidence,
    }
}

/// Parse Tesseract ALTO XML output. `String` elements carry the words, their
/// box and their `WC` confidence (0..1, scaled to Tesseract's 0..100), and
/// `TextLine` elements group them.
pub fn parse_alto(output: &str) -> OcrResult {
    let mut lines: Vec<OcrLine> = Vec::new();
    let mut words: Vec<OcrWord> = Vec::new();
    let mut current: Option<usize> = None;
    let mut page = 0u32;
    let mut block = 0u32;
    let mut line_number = 0u32;
    for tag in xml_tags(output) {
        if tag.starts_with("</") || tag.starts_with("<?") || tag.starts_with("<!") {
            continue;
        }
        match xml_tag_name(tag) {
            "Page" => {
                let next_page = page.saturating_add(1);
                page = xml_attr(tag, "PHYSICAL_IMG_NR")
                    .and_then(parse_u32)
                    .unwrap_or(next_page);
                block = 0;
                line_number = 0;
                current = None;
            }
            "TextBlock" => {
                block = block.saturating_add(1);
                line_number = 0;
                current = None;
            }
            "TextLine" => {
                line_number = line_number.saturating_add(1);
                let (left, top, width, height) = alto_box(tag);
                lines.push(OcrLine {
                    page,
                    block,
                    paragraph: 0,
                    line: line_number,
                    left,
                    top,
                    width,
                    height,
                    conf: -1.0,
                    text: String::new(),
                    words: Vec::new(),
                });
                current = Some(lines.len() - 1);
            }
            "String" => {
                let Some(text) = xml_attr(tag, "CONTENT").map(decode_xml_entities) else {
                    continue;
                };
                let text = text.trim().to_string();
                if text.is_empty() {
                    continue;
                }
                let (left, top, width, height) = alto_box(tag);
                let conf = alto_confidence(tag);
                let (page, block, paragraph, line, word_number) =
                    match current.and_then(|index| lines.get(index)) {
                        Some(line) => (
                            line.page,
                            line.block,
                            line.paragraph,
                            line.line,
                            line.words.len() as u32 + 1,
                        ),
                        None => (page, block, 0, 0, words.len() as u32 + 1),
                    };
                let word = OcrWord {
                    level: WORD_LEVEL,
                    page,
                    block,
                    paragraph,
                    line,
                    word: word_number,
                    left,
                    top,
                    width,
                    height,
                    conf,
                    text,
                };
                if let Some(line) = current.and_then(|index| lines.get_mut(index)) {
                    append_word(line, &word);
                    line.conf = mean_confidence(&line.words).unwrap_or(-1.0);
                }
                words.push(word);
            }
            _ => {}
        }
    }
    let text = lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let mean_confidence = mean_confidence(&words);
    OcrResult {
        text,
        lines,
        words,
        mean_confidence,
    }
}

/// Parse captured Tesseract output in `format`.
///
/// When a structured format yields no lines or words and the output holds no
/// tab-separated rows or XML tags, the output is read as plain text instead,
/// so an older Tesseract that ignores the config still gives usable text.
pub fn parse_output(output: &str, format: OcrFormat) -> OcrResult {
    match format {
        OcrFormat::Tsv => parse_or_text(parse_tsv(output), output),
        OcrFormat::Hocr => parse_or_text(parse_hocr(output), output),
        OcrFormat::Alto => parse_or_text(parse_alto(output), output),
        OcrFormat::Text => parse_text(output),
    }
}

fn parse_or_text(result: OcrResult, output: &str) -> OcrResult {
    if !result.lines.is_empty() || !result.words.is_empty() {
        return result;
    }
    let structured = output
        .lines()
        .any(|line| line.contains('\t') || line.trim_start().starts_with('<'));
    if structured {
        result
    } else {
        parse_text(output)
    }
}

fn alto_box(tag: &str) -> (u32, u32, u32, u32) {
    (
        xml_attr(tag, "HPOS").and_then(parse_u32).unwrap_or(0),
        xml_attr(tag, "VPOS").and_then(parse_u32).unwrap_or(0),
        xml_attr(tag, "WIDTH").and_then(parse_u32).unwrap_or(0),
        xml_attr(tag, "HEIGHT").and_then(parse_u32).unwrap_or(0),
    )
}

fn alto_confidence(tag: &str) -> f64 {
    xml_attr(tag, "WC")
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|wc| wc.is_finite() && (0.0..=1.0).contains(wc))
        .map(|wc| wc * 100.0)
        .unwrap_or(-1.0)
}

/// The line numbers of an `ocr_line` id like `line_1_1` (page and line) or
/// `line_1_2_3` (page, block and line).
fn parse_hocr_line_id(raw: &str) -> (u32, u32, u32, u32) {
    let mut page = 0;
    let mut block = 0;
    let mut line = 0;
    for part in raw.split(['\'', '"']) {
        if let Some(rest) = part.strip_prefix("line_") {
            let mut numbers = rest.split('_').filter_map(|n| n.parse::<u32>().ok());
            if let Some(first) = numbers.next() {
                page = first;
            }
            if let Some(second) = numbers.next() {
                block = second;
                line = second;
            }
            if let Some(third) = numbers.next() {
                line = third;
            }
        }
    }
    (page, block, block, line)
}

/// The text of one `ocrx_word` (or legacy `ocr_word`) span.
fn hocr_word_text(raw: &str) -> Option<String> {
    let start = class_position(raw, "ocrx_word").or_else(|| class_position(raw, "ocr_word"))?;
    let after = raw.get(start..)?.find('>')? + start;
    let body = raw.get(after + 1..)?;
    let end = body.find("</span>")?;
    let text = body.get(..end)?.trim();
    if text.is_empty() {
        None
    } else {
        Some(decode_xml_entities(text))
    }
}

fn class_position(raw: &str, class: &str) -> Option<usize> {
    raw.find(&format!("class='{class}'"))
        .or_else(|| raw.find(&format!("class=\"{class}\"")))
}

fn has_class(raw: &str, class: &str) -> bool {
    class_position(raw, class).is_some()
}

/// The `bbox x y width height` numbers of an hOCR `title` attribute.
fn hocr_bbox(raw: &str) -> Option<(u32, u32, u32, u32)> {
    let start = raw.find("bbox ")? + "bbox ".len();
    let rest = raw.get(start..)?;
    let end = rest.find([';', '\'', '"']).unwrap_or(rest.len());
    let mut numbers = rest.get(..end)?.split_whitespace();
    Some((
        numbers.next()?.parse().ok()?,
        numbers.next()?.parse().ok()?,
        numbers.next()?.parse().ok()?,
        numbers.next()?.parse().ok()?,
    ))
}

/// The `x_wconf` percent of an hOCR `title` attribute.
fn hocr_confidence(raw: &str) -> Option<f64> {
    let start = raw.find("x_wconf ")? + "x_wconf ".len();
    let rest = raw.get(start..)?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .unwrap_or(rest.len());
    rest.get(..end)?
        .parse::<f64>()
        .ok()
        .filter(|conf| conf.is_finite())
}

/// Iterate over the `<...>` tags of an XML document.
fn xml_tags(output: &str) -> impl Iterator<Item = &str> {
    let mut rest = output;
    std::iter::from_fn(move || {
        let start = rest.find('<')?;
        let after = rest.get(start..)?;
        let end = after.find('>')?;
        let tag = after.get(..=end)?;
        rest = after.get(end + 1..)?;
        Some(tag)
    })
}

fn xml_tag_name(tag: &str) -> &str {
    let body = tag.strip_prefix('<').unwrap_or(tag);
    let body = body.strip_prefix('/').unwrap_or(body);
    let end = body
        .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .unwrap_or(body.len());
    body.get(..end).unwrap_or("")
}

/// The value of attribute `name` in one XML tag, with its quotes removed.
fn xml_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let bytes = tag.as_bytes();
    let mut from = 0;
    while let Some(found) = tag.get(from..)?.find(name) {
        let start = from + found;
        let before_ok = start == 0
            || bytes
                .get(start - 1)
                .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == b'<');
        let after = start + name.len();
        let mut pos = after;
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if before_ok && bytes.get(pos) == Some(&b'=') {
            pos += 1;
            while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
                pos += 1;
            }
            let quote = *bytes.get(pos)?;
            if quote == b'"' || quote == b'\'' {
                let rest = tag.get(pos + 1..)?;
                let end = rest.find(quote as char)?;
                return rest.get(..end);
            }
        }
        from = after;
    }
    None
}

/// Decode the XML entities Tesseract writes in attribute values.
fn decode_xml_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(rest.get(..start).unwrap_or(""));
        let after = rest.get(start + 1..).unwrap_or("");
        let Some(end) = after.find(';') else {
            out.push_str(rest.get(start..).unwrap_or(""));
            return out;
        };
        let entity = after.get(..end).unwrap_or("");
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity.strip_prefix('#').and_then(|number| {
                if let Some(hex) = number
                    .strip_prefix('x')
                    .or_else(|| number.strip_prefix('X'))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else {
                    number.parse::<u32>().ok().and_then(char::from_u32)
                }
            }),
        };
        match decoded {
            Some(character) => {
                out.push(character);
                rest = after.get(end + 1..).unwrap_or("");
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Parse Tesseract plain-text output: each output line is one OCR line.
pub fn parse_text(output: &str) -> OcrResult {
    let mut lines: Vec<OcrLine> = Vec::new();
    for (index, line) in output.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        lines.push(OcrLine {
            page: 0,
            block: 0,
            paragraph: 0,
            line: index as u32,
            left: 0,
            top: 0,
            width: 0,
            height: 0,
            conf: 0.0,
            text: line.to_string(),
            words: Vec::new(),
        });
    }
    let text = output
        .lines()
        .map(str::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    OcrResult {
        text,
        lines,
        words: Vec::new(),
        mean_confidence: None,
    }
}

/// Parse Tesseract TSV output. Rows below word level, rows with too few
/// columns and rows with a non-numeric field are skipped. Words sharing
/// their page, block, paragraph and line numbers form one line, even when
/// other lines intervene.
pub fn parse_tsv(output: &str) -> OcrResult {
    let mut words = Vec::new();
    let mut lines: Vec<OcrLine> = Vec::new();
    for raw in output.lines() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let fields: Vec<&str> = raw.split('\t').collect();
        if fields.len() < TSV_FIELDS {
            continue;
        }
        let Some(level) = parse_u32(fields[0]) else {
            continue;
        };
        if level != WORD_LEVEL {
            continue;
        }
        let (Some(page), Some(block), Some(paragraph), Some(line), Some(word)) = (
            parse_u32(fields[1]),
            parse_u32(fields[2]),
            parse_u32(fields[3]),
            parse_u32(fields[4]),
            parse_u32(fields[5]),
        ) else {
            continue;
        };
        let (Some(left), Some(top), Some(width), Some(height)) = (
            parse_u32(fields[6]),
            parse_u32(fields[7]),
            parse_u32(fields[8]),
            parse_u32(fields[9]),
        ) else {
            continue;
        };
        let Some(conf) = fields[10]
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|c| c.is_finite())
        else {
            continue;
        };
        let text = fields[11..].join("\t").trim().to_string();
        if text.is_empty() {
            continue;
        }
        let word = OcrWord {
            level,
            page,
            block,
            paragraph,
            line,
            word,
            left,
            top,
            width,
            height,
            conf,
            text,
        };
        push_word(&mut lines, &word);
        words.push(word);
    }
    let text = lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let mean_confidence = mean_confidence(&words);
    OcrResult {
        text,
        lines,
        words,
        mean_confidence,
    }
}

fn push_word(lines: &mut Vec<OcrLine>, word: &OcrWord) {
    if let Some(line) = lines.iter_mut().rev().find(|line| {
        line.page == word.page
            && line.block == word.block
            && line.paragraph == word.paragraph
            && line.line == word.line
    }) {
        append_word(line, word);
        line.conf = mean_confidence(&line.words).unwrap_or(-1.0);
        return;
    }
    lines.push(OcrLine {
        page: word.page,
        block: word.block,
        paragraph: word.paragraph,
        line: word.line,
        left: word.left,
        top: word.top,
        width: word.width,
        height: word.height,
        conf: word.conf,
        text: word.text.clone(),
        words: vec![word.clone()],
    });
}

/// Append a word to a line: extend the text and union the bounding boxes. A
/// line without a box yet takes the word's box instead of unioning with the
/// origin.
fn append_word(line: &mut OcrLine, word: &OcrWord) {
    line.words.push(word.clone());
    if !line.text.is_empty() {
        line.text.push(' ');
    }
    line.text.push_str(&word.text);
    if line.width == 0 && line.height == 0 {
        line.left = word.left;
        line.top = word.top;
        line.width = word.width;
        line.height = word.height;
        return;
    }
    let right = line
        .left
        .saturating_add(line.width)
        .max(word.left.saturating_add(word.width));
    let bottom = line
        .top
        .saturating_add(line.height)
        .max(word.top.saturating_add(word.height));
    line.left = line.left.min(word.left);
    line.top = line.top.min(word.top);
    line.width = right.saturating_sub(line.left);
    line.height = bottom.saturating_sub(line.top);
}

fn mean_confidence(words: &[OcrWord]) -> Option<f64> {
    let mut sum = 0.0;
    let mut count = 0usize;
    for word in words {
        if word.conf.is_finite() && word.conf >= 0.0 {
            sum += word.conf;
            count += 1;
        }
    }
    if count == 0 || !sum.is_finite() {
        return None;
    }
    Some(sum / count as f64)
}

fn parse_u32(value: &str) -> Option<u32> {
    value.trim().parse().ok()
}

fn stderr_excerpt(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .trim()
        .chars()
        .take(MAX_ERROR_STDERR_CHARS)
        .collect()
}

fn write_temp_image(bytes: &[u8]) -> Result<TempImage, OcrError> {
    let temp = TempImage::new();
    fs::write(&temp.path, bytes).map_err(|source| OcrError::Io {
        action: "write",
        path: temp.path.clone(),
        source,
    })?;
    Ok(temp)
}

struct TempImage {
    path: PathBuf,
}

impl TempImage {
    fn new() -> TempImage {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hexcraft-ocr-{}-{sequence}.img",
            std::process::id()
        ));
        TempImage { path }
    }
}

impl Drop for TempImage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct CommandOutput {
    success: bool,
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    timed_out: bool,
}

/// Run a command with bounded output. The child is killed when either stream
/// overflows or when `timeout` elapses, so a hostile program cannot make the
/// caller buffer without end.
fn run_command(
    mut command: Command,
    stdout_limit: usize,
    stderr_limit: usize,
    timeout: Duration,
) -> io::Result<CommandOutput> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let stdout_thread = child
        .stdout
        .take()
        .and_then(|pipe| spawn_reader(pipe, stdout_limit));
    let stderr_thread = child
        .stderr
        .take()
        .and_then(|pipe| spawn_reader(pipe, stderr_limit));
    let deadline = Instant::now().checked_add(timeout);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if deadline.is_some_and(|deadline| Instant::now() >= deadline) => {
                timed_out = true;
                let _ = child.kill();
                break child.wait()?;
            }
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    };
    let (stdout, stdout_truncated) = join_reader(stdout_thread);
    let (stderr, stderr_truncated) = join_reader(stderr_thread);
    if stdout_truncated || stderr_truncated {
        let _ = child.kill();
    }
    Ok(CommandOutput {
        success: status.success(),
        code: status.code(),
        stdout,
        stderr,
        stdout_truncated,
        timed_out,
    })
}

fn read_capped(mut reader: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return (kept, false),
            Ok(read) => {
                let remaining = limit.saturating_sub(kept.len());
                if read > remaining {
                    kept.extend_from_slice(&chunk[..remaining]);
                    return (kept, true);
                }
                kept.extend_from_slice(&chunk[..read]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return (kept, false),
        }
    }
}

fn spawn_reader(
    pipe: impl Read + Send + 'static,
    limit: usize,
) -> Option<std::thread::JoinHandle<(Vec<u8>, bool)>> {
    std::thread::Builder::new()
        .spawn(move || read_capped(pipe, limit))
        .ok()
}

fn join_reader(handle: Option<std::thread::JoinHandle<(Vec<u8>, bool)>>) -> (Vec<u8>, bool) {
    match handle {
        Some(handle) => handle.join().unwrap_or((Vec::new(), false)),
        None => (Vec::new(), false),
    }
}

/// Why OCR failed.
#[derive(Debug)]
pub enum OcrError {
    /// The configured executable could not be started.
    ProgramNotFound(PathBuf),
    /// A file or program access failed.
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The image file is empty.
    EmptyInput(PathBuf),
    /// The file's magic bytes are not an image.
    NonImage(PathBuf),
    /// The byte slice's magic bytes are not an image.
    NotAnImage,
    /// Tesseract exited successfully but wrote nothing.
    EmptyOutput,
    /// Tesseract wrote more than [`MAX_OCR_OUTPUT_BYTES`].
    OutputTooLarge { limit: usize },
    /// Tesseract exited with a failure status.
    CommandFailed {
        program: PathBuf,
        status: Option<i32>,
        stderr: String,
    },
    /// Tesseract did not finish within the deadline.
    Timeout { program: PathBuf, timeout: Duration },
}

impl fmt::Display for OcrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OcrError::ProgramNotFound(program) => {
                write!(f, "tesseract executable not found: {}", program.display())
            }
            OcrError::Io {
                action,
                path,
                source,
            } => write!(f, "cannot {action} {}: {source}", path.display()),
            OcrError::EmptyInput(path) => {
                write!(f, "no image data in {}", path.display())
            }
            OcrError::NonImage(path) => {
                write!(f, "not an image file: {}", path.display())
            }
            OcrError::NotAnImage => f.write_str("not image data"),
            OcrError::EmptyOutput => f.write_str("tesseract produced no output"),
            OcrError::OutputTooLarge { limit } => {
                write!(f, "tesseract output exceeds {limit} bytes")
            }
            OcrError::CommandFailed {
                program,
                status,
                stderr,
            } => {
                let status = status
                    .map(|code| format!("exit status {code}"))
                    .unwrap_or_else(|| "a signal".to_string());
                if stderr.is_empty() {
                    write!(f, "{} failed with {status}", program.display())
                } else {
                    write!(f, "{} failed with {status}: {stderr}", program.display())
                }
            }
            OcrError::Timeout { program, timeout } => {
                write!(
                    f,
                    "tesseract timed out after {:?}: {}",
                    timeout,
                    program.display()
                )
            }
        }
    }
}

impl std::error::Error for OcrError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            OcrError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
