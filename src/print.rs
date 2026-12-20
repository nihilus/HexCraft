//! Printing: a printable job, a minimal PDF writer and the backends that
//! hand the PDF to the operating system.
//!
//! The PDF is generated here instead of pulling in an external crate: pages
//! of Courier text, a classic cross-reference table, no compression. A report
//! style ([`ReportStyle`]), parsed from a small text format, changes the page
//! size, margins, font sizes, accent color, running header and footer and the
//! watermark; [`Report`] adds a cover page, Bates numbering and a table of
//! contents on top of the same writer. [`MultiReport`] bundles several
//! documents with a summary page and PDF bookmarks, and [`ReportTemplate`]
//! builds sections from a Markdown-ish source.

use crate::analysis::ImageAnalysis;
use crate::checksums::Algorithm;
use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// A4 page size in PDF points (1/72 inch).
const PAGE_WIDTH: f32 = 595.0;
const PAGE_HEIGHT: f32 = 842.0;
/// US Letter page size in PDF points (1/72 inch).
const LETTER_WIDTH: f32 = 612.0;
const LETTER_HEIGHT: f32 = 792.0;
const MARGIN_LEFT: f32 = 36.0;
const MARGIN_RIGHT: f32 = 36.0;
const MARGIN_TOP: f32 = 46.0;
const MARGIN_BOTTOM: f32 = 46.0;
const TITLE_FONT_SIZE: f32 = 12.0;
const BODY_FONT_SIZE: f32 = 9.0;
const FOOTER_FONT_SIZE: f32 = 8.0;
/// A Courier glyph is 0.6 em wide.
const COURIER_WIDTH: f32 = 0.6;
/// Gap kept between the footer slots, in points.
const FOOTER_GAP: f32 = 8.0;
/// Stands for the PDF file path in a backend command line.
pub const PATH_PLACEHOLDER: &str = "{path}";

/// Most pages a report renders; content past it is dropped and recorded.
pub const MAX_REPORT_PAGES: usize = 1_000;
/// Sections a report lays out; the rest are dropped.
pub const MAX_REPORT_SECTIONS: usize = 10_000;
/// Largest zero-padded width of a Bates number.
pub const MAX_BATES_WIDTH: usize = 20;
/// Longest Bates prefix kept, in characters.
pub const MAX_BATES_PREFIX: usize = 64;
/// Longest template line read, in bytes.
pub const MAX_TEMPLATE_LINE_BYTES: usize = 4_096;
/// Most lines a template may have.
pub const MAX_TEMPLATE_LINES: usize = 1_000;
/// Longest title, header or footer text in a template, in characters.
pub const MAX_TEMPLATE_TEXT: usize = 512;
/// Largest single margin accepted from a template, in points; the combined
/// margins must still leave content.
pub const MAX_MARGIN: f32 = 1_000.0;
/// Smallest font size accepted from a template.
pub const MIN_FONT_SIZE: f32 = 4.0;
/// Largest font size accepted from a template.
pub const MAX_FONT_SIZE: f32 = 72.0;
/// Narrowest content area a template may leave, in points.
const MIN_CONTENT: f32 = 72.0;
/// Most columns one row holds, however small the font.
const MAX_COLUMNS: usize = 10_000;
/// Most rows one page holds, however small the font.
const MAX_ROWS_PER_PAGE: usize = 10_000;
/// Passes the table of contents may take to settle its page numbers.
const TOC_PASSES: usize = 8;
/// Most documents one multi-document report holds.
pub const MAX_REPORT_DOCUMENTS: usize = 1_000;
/// Most columns a template table may have.
pub const MAX_TABLE_COLUMNS: usize = 64;
/// Longest expanded header, footer or watermark text, in characters.
pub const MAX_EXPANDED_TEXT: usize = 4_096;
/// Longest title kept for one bookmark of the PDF outline.
const MAX_OUTLINE_TITLE: usize = 200;
/// Watermark gray, light enough to read the page through it.
const WATERMARK_COLOR: Rgb = Rgb {
    r: 220,
    g: 220,
    b: 220,
};

/// One printable document: a title, metadata lines and the body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrintJob {
    pub title: String,
    pub metadata: Vec<(String, String)>,
    pub lines: Vec<String>,
}

impl PrintJob {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            metadata: Vec::new(),
            lines: Vec::new(),
        }
    }

    pub fn push_line(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
    }

    /// One body line per line of `text`; `\r\n` and `\r` endings are handled.
    pub fn from_text(title: &str, text: &str) -> Self {
        let mut job = Self::new(title);
        job.lines = text.lines().map(str::to_string).collect();
        job
    }

    /// Offset, hex and ASCII rows, truncated to `max_bytes` with a note
    /// saying how many bytes were left out.
    pub fn hex_dump_job(name: &str, bytes: &[u8], bytes_per_row: usize, max_bytes: usize) -> Self {
        let per_row = bytes_per_row.max(1);
        let shown = max_bytes.min(bytes.len());
        let mut job = Self::new(name);
        job.metadata
            .push(("Size".into(), format!("{} bytes", bytes.len())));
        job.metadata
            .push(("Shown".into(), format!("{shown} bytes")));
        job.metadata
            .push(("Bytes per row".into(), per_row.to_string()));
        for (row, chunk) in bytes[..shown].chunks(per_row).enumerate() {
            let mut line = format!("{:08X}  ", row * per_row);
            for index in 0..per_row {
                match chunk.get(index) {
                    Some(byte) => {
                        let _ = write!(line, "{byte:02X} ");
                    }
                    None => line.push_str("   "),
                }
            }
            line.push(' ');
            for &byte in chunk {
                line.push(if (0x20..=0x7E).contains(&byte) {
                    byte as char
                } else {
                    '.'
                });
            }
            job.lines.push(line);
        }
        if shown < bytes.len() {
            job.lines
                .push(format!("… {} more bytes", bytes.len() - shown));
        }
        job
    }

    /// The text report of an image analysis.
    pub fn analysis_job(name: &str, analysis: &ImageAnalysis) -> Self {
        let mut job = Self::new(name);
        job.metadata
            .push(("Image size".into(), format!("{} bytes", analysis.size)));
        job.metadata
            .push(("Sector size".into(), analysis.sector_size.to_string()));
        job.lines = analysis.to_text().lines().map(str::to_string).collect();
        job
    }
}

/// Paper size of a rendered page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PageSize {
    /// ISO A4, 595 × 842 points.
    #[default]
    A4,
    /// US Letter, 612 × 792 points.
    Letter,
}

impl PageSize {
    /// Width and height in PDF points (1/72 inch).
    pub fn dimensions(self) -> (f32, f32) {
        match self {
            PageSize::A4 => (PAGE_WIDTH, PAGE_HEIGHT),
            PageSize::Letter => (LETTER_WIDTH, LETTER_HEIGHT),
        }
    }

    /// Short name used in the template format.
    pub fn label(self) -> &'static str {
        match self {
            PageSize::A4 => "a4",
            PageSize::Letter => "letter",
        }
    }
}

/// Page margins in PDF points.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Margins {
    pub left: f32,
    pub right: f32,
    pub top: f32,
    pub bottom: f32,
}

impl Default for Margins {
    fn default() -> Self {
        Self {
            left: MARGIN_LEFT,
            right: MARGIN_RIGHT,
            top: MARGIN_TOP,
            bottom: MARGIN_BOTTOM,
        }
    }
}

/// An 8-bit RGB color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const BLACK: Rgb = Rgb { r: 0, g: 0, b: 0 };

    /// Parse `#RRGGBB`, `RRGGBB` or the short `#RGB` form. Anything else,
    /// including non-ASCII text, is `None`.
    pub fn parse_hex(text: &str) -> Option<Self> {
        let text = text.trim();
        let hex = text.strip_prefix('#').unwrap_or(text);
        if !hex.is_ascii() {
            return None;
        }
        let digit = |index: usize| u8::from_str_radix(&hex[index..=index], 16).ok();
        match hex.len() {
            3 => {
                let (r, g, b) = (digit(0)?, digit(1)?, digit(2)?);
                Some(Rgb {
                    r: r * 17,
                    g: g * 17,
                    b: b * 17,
                })
            }
            6 => {
                let component = |index: usize| u8::from_str_radix(&hex[index..index + 2], 16).ok();
                Some(Rgb {
                    r: component(0)?,
                    g: component(2)?,
                    b: component(4)?,
                })
            }
            _ => None,
        }
    }

    /// The color as `#rrggbb`.
    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }

    fn components(self) -> (f32, f32, f32) {
        (
            f32::from(self.r) / 255.0,
            f32::from(self.g) / 255.0,
            f32::from(self.b) / 255.0,
        )
    }
}

/// Why a report template could not be parsed, with the source line when the
/// error belongs to one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateError {
    /// 1-based line, or `None` for an error about the template as a whole.
    pub line: Option<usize>,
    pub message: String,
}

impl TemplateError {
    fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            message: message.into(),
        }
    }

    fn whole(message: impl Into<String>) -> Self {
        Self {
            line: None,
            message: message.into(),
        }
    }
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "line {line}: {}", self.message),
            None => write!(f, "template: {}", self.message),
        }
    }
}

impl std::error::Error for TemplateError {}

/// A text value: the rest of the line, or a double-quoted string with
/// `\n`, `\r`, `\t`, `\\` and `\"` escapes.
fn parse_template_text(value: &str, line: usize, key: &str) -> Result<String, TemplateError> {
    let text = match value.strip_prefix('"') {
        Some(rest) => {
            let mut out = String::new();
            let mut chars = rest.chars();
            let mut closed = false;
            while let Some(c) = chars.next() {
                match c {
                    '"' => {
                        closed = true;
                        break;
                    }
                    '\\' => match chars.next() {
                        Some('n') => out.push('\n'),
                        Some('r') => out.push('\r'),
                        Some('t') => out.push('\t'),
                        Some('\\') => out.push('\\'),
                        Some('"') => out.push('"'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other);
                        }
                        None => {
                            return Err(TemplateError::at(
                                line,
                                format!("{key}: the quoted text ends in a lone backslash"),
                            ));
                        }
                    },
                    c => out.push(c),
                }
            }
            if !closed {
                return Err(TemplateError::at(
                    line,
                    format!("{key}: unterminated quoted text"),
                ));
            }
            if !chars.as_str().trim().is_empty() {
                return Err(TemplateError::at(
                    line,
                    format!("{key}: text after the closing quote"),
                ));
            }
            out
        }
        None => value.to_string(),
    };
    if text.chars().count() > MAX_TEMPLATE_TEXT {
        return Err(TemplateError::at(
            line,
            format!("{key}: text is longer than {MAX_TEMPLATE_TEXT} characters"),
        ));
    }
    Ok(text)
}

fn parse_template_points(value: &str, line: usize, key: &str) -> Result<f32, TemplateError> {
    let points: f32 = value
        .parse()
        .map_err(|_| TemplateError::at(line, format!("{key}: expected a number, got {value:?}")))?;
    if !points.is_finite() || !(0.0..=MAX_MARGIN).contains(&points) {
        return Err(TemplateError::at(
            line,
            format!("{key}: {value:?} is outside 0..={MAX_MARGIN} points"),
        ));
    }
    Ok(points)
}

fn parse_template_font_size(value: &str, line: usize, key: &str) -> Result<f32, TemplateError> {
    let size: f32 = value
        .parse()
        .map_err(|_| TemplateError::at(line, format!("{key}: expected a number, got {value:?}")))?;
    if !size.is_finite() || !(MIN_FONT_SIZE..=MAX_FONT_SIZE).contains(&size) {
        return Err(TemplateError::at(
            line,
            format!("{key}: {value:?} is outside {MIN_FONT_SIZE}..={MAX_FONT_SIZE} points"),
        ));
    }
    Ok(size)
}

/// The look of a rendered report: page size, margins, font sizes, accent
/// color and the running header and footer.
///
/// [`ReportStyle::parse`] reads a small text format:
///
/// ```text
/// # HexCraft report style
/// title Case 2026-001 report
/// header Confidential
/// footer Example Forensics Ltd
/// page-size A4
/// margin-left 36
/// margin-right 36
/// margin-top 46
/// margin-bottom 46
/// title-font-size 12
/// body-font-size 9
/// footer-font-size 8
/// accent #1f6feb
/// watermark DRAFT
/// ```
///
/// One key per line, with `#` starting a whole-line comment. Text values take
/// the rest of the line, optionally quoted with escapes. Keys are
/// case-insensitive and `_` works like `-`. Unknown keys and out-of-range
/// values are errors, not silently ignored.
///
/// The header, footer and watermark may place `{page}`, `{pages}`, `{date}`,
/// `{case}` and `{examiner}`; see [`expand_placeholders`].
#[derive(Clone, Debug, PartialEq)]
pub struct ReportStyle {
    /// Report title, printed at the top of the first content page.
    pub title: String,
    /// Running header on every page.
    pub header: String,
    /// Running footer text on every page, left of the page number.
    pub footer: String,
    /// Large light-gray text across the middle of every page; empty for none.
    pub watermark: String,
    pub page_size: PageSize,
    pub margins: Margins,
    pub title_font_size: f32,
    pub body_font_size: f32,
    pub footer_font_size: f32,
    /// Color of the title, section headings and running header.
    pub accent: Rgb,
}

impl Default for ReportStyle {
    fn default() -> Self {
        Self {
            title: String::new(),
            header: String::new(),
            footer: String::new(),
            watermark: String::new(),
            page_size: PageSize::A4,
            margins: Margins::default(),
            title_font_size: TITLE_FONT_SIZE,
            body_font_size: BODY_FONT_SIZE,
            footer_font_size: FOOTER_FONT_SIZE,
            accent: Rgb::BLACK,
        }
    }
}

impl ReportStyle {
    /// Parse the text template format.
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        let mut style = ReportStyle::default();
        for (index, raw) in source.lines().enumerate() {
            let line_no = index + 1;
            if line_no > MAX_TEMPLATE_LINES {
                return Err(TemplateError::at(
                    line_no,
                    format!("more than {MAX_TEMPLATE_LINES} lines"),
                ));
            }
            if raw.len() > MAX_TEMPLATE_LINE_BYTES {
                return Err(TemplateError::at(
                    line_no,
                    format!("line is longer than {MAX_TEMPLATE_LINE_BYTES} bytes"),
                ));
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = match line.find(char::is_whitespace) {
                Some(index) => (&line[..index], line[index..].trim()),
                None => (line, ""),
            };
            let key = key.to_ascii_lowercase().replace('_', "-");
            match key.as_str() {
                "title" => style.title = parse_template_text(value, line_no, "title")?,
                "header" => style.header = parse_template_text(value, line_no, "header")?,
                "footer" => style.footer = parse_template_text(value, line_no, "footer")?,
                "watermark" => {
                    style.watermark = parse_template_text(value, line_no, "watermark")?;
                }
                "page-size" | "page" => {
                    style.page_size = match value.to_ascii_lowercase().as_str() {
                        "a4" => PageSize::A4,
                        "letter" | "us-letter" => PageSize::Letter,
                        other => {
                            return Err(TemplateError::at(
                                line_no,
                                format!("page-size: unknown size {other:?} (use a4 or letter)"),
                            ));
                        }
                    };
                }
                "margin-left" => {
                    style.margins.left = parse_template_points(value, line_no, "margin-left")?;
                }
                "margin-right" => {
                    style.margins.right = parse_template_points(value, line_no, "margin-right")?;
                }
                "margin-top" => {
                    style.margins.top = parse_template_points(value, line_no, "margin-top")?;
                }
                "margin-bottom" => {
                    style.margins.bottom = parse_template_points(value, line_no, "margin-bottom")?;
                }
                "title-font-size" => {
                    style.title_font_size =
                        parse_template_font_size(value, line_no, "title-font-size")?;
                }
                "body-font-size" => {
                    style.body_font_size =
                        parse_template_font_size(value, line_no, "body-font-size")?;
                }
                "footer-font-size" => {
                    style.footer_font_size =
                        parse_template_font_size(value, line_no, "footer-font-size")?;
                }
                "accent" | "accent-color" => {
                    style.accent = Rgb::parse_hex(value).ok_or_else(|| {
                        TemplateError::at(
                            line_no,
                            format!("accent: {value:?} is not a color (use #RRGGBB)"),
                        )
                    })?;
                }
                _ => {
                    return Err(TemplateError::at(line_no, format!("unknown key {key:?}")));
                }
            }
        }
        style.check_layout()?;
        Ok(style)
    }

    fn check_layout(&self) -> Result<(), TemplateError> {
        let (width, height) = self.page_size.dimensions();
        if self.margins.left + self.margins.right > width - MIN_CONTENT {
            return Err(TemplateError::whole(format!(
                "left and right margins leave less than {MIN_CONTENT} points of content on a {} page",
                self.page_size.label()
            )));
        }
        if self.margins.top + self.margins.bottom > height - MIN_CONTENT {
            return Err(TemplateError::whole(format!(
                "top and bottom margins leave less than {MIN_CONTENT} points of content on a {} page",
                self.page_size.label()
            )));
        }
        Ok(())
    }

    fn page_width(&self) -> f32 {
        self.page_size.dimensions().0
    }

    fn page_height(&self) -> f32 {
        self.page_size.dimensions().1
    }

    fn line_height(&self) -> f32 {
        (self.body_font_size + 2.0).max(1.0)
    }

    fn title_advance(&self) -> f32 {
        (self.title_font_size + 3.0).max(1.0)
    }

    /// Characters that fit between the left and right margins.
    fn columns(&self) -> usize {
        let usable = self.page_width() - self.margins.left - self.margins.right;
        ((usable / (self.body_font_size * COURIER_WIDTH)).floor() as usize).clamp(1, MAX_COLUMNS)
    }

    /// Body rows that fit between the top and bottom margins.
    fn rows_per_page(&self) -> usize {
        let usable = self.page_height() - self.margins.top - self.margins.bottom;
        ((usable / self.line_height()).floor() as usize).clamp(1, MAX_ROWS_PER_PAGE)
    }

    fn footer_y(&self) -> f32 {
        (self.margins.bottom / 2.0).max(4.0)
    }

    fn header_y(&self) -> f32 {
        self.page_height() - (self.margins.top / 2.0).max(self.footer_font_size + 2.0)
    }
}

/// The cover page of a report: case name, examiner, date and free notes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoverPage {
    pub case_name: String,
    pub examiner: String,
    pub date: String,
    pub notes: Vec<String>,
}

impl CoverPage {
    pub fn new(
        case_name: impl Into<String>,
        examiner: impl Into<String>,
        date: impl Into<String>,
    ) -> Self {
        Self {
            case_name: case_name.into(),
            examiner: examiner.into(),
            date: date.into(),
            notes: Vec::new(),
        }
    }

    pub fn push_note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }
}

/// The case values that header, footer and watermark placeholders expand to.
///
/// A [`Report`] fills what it can from its cover page, and a [`MultiReport`]
/// or [`ReportTemplate`] carries one of its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportContext {
    pub case_name: String,
    pub examiner: String,
    pub date: String,
}

impl ReportContext {
    pub fn new(
        case_name: impl Into<String>,
        examiner: impl Into<String>,
        date: impl Into<String>,
    ) -> Self {
        Self {
            case_name: case_name.into(),
            examiner: examiner.into(),
            date: date.into(),
        }
    }

    /// The values a cover page shows.
    pub fn from_cover(cover: &CoverPage) -> Self {
        Self {
            case_name: cover.case_name.clone(),
            examiner: cover.examiner.clone(),
            date: cover.date.clone(),
        }
    }
}

/// A string that stops growing at `max` characters, counting as it goes.
struct CappedText {
    text: String,
    len: usize,
    max: usize,
}

impl CappedText {
    fn new(max: usize) -> Self {
        Self {
            text: String::new(),
            len: 0,
            max,
        }
    }

    fn push(&mut self, c: char) {
        if self.len < self.max {
            self.text.push(c);
            self.len += 1;
        }
    }

    fn push_str(&mut self, text: &str) {
        for c in text.chars() {
            self.push(c);
        }
    }

    fn is_full(&self) -> bool {
        self.len >= self.max
    }

    fn into_string(self) -> String {
        self.text
    }
}

/// Expand `{page}`, `{pages}`, `{date}`, `{case}` and `{examiner}` in `text`.
///
/// `{{` and `}}` stand for literal braces, unknown placeholders are kept as
/// written, and the result is capped at [`MAX_EXPANDED_TEXT`] characters so a
/// hostile context cannot grow a header without bound.
pub fn expand_placeholders(
    text: &str,
    page: usize,
    pages: usize,
    context: &ReportContext,
) -> String {
    let mut out = CappedText::new(MAX_EXPANDED_TEXT);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if out.is_full() {
            break;
        }
        match c {
            '{' => {
                if chars.peek() == Some(&'{') {
                    chars.next();
                    out.push('{');
                    continue;
                }
                let mut key = String::new();
                let mut closed = false;
                while let Some(&next) = chars.peek() {
                    chars.next();
                    if next == '}' {
                        closed = true;
                        break;
                    }
                    key.push(next);
                }
                if !closed {
                    out.push('{');
                    out.push_str(&key);
                    continue;
                }
                match key.as_str() {
                    "page" => out.push_str(&page.to_string()),
                    "pages" => out.push_str(&pages.to_string()),
                    "date" => out.push_str(&context.date),
                    "case" => out.push_str(&context.case_name),
                    "examiner" => out.push_str(&context.examiner),
                    _ => {
                        out.push('{');
                        out.push_str(&key);
                        out.push('}');
                    }
                }
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            c => out.push(c),
        }
    }
    out.into_string()
}

/// Bates numbering stamped in the footer of every page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatesNumbering {
    pub prefix: String,
    pub start: u64,
    /// Zero-padded width of the number, kept to 1..=[`MAX_BATES_WIDTH`].
    pub width: usize,
}

impl BatesNumbering {
    pub fn new(prefix: impl Into<String>, start: u64, width: usize) -> Self {
        Self {
            prefix: prefix.into(),
            start,
            width: width.clamp(1, MAX_BATES_WIDTH),
        }
    }

    /// Label for the page at `index` (0-based). The prefix, width and number
    /// are all capped, so a hostile configuration cannot grow the label
    /// without bound.
    pub fn label(&self, index: usize) -> String {
        let width = self.width.clamp(1, MAX_BATES_WIDTH);
        let prefix: String = self.prefix.chars().take(MAX_BATES_PREFIX).collect();
        let offset = u64::try_from(index).unwrap_or(u64::MAX);
        let number = self.start.saturating_add(offset);
        format!("{prefix}{number:0width$}")
    }
}

/// Most files one [`load_ready`] production holds.
pub const MAX_LOAD_READY_FILES: usize = 100_000;
/// Longest identifier (in characters) a production row may carry.
pub const MAX_LOAD_READY_IDENTIFIER: usize = 512;
/// Name of the Relativity load file written into the output directory.
pub const LOADFILE_NAME: &str = "loadfile.dat";
/// Temporary name the load file is written under before it is renamed into
/// place; its absence beside [`LOADFILE_NAME`] marks an unfinished run.
pub const LOADFILE_TMP_NAME: &str = ".loadfile.dat.tmp";
/// Columns of `loadfile.dat`, in order. The supported Relativity fields are
/// the document identifier, its Bates number, and where the produced file
/// sits (`FilePath` relative to the output directory, its `FileName`).
pub const LOADFILE_HEADER: &[&str] = &["Identifier", "Bates", "FilePath", "FileName"];
/// Files per sub-folder of `Files/` in a grouped production
/// ([`load_ready_production`]): the group size the Relativity data-import
/// recommendations (and Exponent LoadReady) use.
pub const LOAD_READY_FILES_PER_FOLDER: usize = 500;
/// Name of the audit log written beside `loadfile.dat` when a production
/// excluded files ([`load_ready_production`] with binary exclusion on).
pub const EXCLUDED_LOG_NAME: &str = "excluded.log";
/// Temporary name [`EXCLUDED_LOG_NAME`] is written under before it is renamed
/// into place.
const EXCLUDED_LOG_TMP_NAME: &str = ".excluded.log.tmp";
/// File extensions (lowercase, no dot) a Relativity production refuses as
/// binary natives: the `.EXE`/`.DLL` class the Exponent LoadReady FAQ names,
/// widened to the usual executable/library carriers. The full acceptable-types
/// list Relativity publishes for natives is not enumerated on the fetched
/// product pages, so this set stays conservative.
pub const LOAD_READY_BINARY_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "so", "dylib", "bin", "msi", "com", "scr", "drv", "ocx", "cpl",
];

/// A failure while producing a load-ready production.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadReadyError {
    NoFiles,
    TooManyFiles(usize),
    InvalidPrefix(String),
    InvalidIdentifier(String),
    InvalidGuid(String),
    DuplicateIdentifier(String),
    MissingSource(PathBuf),
    SourceNotFile(PathBuf),
    InvalidExtension(PathBuf),
    NumberOverflow,
    InvalidFilesPerFolder(usize),
    OutputExists(PathBuf),
    Io(String),
}

impl fmt::Display for LoadReadyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadReadyError::NoFiles => write!(f, "no files to produce"),
            LoadReadyError::TooManyFiles(count) => {
                write!(
                    f,
                    "{count} files exceed the limit of {MAX_LOAD_READY_FILES}"
                )
            }
            LoadReadyError::InvalidPrefix(prefix) => {
                write!(f, "invalid Bates prefix {prefix:?}")
            }
            LoadReadyError::InvalidIdentifier(identifier) => {
                write!(f, "invalid identifier {identifier:?}")
            }
            LoadReadyError::InvalidGuid(guid) => {
                write!(
                    f,
                    "invalid GUID {guid:?}: expected \
                     XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX (optionally braced)"
                )
            }
            LoadReadyError::DuplicateIdentifier(identifier) => {
                write!(f, "duplicate identifier {identifier:?}")
            }
            LoadReadyError::MissingSource(path) => {
                write!(f, "source file {} is missing", path.display())
            }
            LoadReadyError::SourceNotFile(path) => {
                write!(f, "source {} is not a regular file", path.display())
            }
            LoadReadyError::InvalidExtension(path) => {
                write!(
                    f,
                    "source {} has an unusable file extension",
                    path.display()
                )
            }
            LoadReadyError::NumberOverflow => write!(f, "Bates numbers overflow u64"),
            LoadReadyError::InvalidFilesPerFolder(count) => write!(
                f,
                "files per folder {count} exceeds the limit of {MAX_LOAD_READY_FILES}"
            ),
            LoadReadyError::OutputExists(path) => {
                write!(
                    f,
                    "output {} already exists; refusing to overwrite it",
                    path.display()
                )
            }
            LoadReadyError::Io(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for LoadReadyError {}

impl From<io::Error> for LoadReadyError {
    fn from(error: io::Error) -> Self {
        LoadReadyError::Io(error.to_string())
    }
}

/// Bates settings for [`load_ready`]; formatting is [`BatesNumbering`]'s.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadReadyOptions {
    pub prefix: String,
    pub start: u64,
    pub width: usize,
}

/// One source file and the identifier it carries into the load file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadReadyEntry {
    pub source: PathBuf,
    pub identifier: String,
}

/// Validate `guid` as a case/evidence Unique ID in GUID form and return its
/// canonical braced uppercase spelling (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`).
/// The input may be braced or unbraced and any hex case; anything else is
/// [`LoadReadyError::InvalidGuid`].
pub fn validate_case_guid(guid: &str) -> Result<String, LoadReadyError> {
    let invalid = || LoadReadyError::InvalidGuid(guid.to_string());
    let text = guid.trim();
    let text = text
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .unwrap_or(text);
    let mut groups = text.split('-');
    let widths = [8usize, 4, 4, 4, 12];
    let mut canonical = String::with_capacity(38);
    canonical.push('{');
    for (index, width) in widths.iter().enumerate() {
        let group = groups.next().filter(|group| {
            group.len() == *width && group.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
        let Some(group) = group else {
            return Err(invalid());
        };
        if index > 0 {
            canonical.push('-');
        }
        canonical.extend(group.bytes().map(|byte| byte.to_ascii_uppercase() as char));
    }
    if groups.next().is_some() {
        return Err(invalid());
    }
    canonical.push('}');
    Ok(canonical)
}

/// Resolve the identifier one source carries into a load file: `explicit`
/// verbatim when given, else the validated `case_guid` ([`validate_case_guid`]),
/// else the source file name.
///
/// No local HexCraft context supplies a GUID to fall back on: a case file
/// (`crate::case::Case`) carries a name, timestamps, examiners and caller-chosen
/// evidence ids but no GUID field, and the wine host presents no Unique-ID
/// GUID property (`XWF_GetEvObjProp` answers title/designation/hashes, and
/// `XWF_GetCaseProp` a derived numeric id). A caller that wants the X-Ways
/// Unique-ID-as-GUID identifier must therefore pass the GUID explicitly;
/// typical callers (the CLI's `--case-guid`) do so and this resolver validates
/// it. Reusing one GUID for several entries is the caller's error to avoid:
/// [`load_ready_production`] rejects the duplicate.
pub fn resolve_load_ready_identifier(
    source: &Path,
    explicit: Option<&str>,
    case_guid: Option<&str>,
) -> Result<String, LoadReadyError> {
    if let Some(identifier) = explicit {
        return Ok(identifier.to_string());
    }
    if let Some(guid) = case_guid {
        return validate_case_guid(guid);
    }
    Ok(source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| source.display().to_string()))
}

/// One produced file and its load-file row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadReadyRecord {
    pub identifier: String,
    pub bates: String,
    pub source: PathBuf,
    /// Name of the produced file: the Bates label plus the source extension.
    pub file_name: String,
    /// `Files/<file_name>`, the `FilePath` column of the row.
    pub file_path: String,
    /// Where the copy was written.
    pub production: PathBuf,
}

/// One source a grouped production excluded instead of producing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadReadyExcludedRecord {
    pub identifier: String,
    pub source: PathBuf,
    /// The source extension that kept it out (lowercase, no dot), when any.
    pub extension: String,
}

/// What a finished production wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadReadySummary {
    pub output_dir: PathBuf,
    pub files_dir: PathBuf,
    pub loadfile: PathBuf,
    pub records: Vec<LoadReadyRecord>,
    /// Sources excluded by binary-type filtering, in entry order; always
    /// empty unless [`load_ready_production`] ran with exclusion on.
    pub excluded: Vec<LoadReadyExcludedRecord>,
    /// The `excluded.log` written beside the load file, when anything was
    /// excluded.
    pub excluded_log: Option<PathBuf>,
    /// Total bytes of the produced copies (the space the production needs).
    pub required_bytes: u64,
}

/// Produce an e-discovery production: copy each source into
/// `<output_dir>/Files/` renamed `<prefix><bates><ext>` and write the
/// Relativity `loadfile.dat` ([`LOADFILE_HEADER`], tab-delimited) into
/// `<output_dir>/`.
///
/// Every source, identifier, the prefix and every target path are validated
/// before anything is created, and an existing target is never overwritten.
/// Copies are made next; only then is the load file written under
/// [`LOADFILE_TMP_NAME`] and renamed to [`LOADFILE_NAME`], so the load file
/// is the commit marker: an error during copying leaves partial copies in
/// `Files/` but no load file, which is how an unfinished production reads.
///
/// This is the flat form: every produced file sits directly in `Files/` and
/// nothing is excluded. [`load_ready_production`] adds the grouped
/// sub-folders and binary exclusion of an Exponent LoadReady production.
pub fn load_ready(
    entries: &[LoadReadyEntry],
    options: &LoadReadyOptions,
    output_dir: &Path,
) -> Result<LoadReadySummary, LoadReadyError> {
    load_ready_production(entries, options, output_dir, 0, false)
}

/// Produce a grouped e-discovery production like Exponent LoadReady.
///
/// With `files_per_folder` above zero the produced files are organized into
/// sub-folders of `Files/` holding at most that many files each
/// ([`LOAD_READY_FILES_PER_FOLDER`] is the Relativity-recommended 500):
/// `Files/0001/<name>`, `Files/0002/<name>`, … (zero-padded group numbers,
/// at least four digits), and each load-file `FilePath` names its sub-folder.
/// Zero keeps the flat layout of [`load_ready`].
///
/// With `exclude_binary` set, sources whose extension is in
/// [`LOAD_READY_BINARY_EXTENSIONS`] are not produced and consume no Bates
/// number; they are listed in an [`EXCLUDED_LOG_NAME`] audit log beside the
/// load file (written, like the load file, under a temporary name and
/// renamed into place before it) and in the summary's `excluded` records.
/// When every source is excluded the production is refused with
/// [`LoadReadyError::NoFiles`] and nothing is written. The summary's
/// `required_bytes` is the total size of the produced copies, computed
/// before anything is created so a caller can check disk space against it.
pub fn load_ready_production(
    entries: &[LoadReadyEntry],
    options: &LoadReadyOptions,
    output_dir: &Path,
    files_per_folder: usize,
    exclude_binary: bool,
) -> Result<LoadReadySummary, LoadReadyError> {
    if files_per_folder > MAX_LOAD_READY_FILES {
        return Err(LoadReadyError::InvalidFilesPerFolder(files_per_folder));
    }
    if entries.is_empty() {
        return Err(LoadReadyError::NoFiles);
    }
    if entries.len() > MAX_LOAD_READY_FILES {
        return Err(LoadReadyError::TooManyFiles(entries.len()));
    }
    let prefix = &options.prefix;
    if prefix.is_empty()
        || prefix == "."
        || prefix == ".."
        || prefix.chars().count() > MAX_BATES_PREFIX
        || prefix
            .chars()
            .any(|ch| ch.is_control() || ch == '/' || ch == '\\')
    {
        return Err(LoadReadyError::InvalidPrefix(prefix.clone()));
    }
    let files_dir = output_dir.join("Files");
    let loadfile = output_dir.join(LOADFILE_NAME);
    let loadfile_tmp = output_dir.join(LOADFILE_TMP_NAME);
    let excluded_log = output_dir.join(EXCLUDED_LOG_NAME);
    let excluded_log_tmp = output_dir.join(EXCLUDED_LOG_TMP_NAME);

    struct Pending {
        identifier: String,
        source: PathBuf,
        extension: String,
        size: u64,
    }
    let mut pending: Vec<Pending> = Vec::with_capacity(entries.len());
    let mut seen: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        let identifier = &entry.identifier;
        if identifier.is_empty()
            || identifier.chars().count() > MAX_LOAD_READY_IDENTIFIER
            || identifier.chars().any(|ch| ch.is_control())
        {
            return Err(LoadReadyError::InvalidIdentifier(identifier.clone()));
        }
        if seen.contains(identifier) {
            return Err(LoadReadyError::DuplicateIdentifier(identifier.clone()));
        }
        seen.push(identifier.clone());
        let size = match std::fs::metadata(&entry.source) {
            Ok(metadata) if metadata.is_file() => metadata.len(),
            Ok(_) => return Err(LoadReadyError::SourceNotFile(entry.source.clone())),
            Err(_) => return Err(LoadReadyError::MissingSource(entry.source.clone())),
        };
        let extension = entry
            .source
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("");
        if extension.chars().count() > 32
            || extension
                .chars()
                .any(|ch| ch.is_control() || ch == '/' || ch == '\\')
        {
            return Err(LoadReadyError::InvalidExtension(entry.source.clone()));
        }
        pending.push(Pending {
            identifier: identifier.clone(),
            source: entry.source.clone(),
            extension: extension.to_string(),
            size,
        });
    }

    let is_binary = |extension: &str| {
        LOAD_READY_BINARY_EXTENSIONS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(extension))
    };
    let mut excluded: Vec<LoadReadyExcludedRecord> = Vec::new();
    let mut included: Vec<Pending> = Vec::with_capacity(pending.len());
    for item in pending {
        if exclude_binary && is_binary(&item.extension) {
            excluded.push(LoadReadyExcludedRecord {
                identifier: item.identifier,
                source: item.source,
                extension: item.extension.to_ascii_lowercase(),
            });
        } else {
            included.push(item);
        }
    }
    if included.is_empty() {
        return Err(LoadReadyError::NoFiles);
    }
    if options
        .start
        .checked_add(included.len() as u64 - 1)
        .is_none()
    {
        return Err(LoadReadyError::NumberOverflow);
    }
    let required_bytes = included
        .iter()
        .fold(0u64, |total, item| total.saturating_add(item.size));

    let numbering = BatesNumbering::new(prefix.clone(), options.start, options.width);
    let groups = if files_per_folder == 0 {
        1
    } else {
        included.len().div_ceil(files_per_folder)
    };
    let mut group_width = 1usize;
    let mut remaining = groups;
    while remaining >= 10 {
        remaining /= 10;
        group_width += 1;
    }
    let group_width = group_width.max(4);

    let mut records: Vec<LoadReadyRecord> = Vec::with_capacity(included.len());
    for (index, item) in included.iter().enumerate() {
        let bates = numbering.label(index);
        let file_name = if item.extension.is_empty() {
            bates.clone()
        } else {
            format!("{bates}.{}", item.extension)
        };
        let (file_path, production) = if files_per_folder == 0 {
            (format!("Files/{file_name}"), files_dir.join(&file_name))
        } else {
            let group = format!("{:0group_width$}", index / files_per_folder + 1);
            (
                format!("Files/{group}/{file_name}"),
                files_dir.join(&group).join(&file_name),
            )
        };
        records.push(LoadReadyRecord {
            identifier: item.identifier.clone(),
            bates,
            source: item.source.clone(),
            file_path,
            production,
            file_name,
        });
    }
    for record in &records {
        if std::fs::symlink_metadata(&record.production).is_ok() {
            return Err(LoadReadyError::OutputExists(record.production.clone()));
        }
    }
    for target in [&loadfile, &loadfile_tmp] {
        if std::fs::symlink_metadata(target).is_ok() {
            return Err(LoadReadyError::OutputExists((*target).clone()));
        }
    }
    if !excluded.is_empty() {
        for target in [&excluded_log, &excluded_log_tmp] {
            if std::fs::symlink_metadata(target).is_ok() {
                return Err(LoadReadyError::OutputExists((*target).clone()));
            }
        }
    }

    std::fs::create_dir_all(&files_dir)?;
    for record in &records {
        if let Some(parent) = record.production.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&record.source, &record.production).map_err(|error| {
            LoadReadyError::Io(format!(
                "cannot copy {} to {}: {error}",
                record.source.display(),
                record.production.display()
            ))
        })?;
    }

    let excluded_log_written = if excluded.is_empty() {
        None
    } else {
        let mut text = String::from("Identifier\tSource\tExtension\tReason\n");
        for record in &excluded {
            text.push_str(&record.identifier);
            text.push('\t');
            text.push_str(&record.source.display().to_string());
            text.push('\t');
            text.push_str(&record.extension);
            text.push_str("\tbinary file type not permitted in a Relativity production\n");
        }
        std::fs::write(&excluded_log_tmp, text)?;
        std::fs::rename(&excluded_log_tmp, &excluded_log)?;
        Some(excluded_log.clone())
    };

    let mut text = LOADFILE_HEADER.join("\t");
    text.push('\n');
    for record in &records {
        text.push_str(&record.identifier);
        text.push('\t');
        text.push_str(&record.bates);
        text.push('\t');
        text.push_str(&record.file_path);
        text.push('\t');
        text.push_str(&record.file_name);
        text.push('\n');
    }
    std::fs::write(&loadfile_tmp, text)?;
    std::fs::rename(&loadfile_tmp, &loadfile)?;

    Ok(LoadReadySummary {
        output_dir: output_dir.to_path_buf(),
        files_dir,
        loadfile,
        records,
        excluded,
        excluded_log: excluded_log_written,
        required_bytes,
    })
}

/// One titled block of a report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportSection {
    pub title: String,
    pub lines: Vec<String>,
}

impl ReportSection {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            lines: Vec::new(),
        }
    }

    pub fn with_lines(
        title: impl Into<String>,
        lines: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            title: title.into(),
            lines: lines.into_iter().map(Into::into).collect(),
        }
    }

    pub fn push_line(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
    }
}

/// A rendered page of a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageRecord {
    /// 1-based page number.
    pub number: usize,
    /// Bates label stamped in the footer, when numbering is configured.
    pub bates: Option<String>,
    /// Titles of the sections that start on this page.
    pub sections: Vec<String>,
}

/// A rendered report: the PDF and a record of every page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportOutput {
    pub pdf: Vec<u8>,
    pub pages: Vec<PageRecord>,
    /// Whether content was dropped by the page or section cap.
    pub truncated: bool,
}

impl ReportOutput {
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }
}

/// A printable report: styled sections with an optional cover page, Bates
/// numbering and table of contents.
///
/// The table of contents lists each section with the page it starts on. Page
/// numbers depend on how many pages the contents itself takes, so the report
/// is laid out repeatedly until the numbers settle, for at most a few passes.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub style: ReportStyle,
    pub cover: Option<CoverPage>,
    pub bates: Option<BatesNumbering>,
    pub table_of_contents: bool,
    pub sections: Vec<ReportSection>,
    /// Placeholder values for the header, footer and watermark; the cover
    /// fills any field left empty.
    pub context: ReportContext,
    /// Page cap, at most [`MAX_REPORT_PAGES`].
    pub max_pages: usize,
}

impl Default for Report {
    fn default() -> Self {
        Self {
            style: ReportStyle::default(),
            cover: None,
            bates: None,
            table_of_contents: false,
            sections: Vec::new(),
            context: ReportContext::default(),
            max_pages: MAX_REPORT_PAGES,
        }
    }
}

impl Report {
    pub fn new(style: ReportStyle) -> Self {
        Self {
            style,
            ..Self::default()
        }
    }

    pub fn push_section(&mut self, section: ReportSection) {
        self.sections.push(section);
    }

    pub fn set_cover(&mut self, cover: CoverPage) {
        self.cover = Some(cover);
    }

    pub fn set_bates(&mut self, bates: BatesNumbering) {
        self.bates = Some(bates);
    }

    pub fn set_table_of_contents(&mut self, enabled: bool) {
        self.table_of_contents = enabled;
    }

    /// Lay out and render the report.
    pub fn render(&self) -> ReportOutput {
        let mut guesses = vec![0usize; self.sections.len().min(MAX_REPORT_SECTIONS)];
        let mut result = None;
        for _ in 0..TOC_PASSES {
            let (layout, actual) = self.layout_once(&guesses);
            let stable = actual == guesses;
            result = Some((layout, actual.clone()));
            if stable || !self.table_of_contents {
                break;
            }
            guesses = actual;
        }
        let (mut layout, section_pages) = match result {
            Some(result) => result,
            None => (Layout::new(&self.style, self.max_pages()), Vec::new()),
        };
        while layout.pages.len() > 1 && layout.pages.last().is_some_and(|page| page.is_empty()) {
            layout.pages.pop();
        }
        let page_count = layout.pages.len();
        let bates: Vec<Option<String>> = (0..page_count)
            .map(|index| self.bates.as_ref().map(|bates| bates.label(index)))
            .collect();
        let destinations: Vec<(String, usize)> = section_pages
            .iter()
            .enumerate()
            .filter_map(|(index, &page)| {
                page.checked_sub(1).map(|page| (section_dest(index), page))
            })
            .collect();
        let pdf = render_pages_with(
            &layout.pages,
            &self.style,
            &bates,
            &self.placeholder_context(),
            &destinations,
            &[],
        );
        ReportOutput {
            pdf,
            pages: self.page_records(page_count, &section_pages),
            truncated: layout.truncated || self.sections.len() > MAX_REPORT_SECTIONS,
        }
    }

    /// The context placeholders expand from: this report's context, with
    /// empty fields filled from the cover page.
    pub fn placeholder_context(&self) -> ReportContext {
        let mut context = self.context.clone();
        if let Some(cover) = &self.cover {
            if context.case_name.is_empty() {
                context.case_name = cover.case_name.clone();
            }
            if context.examiner.is_empty() {
                context.examiner = cover.examiner.clone();
            }
            if context.date.is_empty() {
                context.date = cover.date.clone();
            }
        }
        context
    }

    fn max_pages(&self) -> usize {
        self.max_pages.clamp(1, MAX_REPORT_PAGES)
    }

    fn layout_once(&self, toc_pages: &[usize]) -> (Layout<'_>, Vec<usize>) {
        let mut layout = Layout::new(&self.style, self.max_pages());
        if let Some(cover) = &self.cover {
            layout_cover(&mut layout, cover);
        }
        if !self.style.title.is_empty() {
            layout.wrapped(
                &self.style.title,
                Font::CourierBold,
                self.style.title_font_size,
                self.style.title_advance(),
                Some(self.style.accent),
            );
            layout.row(
                String::new(),
                Font::Courier,
                self.style.body_font_size,
                self.style.line_height(),
                None,
            );
        }
        if self.table_of_contents {
            layout_contents(&mut layout, &self.sections, toc_pages);
        }
        let mut section_pages = Vec::with_capacity(self.sections.len().min(MAX_REPORT_SECTIONS));
        for section in self.sections.iter().take(MAX_REPORT_SECTIONS) {
            let page = layout_section(&mut layout, section);
            section_pages.push(page.map_or(0, |index| index + 1));
        }
        (layout, section_pages)
    }

    fn page_records(&self, page_count: usize, section_pages: &[usize]) -> Vec<PageRecord> {
        let mut records: Vec<PageRecord> = (1..=page_count)
            .map(|number| PageRecord {
                number,
                bates: self.bates.as_ref().map(|bates| bates.label(number - 1)),
                sections: Vec::new(),
            })
            .collect();
        for (section, &page) in self
            .sections
            .iter()
            .take(MAX_REPORT_SECTIONS)
            .zip(section_pages)
        {
            if let Some(record) = page.checked_sub(1).and_then(|index| records.get_mut(index)) {
                record.sections.push(section.title.clone());
            }
        }
        records
    }
}

/// Lay out a cover page and start a new page after it.
fn layout_cover(layout: &mut Layout<'_>, cover: &CoverPage) {
    let style = layout.style;
    layout.space(72.0);
    layout.centered(
        &cover.case_name,
        Font::CourierBold,
        style.title_font_size,
        style.title_advance(),
        Some(style.accent),
    );
    layout.space(24.0);
    for (label, value) in [("Examiner", &cover.examiner), ("Date", &cover.date)] {
        if !value.is_empty() {
            layout.wrapped(
                &format!("{label}: {value}"),
                Font::Courier,
                style.body_font_size,
                style.line_height(),
                None,
            );
        }
    }
    if !cover.notes.is_empty() {
        layout.space(style.line_height());
        layout.wrapped(
            "Notes",
            Font::CourierBold,
            style.body_font_size,
            style.line_height(),
            Some(style.accent),
        );
        for note in &cover.notes {
            layout.wrapped(
                note,
                Font::Courier,
                style.body_font_size,
                style.line_height(),
                None,
            );
        }
    }
    layout.page_break();
}

/// Named destination of a section of a [`Report`].
fn section_dest(index: usize) -> String {
    format!("section-{index}")
}

/// One contents line: an indented title, dots, and the page number (or `?`).
fn contents_line(title: &str, page: usize, columns: usize, indent: usize) -> String {
    let indent = indent.min(columns.saturating_sub(2));
    let suffix = if page == 0 {
        " ?".to_string()
    } else {
        format!(" {page}")
    };
    let available = columns.saturating_sub(indent + suffix.chars().count() + 1);
    let mut line = " ".repeat(indent);
    line.extend(title.chars().take(available));
    let dots = columns.saturating_sub(line.chars().count() + suffix.chars().count());
    for _ in 0..dots {
        line.push('.');
    }
    line.push_str(&suffix);
    line
}

/// Lay out the table of contents and start a new page after it.
fn layout_contents(layout: &mut Layout<'_>, sections: &[ReportSection], pages: &[usize]) {
    let style = layout.style;
    layout.wrapped(
        "Contents",
        Font::CourierBold,
        style.title_font_size,
        style.title_advance(),
        Some(style.accent),
    );
    layout.row(
        String::new(),
        Font::Courier,
        style.body_font_size,
        style.line_height(),
        None,
    );
    let columns = layout.columns;
    for (index, section) in sections.iter().take(MAX_REPORT_SECTIONS).enumerate() {
        let page = pages.get(index).copied().unwrap_or(0);
        let line = contents_line(&section.title, page, columns, 0);
        let dest = section_dest(index);
        layout.wrapped_linked(
            &line,
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
            Some(&dest),
        );
    }
    layout.page_break();
}

/// Lay out one section; returns the 0-based page its heading starts on.
fn layout_section(layout: &mut Layout<'_>, section: &ReportSection) -> Option<usize> {
    let style = layout.style;
    let page = layout.wrapped(
        &section.title,
        Font::CourierBold,
        style.title_font_size,
        style.title_advance(),
        Some(style.accent),
    );
    for line in &section.lines {
        layout.wrapped(
            line,
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
        );
    }
    layout.row(
        String::new(),
        Font::Courier,
        style.body_font_size,
        style.line_height(),
        None,
    );
    page
}

/// One document of a [`MultiReport`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportDocument {
    /// Heading of the document.
    pub title: String,
    /// Where the document came from: a path, a device or a description.
    pub source: String,
    /// Extra heading lines, as label and value.
    pub metadata: Vec<(String, String)>,
    pub sections: Vec<ReportSection>,
}

impl ReportDocument {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Self::default()
        }
    }

    pub fn push_section(&mut self, section: ReportSection) {
        self.sections.push(section);
    }

    /// SHA-256 of the document's content, as uppercase hex.
    ///
    /// Every field is length-prefixed before hashing, so moving text between
    /// fields or lines always changes the digest.
    pub fn checksum(&self) -> String {
        let mut canonical = String::new();
        checksum_field(&mut canonical, &self.title);
        checksum_field(&mut canonical, &self.source);
        checksum_field(&mut canonical, &self.metadata.len().to_string());
        for (key, value) in &self.metadata {
            checksum_field(&mut canonical, key);
            checksum_field(&mut canonical, value);
        }
        checksum_field(&mut canonical, &self.sections.len().to_string());
        for section in &self.sections {
            checksum_field(&mut canonical, &section.title);
            checksum_field(&mut canonical, &section.lines.len().to_string());
            for line in &section.lines {
                checksum_field(&mut canonical, line);
            }
        }
        Algorithm::Sha256.compute(canonical.as_bytes())
    }
}

fn checksum_field(out: &mut String, text: &str) {
    let _ = writeln!(out, "{}:{text}", text.len());
}

/// One heading that a multi-document contents page and outline list.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReportEntry {
    title: String,
    dest: String,
    /// 0 for a document, 1 for one of its sections.
    level: u8,
}

fn document_dest(index: usize) -> String {
    format!("document-{index}")
}

fn document_section_dest(document: usize, section: usize) -> String {
    format!("section-{document}-{section}")
}

/// A report over several documents: a summary page, a contents page and a
/// heading per document with its checksum.
///
/// Like [`Report`], it lays the contents out repeatedly until the page
/// numbers settle. The contents is also written as a PDF outline, so viewers
/// show it as bookmarks, and every contents line is a link annotation.
#[derive(Clone, Debug, PartialEq)]
pub struct MultiReport {
    pub style: ReportStyle,
    /// Values for the header, footer and watermark placeholders.
    pub context: ReportContext,
    pub documents: Vec<ReportDocument>,
    /// Whether the summary page is included.
    pub summary: bool,
    pub table_of_contents: bool,
    /// Whether the contents also becomes PDF outline bookmarks.
    pub bookmarks: bool,
    pub bates: Option<BatesNumbering>,
    /// Page cap, at most [`MAX_REPORT_PAGES`].
    pub max_pages: usize,
}

impl Default for MultiReport {
    fn default() -> Self {
        Self {
            style: ReportStyle::default(),
            context: ReportContext::default(),
            documents: Vec::new(),
            summary: true,
            table_of_contents: true,
            bookmarks: true,
            bates: None,
            max_pages: MAX_REPORT_PAGES,
        }
    }
}

impl MultiReport {
    pub fn new(style: ReportStyle) -> Self {
        Self {
            style,
            ..Self::default()
        }
    }

    pub fn push_document(&mut self, document: ReportDocument) {
        self.documents.push(document);
    }

    fn max_pages(&self) -> usize {
        self.max_pages.clamp(1, MAX_REPORT_PAGES)
    }

    /// Every section in the documents, capped for display.
    fn section_count(&self) -> usize {
        self.documents
            .iter()
            .take(MAX_REPORT_DOCUMENTS)
            .fold(0usize, |count, document| {
                count.saturating_add(document.sections.len())
            })
            .min(MAX_REPORT_SECTIONS)
    }

    /// The headings the contents and outline list, in page order.
    fn entries(&self) -> Vec<ReportEntry> {
        let mut entries = Vec::new();
        let mut sections = 0;
        for (document_index, document) in
            self.documents.iter().take(MAX_REPORT_DOCUMENTS).enumerate()
        {
            entries.push(ReportEntry {
                title: document.title.clone(),
                dest: document_dest(document_index),
                level: 0,
            });
            for (section_index, section) in document.sections.iter().enumerate() {
                if sections >= MAX_REPORT_SECTIONS {
                    break;
                }
                entries.push(ReportEntry {
                    title: section.title.clone(),
                    dest: document_section_dest(document_index, section_index),
                    level: 1,
                });
                sections += 1;
            }
        }
        entries
    }

    /// Lay out and render the report.
    pub fn render(&self) -> ReportOutput {
        let entries = self.entries();
        // Hashing the documents once keeps the contents passes cheap.
        let checksums: Vec<String> = self
            .documents
            .iter()
            .take(MAX_REPORT_DOCUMENTS)
            .map(ReportDocument::checksum)
            .collect();
        let mut guesses = vec![0usize; entries.len()];
        let mut total_guess = 0usize;
        let mut result = None;
        for _ in 0..TOC_PASSES {
            let (layout, actual, total) =
                self.layout_once(&entries, &guesses, total_guess, &checksums);
            let stable = actual == guesses && total == total_guess;
            result = Some((layout, actual.clone(), total));
            if stable || (!self.summary && !self.table_of_contents) {
                break;
            }
            guesses = actual;
            total_guess = total;
        }
        let (mut layout, entry_pages, _) = match result {
            Some(result) => result,
            None => (Layout::new(&self.style, self.max_pages()), Vec::new(), 0),
        };
        while layout.pages.len() > 1 && layout.pages.last().is_some_and(|page| page.is_empty()) {
            layout.pages.pop();
        }
        let page_count = layout.pages.len();
        let bates: Vec<Option<String>> = (0..page_count)
            .map(|index| self.bates.as_ref().map(|bates| bates.label(index)))
            .collect();
        let destinations: Vec<(String, usize)> = entries
            .iter()
            .zip(&entry_pages)
            .filter_map(|(entry, &page)| page.checked_sub(1).map(|page| (entry.dest.clone(), page)))
            .collect();
        let outline: Vec<OutlineEntry> = if self.bookmarks {
            entries
                .iter()
                .zip(&entry_pages)
                .filter(|(_, page)| **page > 0)
                .map(|(entry, _)| OutlineEntry {
                    title: entry.title.clone(),
                    dest: entry.dest.clone(),
                    level: entry.level,
                })
                .collect()
        } else {
            Vec::new()
        };
        let pdf = render_pages_with(
            &layout.pages,
            &self.style,
            &bates,
            &self.context,
            &destinations,
            &outline,
        );
        ReportOutput {
            pdf,
            pages: self.page_records(&entries, &entry_pages, page_count),
            truncated: layout.truncated
                || self.documents.len() > MAX_REPORT_DOCUMENTS
                || self
                    .documents
                    .iter()
                    .take(MAX_REPORT_DOCUMENTS)
                    .fold(0usize, |count, document| {
                        count.saturating_add(document.sections.len())
                    })
                    > MAX_REPORT_SECTIONS,
        }
    }

    fn layout_once(
        &self,
        entries: &[ReportEntry],
        guesses: &[usize],
        total_guess: usize,
        checksums: &[String],
    ) -> (Layout<'_>, Vec<usize>, usize) {
        let mut layout = Layout::new(&self.style, self.max_pages());
        if !self.style.title.is_empty() {
            layout.wrapped(
                &self.style.title,
                Font::CourierBold,
                self.style.title_font_size,
                self.style.title_advance(),
                Some(self.style.accent),
            );
            layout.row(
                String::new(),
                Font::Courier,
                self.style.body_font_size,
                self.style.line_height(),
                None,
            );
        }
        if self.summary {
            self.layout_summary(&mut layout, entries, guesses, total_guess, checksums);
        }
        if self.table_of_contents {
            layout_multi_contents(&mut layout, entries, guesses);
        }
        let mut actual = Vec::with_capacity(entries.len());
        let mut sections_left = MAX_REPORT_SECTIONS;
        for (index, document) in self.documents.iter().take(MAX_REPORT_DOCUMENTS).enumerate() {
            let checksum = checksums.get(index).map_or("", String::as_str);
            let page = layout_document_heading(&mut layout, index + 1, document, checksum);
            actual.push(page.map_or(0, |page| page + 1));
            for section in &document.sections {
                if sections_left == 0 {
                    break;
                }
                sections_left -= 1;
                let page = layout_section(&mut layout, section);
                actual.push(page.map_or(0, |page| page + 1));
            }
        }
        let mut total = layout.pages.len();
        while total > 1
            && layout
                .pages
                .get(total - 1)
                .is_some_and(|page| page.is_empty())
        {
            total -= 1;
        }
        (layout, actual, total)
    }

    fn layout_summary(
        &self,
        layout: &mut Layout<'_>,
        entries: &[ReportEntry],
        guesses: &[usize],
        total_guess: usize,
        checksums: &[String],
    ) {
        let style = layout.style;
        layout.wrapped(
            "Summary",
            Font::CourierBold,
            style.title_font_size,
            style.title_advance(),
            Some(style.accent),
        );
        layout.row(
            String::new(),
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
        );
        let starts: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.level == 0)
            .map(|(index, _)| guesses.get(index).copied().unwrap_or(0))
            .collect();
        for line in [
            format!(
                "Documents: {}",
                self.documents.len().min(MAX_REPORT_DOCUMENTS)
            ),
            format!("Sections: {}", self.section_count()),
        ] {
            layout.wrapped(
                &line,
                Font::Courier,
                style.body_font_size,
                style.line_height(),
                None,
            );
        }
        if total_guess > 0 {
            layout.wrapped(
                &format!("Pages: {total_guess}"),
                Font::Courier,
                style.body_font_size,
                style.line_height(),
                None,
            );
        }
        layout.row(
            String::new(),
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
        );
        for (index, document) in self.documents.iter().take(MAX_REPORT_DOCUMENTS).enumerate() {
            layout.wrapped(
                &format!("{}. {}", index + 1, document.title),
                Font::CourierBold,
                style.body_font_size,
                style.line_height(),
                Some(style.accent),
            );
            if !document.source.is_empty() {
                layout.wrapped(
                    &format!("   source: {}", document.source),
                    Font::Courier,
                    style.body_font_size,
                    style.line_height(),
                    None,
                );
            }
            layout.wrapped(
                &format!("   sections: {}", document.sections.len()),
                Font::Courier,
                style.body_font_size,
                style.line_height(),
                None,
            );
            let start = starts.get(index).copied().unwrap_or(0);
            let end = starts
                .get(index + 1)
                .map(|&next| next.saturating_sub(1))
                .unwrap_or(total_guess);
            let pages = if start == 0 {
                "?".to_string()
            } else if end >= start {
                format!("{start}-{end}")
            } else {
                start.to_string()
            };
            layout.wrapped(
                &format!("   pages: {pages}"),
                Font::Courier,
                style.body_font_size,
                style.line_height(),
                None,
            );
            layout.wrapped(
                &format!(
                    "   SHA-256: {}",
                    checksums.get(index).map_or("", String::as_str)
                ),
                Font::Courier,
                style.body_font_size,
                style.line_height(),
                None,
            );
        }
        layout.page_break();
    }

    fn page_records(
        &self,
        entries: &[ReportEntry],
        entry_pages: &[usize],
        page_count: usize,
    ) -> Vec<PageRecord> {
        let mut records: Vec<PageRecord> = (1..=page_count)
            .map(|number| PageRecord {
                number,
                bates: self.bates.as_ref().map(|bates| bates.label(number - 1)),
                sections: Vec::new(),
            })
            .collect();
        for (entry, &page) in entries.iter().zip(entry_pages) {
            if let Some(record) = page.checked_sub(1).and_then(|index| records.get_mut(index)) {
                record.sections.push(entry.title.clone());
            }
        }
        records
    }
}

/// Lay out one document heading with its source, metadata and checksum.
fn layout_document_heading(
    layout: &mut Layout<'_>,
    number: usize,
    document: &ReportDocument,
    checksum: &str,
) -> Option<usize> {
    let style = layout.style;
    let page = layout.wrapped(
        &format!("Document {number}: {}", document.title),
        Font::CourierBold,
        style.title_font_size,
        style.title_advance(),
        Some(style.accent),
    );
    if !document.source.is_empty() {
        layout.wrapped(
            &format!("Source: {}", document.source),
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
        );
    }
    for (key, value) in &document.metadata {
        layout.wrapped(
            &format!("{key}: {value}"),
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
        );
    }
    layout.wrapped(
        &format!("SHA-256: {checksum}"),
        Font::Courier,
        style.body_font_size,
        style.line_height(),
        None,
    );
    layout.row(
        String::new(),
        Font::Courier,
        style.body_font_size,
        style.line_height(),
        None,
    );
    page
}

/// Lay out the multi-document contents, linking every line to its heading.
fn layout_multi_contents(layout: &mut Layout<'_>, entries: &[ReportEntry], pages: &[usize]) {
    let style = layout.style;
    layout.wrapped(
        "Contents",
        Font::CourierBold,
        style.title_font_size,
        style.title_advance(),
        Some(style.accent),
    );
    layout.row(
        String::new(),
        Font::Courier,
        style.body_font_size,
        style.line_height(),
        None,
    );
    let columns = layout.columns;
    for (index, entry) in entries.iter().enumerate() {
        let page = pages.get(index).copied().unwrap_or(0);
        let indent = usize::from(entry.level) * 2;
        let line = contents_line(&entry.title, page, columns, indent);
        layout.wrapped_linked(
            &line,
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
            Some(&entry.dest),
        );
    }
    layout.page_break();
}

/// Column alignment of a template table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ColumnAlignment {
    #[default]
    Left,
    Center,
    Right,
}

/// A report template: a [`ReportStyle`] plus sections parsed from a
/// Markdown-ish source.
///
/// The source may open with style front matter between `---` lines, holding
/// the keys [`ReportStyle::parse`] accepts:
///
/// ```text
/// ---
/// title Case 2026-001 report
/// footer "Example Forensics Ltd"
/// watermark DRAFT
/// ---
/// # Evidence
/// The disk image was mounted read-only.
///
/// - partition table
/// - filesystem
///
/// | Item | Size |
/// |:-----|-----:|
/// | disk | 4096 |
/// ```
///
/// A `#` heading starts a section and deeper headings become indented lines
/// inside it. Consecutive non-blank lines form a paragraph, `-`, `*` or `+`
/// starts a bullet, and consecutive `|` rows form a table whose column
/// alignment comes from a `:---`, `---:` or `:---:` separator row. A
/// backslash escapes the next punctuation character, so `\#`, `\|` and `\\`
/// are literal.
#[derive(Clone, Debug, PartialEq)]
pub struct ReportTemplate {
    pub style: ReportStyle,
    /// Values for the header, footer and watermark placeholders.
    pub context: ReportContext,
    pub table_of_contents: bool,
    /// Page cap, at most [`MAX_REPORT_PAGES`].
    pub max_pages: usize,
    pub sections: Vec<ReportSection>,
}

impl Default for ReportTemplate {
    fn default() -> Self {
        Self {
            style: ReportStyle::default(),
            context: ReportContext::default(),
            table_of_contents: false,
            max_pages: MAX_REPORT_PAGES,
            sections: Vec::new(),
        }
    }
}

impl ReportTemplate {
    /// Parse a Markdown-ish source, with optional style front matter.
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        let (front_matter, body_start) = split_front_matter(source)?;
        let style = match front_matter {
            Some((text, offset)) => ReportStyle::parse(&text).map_err(|error| TemplateError {
                line: error.line.map(|line| line + offset),
                message: error.message,
            })?,
            None => ReportStyle::default(),
        };
        let sections = parse_markdown_sections(source, body_start)?;
        Ok(Self {
            style,
            sections,
            ..Self::default()
        })
    }

    /// The equivalent [`Report`], with this template's style, context and
    /// sections.
    pub fn to_report(&self) -> Report {
        let mut report = Report::new(self.style.clone());
        report.context = self.context.clone();
        report.max_pages = self.max_pages.clamp(1, MAX_REPORT_PAGES);
        report.set_table_of_contents(self.table_of_contents);
        for section in &self.sections {
            report.push_section(section.clone());
        }
        report
    }

    /// Lay out and render the template.
    pub fn render(&self) -> ReportOutput {
        self.to_report().render()
    }
}

/// Split leading `---` front matter from the body.
///
/// Returns the front matter text with the source line offset of its first
/// line, and the 0-based line index where the body starts.
fn split_front_matter(source: &str) -> Result<(Option<(String, usize)>, usize), TemplateError> {
    let mut lines = source.lines().enumerate();
    let mut first = None;
    for (index, line) in &mut lines {
        if line.trim().is_empty() {
            continue;
        }
        first = Some((index, line));
        break;
    }
    let Some((start, line)) = first else {
        return Ok((None, 0));
    };
    if line.trim() != "---" {
        return Ok((None, 0));
    }
    let mut text = String::new();
    for (index, line) in lines {
        if line.trim() == "---" {
            return Ok((Some((text, start + 1)), index + 1));
        }
        text.push_str(line);
        text.push('\n');
    }
    Err(TemplateError::at(
        start + 1,
        "front matter is not closed by a second --- line",
    ))
}

/// Parse the Markdown-ish body into report sections.
fn parse_markdown_sections(
    source: &str,
    body_start: usize,
) -> Result<Vec<ReportSection>, TemplateError> {
    let mut sections: Vec<ReportSection> = Vec::new();
    let mut current: Option<ReportSection> = None;
    let mut paragraph: Vec<String> = Vec::new();
    let mut paragraph_line = 0;
    let mut table: Vec<(usize, String)> = Vec::new();
    let mut body_lines = 0;
    for (index, raw) in source.lines().enumerate().skip(body_start) {
        let line_no = index + 1;
        body_lines += 1;
        if body_lines > MAX_TEMPLATE_LINES {
            return Err(TemplateError::at(
                line_no,
                format!("more than {MAX_TEMPLATE_LINES} lines"),
            ));
        }
        if raw.len() > MAX_TEMPLATE_LINE_BYTES {
            return Err(TemplateError::at(
                line_no,
                format!("line is longer than {MAX_TEMPLATE_LINE_BYTES} bytes"),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.starts_with('|') {
            flush_paragraph(&mut sections, &mut current, &mut paragraph, paragraph_line)?;
            table.push((line_no, raw.to_string()));
            continue;
        }
        flush_table(&mut sections, &mut current, &mut table)?;
        if trimmed.is_empty() {
            flush_paragraph(&mut sections, &mut current, &mut paragraph, paragraph_line)?;
            continue;
        }
        if let Some((level, text)) = heading(trimmed) {
            flush_paragraph(&mut sections, &mut current, &mut paragraph, paragraph_line)?;
            if text.is_empty() {
                return Err(TemplateError::at(line_no, "heading has no text"));
            }
            let text = unescape_markdown(text);
            if level == 1 {
                start_section(&mut sections, &mut current, text)?;
            } else {
                let indent = "  ".repeat(usize::from(level - 2));
                push_body_line(&mut sections, &mut current, format!("{indent}{text}"))?;
            }
            continue;
        }
        if let Some((indent, item)) = bullet(raw) {
            flush_paragraph(&mut sections, &mut current, &mut paragraph, paragraph_line)?;
            let item = unescape_markdown(item);
            push_body_line(
                &mut sections,
                &mut current,
                format!("{}• {item}", " ".repeat(indent)),
            )?;
            continue;
        }
        if matches!(trimmed, "---" | "***" | "___") {
            flush_paragraph(&mut sections, &mut current, &mut paragraph, paragraph_line)?;
            push_body_line(&mut sections, &mut current, "-".repeat(40))?;
            continue;
        }
        if paragraph.is_empty() {
            paragraph_line = line_no;
        }
        paragraph.push(unescape_markdown(trimmed));
    }
    flush_table(&mut sections, &mut current, &mut table)?;
    flush_paragraph(&mut sections, &mut current, &mut paragraph, paragraph_line)?;
    if let Some(section) = current.take() {
        sections.push(section);
    }
    Ok(sections)
}

/// Start a section, closing the previous one; refuses to grow past the cap.
fn start_section(
    sections: &mut Vec<ReportSection>,
    current: &mut Option<ReportSection>,
    title: String,
) -> Result<(), TemplateError> {
    if let Some(section) = current.take() {
        sections.push(section);
    }
    if sections.len() >= MAX_REPORT_SECTIONS {
        return Err(TemplateError::whole(format!(
            "more than {MAX_REPORT_SECTIONS} sections"
        )));
    }
    *current = Some(ReportSection::new(title));
    Ok(())
}

/// Add one line to the current section, opening a preamble section first.
fn push_body_line(
    sections: &mut Vec<ReportSection>,
    current: &mut Option<ReportSection>,
    line: String,
) -> Result<(), TemplateError> {
    if current.is_none() {
        start_section(sections, current, "Preamble".to_string())?;
    }
    if let Some(section) = current.as_mut() {
        section.lines.push(line);
    }
    Ok(())
}

/// Turn a paragraph into one line, bounded like a source line.
fn flush_paragraph(
    sections: &mut Vec<ReportSection>,
    current: &mut Option<ReportSection>,
    paragraph: &mut Vec<String>,
    line: usize,
) -> Result<(), TemplateError> {
    if paragraph.is_empty() {
        return Ok(());
    }
    let text = paragraph.join(" ");
    paragraph.clear();
    if text.len() > MAX_TEMPLATE_LINE_BYTES {
        return Err(TemplateError::at(
            line,
            format!("paragraph is longer than {MAX_TEMPLATE_LINE_BYTES} bytes"),
        ));
    }
    push_body_line(sections, current, text)
}

/// Render the collected table rows into the current section.
fn flush_table(
    sections: &mut Vec<ReportSection>,
    current: &mut Option<ReportSection>,
    table: &mut Vec<(usize, String)>,
) -> Result<(), TemplateError> {
    if table.is_empty() {
        return Ok(());
    }
    let rows: Vec<(usize, String)> = std::mem::take(table);
    for line in render_table(&rows)? {
        push_body_line(sections, current, line)?;
    }
    Ok(())
}

/// A heading: its level 1..=6 and text, when the line is `#`s and a space.
fn heading(line: &str) -> Option<(u8, &str)> {
    let hashes = line.chars().take_while(|&c| c == '#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &line[hashes..];
    if rest.is_empty() {
        return Some((hashes as u8, ""));
    }
    rest.strip_prefix(' ')
        .map(|text| (hashes as u8, text.trim()))
}

/// A bullet: its leading spaces and item text, when the line is `-`, `*` or
/// `+` followed by a space (or nothing).
fn bullet(line: &str) -> Option<(usize, &str)> {
    let rest = line.trim_start_matches(' ');
    let indent = line.len() - rest.len();
    let mut chars = rest.chars();
    if !matches!(chars.next()?, '-' | '*' | '+') {
        return None;
    }
    let after = chars.as_str();
    if after.is_empty() {
        return Some((indent, ""));
    }
    after
        .strip_prefix(' ')
        .map(|item| (indent, item.trim_start()))
}

/// Drop the backslash of an escaped punctuation character; other escapes
/// keep their backslash.
fn unescape_markdown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(next) if next.is_ascii_punctuation() => out.push(next),
            Some(next) => {
                out.push('\\');
                out.push(next);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Split a `| a | b |` row into cells, respecting `\|` escapes.
fn split_table_row(line: &str, line_no: usize) -> Result<Vec<String>, TemplateError> {
    let trimmed = line.trim();
    let inner = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => {
                    cell.push('\\');
                    cell.push(next);
                }
                None => {
                    return Err(TemplateError::at(
                        line_no,
                        "table row ends in a lone backslash",
                    ));
                }
            },
            '|' => {
                cells.push(unescape_markdown(cell.trim()));
                cell.clear();
            }
            c => cell.push(c),
        }
    }
    cells.push(unescape_markdown(cell.trim()));
    Ok(cells)
}

/// The alignment a `:---`, `---:` or `:---:` separator cell asks for.
fn column_alignment(cell: &str) -> Option<ColumnAlignment> {
    let cell = cell.trim();
    let left = cell.starts_with(':');
    let right = cell.ends_with(':');
    let body = cell.trim_matches(':');
    if body.is_empty() || !body.chars().all(|c| c == '-') {
        return None;
    }
    Some(match (left, right) {
        (true, true) => ColumnAlignment::Center,
        (false, true) => ColumnAlignment::Right,
        _ => ColumnAlignment::Left,
    })
}

/// Render one table row with its columns padded to `widths`.
fn render_table_row(cells: &[String], widths: &[usize], alignments: &[ColumnAlignment]) -> String {
    let mut out = String::new();
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            out.push_str("  ");
        }
        let width = widths.get(index).copied().unwrap_or(0);
        let pad = width.saturating_sub(cell.chars().count());
        let (before, after) = match alignments.get(index).copied().unwrap_or_default() {
            ColumnAlignment::Left => (0, pad),
            ColumnAlignment::Right => (pad, 0),
            ColumnAlignment::Center => (pad / 2, pad - pad / 2),
        };
        for _ in 0..before {
            out.push(' ');
        }
        out.push_str(cell);
        for _ in 0..after {
            out.push(' ');
        }
    }
    out
}

/// Render table rows: header, a rule and the data, columns aligned.
fn render_table(rows: &[(usize, String)]) -> Result<Vec<String>, TemplateError> {
    let mut parsed: Vec<(usize, Vec<String>)> = Vec::with_capacity(rows.len());
    for (line_no, text) in rows {
        parsed.push((*line_no, split_table_row(text, *line_no)?));
    }
    let Some((header_line, header)) = parsed.first() else {
        return Ok(Vec::new());
    };
    let header_line = *header_line;
    let header = header.clone();
    if header.len() > MAX_TABLE_COLUMNS {
        return Err(TemplateError::at(
            header_line,
            format!(
                "table has {} columns, at most {MAX_TABLE_COLUMNS} are supported",
                header.len()
            ),
        ));
    }
    let mut alignments = vec![ColumnAlignment::Left; header.len()];
    let mut data_start = 1;
    if let Some((line_no, cells)) = parsed.get(1) {
        let separators: Vec<Option<ColumnAlignment>> =
            cells.iter().map(|cell| column_alignment(cell)).collect();
        let separator_cells = separators.iter().filter(|cell| cell.is_some()).count();
        if separator_cells > 0 {
            if separator_cells != cells.len() {
                return Err(TemplateError::at(*line_no, "malformed table separator row"));
            }
            if cells.len() != header.len() {
                return Err(TemplateError::at(
                    *line_no,
                    format!(
                        "table separator has {} columns, the header has {}",
                        cells.len(),
                        header.len()
                    ),
                ));
            }
            for (index, alignment) in separators.into_iter().enumerate() {
                if let Some(alignment) = alignment {
                    alignments[index] = alignment;
                }
            }
            data_start = 2;
        }
    }
    let mut data: Vec<Vec<String>> = Vec::new();
    for (line_no, cells) in &parsed[data_start..] {
        if cells.len() != header.len() {
            return Err(TemplateError::at(
                *line_no,
                format!(
                    "table row has {} cells, the header has {}",
                    cells.len(),
                    header.len()
                ),
            ));
        }
        data.push(cells.clone());
    }

    let mut widths = vec![0usize; header.len()];
    for row in std::iter::once(&header).chain(data.iter()) {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let total = widths.iter().sum::<usize>() + 2 * widths.len().saturating_sub(1);
    if total > MAX_TEMPLATE_LINE_BYTES {
        return Err(TemplateError::at(
            header_line,
            format!(
                "table rows would be {total} characters wide, at most {MAX_TEMPLATE_LINE_BYTES} are supported"
            ),
        ));
    }

    let mut lines = Vec::with_capacity(data.len() + 2);
    lines.push(render_table_row(&header, &widths, &alignments));
    let rule: Vec<String> = widths.iter().map(|&width| "-".repeat(width)).collect();
    lines.push(render_table_row(&rule, &widths, &alignments));
    for row in &data {
        lines.push(render_table_row(row, &widths, &alignments));
    }
    Ok(lines)
}

/// A font resource of the generated PDF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Font {
    Courier,
    CourierBold,
}

impl Font {
    fn resource(self) -> &'static str {
        match self {
            Font::Courier => "F1",
            Font::CourierBold => "F2",
        }
    }
}

/// One line of text placed on a page.
#[derive(Clone, Debug)]
struct Draw {
    x: f32,
    y: f32,
    size: f32,
    font: Font,
    color: Option<Rgb>,
    text: String,
    /// Named destination this row links to, for contents entries.
    link: Option<String>,
}

/// Splits one line into chunks of at most `columns` characters, lazily: a
/// hostile megabyte-long line cannot build all its chunks up front. The
/// chunks concatenate back to the line, with tabs as spaces and control
/// characters as `?`.
struct LineWrapper<'a> {
    chars: std::str::Chars<'a>,
    pending_spaces: usize,
    columns: usize,
    finished: bool,
    emitted: bool,
}

impl<'a> LineWrapper<'a> {
    fn new(line: &'a str, columns: usize) -> Self {
        Self {
            chars: line.chars(),
            pending_spaces: 0,
            columns: columns.max(1),
            finished: false,
            emitted: false,
        }
    }
}

impl Iterator for LineWrapper<'_> {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        if self.finished {
            return None;
        }
        let mut chunk = String::new();
        let mut width = 0;
        while width < self.columns {
            if self.pending_spaces > 0 {
                chunk.push(' ');
                self.pending_spaces -= 1;
                width += 1;
                continue;
            }
            match self.chars.next() {
                None => {
                    self.finished = true;
                    break;
                }
                Some('\t') => self.pending_spaces = 4,
                Some('\n' | '\r') => {
                    chunk.push(' ');
                    width += 1;
                }
                Some(c) if c.is_control() => {
                    chunk.push('?');
                    width += 1;
                }
                Some(c) => {
                    chunk.push(c);
                    width += 1;
                }
            }
        }
        if chunk.is_empty() {
            // An empty line still occupies one row; an exhausted one does not.
            if self.emitted {
                return None;
            }
            self.emitted = true;
            self.finished = true;
            return Some(chunk);
        }
        self.emitted = true;
        Some(chunk)
    }
}

/// Lays rows out top to bottom, opening a new page whenever the next row
/// would cross the bottom margin or exceed the rows a page holds, and
/// stopping at the page cap.
struct Layout<'a> {
    style: &'a ReportStyle,
    max_pages: usize,
    pages: Vec<Vec<Draw>>,
    y: f32,
    rows_on_page: usize,
    columns: usize,
    truncated: bool,
}

impl<'a> Layout<'a> {
    fn new(style: &'a ReportStyle, max_pages: usize) -> Self {
        Self {
            style,
            max_pages: max_pages.clamp(1, MAX_REPORT_PAGES),
            pages: vec![Vec::new()],
            y: style.page_height() - style.margins.top,
            rows_on_page: 0,
            columns: style.columns(),
            truncated: false,
        }
    }

    /// Make room for a row; false when the page cap left none.
    fn ensure_room(&mut self, advance: f32) -> bool {
        if self.rows_on_page >= self.style.rows_per_page()
            || self.y - advance < self.style.margins.bottom
        {
            if self.pages.len() >= self.max_pages {
                self.truncated = true;
                return false;
            }
            self.pages.push(Vec::new());
            self.y = self.style.page_height() - self.style.margins.top;
            self.rows_on_page = 0;
        }
        true
    }

    /// Place one row; returns the 0-based page it landed on.
    fn row_at(
        &mut self,
        x: f32,
        text: String,
        font: Font,
        size: f32,
        advance: f32,
        color: Option<Rgb>,
        link: Option<String>,
    ) -> Option<usize> {
        if !self.ensure_room(advance) {
            return None;
        }
        self.y -= advance;
        self.rows_on_page += 1;
        let page = self.pages.len() - 1;
        self.pages.last_mut()?.push(Draw {
            x,
            y: self.y,
            size,
            font,
            color,
            text,
            link,
        });
        Some(page)
    }

    fn row(
        &mut self,
        text: String,
        font: Font,
        size: f32,
        advance: f32,
        color: Option<Rgb>,
    ) -> Option<usize> {
        self.row_at(
            self.style.margins.left,
            text,
            font,
            size,
            advance,
            color,
            None,
        )
    }

    /// Wrapped rows, left-aligned; returns the page of the first chunk.
    fn wrapped(
        &mut self,
        text: &str,
        font: Font,
        size: f32,
        advance: f32,
        color: Option<Rgb>,
    ) -> Option<usize> {
        self.wrapped_linked(text, font, size, advance, color, None)
    }

    /// Like [`Layout::wrapped`], with the first chunk linking to `link`.
    fn wrapped_linked(
        &mut self,
        text: &str,
        font: Font,
        size: f32,
        advance: f32,
        color: Option<Rgb>,
        link: Option<&str>,
    ) -> Option<usize> {
        let mut first = None;
        let mut link = link;
        for chunk in LineWrapper::new(text, self.columns) {
            let row_link = link.take().map(str::to_string);
            let Some(page) = self.row_at(
                self.style.margins.left,
                chunk,
                font,
                size,
                advance,
                color,
                row_link,
            ) else {
                break;
            };
            first.get_or_insert(page);
        }
        first
    }

    /// Wrapped rows, each chunk centred on the page.
    fn centered(
        &mut self,
        text: &str,
        font: Font,
        size: f32,
        advance: f32,
        color: Option<Rgb>,
    ) -> Option<usize> {
        let mut first = None;
        for chunk in LineWrapper::new(text, self.columns) {
            let width = chunk.chars().count() as f32 * size * COURIER_WIDTH;
            let x = ((self.style.page_width() - width) / 2.0).max(self.style.margins.left);
            let Some(page) = self.row_at(x, chunk, font, size, advance, color, None) else {
                break;
            };
            first.get_or_insert(page);
        }
        first
    }

    /// Advance without drawing, starting a new page when the space runs out.
    fn space(&mut self, height: f32) {
        let mut remaining = if height.is_finite() {
            height.max(0.0)
        } else {
            return;
        };
        let mut guard = 0;
        while remaining > 0.0 && guard < MAX_REPORT_PAGES {
            guard += 1;
            let room = (self.y - self.style.margins.bottom).max(0.0);
            if room <= 0.0 {
                if !self.ensure_room(0.0) {
                    return;
                }
                continue;
            }
            let step = remaining.min(room);
            self.y -= step;
            remaining -= step;
            if remaining > 0.0 && !self.ensure_room(0.0) {
                return;
            }
        }
    }

    /// Start the next page unless the current one is still empty.
    fn page_break(&mut self) {
        if self.pages.last().is_some_and(|page| page.is_empty()) {
            return;
        }
        if self.pages.len() >= self.max_pages {
            self.truncated = true;
            return;
        }
        self.pages.push(Vec::new());
        self.y = self.style.page_height() - self.style.margins.top;
        self.rows_on_page = 0;
    }
}

fn layout_job<'a>(job: &PrintJob, style: &'a ReportStyle) -> Layout<'a> {
    let mut layout = Layout::new(style, MAX_REPORT_PAGES);
    layout.wrapped(
        &job.title,
        Font::CourierBold,
        style.title_font_size,
        style.title_advance(),
        Some(style.accent),
    );
    for (key, value) in &job.metadata {
        layout.wrapped(
            &format!("{key}: {value}"),
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
        );
    }
    layout.row(
        String::new(),
        Font::Courier,
        style.body_font_size,
        style.line_height(),
        None,
    );
    for line in &job.lines {
        layout.wrapped(
            line,
            Font::Courier,
            style.body_font_size,
            style.line_height(),
            None,
        );
    }
    layout
}

/// WinAnsi code for a character, or `?` when the encoding has no glyph.
fn winansi(c: char) -> u8 {
    match c {
        // Printable ASCII is itself.
        '\u{0020}'..='\u{007E}' => c as u32 as u8,
        // WinAnsi equals Latin-1 above the control block.
        '\u{00A0}'..='\u{00FF}' => c as u32 as u8,
        '€' => 0x80,
        '‚' => 0x82,
        'ƒ' => 0x83,
        '„' => 0x84,
        '…' => 0x85,
        '†' => 0x86,
        '‡' => 0x87,
        'ˆ' => 0x88,
        '‰' => 0x89,
        'Š' => 0x8A,
        '‹' => 0x8B,
        'Œ' => 0x8C,
        'Ž' => 0x8E,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '–' => 0x96,
        '—' => 0x97,
        '˜' => 0x98,
        '™' => 0x99,
        'š' => 0x9A,
        '›' => 0x9B,
        'œ' => 0x9C,
        'ž' => 0x9E,
        'Ÿ' => 0x9F,
        '\n' | '\r' | '\t' => b' ',
        _ => b'?',
    }
}

/// Encode text as a PDF literal string in WinAnsi, escaping the characters
/// that would end or break the string.
fn pdf_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('(');
    for c in text.chars() {
        match c {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            c => {
                let code = winansi(c);
                if (0x20..=0x7E).contains(&code) {
                    out.push(code as char);
                } else {
                    let _ = write!(out, "\\{code:03o}");
                }
            }
        }
    }
    out.push(')');
    out
}

/// Append one text object.
fn push_text(
    out: &mut String,
    x: f32,
    y: f32,
    size: f32,
    font: Font,
    color: Option<Rgb>,
    text: &str,
) {
    push_text_rotated(out, x, y, size, font, color, text, 0.0, 1.0);
}

/// Append one text object turned by the unit vector `(sin, cos)`.
fn push_text_rotated(
    out: &mut String,
    x: f32,
    y: f32,
    size: f32,
    font: Font,
    color: Option<Rgb>,
    text: &str,
    sin: f32,
    cos: f32,
) {
    let size = if size.is_finite() {
        size.clamp(1.0, 200.0)
    } else {
        10.0
    };
    let x = if x.is_finite() { x } else { 0.0 };
    let y = if y.is_finite() { y } else { 0.0 };
    out.push_str("BT\n");
    let _ = writeln!(out, "/{} {size} Tf", font.resource());
    if let Some(color) = color.filter(|color| *color != Rgb::BLACK) {
        let (red, green, blue) = color.components();
        let _ = writeln!(out, "{red:.3} {green:.3} {blue:.3} rg");
    }
    if sin == 0.0 && cos == 1.0 {
        let _ = writeln!(out, "1 0 0 1 {x:.2} {y:.2} Tm");
    } else {
        let _ = writeln!(
            out,
            "{cos:.4} {sin:.4} {:.4} {cos:.4} {x:.2} {y:.2} Tm",
            -sin
        );
    }
    let _ = writeln!(out, "{} Tj", pdf_string(text));
    out.push_str("ET\n");
}

/// Shorten `text` to at most `max` characters, marking the cut with `...`.
fn ellipsize(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    if max <= 3 {
        return text.chars().take(max).collect();
    }
    let mut out: String = text.chars().take(max - 3).collect();
    out.push_str("...");
    out
}

/// Keep the end of `text` when it must be shortened: a Bates number's tail
/// carries the number that makes it unique.
fn ellipsize_tail(text: &str, max: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max {
        return text.to_string();
    }
    if max <= 3 {
        return chars[chars.len() - max..].iter().collect();
    }
    let mut out = String::from("...");
    out.extend(&chars[chars.len() - (max - 3)..]);
    out
}

/// Draw the watermark, centred and turned 45 degrees, behind a page's text.
fn push_watermark(
    out: &mut String,
    page: usize,
    pages: usize,
    style: &ReportStyle,
    context: &ReportContext,
) {
    if style.watermark.is_empty() {
        return;
    }
    let text = expand_placeholders(&style.watermark, page, pages, context);
    if text.is_empty() {
        return;
    }
    let (width, height) = style.page_size.dimensions();
    let size = (width.min(height) / 12.0).clamp(10.0, 48.0);
    let char_width = (size * COURIER_WIDTH).abs().max(0.1);
    let diagonal = (width * width + height * height).sqrt();
    let max_chars = ((diagonal * 0.8) / char_width).floor().max(1.0) as usize;
    let shown = ellipsize(&text, max_chars);
    let text_width = shown.chars().count() as f32 * char_width;
    let (sin, cos) = 45.0_f32.to_radians().sin_cos();
    let x = ((width - text_width * cos) / 2.0).max(0.0);
    let y = ((height - text_width * sin) / 2.0).max(0.0);
    push_text_rotated(
        out,
        x,
        y,
        size,
        Font::CourierBold,
        Some(WATERMARK_COLOR),
        &shown,
        sin,
        cos,
    );
}

fn page_content(
    draws: &[Draw],
    page: usize,
    pages: usize,
    style: &ReportStyle,
    bates: Option<&str>,
    context: &ReportContext,
) -> String {
    let mut out = String::new();
    push_watermark(&mut out, page, pages, style, context);
    for draw in draws {
        push_text(
            &mut out, draw.x, draw.y, draw.size, draw.font, draw.color, &draw.text,
        );
    }

    let size = style.footer_font_size;
    let char_width = (size * COURIER_WIDTH).abs().max(0.1);
    let y = style.footer_y();
    let usable = (style.page_width() - style.margins.left - style.margins.right).max(1.0);

    let page_label = format!("Page {page} of {pages}");
    let page_width = page_label.chars().count() as f32 * char_width;
    let page_x = (style.page_width() - style.margins.right - page_width).max(style.margins.left);

    let mut middle_end = style.margins.left;
    let bates = bates.filter(|label| !label.is_empty());
    if let Some(label) = bates {
        let max_chars = ((usable * 0.4) / char_width).floor().max(1.0) as usize;
        let shown = ellipsize_tail(label, max_chars);
        let width = shown.chars().count() as f32 * char_width;
        let x = ((style.page_width() - width) / 2.0).max(style.margins.left);
        push_text(&mut out, x, y, size, Font::Courier, None, &shown);
        middle_end = x + width;
    }

    let footer = expand_placeholders(&style.footer, page, pages, context);
    let left_limit = if bates.is_some() { middle_end } else { page_x };
    let left_width = (left_limit - style.margins.left - FOOTER_GAP).max(0.0);
    let left_chars = (left_width / char_width).floor() as usize;
    if !footer.is_empty() && left_chars > 0 {
        let shown = ellipsize(&footer, left_chars);
        push_text(
            &mut out,
            style.margins.left,
            y,
            size,
            Font::Courier,
            None,
            &shown,
        );
    }
    push_text(&mut out, page_x, y, size, Font::Courier, None, &page_label);

    let header = expand_placeholders(&style.header, page, pages, context);
    if !header.is_empty() {
        let header_chars = (usable / char_width).floor().max(1.0) as usize;
        let shown = ellipsize(&header, header_chars);
        push_text(
            &mut out,
            style.margins.left,
            style.header_y(),
            size,
            Font::Courier,
            Some(style.accent),
            &shown,
        );
    }
    out
}

/// One bookmark of the PDF outline.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OutlineEntry {
    title: String,
    /// Named destination the bookmark jumps to.
    dest: String,
    /// 0 for a top-level entry, 1 for a section inside it; deeper levels nest.
    level: u8,
}

/// Render laid-out pages as a minimal PDF 1.4 document.
fn render_pages(pages: &[Vec<Draw>], style: &ReportStyle, bates: &[Option<String>]) -> Vec<u8> {
    render_pages_with(pages, style, bates, &ReportContext::default(), &[], &[])
}

/// Render laid-out pages, with placeholder context, named destinations and an
/// outline. Link annotations are added for content rows whose `link` names a
/// destination.
fn render_pages_with(
    pages: &[Vec<Draw>],
    style: &ReportStyle,
    bates: &[Option<String>],
    context: &ReportContext,
    destinations: &[(String, usize)],
    outline: &[OutlineEntry],
) -> Vec<u8> {
    let page_count = pages.len();
    let (page_width, page_height) = style.page_size.dimensions();

    // The first entry of a name wins and a page outside the document is no
    // destination at all, so a hostile destination list cannot point links
    // past the page tree.
    let mut dest_pages: BTreeMap<&str, usize> = BTreeMap::new();
    for (name, page) in destinations {
        if *page < page_count {
            dest_pages.entry(name.as_str()).or_insert(*page);
        }
    }

    // Object numbers: 1 catalog, 2 pages tree, 3 Courier, 4 Courier-Bold,
    // then a page and its content stream per page, one annotation per link,
    // the destination name tree and the outline.
    let page_object = |index: usize| 5 + 2 * index;
    let mut next_object = 5 + 2 * page_count;
    let mut page_annotations: Vec<Vec<usize>> = Vec::with_capacity(page_count);
    for draws in pages {
        let mut numbers = Vec::new();
        for draw in draws {
            if draw
                .link
                .as_deref()
                .is_some_and(|name| dest_pages.contains_key(name))
            {
                numbers.push(next_object);
                next_object += 1;
            }
        }
        page_annotations.push(numbers);
    }

    let mut objects: Vec<String> = vec![
        String::new(),
        String::new(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
            .to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>"
            .to_string(),
    ];
    let mut kids = Vec::with_capacity(page_count);
    for (index, draws) in pages.iter().enumerate() {
        kids.push(format!("{} 0 R", page_object(index)));
        let annots = &page_annotations[index];
        let annots_entry = if annots.is_empty() {
            String::new()
        } else {
            let refs: Vec<String> = annots
                .iter()
                .map(|number| format!("{number} 0 R"))
                .collect();
            format!(" /Annots [{}]", refs.join(" "))
        };
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_width} {page_height}] \
             /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >>{annots_entry} /Contents {} 0 R >>",
            page_object(index) + 1
        ));
        let bates = bates.get(index).and_then(|label| label.as_deref());
        let content = page_content(draws, index + 1, page_count, style, bates, context);
        objects.push(format!(
            "<< /Length {} >>\nstream\n{content}\nendstream",
            content.len()
        ));
    }
    objects[1] = format!(
        "<< /Type /Pages /Kids [{}] /Count {page_count} >>",
        kids.join(" ")
    );

    // Link annotations, in the order their numbers were assigned above.
    for (index, draws) in pages.iter().enumerate() {
        let mut numbers = page_annotations[index].iter();
        for draw in draws {
            let Some(name) = draw.link.as_deref() else {
                continue;
            };
            if !dest_pages.contains_key(name) {
                continue;
            }
            let Some(&number) = numbers.next() else {
                continue;
            };
            debug_assert_eq!(objects.len() + 1, number);
            let size = if draw.size.is_finite() {
                draw.size.clamp(1.0, 200.0)
            } else {
                10.0
            };
            let x = if draw.x.is_finite() { draw.x } else { 0.0 };
            let y = if draw.y.is_finite() { draw.y } else { 0.0 };
            let width = draw.text.chars().count() as f32 * size * COURIER_WIDTH;
            let x0 = x.clamp(0.0, page_width);
            let y0 = (y - 2.0).clamp(0.0, page_height);
            let x1 = (x + width).clamp(0.0, page_width);
            let y1 = (y + size).clamp(0.0, page_height);
            objects.push(format!(
                "<< /Type /Annot /Subtype /Link /Rect [{x0:.2} {y0:.2} {x1:.2} {y1:.2}] \
                 /Border [0 0 0] /Dest {} >>",
                pdf_string(name)
            ));
        }
    }

    // Named destinations, sorted as a name tree requires.
    let dest_object = if dest_pages.is_empty() {
        None
    } else {
        let mut names = String::new();
        for (name, page) in &dest_pages {
            let _ = write!(
                names,
                "{} [{} 0 R /Fit] ",
                pdf_string(name),
                page_object(*page)
            );
        }
        objects.push(format!("<< /Names [{names}] >>"));
        Some(objects.len())
    };
    let outline_object = build_outline(&mut objects, outline, &dest_pages);

    let mut catalog = String::from("<< /Type /Catalog /Pages 2 0 R");
    if let Some(number) = dest_object {
        let _ = write!(catalog, " /Names << /Dests {number} 0 R >>");
    }
    if let Some(number) = outline_object {
        let _ = write!(catalog, " /Outlines {number} 0 R");
    }
    catalog.push_str(" >>");
    objects[0] = catalog;

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", index + 1).as_bytes());
    }
    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// Append the outline objects for the bookmarks whose destinations resolve;
/// returns the outline root's object number.
fn build_outline(
    objects: &mut Vec<String>,
    outline: &[OutlineEntry],
    dest_pages: &BTreeMap<&str, usize>,
) -> Option<usize> {
    let entries: Vec<(&OutlineEntry, usize)> = outline
        .iter()
        .filter_map(|entry| {
            dest_pages
                .get(entry.dest.as_str())
                .map(|&page| (entry, 5 + 2 * page))
        })
        .collect();
    if entries.is_empty() {
        return None;
    }
    let root_number = objects.len() + 1;
    let item_number = |index: usize| root_number + 1 + index;

    // Nest each bookmark under the nearest earlier one with a smaller level.
    let mut parents: Vec<Option<usize>> = Vec::with_capacity(entries.len());
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); entries.len()];
    let mut root_children: Vec<usize> = Vec::new();
    let mut stack: Vec<(u8, usize)> = Vec::new();
    for (index, (entry, _)) in entries.iter().enumerate() {
        let level = entry.level.min(7);
        while stack
            .last()
            .is_some_and(|&(stack_level, _)| stack_level >= level)
        {
            stack.pop();
        }
        match stack.last() {
            Some(&(_, parent)) => {
                parents.push(Some(parent));
                children[parent].push(index);
            }
            None => {
                parents.push(None);
                root_children.push(index);
            }
        }
        stack.push((level, index));
    }
    // A child has a strictly larger level than its parent, so this recursion
    // is at most eight levels deep.
    fn descendants(children: &[Vec<usize>], index: usize) -> usize {
        children[index]
            .iter()
            .map(|&child| 1 + descendants(children, child))
            .sum()
    }
    let total: usize = root_children
        .iter()
        .map(|&child| 1 + descendants(&children, child))
        .sum();
    let (Some(&first_root), Some(&last_root)) = (root_children.first(), root_children.last())
    else {
        return None;
    };
    objects.push(format!(
        "<< /Type /Outlines /First {} 0 R /Last {} 0 R /Count {total} >>",
        item_number(first_root),
        item_number(last_root)
    ));

    for (index, (entry, _)) in entries.iter().enumerate() {
        let parent = parents[index].map_or(root_number, item_number);
        let siblings = match parents[index] {
            Some(parent) => &children[parent],
            None => &root_children,
        };
        let position = siblings
            .iter()
            .position(|&sibling| sibling == index)
            .unwrap_or(0);
        let prev = position
            .checked_sub(1)
            .and_then(|position| siblings.get(position))
            .map(|&sibling| item_number(sibling));
        let next = siblings
            .get(position + 1)
            .map(|&sibling| item_number(sibling));
        let kids = &children[index];
        let title = ellipsize(&entry.title, MAX_OUTLINE_TITLE);
        let mut body = format!(
            "<< /Title {} /Parent {parent} 0 R /Dest {}",
            pdf_string(&title),
            pdf_string(&entry.dest)
        );
        if let Some(prev) = prev {
            let _ = write!(body, " /Prev {prev} 0 R");
        }
        if let Some(next) = next {
            let _ = write!(body, " /Next {next} 0 R");
        }
        if let (Some(&first), Some(&last)) = (kids.first(), kids.last()) {
            let count = descendants(&children, index);
            let _ = write!(
                body,
                " /First {} 0 R /Last {} 0 R /Count {count}",
                item_number(first),
                item_number(last)
            );
        }
        body.push_str(" >>");
        objects.push(body);
    }
    Some(root_number)
}

/// Render a job as a minimal PDF 1.4 document with the default style: A4
/// pages, Courier text and a classic cross-reference table.
pub fn render_pdf(job: &PrintJob) -> Vec<u8> {
    render_pdf_with_style(job, &ReportStyle::default())
}

/// Render a job with a report style: its page size, margins, font sizes,
/// accent color and running header and footer.
pub fn render_pdf_with_style(job: &PrintJob, style: &ReportStyle) -> Vec<u8> {
    let layout = layout_job(job, style);
    render_pages(&layout.pages, style, &[])
}

/// Where a rendered PDF goes.
pub trait PrintBackend {
    /// Short name shown to the user.
    fn name(&self) -> &'static str;
    /// Send `pdf`, rendered for `job_name`, to the backend.
    fn submit(&self, job_name: &str, pdf: &[u8]) -> io::Result<()>;
}

/// Operating-system families whose print/viewer commands differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Linux,
    MacOs,
    Windows,
    Other,
}

impl Platform {
    /// The platform this binary was compiled for.
    pub fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else {
            Self::Other
        }
    }
}

/// Hands the PDF to the operating system's print queue.
///
/// The PDF itself is generated in pure Rust, so rendering is identical on
/// every platform. Submission tries the platform's native print command and
/// falls back to the next common spooler before giving up. Programs are run
/// without a shell, so the path never needs shell quoting.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemPrintBackend;

impl SystemPrintBackend {
    /// The first-choice print command for `platform`, with
    /// [`PATH_PLACEHOLDER`] where the PDF path goes.
    pub fn command_for(platform: Platform) -> (&'static str, Vec<String>) {
        match platform {
            Platform::Windows => (
                "powershell",
                vec![
                    "-NoProfile".to_string(),
                    "-Command".to_string(),
                    format!("Start-Process -FilePath '{PATH_PLACEHOLDER}' -Verb Print"),
                ],
            ),
            _ => ("lp", Vec::new()),
        }
    }

    /// The first-choice command on the current platform.
    pub fn command() -> (&'static str, Vec<String>) {
        Self::command_for(Platform::current())
    }

    /// Every print command tried, in order, for `platform`. The PDF path is
    /// appended when a command has no [`PATH_PLACEHOLDER`].
    pub fn commands_for(platform: Platform) -> Vec<(&'static str, Vec<String>)> {
        match platform {
            Platform::Windows => vec![
                Self::command_for(platform),
                (
                    "cmd",
                    vec![
                        "/C".to_string(),
                        "start".to_string(),
                        String::new(),
                        PATH_PLACEHOLDER.to_string(),
                    ],
                ),
            ],
            Platform::Linux | Platform::MacOs | Platform::Other => {
                vec![("lp", Vec::new()), ("lpr", Vec::new())]
            }
        }
    }

    /// Every print command tried on the current platform.
    pub fn commands() -> Vec<(&'static str, Vec<String>)> {
        Self::commands_for(Platform::current())
    }

    /// The print destinations the system reports, from `lpstat -a`.
    pub fn printers() -> io::Result<Vec<String>> {
        let output = Command::new("lpstat").arg("-a").output().map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                io::Error::new(error.kind(), "lpstat was not found")
            } else {
                error
            }
        })?;
        Ok(parse_lpstat_printers(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    /// The system default destination, from `lpstat -d`, if one is set.
    pub fn default_printer() -> io::Result<Option<String>> {
        let output = Command::new("lpstat").arg("-d").output()?;
        Ok(parse_lpstat_default(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    /// Print `pdf` to the named destination (`lp -d <printer>`).
    pub fn submit_to(&self, printer: &str, job_name: &str, pdf: &[u8]) -> io::Result<()> {
        let path = write_temp_pdf(job_name, pdf)?;
        run_command(("lp", vec!["-d".to_string(), printer.to_string()]), &path)
    }
}

/// Destinations named by `lpstat -a`, one per line as
/// `name accepting requests since ...`.
pub fn parse_lpstat_printers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// The default destination named by `lpstat -d`, which prints either
/// `system default destination: name` or `no system default destination`.
pub fn parse_lpstat_default(text: &str) -> Option<String> {
    let line = text
        .lines()
        .find(|line| line.contains("default destination"))?;
    if line.contains("no system default") {
        return None;
    }
    line.split(':')
        .nth(1)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

impl PrintBackend for SystemPrintBackend {
    fn name(&self) -> &'static str {
        "system"
    }

    fn submit(&self, job_name: &str, pdf: &[u8]) -> io::Result<()> {
        let path = write_temp_pdf(job_name, pdf)?;
        let mut last_error = None;
        for command in Self::commands() {
            match run_command(command, &path) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("no print command is available")))
    }
}

/// Opens the PDF in the platform's viewer instead of printing it.
#[derive(Clone, Copy, Debug, Default)]
pub struct ViewBackend;

impl ViewBackend {
    /// The viewer command for `platform`, with [`PATH_PLACEHOLDER`] where
    /// the path goes.
    pub fn command_for(platform: Platform) -> (&'static str, Vec<String>) {
        match platform {
            Platform::Windows => (
                "cmd",
                vec![
                    "/C".to_string(),
                    "start".to_string(),
                    String::new(),
                    PATH_PLACEHOLDER.to_string(),
                ],
            ),
            Platform::MacOs => ("open", vec![PATH_PLACEHOLDER.to_string()]),
            Platform::Linux | Platform::Other => ("xdg-open", vec![PATH_PLACEHOLDER.to_string()]),
        }
    }

    /// The viewer command on the current platform.
    pub fn command() -> (&'static str, Vec<String>) {
        Self::command_for(Platform::current())
    }
}

impl PrintBackend for ViewBackend {
    fn name(&self) -> &'static str {
        "view"
    }

    fn submit(&self, job_name: &str, pdf: &[u8]) -> io::Result<()> {
        let path = write_temp_pdf(job_name, pdf)?;
        run_command(Self::command(), &path)
    }
}

/// A backend that submits through any caller-supplied program, independent
/// of the host OS. Arguments containing [`PATH_PLACEHOLDER`] get the PDF
/// path substituted; otherwise the path is appended as the last argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandPrintBackend {
    name: &'static str,
    program: String,
    args: Vec<String>,
}

impl CommandPrintBackend {
    pub fn new(
        name: &'static str,
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            name,
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }
}

impl PrintBackend for CommandPrintBackend {
    fn name(&self) -> &'static str {
        self.name
    }

    fn submit(&self, job_name: &str, pdf: &[u8]) -> io::Result<()> {
        let path = write_temp_pdf(job_name, pdf)?;
        let args = self.args.clone();
        let program: &'static str = Box::leak(self.program.clone().into_boxed_str());
        run_command((program, args), &path)
    }
}

/// Render `job` and submit it through `backend`.
pub fn print_job(job: &PrintJob, backend: &dyn PrintBackend) -> io::Result<()> {
    let pdf = render_pdf(job);
    backend.submit(&job.title, &pdf)
}

/// Write the PDF to a unique file in the temporary directory. The file is
/// kept: the print queue and the viewer read it after the command returns.
fn write_temp_pdf(job_name: &str, pdf: &[u8]) -> io::Result<PathBuf> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let label: String = job_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let path = std::env::temp_dir().join(format!(
        "hexcraft-{}-{stamp}-{sequence}-{label}.pdf",
        std::process::id()
    ));
    std::fs::write(&path, pdf)?;
    Ok(path)
}

/// Quote the PDF path for an argument template. PowerShell single-quoted
/// strings escape a quote by doubling it.
fn substitute_path(program: &str, template: &str, path: &Path) -> String {
    let text = path.to_string_lossy();
    let replacement =
        if program.eq_ignore_ascii_case("powershell") || program.eq_ignore_ascii_case("pwsh") {
            text.replace('\'', "''")
        } else {
            text.into_owned()
        };
    template.replace(PATH_PLACEHOLDER, &replacement)
}

/// Run a backend command with the PDF path substituted for the placeholder,
/// or appended when the command has none.
fn run_command((program, args): (&'static str, Vec<String>), path: &Path) -> io::Result<()> {
    let mut command = Command::new(program);
    let mut substituted = false;
    for arg in args {
        if arg.contains(PATH_PLACEHOLDER) {
            command.arg(substitute_path(program, &arg, path));
            substituted = true;
        } else {
            command.arg(arg);
        }
    }
    if !substituted {
        command.arg(path);
    }
    let output = command.output().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::new(error.kind(), format!("{program} was not found"))
        } else {
            io::Error::new(error.kind(), format!("{program}: {error}"))
        }
    })?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        Err(io::Error::other(if detail.is_empty() {
            format!("{program} failed: {}", output.status)
        } else {
            format!("{program} failed: {}: {detail}", output.status)
        }))
    }
}
