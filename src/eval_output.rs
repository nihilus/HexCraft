//! Load files for the other review platforms a load-ready production may
//! target: Summation (`.dii`) and IPRO Eclipse (`eclipse` here, `.dlf`
//! there). Relativity stays in [`crate::print`], which writes and verifies
//! it; this module only renders and writes the two additional formats from
//! the records that module already produced, so copying, Bates numbering,
//! grouping and exclusion are never duplicated.
//!
//! Only the documented subset below is emitted. Nothing is invented beyond
//! mapping the record fields (`identifier`, `bates`, `file_path`,
//! `file_name`) onto the cited tokens, and every source used is listed so
//! the subset can be re-checked:
//!
//! Summation `.dii` — a tagged, line-based file, one record per document:
//!
//! - ZyLAB ONE documentation, "Summation":
//!   <https://docs.zylab.com/01/ZyLAB/ONE/2023.html> — a `.DII`
//!   (Document Image Information) file loads a Summation database; `@T` is
//!   the image tag that creates a new record, `@C FIELD value` loads a
//!   field, `@D` designates where a record's image files are stored, `@I`
//!   is the default IMAGES subfolder, and the image filename(s) are the
//!   last lines of the record; its example record is `@T AA000001`, then
//!   `@C` fields, then `@D @I` and the filename on the next line.
//! - U.S. DOJ Antitrust Division Summation specifications:
//!   <http://users.umiacs.umd.edu/~oard/teaching/708x/spring12/readings/thomas2.pdf>
//!   — `@T <IMAGETAG>` is required, is the unique document identifier and
//!   is identical to the Begdoc#; `@D @I <path>` designates the tif path.
//! - KLDiscovery ReadySuite, "Supported Load File Formats":
//!   <https://help.kldiscovery.com/readysuite/overview/supportedformats>
//!   — ReadySuite uses `@T` for page identifiers and places it in DOCID.
//! - CloudNine Answer Center, Summation export settings:
//!   <https://answercenter.ediscovery.co/litigation/ac/law/summation.htm>
//!   — `@I` path notation, e.g. `@D @I\Vol001\001\`.
//! - Nuix Workstation appendix, "Load file formats":
//!   <https://documentation.nuix.com/en/content/server/general/projects_frameless/Nuix%20Workstation%20Online%20Help/guide_to_working_with_legal_exports_and_load_files/appendix_a__load_file.htm>
//!   — a Summation legal export is a single DII of metadata, file and
//!   full-text references.
//!
//! Deliberately omitted: `@FULLTEXT` (a production here carries no OCR/full
//! text) and `@BATESBEG`/`@BATESEND` (tokens of the AD Summation DII/eDII
//! variant, <https://usermanual.wiki/Pdf/SummationDiiEdiiGuide.1803900493.pdf>,
//! which must be used as a pair; the Bates number already is the `@T` tag).
//! The identifier travels as `@C IDENTIFIER <value>`; `IDENTIFIER` is a
//! HexCraft field name the receiving case must create or map, as `@C`
//! fields are user-defined. `@D @I\<dirs>` assumes the output directory's
//! `Files/` tree sits under the receiver's configured `@I` (IMAGES)
//! directory, with the sub-path named as in the CloudNine notation above.
//!
//! Eclipse `.dlf` — IPRO Eclipse and Eclipse SE are the documented
//! Eclipse products (no Knovva "EclipseSE" load format was found; the
//! IPRO product is): Eclipse imports `.DLF` for document- and page-level
//! data (<https://my.ipro.com/help/Eclipse/Content/Review/Eclipse_Administration/Import_Data/Select_the_Data_Source.htm>),
//! and an imported field must be mapped to the case `BEGDOC` field
//! (<https://my.ipro.com/help/eclipse/content/review/Eclipse_Administration/Import_Data/Match_Database_Fields.htm>).
//! The format subset follows the IPRO `.DLF` Specification:
//! <https://my.ipro.com/help/desktop/Content/Product_Resources/DLF%20Specification.pdf>
//!
//! - Values are delimited with ASCII 24; `DBFD`/`DBRC` subfields use
//!   ASCII 25. A `DBFD` line naming the fields precedes the `DBRC` records.
//! - `VOLM<24>VolumeName<24>VolumePath` defines a volume and should appear
//!   before any `PAGE` lines; the specification recommends a volume in the
//!   `PAGE` lines so an administrator can change the path later, e.g.
//!   `PAGE<24>ABC000001<24>@Ipro Eclipse1@001\ABC000001.TIF<24>0<24>0`.
//! - `PAGE<24>ImageKey<24>Filepath<24>ImagePageNumber<24>Rotation[<24>StartOfDocument]`
//!   loads a page; page number 0 is for single-page files, rotation 0 is
//!   0 degrees, and the start-of-document flag is 1 for a new document.
//!
//! Emitted subset: `DBFD` fields `BEGDOC`, `IDENTIFIER`; one `VOLM`
//! (`HexCraft`, the produced `Files/` directory as passed to
//! [`write_loadfile`]); then per record a `DBRC` (BEGDOC = Bates number,
//! IDENTIFIER = identifier) and one `PAGE` (page 0, rotation 0,
//! start-of-document 1) naming the produced file under that volume.
//! Annotations, tags, OCR, redactions, transcripts and production history
//! have no counterpart in a load-ready record and are not emitted; the
//! receiving case must create or map the `IDENTIFIER` field.

use crate::print::{LOADFILE_HEADER, LoadReadyRecord};
use std::fmt;
use std::path::{Path, PathBuf};

/// Name of the Summation `.dii` load file written into the output directory.
pub const SUMMATION_LOADFILE_NAME: &str = "loadfile.dii";
/// Temporary name the Summation load file is written under before renaming.
pub const SUMMATION_LOADFILE_TMP_NAME: &str = ".loadfile.dii.tmp";
/// Name of the Eclipse `.dlf` load file written into the output directory.
pub const ECLIPSE_LOADFILE_NAME: &str = "loadfile.dlf";
/// Temporary name the Eclipse load file is written under before renaming.
pub const ECLIPSE_LOADFILE_TMP_NAME: &str = ".loadfile.dlf.tmp";
/// Volume name the Eclipse `PAGE` lines reference and `VOLM` defines.
pub const ECLIPSE_VOLUME_NAME: &str = "HexCraft";
/// User field carrying the identifier in a Summation record (`@C` line).
pub const SUMMATION_IDENTIFIER_FIELD: &str = "IDENTIFIER";
/// Fields of an Eclipse `DBRC` record, in `DBFD` order.
pub const ECLIPSE_FIELDS: &[&str] = &["BEGDOC", "IDENTIFIER"];

/// ASCII 24: separates a DLF code from its values.
const DLF_SEPARATOR: char = '\u{18}';
/// ASCII 25: separates subfields within a `DBFD`/`DBRC` line.
const DLF_SUBSEPARATOR: char = '\u{19}';

/// A failure while rendering or writing an evaluation load file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalOutputError {
    NoRecords,
    InvalidFormat(String),
    InvalidField { field: &'static str, value: String },
    DuplicateBates(String),
    OutputExists(PathBuf),
    Io(String),
}

impl fmt::Display for EvalOutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvalOutputError::NoRecords => write!(f, "no records to write"),
            EvalOutputError::InvalidFormat(format) => write!(
                f,
                "unknown load file format {format:?} (expected relativity, summation or eclipse)"
            ),
            EvalOutputError::InvalidField { field, value } => {
                write!(f, "invalid {field} {value:?} for a load file record")
            }
            EvalOutputError::DuplicateBates(bates) => {
                write!(f, "duplicate Bates number {bates:?} in load file records")
            }
            EvalOutputError::OutputExists(path) => write!(
                f,
                "output {} already exists; refusing to overwrite it",
                path.display()
            ),
            EvalOutputError::Io(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for EvalOutputError {}

impl From<std::io::Error> for EvalOutputError {
    fn from(error: std::io::Error) -> Self {
        EvalOutputError::Io(error.to_string())
    }
}

/// Which review platform's load file a production is written for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LoadFileFormat {
    #[default]
    Relativity,
    Summation,
    Eclipse,
}

impl LoadFileFormat {
    /// Parse `relativity`, `summation` or `eclipse` (case-insensitive).
    pub fn parse(value: &str) -> Result<Self, EvalOutputError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "relativity" => Ok(Self::Relativity),
            "summation" => Ok(Self::Summation),
            "eclipse" => Ok(Self::Eclipse),
            _ => Err(EvalOutputError::InvalidFormat(value.to_string())),
        }
    }

    /// The `--format` name of this format.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Relativity => "relativity",
            Self::Summation => "summation",
            Self::Eclipse => "eclipse",
        }
    }

    /// Name of the load file this format writes.
    pub fn file_name(&self) -> &'static str {
        match self {
            Self::Relativity => crate::print::LOADFILE_NAME,
            Self::Summation => SUMMATION_LOADFILE_NAME,
            Self::Eclipse => ECLIPSE_LOADFILE_NAME,
        }
    }

    /// Temporary name [`Self::file_name`] is written under before renaming.
    pub fn tmp_file_name(&self) -> &'static str {
        match self {
            Self::Relativity => crate::print::LOADFILE_TMP_NAME,
            Self::Summation => SUMMATION_LOADFILE_TMP_NAME,
            Self::Eclipse => ECLIPSE_LOADFILE_TMP_NAME,
        }
    }
}

/// The path [`write_loadfile`] writes (or would write) for `format`.
pub fn loadfile_path(output_dir: &Path, format: LoadFileFormat) -> PathBuf {
    output_dir.join(format.file_name())
}

fn invalid(field: &'static str, value: &str) -> EvalOutputError {
    EvalOutputError::InvalidField {
        field,
        value: value.to_string(),
    }
}

/// Reject records the line- and delimiter-based formats cannot carry.
fn validate_records(records: &[LoadReadyRecord]) -> Result<(), EvalOutputError> {
    if records.is_empty() {
        return Err(EvalOutputError::NoRecords);
    }
    let mut seen: Vec<&str> = Vec::with_capacity(records.len());
    for record in records {
        if record.identifier.is_empty() || record.identifier.chars().any(char::is_control) {
            return Err(invalid("identifier", &record.identifier));
        }
        if record.bates.is_empty()
            || record
                .bates
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(invalid("bates", &record.bates));
        }
        if seen.contains(&record.bates.as_str()) {
            return Err(EvalOutputError::DuplicateBates(record.bates.clone()));
        }
        seen.push(&record.bates);
        if record.file_name.is_empty()
            || record
                .file_name
                .chars()
                .any(|ch| ch.is_control() || ch == '/' || ch == '\\')
        {
            return Err(invalid("file_name", &record.file_name));
        }
        let basename = record.file_path.rsplit('/').next().unwrap_or("");
        if record.file_path.is_empty()
            || record
                .file_path
                .chars()
                .any(|ch| ch.is_control() || ch == '\\')
            || basename != record.file_name
        {
            return Err(invalid("file_path", &record.file_path));
        }
    }
    Ok(())
}

/// The directory part of `file_path` (`Files/0001/x` -> `Files/0001`).
fn directory_of(file_path: &str) -> &str {
    match file_path.rfind('/') {
        Some(index) => &file_path[..index],
        None => "",
    }
}

/// The path under the produced `Files/` directory (`Files/0001/x` -> `0001/x`).
fn under_files(file_path: &str) -> &str {
    file_path.strip_prefix("Files/").unwrap_or(file_path)
}

fn backslashes(value: &str) -> String {
    value.replace('/', "\\")
}

/// Render the Relativity `loadfile.dat` text for `records`.
///
/// [`crate::print::load_ready_production`] writes this file as part of a
/// production; this renderer exists so all three formats share one entry
/// point and the Relativity layout can be checked against the same records.
pub fn render_relativity_loadfile(records: &[LoadReadyRecord]) -> Result<String, EvalOutputError> {
    validate_records(records)?;
    let mut text = LOADFILE_HEADER.join("\t");
    text.push('\n');
    for record in records {
        text.push_str(&record.identifier);
        text.push('\t');
        text.push_str(&record.bates);
        text.push('\t');
        text.push_str(&record.file_path);
        text.push('\t');
        text.push_str(&record.file_name);
        text.push('\n');
    }
    Ok(text)
}

/// Render the Summation `.dii` subset documented at the top of this module.
pub fn render_summation_dii(records: &[LoadReadyRecord]) -> Result<String, EvalOutputError> {
    validate_records(records)?;
    let mut text = String::new();
    for (index, record) in records.iter().enumerate() {
        text.push_str(&format!(";Record {}\n", index + 1));
        text.push_str(&format!("@T {}\n", record.bates));
        text.push_str(&format!(
            "@C {} {}\n",
            SUMMATION_IDENTIFIER_FIELD, record.identifier
        ));
        let directory = directory_of(&record.file_path);
        if directory.is_empty() {
            text.push_str("@D @I\n");
        } else {
            text.push_str(&format!("@D @I\\{}\n", backslashes(directory)));
        }
        text.push_str(&record.file_name);
        text.push('\n');
    }
    Ok(text)
}

/// Render the Eclipse `.dlf` subset documented at the top of this module.
///
/// `volume_path` is the `VOLM` path of the produced `Files/` directory;
/// forward slashes are written as the backslashes the format's examples use.
pub fn render_eclipse_dlf(
    records: &[LoadReadyRecord],
    volume_path: &str,
) -> Result<String, EvalOutputError> {
    validate_records(records)?;
    if volume_path.is_empty()
        || volume_path
            .chars()
            .any(|ch| ch.is_control() || ch == DLF_SEPARATOR || ch == DLF_SUBSEPARATOR)
    {
        return Err(invalid("volume_path", volume_path));
    }
    let mut text = String::new();
    text.push_str("DBFD");
    text.push(DLF_SEPARATOR);
    text.push_str(&ECLIPSE_FIELDS.join(&DLF_SUBSEPARATOR.to_string()));
    text.push('\n');
    text.push_str("VOLM");
    text.push(DLF_SEPARATOR);
    text.push_str(ECLIPSE_VOLUME_NAME);
    text.push(DLF_SEPARATOR);
    text.push_str(&backslashes(volume_path));
    text.push('\n');
    for record in records {
        text.push_str("DBRC");
        text.push(DLF_SEPARATOR);
        text.push_str(&record.bates);
        text.push(DLF_SUBSEPARATOR);
        text.push_str(&record.identifier);
        text.push('\n');
        text.push_str("PAGE");
        text.push(DLF_SEPARATOR);
        text.push_str(&record.bates);
        text.push(DLF_SEPARATOR);
        text.push_str(&format!(
            "@{}@{}",
            ECLIPSE_VOLUME_NAME,
            backslashes(under_files(&record.file_path))
        ));
        text.push_str(&format!(
            "{DLF_SEPARATOR}0{DLF_SEPARATOR}0{DLF_SEPARATOR}1\n"
        ));
    }
    Ok(text)
}

/// Render `records` in `format`. For Eclipse the volume path is the
/// `Files/` directory under `output_dir`, as [`write_loadfile`] writes it.
pub fn render_loadfile(
    records: &[LoadReadyRecord],
    format: LoadFileFormat,
    output_dir: &Path,
) -> Result<String, EvalOutputError> {
    match format {
        LoadFileFormat::Relativity => render_relativity_loadfile(records),
        LoadFileFormat::Summation => render_summation_dii(records),
        LoadFileFormat::Eclipse => {
            let volume_path = output_dir.join("Files");
            render_eclipse_dlf(records, &volume_path.display().to_string())
        }
    }
}

/// Write the load file for `format` into `output_dir`, refusing to
/// overwrite an existing target or temporary file. The text is rendered
/// (and the records validated) before anything is created, then written
/// under the format's temporary name and renamed into place, so — as with
/// the Relativity load file — the finished load file is the commit marker.
pub fn write_loadfile(
    records: &[LoadReadyRecord],
    format: LoadFileFormat,
    output_dir: &Path,
) -> Result<PathBuf, EvalOutputError> {
    let text = render_loadfile(records, format, output_dir)?;
    let target = loadfile_path(output_dir, format);
    let temporary = output_dir.join(format.tmp_file_name());
    for path in [&target, &temporary] {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(EvalOutputError::OutputExists(path.clone()));
        }
    }
    std::fs::create_dir_all(output_dir)?;
    std::fs::write(&temporary, text)?;
    std::fs::rename(&temporary, &target)?;
    Ok(target)
}
