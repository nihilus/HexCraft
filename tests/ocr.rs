//! Tests for the Tesseract sidecar. Every recognition test drives a fake
//! executable, so Tesseract itself is not needed.

use hexcraft::ocr::{
    MAX_OCR_OUTPUT_BYTES, OcrEngine, OcrError, OcrFormat, PageSegMode, is_image,
    is_multi_page_image, ocr_file, parse_alto, parse_hocr, parse_output, parse_tsv,
    tiff_page_count,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-ocr-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn png_bytes() -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&[8, 6, 0, 0, 0]);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

const TSV: &str = concat!(
    "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n",
    "1\t1\t0\t0\t0\t0\t0\t0\t100\t50\t-1\t\n",
    "5\t1\t1\t1\t1\t1\t10\t5\t40\t12\t96.5\tHello\n",
    "5\t1\t1\t1\t1\t2\t55\t5\t35\t12\t90\tworld\n",
    "5\t1\t1\t1\t2\t1\t10\t25\t60\t12\t80\tSecond\n",
    "5\t1\t1\t1\t2\t2\t75\t25\t30\t12\t70\tline",
);

/// A child shell writes the script: a descriptor open for writing here would be
/// inherited by the commands other tests start, and running it would then fail
/// with "Text file busy".
#[cfg(unix)]
fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let status = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf '#!/bin/sh\n%s\n' "$1" > "$0" && chmod 755 "$0""#,
        ])
        .arg(&path)
        .arg(body)
        .status()
        .expect("write script");
    assert!(status.success(), "write script: {status}");
    path
}

#[cfg(unix)]
fn fake_tesseract(dir: &Path, extra_body: &str) -> (PathBuf, PathBuf) {
    let args_log = dir.join("args.log");
    let body = format!(
        "printf '%s\\n' \"$@\" > '{}'\n{extra_body}\ncat <<'TSV'\n{TSV}\nTSV",
        args_log.display()
    );
    let program = write_script(dir, "tesseract", &body);
    (program, args_log)
}

fn engine(program: PathBuf) -> OcrEngine {
    OcrEngine {
        program,
        languages: "eng".to_string(),
        extra_args: Vec::new(),
    }
}

#[cfg(unix)]
#[test]
fn recognizes_image_file_with_fake_tesseract() {
    let dir = TempDir::new("recognize");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let (program, args_log) = fake_tesseract(dir.path(), "");
    let engine = engine(program);

    let result = engine.recognize_image_file(&image).expect("recognize");
    assert_eq!(result.text, "Hello world\nSecond line");
    assert_eq!(result.lines.len(), 2);
    assert_eq!(result.words.len(), 4);
    assert_eq!(result.lines[0].text, "Hello world");
    assert_eq!(result.lines[1].text, "Second line");
    assert_eq!(result.lines[0].words.len(), 2);
    assert_eq!(result.lines[0].left, 10);
    assert_eq!(result.lines[0].top, 5);
    assert_eq!(result.lines[0].width, 80);
    assert_eq!(result.lines[0].height, 12);
    assert_eq!(result.lines[0].conf, (96.5 + 90.0) / 2.0);
    let first = &result.words[0];
    assert_eq!(first.level, 5);
    assert_eq!(first.page, 1);
    assert_eq!(first.block, 1);
    assert_eq!(first.paragraph, 1);
    assert_eq!(first.line, 1);
    assert_eq!(first.word, 1);
    assert_eq!(first.text, "Hello");
    assert_eq!(first.conf, 96.5);
    assert_eq!(
        result.mean_confidence,
        Some((96.5 + 90.0 + 80.0 + 70.0) / 4.0)
    );

    let logged = fs::read_to_string(&args_log).expect("read args log");
    let args: Vec<&str> = logged.lines().collect();
    assert_eq!(args[0], image.to_string_lossy());
    assert_eq!(args[1], "stdout");
    assert_eq!(args[2], "-l");
    assert_eq!(args[3], "eng");
    assert_eq!(args[4], "tsv");

    let again = ocr_file(&engine, &image).expect("convenience call");
    assert_eq!(again.text, result.text);
}

#[cfg(unix)]
#[test]
fn passes_extra_arguments_before_tsv() {
    let dir = TempDir::new("extra-args");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let (program, args_log) = fake_tesseract(dir.path(), "");
    let engine = OcrEngine {
        program,
        languages: "deu+eng".to_string(),
        extra_args: vec!["--psm".to_string(), "6".to_string()],
    };
    engine.recognize_image_file(&image).expect("recognize");

    let logged = fs::read_to_string(&args_log).expect("read args log");
    let args: Vec<&str> = logged.lines().collect();
    assert_eq!(args[2], "-l");
    assert_eq!(args[3], "deu+eng");
    assert_eq!(&args[4..], ["--psm", "6", "tsv"]);
}

#[cfg(unix)]
#[test]
fn recognize_bytes_uses_and_removes_a_temp_file() {
    let dir = TempDir::new("bytes");
    let seen = dir.path().join("seen-path.txt");
    let copy = dir.path().join("seen-image.bin");
    let body = format!(
        "printf '%s\\n' \"$1\" > '{}'\ncp \"$1\" '{}'\n",
        seen.display(),
        copy.display()
    );
    let (program, _) = fake_tesseract(dir.path(), &body);
    let engine = engine(program);
    let image = png_bytes();

    let result = engine.recognize_bytes(&image).expect("recognize bytes");
    assert_eq!(result.text, "Hello world\nSecond line");

    let used = fs::read_to_string(&seen).expect("read seen path");
    let used = PathBuf::from(used.trim());
    assert!(
        used.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("hexcraft-ocr-"),
        "{used:?}"
    );
    assert!(!used.exists(), "temporary file was not removed: {used:?}");
    assert_eq!(fs::read(&copy).expect("read copy"), image);

    assert!(matches!(
        engine.recognize_bytes(b"not an image"),
        Err(OcrError::NotAnImage)
    ));
    assert!(matches!(
        engine.recognize_bytes(&[]),
        Err(OcrError::EmptyInput(_))
    ));
}

#[test]
fn rejects_non_images_before_running_the_program() {
    let dir = TempDir::new("non-image");
    let text = dir.path().join("notes.txt");
    fs::write(&text, b"just some text\n").expect("write text");
    let empty = dir.path().join("empty.bin");
    fs::write(&empty, b"").expect("write empty");
    let engine = engine(dir.path().join("no-such-tesseract"));

    assert!(matches!(
        engine.recognize_image_file(&text),
        Err(OcrError::NonImage(path)) if path == text
    ));
    assert!(matches!(
        engine.recognize_image_file(&empty),
        Err(OcrError::EmptyInput(path)) if path == empty
    ));
    assert!(matches!(
        engine.recognize_image_file(&dir.path().join("missing.png")),
        Err(OcrError::Io { action: "open", .. })
    ));
}

#[test]
fn missing_program_is_a_typed_error() {
    let dir = TempDir::new("missing-program");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let engine = engine(dir.path().join("no-such-tesseract"));

    assert!(matches!(
        engine.recognize_image_file(&image),
        Err(OcrError::ProgramNotFound(_))
    ));
    assert!(matches!(
        engine.recognize_bytes(&png_bytes()),
        Err(OcrError::ProgramNotFound(_))
    ));
}

#[cfg(unix)]
#[test]
fn empty_output_is_a_typed_error() {
    let dir = TempDir::new("empty-output");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let program = write_script(dir.path(), "tesseract", "exit 0");
    let error = engine(program).recognize_image_file(&image).unwrap_err();
    assert!(matches!(error, OcrError::EmptyOutput));
    assert!(error.to_string().contains("no output"));
}

#[cfg(unix)]
#[test]
fn failure_status_and_stderr_are_reported() {
    let dir = TempDir::new("failure");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let program = write_script(dir.path(), "tesseract", "echo 'boom' >&2\nexit 2");
    let error = engine(program).recognize_image_file(&image).unwrap_err();
    match &error {
        OcrError::CommandFailed { status, stderr, .. } => {
            assert_eq!(*status, Some(2));
            assert!(stderr.contains("boom"), "{stderr}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(error.to_string().contains("exit status 2"));
    assert!(error.to_string().contains("boom"));
}

#[cfg(unix)]
#[test]
fn oversized_output_is_capped() {
    let dir = TempDir::new("big-output");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let body = format!(
        "yes '5\t1\t1\t1\t1\t1\t0\t0\t1\t1\t99\tx' | head -c {}",
        MAX_OCR_OUTPUT_BYTES + 4096
    );
    let program = write_script(dir.path(), "tesseract", &body);
    let error = engine(program)
        .recognize_image_file_with_timeout(&image, OcrFormat::Tsv, Duration::from_secs(600))
        .unwrap_err();
    assert!(matches!(error, OcrError::OutputTooLarge { .. }));
}

#[test]
fn malformed_tsv_rows_are_skipped() {
    let input = concat!(
        "not a tsv row\n",
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n",
        "5\t1\t1\t1\t1\t1\t0\t0\t10\t10\t90\tkept\n",
        "5\tx\t1\t1\t1\t1\t0\t0\t10\t10\t90\tbad number\n",
        "5\t1\t1\t1\t1\t1\t0\t0\t10\t90\tmissing column\n",
        "4\t1\t1\t1\t1\t0\t0\t0\t10\t10\t90\tline row\n",
        "5\t1\t1\t1\t2\t1\t0\t0\t10\t10\tNaN\tbad conf\n",
        "5\t1\t1\t1\t2\t2\t0\t0\t10\t10\t80\t\n",
        "5\t1\t1\t1\t2\t3\t0\t0\t10\t10\t70\talso kept\r\n"
    );
    let result = parse_tsv(input);
    assert_eq!(result.words.len(), 2);
    assert_eq!(result.text, "kept\nalso kept");
    assert_eq!(result.mean_confidence, Some(80.0));
    assert_eq!(result.lines.len(), 2);
}

#[test]
fn is_image_accepts_supported_signatures() {
    let webp = b"RIFF\x10\0\0\0WEBPVP8 ";
    let cases: &[&[u8]] = &[
        b"\x89PNG\r\n\x1a\n",
        &[0xFF, 0xD8, 0xFF, 0xE0],
        b"II\x2A\x00",
        b"MM\x00\x2A",
        b"GIF87a",
        b"GIF89a",
        b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00",
        webp,
    ];
    for case in cases {
        assert!(is_image(case), "{case:02X?}");
    }
    for case in [
        &b""[..],
        &b"plain text"[..],
        &b"%PDF-1.7"[..],
        &b"\0\0\0\x18ftypisom"[..],
        &b"RIFF\x10\0\0\0WAVE"[..],
    ] {
        assert!(!is_image(case), "{case:02X?}");
    }
}

#[test]
fn default_and_detect_are_graceful() {
    let expected = std::env::var_os("TESSERACT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("tesseract"));
    let default = OcrEngine::default();
    assert_eq!(default.program, expected);
    assert_eq!(default.languages, "eng");
    assert!(default.extra_args.is_empty());

    if let Some(engine) = OcrEngine::detect() {
        assert!(!engine.program.as_os_str().is_empty());
        assert_eq!(engine.languages, "eng");
    }
}

const HOCR: &str = r#"<div class='ocr_page' id='page_1' title='bbox 0 0 200 100'>
 <span class='ocr_line' id='line_1_1' title='bbox 10 5 80 12; baseline 0 -4; x_size 14'>
  <span class='ocrx_word' id='word_1_1' title='bbox 10 5 40 12; x_wconf 96'>Hello</span>
  <span class='ocrx_word' id='word_1_2' title='bbox 55 5 35 12; x_wconf 90'>world</span>
 </span>
 <span class='ocr_line' id="line_1_2" title="bbox 10 25 60 12">
  <span class="ocrx_word" title='bbox 10 25 30 12'>Second</span>
 </span>
</div>
"#;

#[test]
fn hocr_words_carry_boxes_and_confidence() {
    let result = parse_hocr(HOCR);
    assert_eq!(result.lines.len(), 2);
    assert_eq!(result.words.len(), 3);
    assert_eq!(result.lines[0].text, "Hello world");
    assert_eq!(result.lines[0].page, 1);
    assert_eq!(result.lines[0].line, 1);
    assert_eq!(
        (
            result.lines[0].left,
            result.lines[0].top,
            result.lines[0].width,
            result.lines[0].height
        ),
        (10, 5, 80, 12)
    );
    assert_eq!(result.lines[0].conf, (96.0 + 90.0) / 2.0);
    assert_eq!(result.words[0].conf, 96.0);
    assert_eq!(result.words[0].word, 1);
    assert_eq!(result.words[1].word, 2);
    assert_eq!(result.words[2].conf, -1.0);
    assert_eq!(result.mean_confidence, Some(93.0));
    assert_eq!(result.page_count(), 1);
    assert_eq!(result.lines_on_page(1).count(), 2);
}

const ALTO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<alto xmlns="http://www.loc.gov/standards/alto/ns-v4#">
  <Layout>
    <Page WIDTH="200" HEIGHT="100" PHYSICAL_IMG_NR="1" ID="page_1">
      <PrintSpace HPOS="0" VPOS="0" WIDTH="200" HEIGHT="100">
        <TextBlock ID="block_1" HPOS="10" VPOS="5" WIDTH="80" HEIGHT="30">
          <TextLine ID="line_1" HPOS="10" VPOS="5" WIDTH="80" HEIGHT="12">
            <String CONTENT="Hello" WC="0.965" HPOS="10" VPOS="5" WIDTH="40" HEIGHT="12"/>
            <String CONTENT="world &amp; more" WC="0.9" HPOS="55" VPOS="5" WIDTH="35" HEIGHT="12"/>
          </TextLine>
          <TextLine ID="line_2" HPOS="10" VPOS="25" WIDTH="60" HEIGHT="12">
            <String CONTENT="Second" WC="0.8" HPOS="10" VPOS="25" WIDTH="30" HEIGHT="12"/>
          </TextLine>
        </TextBlock>
      </PrintSpace>
    </Page>
  </Layout>
</alto>
"#;

#[test]
fn alto_words_carry_boxes_and_confidence() {
    let result = parse_alto(ALTO);
    assert_eq!(result.lines.len(), 2);
    assert_eq!(result.words.len(), 3);
    assert_eq!(result.text, "Hello world & more\nSecond");
    let first = &result.words[0];
    assert_eq!(first.page, 1);
    assert_eq!(first.block, 1);
    assert_eq!(first.line, 1);
    assert_eq!(first.word, 1);
    assert_eq!(
        (first.left, first.top, first.width, first.height),
        (10, 5, 40, 12)
    );
    assert_eq!(first.text, "Hello");
    assert!((first.conf - 96.5).abs() < 1e-9, "{}", first.conf);
    assert_eq!(result.words[1].text, "world & more");
    assert_eq!(result.words[2].line, 2);
    assert_eq!(result.words[2].word, 1);
    let expected_mean = (96.5 + 90.0 + 80.0) / 3.0;
    let mean = result.mean_confidence.expect("mean confidence");
    assert!((mean - expected_mean).abs() < 1e-9, "{mean}");
    assert_eq!(result.page_count(), 1);
}

#[test]
fn falls_back_to_plain_text() {
    let text = parse_output("Hello world\nSecond line", OcrFormat::Tsv);
    assert_eq!(text.text, "Hello world\nSecond line");
    assert_eq!(text.lines.len(), 2);
    assert_eq!(text.lines[1].text, "Second line");

    let header = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n";
    let empty = parse_output(header, OcrFormat::Tsv);
    assert!(empty.lines.is_empty());
    assert!(empty.words.is_empty());

    let structured = parse_output(TSV, OcrFormat::Tsv);
    assert_eq!(structured.words.len(), 4);
    let markup = parse_output("<alto></alto>", OcrFormat::Alto);
    assert!(markup.lines.is_empty());
}

fn tiff_pages(count: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"II");
    out.extend_from_slice(&42u16.to_le_bytes());
    out.extend_from_slice(&8u32.to_le_bytes());
    for page in 0..count {
        out.extend_from_slice(&0u16.to_le_bytes());
        let next = if page + 1 < count {
            8 + (u32::from(page) + 1) * 6
        } else {
            0
        };
        out.extend_from_slice(&next.to_le_bytes());
    }
    out
}

#[test]
fn counts_tiff_pages_with_bounds() {
    let single = tiff_pages(1);
    assert_eq!(tiff_page_count(&single), Some(1));
    assert!(!is_multi_page_image(&single));

    let three = tiff_pages(3);
    assert_eq!(tiff_page_count(&three), Some(3));
    assert!(is_multi_page_image(&three));

    assert_eq!(tiff_page_count(&three[..18]), None);
    assert_eq!(tiff_page_count(b"\x89PNG\r\n\x1a\n"), None);
    assert_eq!(tiff_page_count(b""), None);

    let mut big_endian = Vec::new();
    big_endian.extend_from_slice(b"MM");
    big_endian.extend_from_slice(&42u16.to_be_bytes());
    big_endian.extend_from_slice(&8u32.to_be_bytes());
    big_endian.extend_from_slice(&0u16.to_be_bytes());
    big_endian.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(tiff_page_count(&big_endian), Some(1));

    // A directory chain that points back at itself stops at the page cap.
    let mut cycle = tiff_pages(1);
    cycle[10..14].copy_from_slice(&8u32.to_le_bytes());
    assert!(tiff_page_count(&cycle).is_some());
}

#[test]
fn multi_page_tsv_keeps_pages_apart() {
    let input = concat!(
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n",
        "5\t1\t1\t1\t1\t1\t0\t0\t10\t10\t90\tpage one\n",
        "5\t2\t1\t1\t1\t1\t0\t0\t10\t10\t80\tpage two\n",
        "5\t2\t1\t1\t1\t2\t20\t0\t10\t10\t70\tmore\n",
    );
    let result = parse_tsv(input);
    assert_eq!(result.page_count(), 2);
    assert_eq!(result.lines.len(), 2);
    assert_eq!(result.lines_on_page(2).count(), 1);
    assert_eq!(result.lines[1].text, "page two more");
    assert_eq!(result.lines[1].width, 30);
}

#[cfg(unix)]
#[test]
fn language_and_page_segmentation_options_reach_the_command() {
    let dir = TempDir::new("options");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let (program, args_log) = fake_tesseract(dir.path(), "");
    let engine = engine(program)
        .with_languages("deu+eng")
        .with_page_segmentation(PageSegMode::SingleBlock)
        .with_page_segmentation(PageSegMode::SparseText);
    engine.recognize_image_file(&image).expect("recognize");
    let logged = fs::read_to_string(&args_log).expect("read args log");
    let args: Vec<&str> = logged.lines().collect();
    assert_eq!(args[2], "-l");
    assert_eq!(args[3], "deu+eng");
    assert_eq!(&args[4..], ["--psm", "11", "tsv"]);

    let (program, args_log) = fake_tesseract(dir.path(), "");
    let engine = OcrEngine {
        program,
        languages: "eng".to_string(),
        extra_args: vec![
            "--psm".to_string(),
            "6".to_string(),
            "--oem".to_string(),
            "1".to_string(),
        ],
    }
    .with_page_segmentation(PageSegMode::SingleLine);
    engine.recognize_image_file(&image).expect("recognize");
    let logged = fs::read_to_string(&args_log).expect("read args log");
    let args: Vec<&str> = logged.lines().collect();
    assert_eq!(&args[4..], ["--oem", "1", "--psm", "7", "tsv"]);
    assert_eq!(PageSegMode::Auto.value(), 3);
    assert_eq!(PageSegMode::SparseText.value(), 11);
}

#[cfg(unix)]
#[test]
fn alto_format_is_passed_to_tesseract() {
    let dir = TempDir::new("alto-arg");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let (program, args_log) = fake_tesseract(dir.path(), "");
    let engine = engine(program);
    engine
        .recognize_image_file_as(&image, OcrFormat::Alto)
        .expect("recognize alto");
    let logged = fs::read_to_string(&args_log).expect("read args log");
    assert_eq!(logged.lines().last(), Some("alto"));
}

#[cfg(unix)]
#[test]
fn deadline_kills_a_slow_program_and_huge_deadlines_do_not_overflow() {
    let dir = TempDir::new("deadline");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");
    let program = write_script(dir.path(), "tesseract", "while :; do :; done");
    let slow = engine(program);
    let started = Instant::now();
    let error = slow
        .recognize_image_file_with_timeout(&image, OcrFormat::Tsv, Duration::from_millis(50))
        .unwrap_err();
    assert!(matches!(error, OcrError::Timeout { .. }), "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );

    let (program, _) = fake_tesseract(dir.path(), "");
    let quick = engine(program);
    let result = quick
        .recognize_image_file_with_timeout(&image, OcrFormat::Tsv, Duration::MAX)
        .expect("huge deadline");
    assert_eq!(result.text, "Hello world\nSecond line");
}

#[test]
fn malformed_hocr_and_alto_do_not_panic() {
    for end in HOCR.char_indices().map(|(index, _)| index) {
        let _ = parse_hocr(&HOCR[..end]);
    }
    for end in ALTO.char_indices().map(|(index, _)| index) {
        let _ = parse_alto(&ALTO[..end]);
    }
    assert!(parse_hocr("").lines.is_empty());
    assert!(parse_alto("").lines.is_empty());
    let weird = "<String CONTENT=\"unterminated WC= HPOS=/>";
    assert!(parse_alto(weird).words.is_empty());
}

#[test]
fn tsv_words_carry_hierarchy_bbox_and_confidence() {
    let input = concat!(
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n",
        "1\t1\t0\t0\t0\t0\t0\t0\t200\t100\t-1\t\n",
        "2\t1\t1\t0\t0\t0\t10\t5\t80\t12\t-1\t\n",
        "3\t1\t1\t1\t0\t0\t10\t5\t80\t12\t-1\t\n",
        "4\t1\t1\t1\t1\t0\t10\t5\t80\t12\t-1\t\n",
        "5\t1\t1\t1\t1\t1\t10\t5\t40\t12\t96.5\tHello\n",
        "5\t1\t1\t1\t1\t2\t55\t5\t35\t12\t90\tworld\n",
        "5\t2\t1\t1\t1\t1\t10\t5\t40\t12\t88\tAgain\n",
    );
    let result = parse_tsv(input);
    assert_eq!(result.text, "Hello world\nAgain");
    assert_eq!(result.words.len(), 3);
    let first = &result.words[0];
    assert_eq!(
        (
            first.page,
            first.block,
            first.paragraph,
            first.line,
            first.word
        ),
        (1, 1, 1, 1, 1)
    );
    assert_eq!(first.bbox(), (10, 5, 40, 12));
    assert_eq!(first.right(), 50);
    assert_eq!(first.bottom(), 17);
    assert_eq!(first.conf, 96.5);
    assert_eq!(result.lines[0].bbox(), (10, 5, 80, 12));
    assert_eq!(result.lines[0].right(), 90);
    assert_eq!(result.lines[0].bottom(), 17);
    assert_eq!(result.words[2].page, 2);
    assert_eq!(result.words_on_page(1).count(), 2);
    assert_eq!(result.words_on_page(2).count(), 1);
    assert_eq!(result.words_on_page(3).count(), 0);
}

#[test]
fn tsv_line_confidence_excludes_negative_word_confidences() {
    let input = concat!(
        "5\t1\t1\t1\t1\t1\t10\t5\t40\t12\t-1\tunsure\n",
        "5\t1\t1\t1\t1\t2\t55\t5\t35\t12\t90\tsure\n",
        "5\t1\t1\t1\t2\t1\t10\t25\t40\t12\t-1\tonlyneg\n",
    );
    let result = parse_tsv(input);
    assert_eq!(result.lines[0].conf, 90.0);
    assert_eq!(result.lines[1].conf, -1.0);
    assert_eq!(result.mean_confidence, Some(90.0));
}

#[test]
fn tsv_noncontiguous_words_group_into_one_line() {
    let input = concat!(
        "5\t1\t1\t1\t1\t1\t10\t5\t40\t12\t90\tfirst\n",
        "5\t1\t1\t1\t2\t1\t10\t25\t40\t12\t90\tmiddle\n",
        "5\t1\t1\t1\t1\t2\t55\t5\t35\t12\t80\tagain\n",
    );
    let result = parse_tsv(input);
    assert_eq!(result.lines.len(), 2);
    assert_eq!(result.lines[0].text, "first again");
    assert_eq!(result.lines[0].words.len(), 2);
    assert_eq!(result.lines[0].bbox(), (10, 5, 80, 12));
    assert_eq!(result.lines[1].text, "middle");
    assert_eq!(result.text, "first again\nmiddle");
    assert_eq!(
        result
            .words
            .iter()
            .map(|word| word.text.as_str())
            .collect::<Vec<_>>(),
        ["first", "middle", "again"]
    );
}

#[test]
fn page_seg_mode_round_trips_its_value() {
    for value in 0..=13u8 {
        let mode = PageSegMode::from_value(value).expect("known psm");
        assert_eq!(mode.value(), value);
    }
    assert_eq!(PageSegMode::from_value(14), None);
    assert_eq!(PageSegMode::from_value(u8::MAX), None);
}

#[cfg(unix)]
#[test]
fn tsv_and_alto_file_conveniences_pass_their_config() {
    let dir = TempDir::new("format-conveniences");
    let image = dir.path().join("page.png");
    fs::write(&image, png_bytes()).expect("write image");

    let (program, args_log) = fake_tesseract(dir.path(), "");
    let result = engine(program)
        .recognize_tsv_file(&image)
        .expect("recognize tsv");
    assert_eq!(result.text, "Hello world\nSecond line");
    let logged = fs::read_to_string(&args_log).expect("read args log");
    assert_eq!(logged.lines().last(), Some("tsv"));

    let (program, args_log) = fake_tesseract(dir.path(), "");
    engine(program)
        .recognize_alto_file(&image)
        .expect("recognize alto");
    let logged = fs::read_to_string(&args_log).expect("read args log");
    assert_eq!(logged.lines().last(), Some("alto"));
}

/// A 180x60 one-bit PNG rendering of "Hello", for the real-Tesseract test.
const HELLO_PNG_HEX: &str = concat!(
    "89504e470d0a1a0a0000000d49484452000000b40000003c0100000000e755ad",
    "2a000000ac4944415478daedd3b10a83301485e13f2272c78cddf44d2af4adba",
    "34853e98d007a96e1d2d7488a2a643977ae3525c5af08e1f87c321101358ba47",
    "c2f26dbecec7d22aef5ce77e6d6767812091df9f40df475e4f800f915f6f40db",
    "3aed170b3452cdfc2c084092ea9e60c54145bdb83f4de6f993a791b5eff0de90",
    "d7e3e19b9e166098b41b004a0a9df7019886a8e7d803b92ff59ebd0c606dd0f9",
    "c20062a29e5d0664d9879bedbfff95bf00966e2dbe422ff09f0000000049454e",
    "44ae426082",
);

fn hello_png() -> Vec<u8> {
    (0..HELLO_PNG_HEX.len() / 2)
        .map(|index| {
            u8::from_str_radix(&HELLO_PNG_HEX[index * 2..index * 2 + 2], 16).expect("hex byte")
        })
        .collect()
}

#[test]
fn real_tesseract_text_and_tsv_outputs_agree() {
    // Skipped (passes vacuously) when no working Tesseract is installed,
    // following the pattern of `default_and_detect_are_graceful`. An install
    // that runs but cannot read the image (for example, no `eng` data) is
    // skipped the same way rather than failing the suite.
    let Some(engine) = OcrEngine::detect() else {
        return;
    };
    let engine = engine.with_page_segmentation(PageSegMode::SingleBlock);
    let image = hello_png();
    let Ok(text_result) = engine.recognize_bytes_as(&image, OcrFormat::Text) else {
        return;
    };
    let tsv_result = engine
        .recognize_bytes_as(&image, OcrFormat::Tsv)
        .expect("recognize as tsv");
    let text_words: Vec<&str> = text_result.text.split_whitespace().collect();
    let word_texts: Vec<&str> = tsv_result
        .words
        .iter()
        .map(|word| word.text.as_str())
        .collect();
    assert_eq!(word_texts, text_words);
    assert!(
        tsv_result
            .words
            .iter()
            .any(|word| word.text.eq_ignore_ascii_case("hello"))
    );
    for word in &tsv_result.words {
        assert!(word.conf.is_finite() && word.conf >= 0.0, "{}", word.conf);
        assert!(word.width > 0 && word.height > 0, "{word:?}");
        assert!(word.right() <= 180 && word.bottom() <= 60, "{word:?}");
        assert_eq!(word.bbox(), (word.left, word.top, word.width, word.height));
    }
}
