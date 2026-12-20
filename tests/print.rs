//! Tests for printing: PDF rendering and the print backends.

use hexcraft::analysis::ImageAnalysis;
use hexcraft::pdf::{Pdf, PdfValue};
use hexcraft::print::{
    BatesNumbering, CommandPrintBackend, CoverPage, MAX_BATES_WIDTH, MAX_EXPANDED_TEXT,
    MAX_REPORT_SECTIONS, MAX_TABLE_COLUMNS, MAX_TEMPLATE_LINE_BYTES, MAX_TEMPLATE_LINES,
    MAX_TEMPLATE_TEXT, Margins, MultiReport, PageSize, Platform, PrintBackend, PrintJob, Report,
    ReportContext, ReportDocument, ReportSection, ReportStyle, ReportTemplate, Rgb,
    SystemPrintBackend, ViewBackend, expand_placeholders, print_job, render_pdf,
    render_pdf_with_style,
};
use std::cell::RefCell;
use std::io;

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Parse the startxref offset and check every xref entry points at its
/// `N 0 obj` header.
fn check_xref(pdf: &[u8]) {
    let start = find(pdf, b"startxref").expect("startxref");
    let mut cursor = start + b"startxref".len();
    while pdf[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    let begin = cursor;
    while pdf[cursor].is_ascii_digit() {
        cursor += 1;
    }
    let offset: usize = std::str::from_utf8(&pdf[begin..cursor])
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        pdf[offset..].starts_with(b"xref"),
        "startxref points at {offset}"
    );

    let mut lines = pdf[offset..].split(|&byte| byte == b'\n');
    assert_eq!(lines.next(), Some(&b"xref"[..]));
    let header = std::str::from_utf8(lines.next().unwrap()).unwrap();
    let mut parts = header.split_whitespace();
    assert_eq!(parts.next(), Some("0"));
    let count: usize = parts.next().unwrap().parse().unwrap();
    assert_eq!(lines.next(), Some(&b"0000000000 65535 f "[..]));
    for number in 1..count {
        let entry = std::str::from_utf8(lines.next().unwrap()).unwrap();
        let object_offset: usize = entry[..10].parse().unwrap();
        let expected = format!("{number} 0 obj");
        assert!(
            pdf[object_offset..].starts_with(expected.as_bytes()),
            "object {number} should be at {object_offset}"
        );
    }
}

/// The `/Count` of the pages tree.
fn page_count(pdf: &[u8]) -> usize {
    let marker = b"/Count ";
    let start = find(pdf, marker).expect("/Count") + marker.len();
    let end = pdf[start..]
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .expect("a number after /Count")
        + start;
    std::str::from_utf8(&pdf[start..end])
        .unwrap()
        .parse()
        .unwrap()
}

/// WinAnsi byte to the character it stands for.
fn winansi_char(byte: u8) -> char {
    match byte {
        0x80 => '€',
        0x82 => '‚',
        0x83 => 'ƒ',
        0x84 => '„',
        0x85 => '…',
        0x86 => '†',
        0x87 => '‡',
        0x88 => 'ˆ',
        0x89 => '‰',
        0x8A => 'Š',
        0x8B => '‹',
        0x8C => 'Œ',
        0x8E => 'Ž',
        0x91 => '‘',
        0x92 => '’',
        0x93 => '“',
        0x94 => '”',
        0x95 => '•',
        0x96 => '–',
        0x97 => '—',
        0x98 => '˜',
        0x99 => '™',
        0x9A => 'š',
        0x9B => '›',
        0x9C => 'œ',
        0x9E => 'ž',
        0x9F => 'Ÿ',
        byte => char::from(byte),
    }
}

/// Decode the literal strings of a content stream, handling the escapes the
/// writer emits.
fn decode_strings(content: &[u8], out: &mut Vec<String>) {
    let mut i = 0;
    while i < content.len() {
        if content[i] != b'(' {
            i += 1;
            continue;
        }
        i += 1;
        let mut bytes = Vec::new();
        while i < content.len() && content[i] != b')' {
            if content[i] != b'\\' {
                bytes.push(content[i]);
                i += 1;
                continue;
            }
            i += 1;
            match content[i] {
                b'n' => {
                    bytes.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    bytes.push(b'\r');
                    i += 1;
                }
                b't' => {
                    bytes.push(b'\t');
                    i += 1;
                }
                b'0'..=b'7' => {
                    let mut value = 0u32;
                    let mut digits = 0;
                    while digits < 3 && i < content.len() && (b'0'..=b'7').contains(&content[i]) {
                        value = value * 8 + u32::from(content[i] - b'0');
                        i += 1;
                        digits += 1;
                    }
                    bytes.push(value as u8);
                }
                other => {
                    bytes.push(other);
                    i += 1;
                }
            }
        }
        i += 1; // the closing parenthesis
        out.push(bytes.iter().map(|&byte| winansi_char(byte)).collect());
    }
}

/// All text strings of all content streams, in page order.
fn pdf_strings(pdf: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut rest = pdf;
    let marker = b">>\nstream\n";
    while let Some(start) = find(rest, marker) {
        let after = &rest[start + marker.len()..];
        let Some(end) = find(after, b"\nendstream") else {
            break;
        };
        decode_strings(&after[..end], &mut strings);
        rest = &after[end..];
    }
    strings
}

#[test]
fn renders_a_small_job() {
    let mut job = PrintJob::new("Report");
    job.metadata.push(("Author".into(), "HexCraft".into()));
    job.push_line("first line");
    job.push_line("second line");

    let pdf = render_pdf(&job);
    assert!(pdf.starts_with(b"%PDF-1."));
    assert!(pdf.ends_with(b"%%EOF\n"));
    check_xref(&pdf);
    assert_eq!(page_count(&pdf), 1);
    assert_eq!(Pdf::parse(&pdf).unwrap().page_count(), 1);

    let strings = pdf_strings(&pdf);
    for expected in [
        "Report",
        "Author: HexCraft",
        "first line",
        "second line",
        "Page 1 of 1",
    ] {
        assert!(
            strings.iter().any(|string| string == expected),
            "{expected:?} missing from {strings:?}"
        );
    }
}

#[test]
fn long_jobs_get_more_pages() {
    let job = PrintJob {
        title: "Long".into(),
        metadata: Vec::new(),
        lines: (0..200).map(|index| format!("line {index}")).collect(),
    };
    let pdf = render_pdf(&job);
    check_xref(&pdf);
    let pages = page_count(&pdf);
    assert!(pages > 1, "200 lines fit on {pages} page(s)");
    assert_eq!(Pdf::parse(&pdf).unwrap().page_count(), pages);

    let joined = pdf_strings(&pdf).join("\n");
    for index in [0, 100, 199] {
        assert!(
            joined.contains(&format!("line {index}")),
            "line {index} lost"
        );
    }
    assert!(joined.contains(&format!("Page {pages} of {pages}")));
}

#[test]
fn wraps_long_lines_without_losing_text() {
    let text: String = (0..500)
        .map(|index| (b'A' + (index % 26) as u8) as char)
        .collect();
    let job = PrintJob::from_text("wrap", &text);
    let pdf = render_pdf(&job);
    check_xref(&pdf);

    let chunks: Vec<String> = pdf_strings(&pdf)
        .into_iter()
        .filter(|string| !string.is_empty() && string.bytes().all(|byte| byte.is_ascii_uppercase()))
        .collect();
    assert!(chunks.len() > 1, "the 500-char line was not split");
    assert_eq!(chunks.concat(), text);
    assert!(
        chunks
            .iter()
            .all(|chunk| chunk.chars().count() < text.len())
    );
}

#[test]
fn escapes_parentheses_and_backslashes() {
    let line = "a (b) \\ c";
    let job = PrintJob::from_text("t", line);
    let pdf = render_pdf(&job);
    check_xref(&pdf);
    assert!(find(&pdf, b"\\(b\\)").is_some());
    assert!(find(&pdf, b"\\\\").is_some());
    assert!(pdf_strings(&pdf).iter().any(|string| string == line));
}

#[test]
fn maps_non_ascii_to_winansi() {
    let job = PrintJob::from_text("Café", "Grüße – naïve 日本語");
    let pdf = render_pdf(&job);
    check_xref(&pdf);

    // Past the binary header comment everything is ASCII: non-ASCII text is
    // octal-escaped into WinAnsi.
    let after_header = pdf
        .iter()
        .enumerate()
        .filter(|&(_, &byte)| byte == b'\n')
        .nth(1)
        .map(|(index, _)| index + 1)
        .unwrap();
    assert!(pdf[after_header..].iter().all(u8::is_ascii));

    let strings = pdf_strings(&pdf);
    assert!(strings.iter().any(|string| string == "Café"));
    assert!(
        strings.iter().any(|string| string == "Grüße – naïve ???"),
        "{strings:?}"
    );
}

#[test]
fn empty_job_still_makes_a_page() {
    let pdf = render_pdf(&PrintJob::new(""));
    assert!(pdf.starts_with(b"%PDF-1."));
    assert!(pdf.ends_with(b"%%EOF\n"));
    check_xref(&pdf);
    assert_eq!(page_count(&pdf), 1);
    assert_eq!(Pdf::parse(&pdf).unwrap().page_count(), 1);
}

#[test]
fn hex_dump_rows_and_truncation() {
    let bytes: Vec<u8> = (0..40).map(|index| index as u8).collect();
    let job = PrintJob::hex_dump_job("dump.bin", &bytes, 16, 32);
    assert_eq!(job.title, "dump.bin");
    // Two full rows and the truncation note.
    assert_eq!(job.lines.len(), 3);
    assert!(job.lines[0].starts_with("00000000  "));
    assert!(job.lines[1].starts_with("00000010  "));
    assert!(job.lines[0].contains("00 01 02 03"));
    assert!(job.lines[0].ends_with("................"));
    assert!(job.lines[2].contains("8 more bytes"));
    check_xref(&render_pdf(&job));

    let job = PrintJob::hex_dump_job("hello.txt", b"Hello, hex!", 4, 1024);
    assert_eq!(job.lines.len(), 3);
    assert_eq!(job.lines[0], "00000000  48 65 6C 6C  Hell");
    assert_eq!(job.lines[1], "00000004  6F 2C 20 68  o, h");
    assert!(job.lines[2].starts_with("00000008  65 78 21"));
    assert!(job.lines[2].ends_with("ex!"));

    let job = PrintJob::hex_dump_job("nothing", b"abc", 16, 0);
    assert_eq!(job.lines, ["… 3 more bytes"]);
}

#[test]
fn analysis_job_uses_the_text_report() {
    let analysis = ImageAnalysis {
        size: 4096,
        sector_size: 512,
        ..ImageAnalysis::default()
    };
    let job = PrintJob::analysis_job("image.img", &analysis);
    assert_eq!(job.title, "image.img");
    assert!(
        job.lines
            .iter()
            .any(|line| line.contains("Image analysis (4096 bytes, 512-byte sectors)"))
    );
    let pdf = render_pdf(&job);
    check_xref(&pdf);
    assert!(
        pdf_strings(&pdf)
            .iter()
            .any(|string| string.contains("4096 bytes, 512-byte sectors"))
    );
}

#[test]
fn builds_jobs_from_text_and_pushed_lines() {
    let mut job = PrintJob::new("t");
    job.push_line("one");
    job.push_line(String::from("two"));
    assert_eq!(job.lines, ["one", "two"]);

    let job = PrintJob::from_text("t", "a\nb\r\nc\n");
    assert_eq!(job.lines, ["a", "b", "c"]);
    assert_eq!(PrintJob::default().lines.len(), 0);
}

#[derive(Default)]
struct CapturingBackend {
    submissions: RefCell<Vec<(String, Vec<u8>)>>,
}

impl PrintBackend for CapturingBackend {
    fn name(&self) -> &'static str {
        "capture"
    }

    fn submit(&self, job_name: &str, pdf: &[u8]) -> io::Result<()> {
        self.submissions
            .borrow_mut()
            .push((job_name.to_string(), pdf.to_vec()));
        Ok(())
    }
}

#[test]
fn print_job_submits_the_rendered_pdf() {
    let job = PrintJob::from_text("Report", "hello");
    let backend = CapturingBackend::default();
    print_job(&job, &backend).unwrap();
    assert_eq!(backend.name(), "capture");
    let submissions = backend.submissions.borrow();
    assert_eq!(submissions.len(), 1);
    assert_eq!(submissions[0].0, "Report");
    assert_eq!(submissions[0].1, render_pdf(&job));
}

#[test]
fn system_backend_commands_are_platform_specific() {
    let (program, args) = SystemPrintBackend::command();
    assert_eq!(
        (program, args.clone()),
        SystemPrintBackend::command_for(Platform::current())
    );
    if cfg!(windows) {
        assert_eq!(program, "powershell");
        let joined = args.join(" ");
        assert!(joined.contains("Start-Process"));
        assert!(joined.contains("-FilePath"));
        assert!(joined.contains("-Verb Print"));
        assert!(joined.contains("{path}"));
    } else {
        assert_eq!(program, "lp");
        assert!(args.is_empty());
    }

    let (viewer, view_args) = ViewBackend::command();
    assert_eq!(
        (viewer, view_args.clone()),
        ViewBackend::command_for(Platform::current())
    );
    if cfg!(windows) {
        assert_eq!(viewer, "cmd");
    } else if cfg!(target_os = "macos") {
        assert_eq!(viewer, "open");
    } else {
        assert_eq!(viewer, "xdg-open");
    }
    assert!(view_args.iter().any(|arg| arg.contains("{path}")));
}

#[test]
fn every_platform_has_print_and_view_commands() {
    for platform in [
        Platform::Linux,
        Platform::MacOs,
        Platform::Windows,
        Platform::Other,
    ] {
        let commands = SystemPrintBackend::commands_for(platform);
        assert!(!commands.is_empty(), "{platform:?}");
        for (program, args) in &commands {
            assert!(!program.is_empty());
            if *program == "powershell" {
                assert!(args.join(" ").contains("-Verb Print"));
                assert!(args.iter().any(|arg| arg.contains("{path}")));
            }
        }
        let (viewer, args) = ViewBackend::command_for(platform);
        assert!(!viewer.is_empty());
        assert!(args.iter().any(|arg| arg.contains("{path}")));
    }
    assert_eq!(SystemPrintBackend::commands_for(Platform::MacOs)[0].0, "lp");
    assert_eq!(
        SystemPrintBackend::commands_for(Platform::MacOs)[1].0,
        "lpr"
    );
    assert_eq!(
        SystemPrintBackend::commands_for(Platform::Windows)[0].0,
        "powershell"
    );
    assert_eq!(ViewBackend::command_for(Platform::Windows).0, "cmd");
    assert_eq!(ViewBackend::command_for(Platform::MacOs).0, "open");
    assert_eq!(ViewBackend::command_for(Platform::Linux).0, "xdg-open");
}

#[test]
fn command_print_backend_runs_a_custom_program_on_any_platform() {
    // A tiny cross-platform print helper: `cat`/`cp` exist here; if not,
    // ensure a useful error is returned instead of a panic.
    let backend = CommandPrintBackend::new(
        "custom",
        "sh",
        ["-c", "cat \"$1\" >/dev/null", "sh", "{path}"],
    );
    assert_eq!(backend.name(), "custom");
    let job = PrintJob::from_text("Custom", "hello");
    match print_job(&job, &backend) {
        Ok(()) => {}
        Err(error) => {
            let text = error.to_string();
            assert!(
                text.contains("sh was not found") || text.contains("sh failed"),
                "unexpected error: {text}"
            );
        }
    }
    let missing =
        CommandPrintBackend::new("missing", "hexcraft-no-such-printer-binary", ["{path}"]);
    assert!(print_job(&job, &missing).is_err());
}

#[test]
fn template_parses_every_field() {
    let style = ReportStyle::parse(
        "# a report style\n\
         title Case 2026-001 report\n\
         header Confidential\n\
         footer Example Forensics Ltd\n\
         page-size letter\n\
         margin-left 40\n\
         margin-right 41.5\n\
         margin-top 50\n\
         margin-bottom 51\n\
         title-font-size 14\n\
         body-font-size 10\n\
         footer-font-size 7\n\
         accent #1F6FEB\n",
    )
    .unwrap();
    assert_eq!(style.title, "Case 2026-001 report");
    assert_eq!(style.header, "Confidential");
    assert_eq!(style.footer, "Example Forensics Ltd");
    assert_eq!(style.page_size, PageSize::Letter);
    assert_eq!(style.margins.left, 40.0);
    assert_eq!(style.margins.right, 41.5);
    assert_eq!(style.margins.top, 50.0);
    assert_eq!(style.margins.bottom, 51.0);
    assert_eq!(style.title_font_size, 14.0);
    assert_eq!(style.body_font_size, 10.0);
    assert_eq!(style.footer_font_size, 7.0);
    assert_eq!(
        style.accent,
        Rgb {
            r: 0x1F,
            g: 0x6F,
            b: 0xEB
        }
    );
    assert_eq!(style.accent.to_hex(), "#1f6feb");
    assert_eq!(PageSize::Letter.dimensions(), (612.0, 792.0));
    assert_eq!(PageSize::A4.dimensions(), (595.0, 842.0));
    assert_eq!(PageSize::A4.label(), "a4");
}

#[test]
fn template_reads_quoted_text_and_normalizes_keys() {
    let style = ReportStyle::parse(
        "title \"A \\\"quoted\\\" title\"\nfooter \"line\\tone\"\n# ignored\n\nbody_font-size 9\n",
    )
    .unwrap();
    assert_eq!(style.title, "A \"quoted\" title");
    assert_eq!(style.footer, "line\tone");
    assert_eq!(style.body_font_size, 9.0);
    assert_eq!(ReportStyle::parse("TITLE Upper\n").unwrap().title, "Upper");
    assert_eq!(
        ReportStyle::parse("page_size a4\n").unwrap().page_size,
        PageSize::A4
    );
    assert_eq!(
        Rgb::parse_hex("#FFF"),
        Some(Rgb {
            r: 255,
            g: 255,
            b: 255
        })
    );
    assert_eq!(Rgb::parse_hex("000000"), Some(Rgb::BLACK));
}

#[test]
fn template_rejects_bad_input_with_line_numbers() {
    let cases = [
        ("title ok\nbogus value\n", 2),
        ("margin-left -1\n", 1),
        ("margin-left 2000\n", 1),
        ("margin-left NaN\n", 1),
        ("margin-left inf\n", 1),
        ("body-font-size 0\n", 1),
        ("body-font-size inf\n", 1),
        ("title-font-size 100\n", 1),
        ("page-size A5\n", 1),
        ("accent not-a-color\n", 1),
        ("accent #12\n", 1),
        ("accent #GGGGGG\n", 1),
        ("title \"unterminated\n", 1),
        ("title \"ok\" trailing\n", 1),
    ];
    for (source, line) in cases {
        let error = ReportStyle::parse(source).unwrap_err();
        assert_eq!(error.line, Some(line), "{source:?}: {error}");
        assert!(!error.message.is_empty());
        assert!(error.to_string().contains(&format!("line {line}")));
    }
}

#[test]
fn template_rejects_margins_that_leave_no_content() {
    let error = ReportStyle::parse("margin-left 300\nmargin-right 300\n").unwrap_err();
    assert_eq!(error.line, None);
    assert!(error.to_string().starts_with("template:"));
    assert!(error.to_string().contains("margins"));

    // A narrower margin pair is fine on the wider Letter page.
    assert!(ReportStyle::parse("page-size letter\nmargin-left 200\nmargin-right 200\n").is_ok());
    assert!(ReportStyle::parse("margin-top 400\nmargin-bottom 400\n").is_err());
    assert_eq!(
        ReportStyle::parse("margin-left 600\n").unwrap_err().line,
        None
    );
}

#[test]
fn template_caps_are_enforced() {
    let long_text = format!("title {}\n", "x".repeat(MAX_TEMPLATE_TEXT + 1));
    assert!(ReportStyle::parse(&long_text).is_err());
    let longest_ok = format!("title {}\n", "x".repeat(MAX_TEMPLATE_TEXT));
    assert!(ReportStyle::parse(&longest_ok).is_ok());

    let mut many = String::new();
    for index in 0..=1000 {
        many.push_str(&format!("# line {index}\n"));
    }
    assert!(ReportStyle::parse(&many).is_err());

    let long_line = format!("# {}\n", "y".repeat(5000));
    assert!(ReportStyle::parse(&long_line).is_err());
}

#[test]
fn default_style_matches_the_plain_renderer() {
    let job = PrintJob::from_text("Report", "hello");
    assert_eq!(
        render_pdf(&job),
        render_pdf_with_style(&job, &ReportStyle::default())
    );
}

#[test]
fn page_size_sets_the_media_box() {
    let job = PrintJob::from_text("t", "x");
    assert!(find(&render_pdf(&job), b"/MediaBox [0 0 595 842]").is_some());
    let style = ReportStyle::parse("page-size letter\n").unwrap();
    let letter = render_pdf_with_style(&job, &style);
    assert!(find(&letter, b"/MediaBox [0 0 612 792]").is_some());
    check_xref(&letter);
    assert_eq!(Pdf::parse(&letter).unwrap().page_count(), 1);
}

#[test]
fn accent_color_and_running_text_are_drawn() {
    let style =
        ReportStyle::parse("header Confidential\nfooter Example Ltd\naccent #ff0000\n").unwrap();
    let pdf = render_pdf_with_style(&PrintJob::from_text("Report", "body"), &style);
    check_xref(&pdf);
    let text = String::from_utf8_lossy(&pdf);
    assert!(text.contains("1.000 0.000 0.000 rg"), "accent missing");
    let strings = pdf_strings(&pdf);
    for expected in ["Confidential", "Example Ltd", "Page 1 of 1"] {
        assert!(
            strings.iter().any(|string| string == expected),
            "{expected:?} missing from {strings:?}"
        );
    }
}

#[test]
fn cover_page_comes_before_the_sections() {
    let mut report = Report::new(ReportStyle::default());
    let mut cover = CoverPage::new("Case 2026-001", "A. Examiner", "2026-02-03");
    cover.push_note("sealed evidence");
    report.set_cover(cover);
    report.push_section(ReportSection::with_lines("Evidence", ["disk.img"]));

    let output = report.render();
    check_xref(&output.pdf);
    assert!(!output.truncated);
    assert!(output.page_count() >= 2);
    assert_eq!(
        Pdf::parse(&output.pdf).unwrap().page_count(),
        output.page_count()
    );

    let strings = pdf_strings(&output.pdf);
    let index = |needle: &str| {
        strings
            .iter()
            .position(|string| string == needle)
            .unwrap_or_else(|| panic!("{needle:?} missing from {strings:?}"))
    };
    let case = index("Case 2026-001");
    let examiner = index("Examiner: A. Examiner");
    let date = index("Date: 2026-02-03");
    let notes = index("sealed evidence");
    let evidence = index("Evidence");
    assert!(case < examiner && examiner < date && date < notes && notes < evidence);
}

#[test]
fn report_prints_the_template_title() {
    let style = ReportStyle::parse("title Case overview\n").unwrap();
    let mut report = Report::new(style);
    report.push_section(ReportSection::with_lines("First", ["body"]));
    let strings = pdf_strings(&report.render().pdf);
    assert!(
        strings.iter().any(|string| string == "Case overview"),
        "{strings:?}"
    );
}

#[test]
fn bates_numbers_every_page_and_records_them() {
    let mut report = Report::new(ReportStyle::default());
    report.set_cover(CoverPage::new("Case", "Examiner", "2026-02-03"));
    report.set_table_of_contents(true);
    report.set_bates(BatesNumbering::new("HEX-", 100, 6));
    report.push_section(ReportSection::with_lines(
        "Evidence",
        (0..200).map(|index| format!("line {index}")),
    ));

    let output = report.render();
    check_xref(&output.pdf);
    assert!(output.page_count() > 3, "{} pages", output.page_count());
    assert_eq!(
        Pdf::parse(&output.pdf).unwrap().page_count(),
        output.page_count()
    );

    let strings = pdf_strings(&output.pdf);
    for (index, page) in output.pages.iter().enumerate() {
        let expected = format!("HEX-{:06}", 100 + index);
        assert_eq!(page.number, index + 1);
        assert_eq!(page.bates.as_deref(), Some(expected.as_str()));
        assert!(
            strings.iter().any(|string| string == &expected),
            "{expected} is not stamped on page {}",
            page.number
        );
    }
}

#[test]
fn bates_configuration_is_bounded() {
    let bates = BatesNumbering {
        prefix: "p".repeat(10_000),
        start: u64::MAX,
        width: usize::MAX,
    };
    let label = bates.label(usize::MAX);
    assert!(label.chars().count() <= 64 + MAX_BATES_WIDTH);
    assert!(label.starts_with('p'));
    assert!(label.ends_with(&u64::MAX.to_string()));

    assert_eq!(BatesNumbering::new("A", 1, 0).width, 1);
    assert_eq!(BatesNumbering::new("A", 1, 999).width, MAX_BATES_WIDTH);
    assert_eq!(BatesNumbering::new("A", 7, 4).label(0), "A0007");
    assert_eq!(BatesNumbering::new("A", 7, 4).label(3), "A0010");
}

#[test]
fn table_of_contents_lists_sections_with_their_pages() {
    let mut report = Report::new(ReportStyle::default());
    report.set_table_of_contents(true);
    report.push_section(ReportSection::with_lines("Alpha", ["first"]));
    report.push_section(ReportSection::with_lines(
        "Beta",
        (0..120).map(|index| format!("b{index}")),
    ));
    report.push_section(ReportSection::with_lines("Gamma", ["last"]));

    let output = report.render();
    check_xref(&output.pdf);
    assert_eq!(
        Pdf::parse(&output.pdf).unwrap().page_count(),
        output.page_count()
    );
    let strings = pdf_strings(&output.pdf);
    for section in ["Alpha", "Beta", "Gamma"] {
        let entry = strings
            .iter()
            .find(|string| {
                string.starts_with(&format!("{section}."))
                    && string.ends_with(|c: char| c.is_ascii_digit())
            })
            .unwrap_or_else(|| panic!("no contents entry for {section} in {strings:?}"));
        let page: usize = entry.rsplit(' ').next().unwrap().parse().unwrap();
        let recorded = output
            .pages
            .iter()
            .find(|record| record.sections.iter().any(|title| title == section))
            .unwrap_or_else(|| panic!("{section} is recorded on no page"));
        assert_eq!(page, recorded.number, "{section}");
    }
    // The contents page itself starts no section.
    assert!(output.pages[0].sections.is_empty());
}

#[test]
fn report_page_cap_stops_layout() {
    let mut report = Report::new(ReportStyle::default());
    report.max_pages = 3;
    report.push_section(ReportSection::with_lines(
        "Long",
        (0..500).map(|index| format!("line {index}")),
    ));

    let output = report.render();
    assert_eq!(output.page_count(), 3);
    assert!(output.truncated);
    assert_eq!(Pdf::parse(&output.pdf).unwrap().page_count(), 3);
    check_xref(&output.pdf);
    let joined = pdf_strings(&output.pdf).join("\n");
    assert!(joined.contains("line 0"));
    assert!(!joined.contains("line 499"));
    assert!(
        output
            .pages
            .iter()
            .any(|page| page.sections == vec!["Long".to_string()])
    );
}

#[test]
fn report_section_cap_is_recorded() {
    let mut report = Report::new(ReportStyle::default());
    report.max_pages = 2;
    for index in 0..(MAX_REPORT_SECTIONS + 5) {
        report.push_section(ReportSection::with_lines(format!("S{index}"), ["x"]));
    }
    let output = report.render();
    assert!(output.truncated);
    assert!(output.page_count() <= 2);
    assert!(output.page_count() >= 1);
}

#[test]
fn hostile_styles_and_sizes_do_not_panic() {
    let styles = [
        ReportStyle {
            body_font_size: f32::NAN,
            ..ReportStyle::default()
        },
        ReportStyle {
            title_font_size: f32::INFINITY,
            footer_font_size: -1.0,
            ..ReportStyle::default()
        },
        ReportStyle {
            margins: Margins {
                left: -100.0,
                right: -100.0,
                top: f32::NAN,
                bottom: -5.0,
            },
            ..ReportStyle::default()
        },
    ];
    for style in styles {
        let mut report = Report::new(style.clone());
        report.max_pages = 4;
        report.set_bates(BatesNumbering::new("X", 1, 3));
        report.push_section(ReportSection::with_lines(
            "S",
            ["a very long line ".repeat(50)],
        ));
        let output = report.render();
        assert!(output.page_count() <= 4);
        assert!(!output.pdf.is_empty());
        let pdf = render_pdf_with_style(&PrintJob::from_text("t", &"x".repeat(500)), &style);
        assert!(!pdf.is_empty());
    }
}

#[test]
fn placeholders_expand_page_context_and_escaped_braces() {
    let context = ReportContext::new("Case 2026-001", "A. Examiner", "2026-02-03");
    assert_eq!(
        expand_placeholders(
            "{case} / {examiner} / {date} / {page} of {pages}",
            2,
            5,
            &context
        ),
        "Case 2026-001 / A. Examiner / 2026-02-03 / 2 of 5"
    );
    assert_eq!(
        expand_placeholders("{{page}} {unknown} {page", 1, 3, &context),
        "{page} {unknown} {page"
    );
    assert_eq!(
        expand_placeholders("no placeholders", 1, 1, &context),
        "no placeholders"
    );

    // A hostile context cannot grow the expansion without bound.
    let huge = ReportContext::new("x".repeat(100_000), "y".repeat(100_000), "");
    let expanded = expand_placeholders(&"{case}{examiner}".repeat(100), 1, 1, &huge);
    assert!(expanded.chars().count() <= MAX_EXPANDED_TEXT);
}

#[test]
fn header_and_footer_expand_report_placeholders() {
    let style = ReportStyle::parse(
        "header \"{case} - page {page} of {pages}\"\nfooter \"{examiner} {date}\"\n",
    )
    .unwrap();
    let mut report = Report::new(style);
    report.set_cover(CoverPage::new("Case 7", "Examiner B", "2026-02-03"));
    report.push_section(ReportSection::with_lines("S", ["body"]));
    let output = report.render();
    check_xref(&output.pdf);
    let strings = pdf_strings(&output.pdf);
    let pages = output.page_count();
    assert!(pages >= 2);
    for page in 1..=pages {
        let header = format!("Case 7 - page {page} of {pages}");
        assert!(
            strings.iter().any(|string| string == &header),
            "{header:?} missing from {strings:?}"
        );
    }
    // The cover fills case, examiner and date.
    assert!(
        strings
            .iter()
            .any(|string| string == "Examiner B 2026-02-03")
    );
}

#[test]
fn watermark_is_drawn_on_every_page() {
    let mut style = ReportStyle::default();
    style.watermark = "DRAFT {case}".into();
    let mut report = Report::new(style);
    report.context = ReportContext::new("Case 9", "", "");
    report.push_section(ReportSection::with_lines(
        "Long",
        (0..200).map(|index| format!("line {index}")),
    ));
    let output = report.render();
    check_xref(&output.pdf);
    let strings = pdf_strings(&output.pdf);
    let watermarks = strings
        .iter()
        .filter(|string| string.starts_with("DRAFT Case 9"))
        .count();
    assert_eq!(watermarks, output.page_count());
    // Light gray, drawn before the page text.
    let pdf = String::from_utf8_lossy(&output.pdf);
    assert!(
        pdf.contains("0.863 0.863 0.863 rg"),
        "watermark color missing"
    );

    assert_eq!(
        ReportStyle::parse("watermark CONFIDENTIAL\n")
            .unwrap()
            .watermark,
        "CONFIDENTIAL"
    );
}

fn sample_multi() -> MultiReport {
    let mut report = MultiReport::new(ReportStyle::default());
    report.context = ReportContext::new("Case 2026-002", "M. Examiner", "2026-02-04");
    let mut first = ReportDocument::new("disk.img");
    first.source = "/evidence/disk.img".into();
    first.metadata.push(("Size".into(), "4096 bytes".into()));
    first.push_section(ReportSection::with_lines("Partition table", ["MBR at 0"]));
    first.push_section(ReportSection::with_lines(
        "File system",
        (0..120).map(|index| format!("entry {index}")),
    ));
    report.push_document(first);
    let mut second = ReportDocument::new("memory.raw");
    second.source = "/evidence/memory.raw".into();
    second.push_section(ReportSection::with_lines("Processes", ["explorer.exe"]));
    report.push_document(second);
    report
}

#[test]
fn multi_document_report_has_summary_contents_and_checksums() {
    let report = sample_multi();
    let output = report.render();
    check_xref(&output.pdf);
    assert!(!output.truncated);
    assert_eq!(
        Pdf::parse(&output.pdf).unwrap().page_count(),
        output.page_count()
    );
    // Summary and contents each start a page, then the documents follow.
    assert!(output.page_count() >= 4, "{} pages", output.page_count());

    let strings = pdf_strings(&output.pdf);
    let index = |needle: &str| {
        strings
            .iter()
            .position(|string| string == needle)
            .unwrap_or_else(|| panic!("{needle:?} missing from {strings:?}"))
    };
    let summary = index("Summary");
    let contents = index("Contents");
    let first = index("Document 1: disk.img");
    let second = index("Document 2: memory.raw");
    assert!(summary < contents && contents < first && first < second);

    for document in &report.documents {
        let checksum = document.checksum();
        assert_eq!(checksum.len(), 64);
        let mentions = strings
            .iter()
            .filter(|string| string.contains(&checksum))
            .count();
        assert!(mentions >= 2, "{}: {mentions} mentions", document.title);
    }

    // Each contents entry names the page its heading is recorded on.
    let toc_page = |title: &str| -> usize {
        let entry = strings
            .iter()
            .find(|string| {
                let trimmed = string.trim_start();
                trimmed.starts_with(&format!("{title}."))
                    && trimmed.ends_with(|c: char| c.is_ascii_digit())
            })
            .unwrap_or_else(|| panic!("no contents entry for {title} in {strings:?}"));
        entry.rsplit(' ').next().unwrap().parse().unwrap()
    };
    for title in ["disk.img", "Partition table", "File system", "memory.raw"] {
        let recorded = output
            .pages
            .iter()
            .find(|record| record.sections.iter().any(|entry| entry == title))
            .unwrap_or_else(|| panic!("{title} is recorded on no page"));
        assert_eq!(toc_page(title), recorded.number, "{title}");
    }
}

#[test]
fn document_checksums_are_stable_and_content_sensitive() {
    let document = ReportDocument::new("a");
    let checksum = document.checksum();
    assert_eq!(checksum, document.clone().checksum());
    assert_eq!(checksum.len(), 64);
    assert!(
        checksum
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
    );

    let mut changed = document.clone();
    changed.push_section(ReportSection::with_lines("S", ["x"]));
    assert_ne!(checksum, changed.checksum());

    // Length prefixes keep fields apart: moving text between them changes it.
    let mut a = ReportDocument::new("ab");
    a.source = "c".into();
    let mut b = ReportDocument::new("a");
    b.source = "bc".into();
    assert_ne!(a.checksum(), b.checksum());
}

#[test]
fn multi_document_report_writes_bookmarks_and_links() {
    let output = sample_multi().render();
    for marker in [
        b"/Outlines".as_slice(),
        b"/Type /Outlines",
        b"/Subtype /Link",
        b"/Dest (document-0)",
        b"/Dest (section-0-0)",
        b"(document-0) [",
        b"(section-0-0) [",
        b"/Title (disk.img)",
        b"/Title (Partition table)",
    ] {
        assert!(
            find(&output.pdf, marker).is_some(),
            "missing {:?}",
            String::from_utf8_lossy(marker)
        );
    }

    // A section bookmark hangs under its document bookmark.
    let pdf = Pdf::parse(&output.pdf).unwrap();
    let item = |title: &str| {
        pdf.objects()
            .iter()
            .find_map(|object| {
                let dict = object.as_dict()?;
                match dict.get("Title")? {
                    PdfValue::String(bytes) if bytes == title.as_bytes() => Some(dict),
                    _ => None,
                }
            })
            .unwrap_or_else(|| panic!("no outline item {title:?}"))
    };
    let parent = match item("Partition table").get("Parent") {
        Some(PdfValue::Reference { number, .. }) => *number,
        other => panic!("unexpected parent {other:?}"),
    };
    let parent = pdf
        .objects()
        .iter()
        .find(|object| object.number == parent)
        .and_then(|object| object.as_dict())
        .unwrap();
    assert_eq!(
        parent.get("Title"),
        Some(&PdfValue::String(b"disk.img".to_vec()))
    );

    // Both features can be turned off.
    let mut plain = sample_multi();
    plain.bookmarks = false;
    plain.table_of_contents = false;
    let pdf = plain.render().pdf;
    assert!(find(&pdf, b"/Outlines").is_none());
    assert!(find(&pdf, b"/Subtype /Link").is_none());
}

#[test]
fn report_contents_entries_link_to_their_sections() {
    let mut report = Report::new(ReportStyle::default());
    report.set_table_of_contents(true);
    report.push_section(ReportSection::with_lines("Alpha", ["first"]));
    report.push_section(ReportSection::with_lines("Beta", ["second"]));
    let output = report.render();
    check_xref(&output.pdf);
    assert!(find(&output.pdf, b"/Subtype /Link").is_some());
    assert!(find(&output.pdf, b"(section-0) [").is_some());
    assert!(find(&output.pdf, b"(section-1) [").is_some());
    assert!(find(&output.pdf, b"/Dest (section-0)").is_some());
    assert!(find(&output.pdf, b"/Dest (section-1)").is_some());
}

#[test]
fn multi_document_report_respects_the_page_cap() {
    let mut report = MultiReport::new(ReportStyle::default());
    report.max_pages = 2;
    let mut document = ReportDocument::new("big");
    document.push_section(ReportSection::with_lines(
        "Long",
        (0..500).map(|index| format!("line {index}")),
    ));
    report.push_document(document);
    let output = report.render();
    assert_eq!(output.page_count(), 2);
    assert!(output.truncated);
    assert_eq!(Pdf::parse(&output.pdf).unwrap().page_count(), 2);
    check_xref(&output.pdf);
}

#[test]
fn multi_document_section_cap_is_recorded() {
    let mut report = MultiReport::new(ReportStyle::default());
    report.max_pages = 2;
    let mut document = ReportDocument::new("many");
    for index in 0..(MAX_REPORT_SECTIONS + 5) {
        document.push_section(ReportSection::with_lines(format!("S{index}"), ["x"]));
    }
    report.push_document(document);
    let output = report.render();
    assert!(output.truncated);
    assert!(output.page_count() <= 2);
    assert!(output.page_count() >= 1);
}

#[test]
fn report_template_parses_headings_paragraphs_and_bullets() {
    let source = [
        "# Evidence",
        "The disk image was mounted read-only.",
        "It held two partitions.",
        "",
        "- partition table",
        "  - nested bullet",
        "## Details",
        "Escaped \\# hash and \\| pipe and \\\\ backslash.",
    ]
    .join("\n");
    let template = ReportTemplate::parse(&source).unwrap();
    assert_eq!(template.sections.len(), 1);
    let section = &template.sections[0];
    assert_eq!(section.title, "Evidence");
    assert_eq!(
        section.lines[0],
        "The disk image was mounted read-only. It held two partitions."
    );
    assert_eq!(section.lines[1], "• partition table");
    assert_eq!(section.lines[2], "  • nested bullet");
    assert_eq!(section.lines[3], "Details");
    assert_eq!(
        section.lines[4],
        "Escaped # hash and | pipe and \\ backslash."
    );

    // Content before the first heading gets a section of its own.
    let template = ReportTemplate::parse("intro text\n").unwrap();
    assert_eq!(template.sections[0].title, "Preamble");
    assert_eq!(template.sections[0].lines, ["intro text"]);

    // A second heading starts a second section.
    let template = ReportTemplate::parse("# One\na\n# Two\nb\n").unwrap();
    let titles: Vec<&str> = template
        .sections
        .iter()
        .map(|section| section.title.as_str())
        .collect();
    assert_eq!(titles, ["One", "Two"]);
}

#[test]
fn report_template_aligns_table_columns() {
    let template = ReportTemplate::parse(
        "# Table\n\
         | Name | Count | Flag |\n\
         |:-----|------:|:----:|\n\
         | a | 1 | x |\n\
         | longer | 22 | y |\n",
    )
    .unwrap();
    let lines = &template.sections[0].lines;
    assert_eq!(lines[0], "Name    Count  Flag");
    assert_eq!(lines[1], "------  -----  ----");
    assert_eq!(lines[2], "a           1   x  ");
    assert_eq!(lines[3], "longer     22   y  ");
    let width = lines[0].chars().count();
    assert!(lines.iter().all(|line| line.chars().count() == width));
}

#[test]
fn report_template_renders_styled_pdf() {
    let source = "---\n\
                  title Case template\n\
                  header \"{case} page {page}\"\n\
                  watermark DRAFT\n\
                  ---\n\
                  # Findings\n\
                  A paragraph with (parentheses) and a backslash \\\\ here.\n\
                  \n\
                  | Key | Value |\n\
                  |:----|------:|\n\
                  | a | 1 |\n";
    let mut template = ReportTemplate::parse(source).unwrap();
    template.context = ReportContext::new("Case 42", "", "");
    assert_eq!(template.style.title, "Case template");
    assert_eq!(template.style.watermark, "DRAFT");
    assert_eq!(template.sections[0].title, "Findings");
    assert!(
        template.sections[0]
            .lines
            .iter()
            .any(|line| line.contains("(parentheses)"))
    );
    assert!(
        template.sections[0]
            .lines
            .iter()
            .any(|line| line.contains("backslash \\ here"))
    );

    let output = template.render();
    check_xref(&output.pdf);
    assert_eq!(
        Pdf::parse(&output.pdf).unwrap().page_count(),
        output.page_count()
    );
    let strings = pdf_strings(&output.pdf);
    for expected in ["Findings", "Case template", "Case 42 page 1", "DRAFT"] {
        assert!(
            strings.iter().any(|string| string.contains(expected)),
            "{expected:?} missing from {strings:?}"
        );
    }
}

#[test]
fn report_template_rejects_bad_input_with_lines() {
    let cases: &[(&str, Option<usize>)] = &[
        ("---\ntitle x\n", Some(1)),
        ("---\nbogus key\n---\n# S\n", Some(2)),
        ("# S\n| a | b |\n| 1 |\n", Some(3)),
        ("# S\n| a | b |\n|:--|---|\n| 1 |\n", Some(4)),
        ("# S\n| a | b |\n|---|\n", Some(3)),
        ("# S\n| a |\n|:--|\n| x | y |\n", Some(4)),
        ("#\n", Some(1)),
        ("# S\n##\n", Some(2)),
    ];
    for (source, line) in cases {
        let error = ReportTemplate::parse(source).unwrap_err();
        assert_eq!(error.line, *line, "{source:?}: {error}");
        assert!(!error.message.is_empty());
    }
}

#[test]
fn report_template_caps_are_enforced() {
    let long_line = format!("{}\n", "x".repeat(MAX_TEMPLATE_LINE_BYTES + 1));
    assert!(ReportTemplate::parse(&long_line).is_err());

    let mut many = String::new();
    for index in 0..=MAX_TEMPLATE_LINES {
        many.push_str(&format!("line {index}\n"));
    }
    assert!(ReportTemplate::parse(&many).is_err());

    let columns: Vec<String> = (0..=MAX_TABLE_COLUMNS)
        .map(|index| format!("c{index}"))
        .collect();
    let table = format!("# S\n| {} |\n", columns.join(" | "));
    assert!(ReportTemplate::parse(&table).is_err());

    // The longest accepted line still parses.
    let longest_ok = format!("{}\n", "y".repeat(MAX_TEMPLATE_LINE_BYTES));
    assert!(ReportTemplate::parse(&longest_ok).is_ok());
}

#[test]
fn hostile_multi_reports_and_templates_do_not_panic() {
    let style = ReportStyle {
        body_font_size: f32::NAN,
        watermark: "{case} ".repeat(100),
        ..ReportStyle::default()
    };
    let mut report = MultiReport::new(style);
    report.context = ReportContext::new("x".repeat(100_000), "y".repeat(100_000), "");
    report.max_pages = 3;
    let mut document = ReportDocument::new("d".repeat(100_000));
    document.source = "s".repeat(100_000);
    document.push_section(ReportSection::with_lines(
        "S",
        ["a very long line ".repeat(500)],
    ));
    report.push_document(document);
    let output = report.render();
    assert!(output.page_count() <= 3);
    assert!(!output.pdf.is_empty());
    check_xref(&output.pdf);
}

#[test]
fn lpstat_output_names_printers_and_the_default() {
    let listed = "hp_laser accepting requests since Mon 01 Dec 2026\npdf accepting requests since Tue 02 Dec 2026\n";
    assert_eq!(
        hexcraft::print::parse_lpstat_printers(listed),
        vec!["hp_laser".to_string(), "pdf".to_string()]
    );
    assert!(hexcraft::print::parse_lpstat_printers("").is_empty());
    assert_eq!(
        hexcraft::print::parse_lpstat_default("system default destination: hp_laser\n"),
        Some("hp_laser".to_string())
    );
    assert_eq!(
        hexcraft::print::parse_lpstat_default("no system default destination\n"),
        None
    );
    assert_eq!(hexcraft::print::parse_lpstat_default(""), None);
}
