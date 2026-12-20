//! Summarize a file: size, first bytes, inspector rows, checksums and an
//! optional structure template.
//!
//! ```text
//! cargo run --example file_summary -- <path> [--template NAME]
//! ```
//!
//! Exits with 1 when the input cannot be read and 2 on bad arguments.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hexcraft::checksums::Algorithm;
use hexcraft::encoding::{format_hex, printable_ascii};
use hexcraft::inspector::inspect;
use hexcraft::template::{BUILTINS, Evaluation, Template};

/// Devices, FIFOs and pseudo files are read up to this many bytes, like the
/// editor does, so an endless source cannot consume all memory.
const MAX_SPECIAL_BYTES: u64 = 64 * 1024 * 1024;

/// How many leading bytes the hex dump shows.
const PREVIEW_BYTES: usize = 64;

/// How many bytes the inspector interprets (its own maximum).
const INSPECT_BYTES: usize = 16;

const USAGE: &str = "usage: file_summary <path> [--template NAME]";

struct Options {
    path: PathBuf,
    template: Option<String>,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn run() -> Result<(), u8> {
    let options = match parse_args() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("file_summary: {message}");
            eprintln!("{USAGE}");
            return Err(2);
        }
    };

    let template = match options.template.as_deref() {
        Some(name) => match find_builtin(name) {
            Some(builtin) => Some(builtin),
            None => {
                eprintln!("file_summary: unknown template {name:?}");
                eprintln!("available templates:");
                for (builtin, _) in BUILTINS {
                    eprintln!("  {builtin}");
                }
                return Err(2);
            }
        },
        None => None,
    };

    let (data, capped) = match read_input(&options.path) {
        Ok(read) => read,
        Err(message) => {
            eprintln!("file_summary: {message}");
            return Err(1);
        }
    };

    print_summary(&options.path, &data, capped);

    if let Some((name, source)) = template {
        match Template::parse(source) {
            Ok(parsed) => print_template(name, &parsed.evaluate(&data)),
            Err(error) => {
                eprintln!("file_summary: built-in template {name:?} does not parse: {error}");
                return Err(1);
            }
        }
    }
    Ok(())
}

fn parse_args() -> Result<Options, String> {
    let mut path = None;
    let mut template = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(name) = arg.strip_prefix("--template=") {
            if name.is_empty() {
                return Err("--template needs a name".into());
            }
            template = Some(name.to_string());
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--template" => {
                let name = args.next().ok_or("--template needs a name")?;
                template = Some(name);
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg:?}")),
            _ => {
                if path.is_some() {
                    return Err(format!("unexpected argument {arg:?}"));
                }
                path = Some(PathBuf::from(arg));
            }
        }
    }
    Ok(Options {
        path: path.ok_or("missing the file path")?,
        template,
    })
}

fn find_builtin(name: &str) -> Option<(&'static str, &'static str)> {
    BUILTINS
        .iter()
        .copied()
        .find(|(builtin, _)| *builtin == name)
}

/// Read the file: ordinary files whole, everything else (devices, FIFOs,
/// procfs/sysfs entries) capped at [`MAX_SPECIAL_BYTES`]. The flag says the
/// content was capped.
fn read_input(path: &Path) -> Result<(Vec<u8>, bool), String> {
    let metadata =
        fs::metadata(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if metadata.is_dir() {
        return Err(format!("{} is a directory, not a file", path.display()));
    }
    let file =
        fs::File::open(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let read = |mut reader: Box<dyn Read>| -> Result<Vec<u8>, String> {
        let mut data = Vec::new();
        reader
            .read_to_end(&mut data)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        Ok(data)
    };
    if metadata.is_file() && !is_pseudo_path(path) {
        Ok((read(Box::new(file))?, false))
    } else {
        Ok((read(Box::new(file.take(MAX_SPECIAL_BYTES)))?, true))
    }
}

/// Paths whose files can have side effects or endless content: procfs, sysfs
/// and devfs report many of them as ordinary files.
fn is_pseudo_path(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::path::Component;
        let mut components = path.components();
        components.next() == Some(Component::RootDir)
            && matches!(
                components.next().and_then(|c| match c {
                    Component::Normal(name) => name.to_str(),
                    _ => None,
                }),
                Some("proc" | "sys" | "dev")
            )
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn print_summary(path: &Path, data: &[u8], capped: bool) {
    println!("path: {}", path.display());
    if capped {
        println!(
            "size: {} bytes (first {MAX_SPECIAL_BYTES} bytes of a special file)",
            data.len()
        );
    } else {
        println!("size: {} bytes", data.len());
    }

    let preview = &data[..data.len().min(PREVIEW_BYTES)];
    println!();
    println!("first {} bytes:", preview.len());
    if preview.is_empty() {
        println!("  (empty)");
    }
    for (index, chunk) in preview.chunks(16).enumerate() {
        let hex = format_hex(chunk, true, " ");
        let text: String = chunk.iter().map(|&byte| printable_ascii(byte)).collect();
        println!("  {:08X}  {hex:<47}  |{text}|", index * 16);
    }

    println!();
    println!("inspector at offset 0:");
    let rows = inspect(&data[..data.len().min(INSPECT_BYTES)]);
    if rows.is_empty() {
        println!("  (no rows)");
    }
    for row in rows {
        println!("  {:<22} {}", row.label, row.value);
    }

    println!();
    println!("checksums:");
    for algorithm in Algorithm::ALL {
        println!("  {:<16} {}", algorithm.label(), algorithm.compute(data));
    }
}

fn print_template(name: &str, evaluation: &Evaluation) {
    println!();
    println!("template: {name}");
    if evaluation.fields.is_empty() && evaluation.errors.is_empty() {
        println!("  (no fields)");
    }
    for field in &evaluation.fields {
        println!(
            "  0x{:08X}  {:<10} {:<20} {}",
            field.offset, field.type_name, field.name, field.value
        );
    }
    for error in &evaluation.errors {
        println!("  error: {error}");
    }
}
