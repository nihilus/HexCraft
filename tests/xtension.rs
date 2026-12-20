//! Tests for the Rust extension surface.

use hexcraft::document::Document;
use hexcraft::xtension::{
    Artifact, Capability, CommandLine, DocumentSectors, Extension, ExtensionContext,
    ExtensionRegistry, ExtensionResult, FileRequest, Finding, HostApi, InProcessHost, Item,
    ItemAction, MAX_ARTIFACT_BYTES, Phase, PhaseOutcome, SearchHit, SearchQuery, SectorRequest,
    SectorSource, StripNuls, Viewer, XorBytes, split_command_line,
};
use std::sync::{Arc, Mutex};

/// A test extension that uppercases the document and reports its size.
struct Uppercase;

impl Extension for Uppercase {
    fn name(&self) -> &str {
        "uppercase"
    }

    fn description(&self) -> &str {
        "Uppercase ASCII letters"
    }

    fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
        let data: Vec<u8> = context
            .document
            .bytes()
            .iter()
            .map(|byte| byte.to_ascii_uppercase())
            .collect();
        let len = context.document.len();
        context.document.replace(0..len, &data);
        context.output = format!("uppercased {len} bytes");
        Ok(())
    }
}

/// A test extension that copies its arguments into the output.
struct EchoArgs;

impl Extension for EchoArgs {
    fn name(&self) -> &str {
        "echo-args"
    }

    fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
        context.output = context.arguments.join(",");
        Ok(())
    }
}

/// A test extension that always fails.
struct Failing;

impl Extension for Failing {
    fn name(&self) -> &str {
        "failing"
    }

    fn run(&self, _context: &mut ExtensionContext) -> Result<(), String> {
        Err("deliberate failure".to_string())
    }
}

fn registry() -> ExtensionRegistry {
    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(Uppercase)));
    assert!(registry.register(Box::new(EchoArgs)));
    assert!(registry.register(Box::new(Failing)));
    assert!(registry.register(Box::new(StripNuls)));
    assert!(registry.register(Box::new(XorBytes)));
    registry
}

#[test]
fn a_custom_extension_edits_the_document_and_writes_output() {
    let registry = registry();
    let mut context = ExtensionContext::new(Document::from_bytes(b"mixed Case 123".to_vec()));
    registry.run("uppercase", &mut context).unwrap();
    assert_eq!(context.document.bytes(), b"MIXED CASE 123");
    assert_eq!(context.output(), "uppercased 14 bytes");
}

#[test]
fn the_registry_lists_and_describes_extensions() {
    let registry = registry();
    assert_eq!(
        registry.names(),
        vec![
            "uppercase",
            "echo-args",
            "failing",
            "strip-nuls",
            "xor-bytes"
        ]
    );
    let described = registry.describe();
    assert_eq!(described[0], ("uppercase", "Uppercase ASCII letters"));
    assert_eq!(described[1].1, "", "the default description is empty");
    assert!(registry.get("xor-bytes").is_some());
    assert!(registry.get("nope").is_none());
}

#[test]
fn duplicate_names_are_rejected() {
    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(StripNuls)));
    assert!(!registry.register(Box::new(StripNuls)));
    assert_eq!(registry.names(), vec!["strip-nuls"]);
}

#[test]
fn unknown_names_are_an_error() {
    let registry = registry();
    let mut context = ExtensionContext::new(Document::new());
    let error = registry.run("does-not-exist", &mut context).unwrap_err();
    assert!(error.contains("unknown extension"), "{error}");
}

#[test]
fn arguments_reach_the_extension() {
    let registry = registry();
    let mut context = ExtensionContext::with_arguments(
        Document::new(),
        vec!["one".to_string(), "two".to_string()],
    );
    registry.run("echo-args", &mut context).unwrap();
    assert_eq!(context.output(), "one,two");
}

#[test]
fn strip_nuls_removes_every_zero_byte() {
    let registry = registry();
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 0, 2, 0, 0, 3]));
    registry.run("strip-nuls", &mut context).unwrap();
    assert_eq!(context.document.bytes(), &[1, 2, 3]);
    assert_eq!(context.output(), "removed 3 NUL byte(s)");
}

#[test]
fn xor_bytes_uses_the_hex_argument() {
    let registry = registry();
    let mut context = ExtensionContext::with_arguments(
        Document::from_bytes(vec![0x01, 0x02, 0x03, 0x04]),
        vec!["FF 00 A5".to_string()],
    );
    registry.run("xor-bytes", &mut context).unwrap();
    assert_eq!(context.document.bytes(), &[0xFE, 0x02, 0xA6, 0xFB]);
}

#[test]
fn xor_bytes_needs_a_valid_key() {
    let registry = registry();
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 2]));
    assert!(registry.run("xor-bytes", &mut context).is_err());

    let mut context =
        ExtensionContext::with_arguments(Document::from_bytes(vec![1, 2]), vec!["zz".to_string()]);
    assert!(registry.run("xor-bytes", &mut context).is_err());
}

#[test]
fn an_extension_error_propagates() {
    let registry = registry();
    let mut context = ExtensionContext::new(Document::new());
    let error = registry.run("failing", &mut context).unwrap_err();
    assert_eq!(error, "deliberate failure");
}
// ----- draft: appended tests for tests/xtension.rs (final) -----

/// Records the lifecycle phases it ran in a shared log.
struct Lifecycle {
    log: Arc<Mutex<Vec<&'static str>>>,
    fail_init: bool,
    fail_run: bool,
    fail_finalize: bool,
}

impl Lifecycle {
    fn new(log: &Arc<Mutex<Vec<&'static str>>>) -> Self {
        Self {
            log: Arc::clone(log),
            fail_init: false,
            fail_run: false,
            fail_finalize: false,
        }
    }

    fn failing_init(mut self) -> Self {
        self.fail_init = true;
        self
    }

    fn failing_run(mut self) -> Self {
        self.fail_run = true;
        self
    }

    fn failing_finalize(mut self) -> Self {
        self.fail_finalize = true;
        self
    }
}

impl Extension for Lifecycle {
    fn name(&self) -> &str {
        "lifecycle"
    }

    fn init(&self, _context: &mut ExtensionContext) -> Result<(), String> {
        self.log.lock().unwrap().push("init");
        if self.fail_init {
            Err("init failed".to_string())
        } else {
            Ok(())
        }
    }

    fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
        self.log.lock().unwrap().push("run");
        context.output.push_str("ran");
        if self.fail_run {
            Err("run failed".to_string())
        } else {
            Ok(())
        }
    }

    fn finalize(&self, _context: &mut ExtensionContext) -> Result<(), String> {
        self.log.lock().unwrap().push("finalize");
        if self.fail_finalize {
            Err("finalize failed".to_string())
        } else {
            Ok(())
        }
    }
}

/// Appends a fixed text to the output channel.
struct Append {
    name: &'static str,
    text: &'static str,
}

impl Extension for Append {
    fn name(&self) -> &str {
        self.name
    }

    fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
        context.output.push_str(self.text);
        Ok(())
    }
}

/// Writes the document and reports a finding through the checked channels.
struct Recording {
    capabilities: Vec<Capability>,
}

impl Extension for Recording {
    fn name(&self) -> &str {
        "recording"
    }

    fn capabilities(&self) -> &[Capability] {
        &self.capabilities
    }

    fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
        context.document_mut()?.replace(0..1, b"Z");
        context.report_finding(Some(0), "edit", "first byte replaced")?;
        context.emit("done")
    }
}

fn run_lifecycle(extension: Lifecycle) -> (ExtensionResult, Vec<&'static str>) {
    let log = Arc::clone(&extension.log);
    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(extension)));
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 2, 3]));
    let result = registry
        .run_with_lifecycle("lifecycle", &mut context)
        .unwrap();
    let phases = log.lock().unwrap().clone();
    (result, phases)
}

#[test]
fn lifecycle_runs_init_then_run_then_finalize() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (result, phases) = run_lifecycle(Lifecycle::new(&log));
    assert_eq!(phases, vec!["init", "run", "finalize"]);
    assert!(result.succeeded());
    assert_eq!(result.phase(Phase::Init), Some(&PhaseOutcome::Ok));
    assert_eq!(result.phase(Phase::Run), Some(&PhaseOutcome::Ok));
    assert_eq!(result.phase(Phase::Finalize), Some(&PhaseOutcome::Ok));
    assert_eq!(result.output, "ran");
    assert_eq!(Phase::ALL.map(Phase::label), ["init", "run", "finalize"]);
}

#[test]
fn a_failed_init_skips_the_run_but_still_finalizes() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (result, phases) = run_lifecycle(Lifecycle::new(&log).failing_init());
    assert_eq!(phases, vec!["init", "finalize"]);
    assert_eq!(
        result.phase(Phase::Init),
        Some(&PhaseOutcome::Failed("init failed".to_string()))
    );
    assert_eq!(result.phase(Phase::Run), Some(&PhaseOutcome::Skipped));
    assert_eq!(result.phase(Phase::Finalize), Some(&PhaseOutcome::Ok));
    assert!(!result.succeeded());
    assert_eq!(result.error(), Some("init failed"));
}

#[test]
fn a_failed_run_still_finalizes_and_reaches_the_caller() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let extension = Lifecycle::new(&log).failing_run();
    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(extension)));
    let mut context = ExtensionContext::new(Document::new());
    let error = registry.run("lifecycle", &mut context).unwrap_err();
    assert_eq!(error, "run failed");
    assert_eq!(log.lock().unwrap().as_slice(), ["init", "run", "finalize"]);
}

#[test]
fn a_failed_finalize_is_reported() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (result, phases) = run_lifecycle(Lifecycle::new(&log).failing_finalize());
    assert_eq!(phases, vec!["init", "run", "finalize"]);
    assert_eq!(
        result.phase(Phase::Finalize),
        Some(&PhaseOutcome::Failed("finalize failed".to_string()))
    );
    assert_eq!(result.error(), Some("finalize failed"));
}

#[test]
fn command_lines_split_like_a_shell() {
    assert_eq!(split_command_line(""), Vec::<String>::new());
    assert_eq!(split_command_line("   "), Vec::<String>::new());
    assert_eq!(
        split_command_line("one   two\tthree"),
        ["one", "two", "three"]
    );
    assert_eq!(
        split_command_line("echo 'two words' \"three words\""),
        ["echo", "two words", "three words"]
    );
    assert_eq!(
        split_command_line(r#"a\ b "q\"x" \z"#),
        ["a b", "q\"x", "z"]
    );
    // Malformed input is tolerated, never rejected.
    assert_eq!(split_command_line("'unterminated"), ["unterminated"]);
    assert_eq!(split_command_line("trailing\\"), ["trailing"]);
    assert_eq!(split_command_line("''"), [""]);

    let command = CommandLine::parse("xor-bytes FF 00 A5");
    assert_eq!(command.extension, "xor-bytes");
    assert_eq!(command.arguments, ["FF", "00", "A5"]);
    assert!(CommandLine::parse("  ").is_empty());
    assert_eq!(
        CommandLine::from_arguments(&["echo-args".to_string(), "a".to_string(), "b".to_string()]),
        CommandLine {
            extension: "echo-args".to_string(),
            arguments: vec!["a".to_string(), "b".to_string()],
        }
    );
}

#[test]
fn a_command_line_dispatches_to_the_registry() {
    let registry = registry();
    let mut context = ExtensionContext::new(Document::new());
    let result = registry
        .run_command_line("echo-args one 'two three'", &mut context)
        .unwrap();
    assert_eq!(context.output(), "one,two three");
    assert_eq!(result.output, "one,two three");
    assert!(result.succeeded());

    let error = registry.run_command_line("   ", &mut context).unwrap_err();
    assert!(error.contains("no extension"), "{error}");
    assert!(
        registry
            .run_command_line("does-not-exist", &mut context)
            .is_err()
    );
}

#[test]
fn register_all_loads_several_extensions_in_order() {
    let mut registry = ExtensionRegistry::new();
    let loaded = registry.register_all(vec![
        Box::new(StripNuls) as Box<dyn Extension>,
        Box::new(XorBytes),
        Box::new(StripNuls),
    ]);
    assert_eq!(loaded, 2, "the duplicate name is skipped");
    assert_eq!(registry.names(), ["strip-nuls", "xor-bytes"]);
}

#[test]
fn run_all_returns_one_result_per_extension() {
    let mut registry = ExtensionRegistry::new();
    registry.register_all(vec![
        Box::new(Append {
            name: "first",
            text: "first ",
        }) as Box<dyn Extension>,
        Box::new(Append {
            name: "second",
            text: "second",
        }),
    ]);
    let mut context = ExtensionContext::new(Document::new());
    let results = registry.run_all(&mut context);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].name, "first");
    assert_eq!(results[0].output, "first ");
    assert_eq!(results[1].name, "second");
    assert_eq!(results[1].output, "second");
    assert_eq!(context.output(), "first second");
    assert!(results.iter().all(ExtensionResult::succeeded));
}

#[test]
fn capabilities_gate_the_context_channels() {
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 2, 3]));
    assert!(context.granted_capabilities().is_none());
    assert!(context.has_capability(Capability::WriteDocument));

    context.grant([Capability::ReadDocument]);
    assert_eq!(
        context.granted_capabilities().map(<[Capability]>::to_vec),
        Some(vec![Capability::ReadDocument])
    );
    assert!(context.has_capability(Capability::ReadDocument));
    assert!(!context.has_capability(Capability::WriteDocument));
    assert!(context.read_document().is_ok());
    assert_eq!(
        context.document_mut().unwrap_err(),
        "missing capability write-document"
    );
    assert!(context.emit("x").is_err());
    assert!(context.report_finding(None, "kind", "message").is_err());

    context.grant_all();
    assert!(context.document_mut().is_ok());
    assert!(context.emit("x").is_ok());
    assert!(context.report_finding(None, "kind", "message").is_ok());
    assert_eq!(context.findings().len(), 1);
}

#[test]
fn the_registry_grants_only_declared_capabilities() {
    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(Recording {
        capabilities: vec![Capability::ReadDocument]
    })));
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 2, 3]));
    let result = registry
        .run_with_lifecycle("recording", &mut context)
        .unwrap();
    assert_eq!(
        result.phase(Phase::Run),
        Some(&PhaseOutcome::Failed(
            "missing capability write-document".to_string()
        ))
    );
    // The grant is restored after the run.
    assert!(context.granted_capabilities().is_none());
}

#[test]
fn findings_and_the_modified_document_are_output_channels() {
    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(Recording {
        capabilities: Capability::ALL.to_vec()
    })));
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 2, 3]));
    let result = registry
        .run_with_lifecycle("recording", &mut context)
        .unwrap();
    assert!(result.succeeded());
    assert_eq!(result.output, "done");
    assert_eq!(
        result.findings,
        vec![Finding {
            offset: Some(0),
            kind: "edit".to_string(),
            message: "first byte replaced".to_string()
        }]
    );
    assert!(result.modified());
    assert_eq!(
        result.document.as_ref().map(Document::bytes),
        Some(&b"Z\x02\x03"[..])
    );
    assert_eq!(context.document.bytes(), b"Z\x02\x03");
}

#[test]
fn an_unchanged_document_is_not_returned() {
    let registry = registry();
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 2]));
    let result = registry
        .run_with_lifecycle("echo-args", &mut context)
        .unwrap();
    assert!(!result.modified());
    assert!(result.document.is_none());
}

// ----- host API and X-Tension callbacks -----

/// Reads and edits through the [`HostApi`] in every lifecycle phase.
struct HostEditor {
    seen: Arc<Mutex<Vec<String>>>,
}

impl HostEditor {
    fn new(seen: &Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            seen: Arc::clone(seen),
        }
    }
}

impl Extension for HostEditor {
    fn name(&self) -> &str {
        "host-editor"
    }

    fn description(&self) -> &str {
        "Reads and edits through the host API"
    }

    fn capabilities(&self) -> &[Capability] {
        &[
            Capability::ReadDocument,
            Capability::WriteDocument,
            Capability::EmitText,
            Capability::ReportFindings,
            Capability::ProduceArtifact,
        ]
    }

    fn init(&self, context: &mut ExtensionContext) -> Result<(), String> {
        let mut host = InProcessHost::new(context);
        let first = host
            .read(0, 1)?
            .into_iter()
            .next()
            .ok_or("no byte at offset 0")?;
        host.message(&format!("init read {first:02X}"))?;
        self.seen.lock().unwrap().push(format!("init:{first:02X}"));
        Ok(())
    }

    fn prepare(&self, context: &mut ExtensionContext) -> Result<(), String> {
        let host = InProcessHost::new(context);
        if host.document_len()? != 5 {
            return Err("prepare expected 5 bytes".to_string());
        }
        self.seen.lock().unwrap().push("prepare".to_string());
        Ok(())
    }

    fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
        let mut host = InProcessHost::new(context);
        let original = host.read(0, 5)?;
        host.set_selection(0..5)?;
        let uppercase: Vec<u8> = original.iter().map(u8::to_ascii_uppercase).collect();
        host.replace(0..5, &uppercase)?;
        host.finding(Some(0), "edit", "uppercased the document")?;
        host.artifact("original.bin", &original)?;
        host.message("run finished")?;
        self.seen.lock().unwrap().push("run".to_string());
        Ok(())
    }

    fn finalize(&self, context: &mut ExtensionContext) -> Result<(), String> {
        let mut host = InProcessHost::new(context);
        let len = host.document_len()?;
        host.message(&format!("finalize saw {len} byte(s)"))?;
        self.seen.lock().unwrap().push("finalize".to_string());
        Ok(())
    }
}

#[test]
fn a_host_extension_reads_and_edits_through_the_lifecycle() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(HostEditor::new(&seen))));
    assert_eq!(registry.names(), ["host-editor"]);

    let mut context = ExtensionContext::new(Document::from_bytes(b"hello".to_vec()));
    let result = registry
        .run_with_lifecycle("host-editor", &mut context)
        .unwrap();
    assert!(result.succeeded(), "{:?}", result.phases);
    assert_eq!(
        result
            .phases
            .iter()
            .map(|report| report.phase)
            .collect::<Vec<_>>(),
        Phase::ALL.to_vec()
    );
    assert_eq!(
        *seen.lock().unwrap(),
        ["init:68", "prepare", "run", "finalize"]
    );
    assert_eq!(context.document.bytes(), b"HELLO");
    assert_eq!(context.selection(), Some(0..5));
    assert_eq!(
        context.output(),
        "init read 68\nrun finished\nfinalize saw 5 byte(s)\n"
    );
    assert_eq!(
        result.findings,
        vec![Finding {
            offset: Some(0),
            kind: "edit".to_string(),
            message: "uppercased the document".to_string(),
        }]
    );
    assert_eq!(
        result.artifacts,
        vec![Artifact {
            name: "original.bin".to_string(),
            data: b"hello".to_vec(),
        }]
    );
    assert!(result.modified());
}

#[test]
fn the_in_process_host_serves_document_selection_and_channels() {
    let mut context = ExtensionContext::new(Document::from_bytes(b"abcdef".to_vec()));
    {
        let mut host = InProcessHost::new(&mut context);
        assert_eq!(host.document().unwrap().bytes(), b"abcdef");
        assert_eq!(host.document_len().unwrap(), 6);
        assert_eq!(host.read(2, 3).unwrap(), b"cde");
        assert_eq!(
            host.read(4, 4),
            Err("range 4..8 is outside the 6-byte document".to_string())
        );
        assert_eq!(
            host.read(u64::MAX, 1),
            Err("range 18446744073709551615+1 overflows".to_string())
        );

        host.write(0, b"XY").unwrap();
        assert!(host.write(5, b"XY").is_err());
        host.replace(1..3, b"Q").unwrap();
        assert_eq!(host.document().unwrap().bytes(), b"XQdef");

        assert_eq!(host.selection(), None);
        host.set_selection(1..3).unwrap();
        assert_eq!(host.selection(), Some(1..3));
        host.set_selection(2..2).unwrap();
        assert_eq!(host.selection(), None, "an empty range clears");
        assert!(host.set_selection(0..99).is_err());
        host.set_selection(0..2).unwrap();
        host.replace(0..2, b"Z").unwrap();
        assert_eq!(host.selection(), Some(0..2));
        host.replace(0..4, b"Q").unwrap();
        assert_eq!(host.selection(), Some(0..1), "the selection is clamped");

        host.message("note").unwrap();
        host.finding(Some(1), "kind", "message").unwrap();
        host.artifact("a.bin", b"data").unwrap();
        assert_eq!(
            host.artifact("", b"x"),
            Err("the artifact name is empty".to_string())
        );
        let big = vec![0u8; MAX_ARTIFACT_BYTES + 1];
        assert!(host.artifact("big", &big).is_err());
    }
    assert_eq!(context.document.bytes(), b"Q");
    assert_eq!(context.output(), "note\n");
    assert_eq!(context.findings().len(), 1);
    assert_eq!(
        context.artifacts().to_vec(),
        [Artifact {
            name: "a.bin".to_string(),
            data: b"data".to_vec(),
        }]
    );
}

#[test]
fn the_host_enforces_granted_capabilities() {
    struct Greedy;
    impl Extension for Greedy {
        fn name(&self) -> &str {
            "greedy"
        }
        fn capabilities(&self) -> &[Capability] {
            &[Capability::ReadDocument]
        }
        fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
            let mut host = InProcessHost::new(context);
            assert_eq!(host.read(0, 2)?, b"ab");
            host.message("not allowed")
        }
    }

    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(Greedy)));
    let mut context = ExtensionContext::new(Document::from_bytes(b"abcdef".to_vec()));
    let error = registry.run("greedy", &mut context).unwrap_err();
    assert_eq!(error, "missing capability emit-text");
    assert!(context.output().is_empty());

    // The grant is restored after the run; a hand-built context is open.
    assert!(context.granted_capabilities().is_none());
    context.grant([Capability::ReadDocument]);
    assert!(context.report_artifact("a.bin", b"x").is_err());
    context.grant_all();
    assert!(context.report_artifact("a.bin", b"x").is_ok());
    assert!(Capability::ALL.contains(&Capability::ProduceArtifact));
    assert_eq!(Capability::ProduceArtifact.label(), "produce-artifact");
}

#[test]
fn a_failed_prepare_skips_the_run_but_still_finalizes() {
    struct FailingPrepare;
    impl Extension for FailingPrepare {
        fn name(&self) -> &str {
            "failing-prepare"
        }
        fn prepare(&self, _context: &mut ExtensionContext) -> Result<(), String> {
            Err("prepare failed".to_string())
        }
        fn run(&self, context: &mut ExtensionContext) -> Result<(), String> {
            context.output.push_str("ran");
            Ok(())
        }
    }

    let mut registry = ExtensionRegistry::new();
    assert!(registry.register(Box::new(FailingPrepare)));
    let mut context = ExtensionContext::new(Document::new());
    let result = registry
        .run_with_lifecycle("failing-prepare", &mut context)
        .unwrap();
    assert_eq!(result.phase(Phase::Init), Some(&PhaseOutcome::Ok));
    assert_eq!(
        result.phase(Phase::Run),
        Some(&PhaseOutcome::Failed("prepare failed".to_string()))
    );
    assert_eq!(result.phase(Phase::Finalize), Some(&PhaseOutcome::Ok));
    assert_eq!(context.output(), "");
}

#[test]
fn the_default_callbacks_are_no_ops() {
    let extension = StripNuls;
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 0, 2]));
    let item = Item {
        name: "item".to_string(),
        offset: Some(0),
        size: Some(3),
        flags: 0,
    };
    assert_eq!(
        extension.process_item(&mut context, &item).unwrap(),
        ItemAction::Continue
    );
    assert_eq!(
        extension.process_item_ex(&mut context, &item).unwrap(),
        ItemAction::Continue
    );
    let mut query = SearchQuery::default();
    extension.prepare_search(&mut context, &mut query).unwrap();
    assert_eq!(
        extension
            .process_search_hit(
                &mut context,
                &SearchHit {
                    offset: 1,
                    length: 1
                }
            )
            .unwrap(),
        ItemAction::Continue
    );
    let mut viewer = Viewer::default();
    extension.view(&mut context, &mut viewer).unwrap();
    assert!(viewer.is_empty());

    {
        let mut source = DocumentSectors::new(&context.document, 1).unwrap();
        extension.sector_io_init(&mut source).unwrap();
        assert_eq!(
            extension
                .sector_io(
                    &mut source,
                    &SectorRequest {
                        first_sector: 0,
                        count: 3,
                        raw: false
                    }
                )
                .unwrap(),
            vec![1, 0, 2]
        );
    }

    let response = extension
        .file_io(
            &mut context,
            &FileRequest {
                offset: 1,
                length: 8,
            },
        )
        .unwrap();
    assert_eq!(response.data, vec![0, 2]);
    assert!(response.truncated);

    assert_eq!(
        ItemAction::ALL.map(ItemAction::label),
        ["continue", "skip", "stop"]
    );
    assert!(ItemAction::Continue.continues());
    assert!(ItemAction::Skip.continues());
    assert!(!ItemAction::Stop.continues());
}

#[test]
fn an_extension_can_override_every_callback() {
    struct Callbacks {
        log: Arc<Mutex<Vec<String>>>,
    }
    impl Extension for Callbacks {
        fn name(&self) -> &str {
            "callbacks"
        }
        fn run(&self, _context: &mut ExtensionContext) -> Result<(), String> {
            Ok(())
        }
        fn process_item(
            &self,
            _context: &mut ExtensionContext,
            item: &Item,
        ) -> Result<ItemAction, String> {
            self.log.lock().unwrap().push(format!("item:{}", item.name));
            Ok(if item.offset == Some(3) {
                ItemAction::Stop
            } else {
                ItemAction::Continue
            })
        }
        fn process_item_ex(
            &self,
            _context: &mut ExtensionContext,
            item: &Item,
        ) -> Result<ItemAction, String> {
            self.log
                .lock()
                .unwrap()
                .push(format!("item-ex:{}", item.name));
            Ok(ItemAction::Skip)
        }
        fn prepare_search(
            &self,
            _context: &mut ExtensionContext,
            query: &mut SearchQuery,
        ) -> Result<(), String> {
            query.match_case = true;
            self.log
                .lock()
                .unwrap()
                .push(format!("prepare:{}", query.pattern.len()));
            Ok(())
        }
        fn process_search_hit(
            &self,
            _context: &mut ExtensionContext,
            hit: &SearchHit,
        ) -> Result<ItemAction, String> {
            self.log.lock().unwrap().push(format!("hit:{}", hit.offset));
            Ok(ItemAction::Continue)
        }
        fn view(&self, _context: &mut ExtensionContext, viewer: &mut Viewer) -> Result<(), String> {
            viewer.push_line("line one");
            viewer.push_line("line two");
            Ok(())
        }
    }

    let log = Arc::new(Mutex::new(Vec::new()));
    let extension = Callbacks {
        log: Arc::clone(&log),
    };
    let mut context = ExtensionContext::new(Document::from_bytes(vec![1, 2, 3]));
    let first = Item {
        name: "a".to_string(),
        offset: Some(0),
        size: Some(1),
        flags: 0,
    };
    let second = Item {
        name: "b".to_string(),
        offset: Some(3),
        size: Some(1),
        flags: 0,
    };
    assert_eq!(
        extension.process_item(&mut context, &first).unwrap(),
        ItemAction::Continue
    );
    assert_eq!(
        extension.process_item(&mut context, &second).unwrap(),
        ItemAction::Stop
    );
    assert_eq!(
        extension.process_item_ex(&mut context, &first).unwrap(),
        ItemAction::Skip
    );

    let mut query = SearchQuery {
        pattern: b"abc".to_vec(),
        ..SearchQuery::default()
    };
    extension.prepare_search(&mut context, &mut query).unwrap();
    assert!(query.match_case);
    extension
        .process_search_hit(
            &mut context,
            &SearchHit {
                offset: 2,
                length: 1,
            },
        )
        .unwrap();

    let mut viewer = Viewer::default();
    extension.view(&mut context, &mut viewer).unwrap();
    assert_eq!(viewer.lines().to_vec(), ["line one", "line two"]);
    assert_eq!(viewer.text(), "line one\nline two");
    viewer.clear();
    assert!(viewer.is_empty());

    assert_eq!(
        log.lock().unwrap().as_slice(),
        ["item:a", "item:b", "item-ex:a", "prepare:3", "hit:2"]
    );
}

#[test]
fn sector_io_is_read_only_and_bounds_checked() {
    let document = Document::from_bytes((0..64u8).collect());
    let mut source = DocumentSectors::new(&document, 16).unwrap();
    assert_eq!(source.sector_size(), 16);
    assert_eq!(source.sector_count(), 4);
    assert_eq!(
        source.read_sectors(0, 2).unwrap(),
        (0..32u8).collect::<Vec<u8>>()
    );
    assert_eq!(
        source.read_sectors(3, 1).unwrap(),
        (48..64u8).collect::<Vec<u8>>()
    );
    assert!(source.read_sectors(3, 2).is_err());
    assert!(source.read_sectors(u64::MAX, 2).is_err());
    assert!(source.read_sectors(0, u64::MAX).is_err());
    assert!(source.read_sectors(0, 0).unwrap().is_empty());

    assert!(DocumentSectors::new(&document, 0).is_err());
    assert!(DocumentSectors::new(&document, 3).is_err());

    // The source only exposes reads: no method can change the document.
    assert_eq!(document.bytes().len(), 64);
}
