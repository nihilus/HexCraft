use hexcraft::xtension::StripNuls;
use hexcraft::xwf::{
    ArtifactCarver, AsciiStringFinder, Capability, CaseMetadata, DocumentExtensionAdapter,
    EvidenceInfo, EvidenceView, HostContext, PluginManifest, SignatureFinder, XwfError,
    XwfExtension, XwfHost, default_host,
};

#[test]
fn default_host_lists_builtins() {
    let host = default_host();
    let names = host.names();
    assert!(names.contains(&"ascii-strings"));
    assert!(names.contains(&"signatures"));
}

#[test]
fn ascii_string_finder_reports_strings() {
    let host = default_host();
    let mut ctx = HostContext::new("case1")
        .with_evidence(EvidenceView::new("mem", b"hello\x00world!!\x00ab".to_vec()));
    let report = host.run("ascii-strings", &mut ctx).unwrap();
    assert_eq!(report.extension, "ascii-strings");
    assert!(ctx.findings.iter().any(|f| f.message == "hello"));
    assert!(ctx.findings.iter().any(|f| f.message == "world!!"));
    assert!(ctx.findings.iter().all(|f| f.kind == "string"));
}

#[test]
fn signature_finder_reports_hits() {
    let host = default_host();
    let mut data = vec![0u8; 16];
    data.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    data.extend_from_slice(&[0; 8]);
    data.extend_from_slice(b"%PDF-1.7");
    let mut ctx = HostContext::new("case").with_evidence(EvidenceView::new("img", data));
    host.run("signatures", &mut ctx).unwrap();
    assert!(
        ctx.findings
            .iter()
            .any(|f| f.kind == "signature" && f.message == "png")
    );
    assert!(ctx.findings.iter().any(|f| f.message == "pdf"));
}

#[test]
fn unknown_extension_is_error() {
    let host = default_host();
    let mut ctx = HostContext::new("case");
    let err = host.run("nope", &mut ctx).unwrap_err();
    assert_eq!(err, XwfError::UnknownExtension("nope".to_string()));
}

#[test]
fn missing_evidence_is_error() {
    let host = default_host();
    let mut ctx = HostContext::new("case");
    let err = host.run("ascii-strings", &mut ctx).unwrap_err();
    assert_eq!(err, XwfError::MissingEvidence);
}

#[test]
fn custom_extension_registers_and_runs() {
    struct Marker;
    impl XwfExtension for Marker {
        fn name(&self) -> &str {
            "marker"
        }
        fn description(&self) -> &str {
            "marks"
        }
        fn capabilities(&self) -> &[Capability] {
            &[Capability::ReportFinding]
        }
        fn run(&self, host: &mut HostContext) -> Result<(), XwfError> {
            host.report_finding(Some(0), "marker", "ok").unwrap();
            Ok(())
        }
    }
    let mut host = XwfHost::new();
    assert!(host.register(Box::new(Marker)));
    assert!(!host.register(Box::new(Marker)));
    let mut ctx = HostContext::new("c");
    host.run("marker", &mut ctx).unwrap();
    assert_eq!(ctx.findings.len(), 1);
    assert_eq!(ctx.findings[0].message, "ok");
}

#[test]
fn evidence_view_read_bounds() {
    let ev = EvidenceView::new("x", vec![1, 2, 3, 4, 5]);
    assert_eq!(ev.read(1, 3), &[2, 3, 4]);
    assert_eq!(ev.read(4, 10), &[5]);
    assert!(ev.read(10, 1).is_empty());
    assert!(ev.read(0, 0).is_empty());
}

#[test]
fn default_manifest_describes_extensions() {
    let host = default_host();
    let manifest = host.manifest("signatures").unwrap();
    assert_eq!(manifest.name, "signatures");
    assert!(manifest.requests(Capability::ReadEvidence));
    assert!(manifest.requests(Capability::ReportFinding));
    assert!(!manifest.requests(Capability::EmitArtifact));
    assert_eq!(host.manifests().len(), host.names().len());
    assert!(host.manifest("missing").is_none());
    assert_eq!(Capability::ALL.len(), 4);
    assert_eq!(Capability::EmitArtifact.label(), "emit-artifact");
}

#[test]
fn custom_manifest_is_exposed() {
    struct Documented;
    impl XwfExtension for Documented {
        fn name(&self) -> &str {
            "documented"
        }
        fn capabilities(&self) -> &[Capability] {
            &[Capability::ReadCase]
        }
        fn manifest(&self) -> PluginManifest {
            PluginManifest::new(
                "documented",
                "1.2.3",
                "Example Author",
                [Capability::ReadCase],
            )
        }
        fn run(&self, _host: &mut HostContext) -> Result<(), XwfError> {
            Ok(())
        }
    }
    let mut host = XwfHost::new();
    host.register(Box::new(Documented));
    let manifest = host.manifest("documented").unwrap();
    assert_eq!(manifest.version, "1.2.3");
    assert_eq!(manifest.author, "Example Author");
    assert_eq!(manifest.requested_capabilities, vec![Capability::ReadCase]);
    assert!(manifest.requests(Capability::ReadCase));
    assert_eq!(host.manifests(), vec![manifest]);
}

#[test]
fn reporting_requires_capability() {
    let mut ctx = HostContext::new("case");
    ctx.report_finding(Some(0), "string", "unrestricted")
        .unwrap();
    ctx.grant([Capability::ReadEvidence]);
    assert_eq!(
        ctx.report_finding(Some(1), "string", "denied"),
        Err(XwfError::MissingCapability(Capability::ReportFinding))
    );
    assert_eq!(ctx.findings.len(), 1);
    assert_eq!(ctx.findings[0].message, "unrestricted");
    ctx.grant([Capability::ReportFinding]);
    ctx.report_finding(Some(1), "string", "granted").unwrap();
    assert_eq!(ctx.findings.len(), 2);
}

#[test]
fn emitting_requires_capability() {
    let mut ctx = HostContext::new("case");
    ctx.grant([Capability::ReportFinding]);
    assert_eq!(
        ctx.emit_artifact("a.bin", "application/octet-stream", vec![1, 2]),
        Err(XwfError::MissingCapability(Capability::EmitArtifact))
    );
    assert!(ctx.artifacts.is_empty());
    ctx.grant([Capability::EmitArtifact]);
    ctx.emit_artifact("a.bin", "application/octet-stream", vec![1, 2])
        .unwrap();
    assert_eq!(ctx.artifacts.len(), 1);
    assert_eq!(ctx.artifacts[0].bytes, vec![1, 2]);
}

#[test]
fn host_grants_declared_capabilities_for_a_run() {
    struct Greedy;
    impl XwfExtension for Greedy {
        fn name(&self) -> &str {
            "greedy"
        }
        fn capabilities(&self) -> &[Capability] {
            &[Capability::ReadEvidence]
        }
        fn run(&self, host: &mut HostContext) -> Result<(), XwfError> {
            host.emit_artifact("x.bin", "application/octet-stream", vec![1])?;
            Ok(())
        }
    }
    let mut host = XwfHost::new();
    host.register(Box::new(Greedy));
    let mut ctx = HostContext::new("case");
    let err = host.run("greedy", &mut ctx).unwrap_err();
    assert_eq!(err, XwfError::MissingCapability(Capability::EmitArtifact));
    assert!(ctx.artifacts.is_empty());
    // The run's grant does not leak out of the run.
    assert!(ctx.granted_capabilities().is_none());
    assert!(ctx.has_capability(Capability::EmitArtifact));
}

#[test]
fn loaded_evidence_is_listed_in_case_metadata() {
    let ctx = HostContext::new("case").with_evidence(EvidenceView::new("mem.dmp", vec![1, 2, 3]));
    assert_eq!(ctx.evidence_list(), &[EvidenceInfo::new("mem.dmp", 3)]);
    assert_eq!(ctx.case_metadata().evidence_names(), vec!["mem.dmp"]);
}

#[test]
fn case_metadata_is_exposed() {
    let metadata = CaseMetadata::new()
        .with_evidence(EvidenceInfo::new("disk.img", 4096))
        .with_selected_offset(0x40);
    let ctx = HostContext::new("case").with_case_metadata(metadata);
    assert_eq!(ctx.evidence_list(), &[EvidenceInfo::new("disk.img", 4096)]);
    assert_eq!(ctx.selected_offset(), Some(0x40));
    assert!(!ctx.is_read_only());
    assert!(!ctx.case_metadata().is_read_only());
}

#[test]
fn read_only_case_refuses_changes() {
    let mut ctx = HostContext::new("case")
        .with_case_metadata(CaseMetadata::new().with_selected_offset(0x10).read_only());
    assert!(ctx.is_read_only());
    assert_eq!(ctx.select_offset(0x20), Err(XwfError::ReadOnly));
    assert_eq!(ctx.selected_offset(), Some(0x10));
    assert_eq!(
        ctx.record_evidence(EvidenceInfo::new("extra.img", 1)),
        Err(XwfError::ReadOnly)
    );
    assert!(ctx.evidence_list().is_empty());
    // Reporting output is not a case change and stays allowed.
    ctx.report_finding(Some(0x10), "note", "still allowed")
        .unwrap();
    ctx.emit_artifact("out.bin", "application/octet-stream", vec![0])
        .unwrap();
    assert_eq!(ctx.findings.len(), 1);
    assert_eq!(ctx.artifacts.len(), 1);
}

#[test]
fn writable_case_accepts_changes() {
    let mut ctx = HostContext::new("case");
    ctx.select_offset(0x20).unwrap();
    ctx.record_evidence(EvidenceInfo::new("extra.img", 8))
        .unwrap();
    assert_eq!(ctx.selected_offset(), Some(0x20));
    assert_eq!(ctx.evidence_list(), &[EvidenceInfo::new("extra.img", 8)]);
}

/// A minimal stored ZIP with one entry and an optional archive comment.
fn sample_zip(name: &str, data: &[u8], comment: &[u8]) -> Vec<u8> {
    let name = name.as_bytes();
    let size = data.len() as u32;
    let mut archive = Vec::new();

    archive.extend_from_slice(b"PK\x03\x04");
    archive.extend_from_slice(&20u16.to_le_bytes()); // version needed
    archive.extend_from_slice(&0u16.to_le_bytes()); // flags
    archive.extend_from_slice(&0u16.to_le_bytes()); // stored
    archive.extend_from_slice(&0u16.to_le_bytes()); // time
    archive.extend_from_slice(&0u16.to_le_bytes()); // date
    archive.extend_from_slice(&0u32.to_le_bytes()); // crc-32
    archive.extend_from_slice(&size.to_le_bytes()); // compressed size
    archive.extend_from_slice(&size.to_le_bytes()); // uncompressed size
    archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes()); // extra length
    archive.extend_from_slice(name);
    archive.extend_from_slice(data);

    let central_offset = archive.len() as u32;
    let mut central = Vec::new();
    central.extend_from_slice(b"PK\x01\x02");
    central.extend_from_slice(&20u16.to_le_bytes()); // made by
    central.extend_from_slice(&20u16.to_le_bytes()); // version needed
    central.extend_from_slice(&0u16.to_le_bytes()); // flags
    central.extend_from_slice(&0u16.to_le_bytes()); // stored
    central.extend_from_slice(&0u16.to_le_bytes()); // time
    central.extend_from_slice(&0u16.to_le_bytes()); // date
    central.extend_from_slice(&0u32.to_le_bytes()); // crc-32
    central.extend_from_slice(&size.to_le_bytes()); // compressed size
    central.extend_from_slice(&size.to_le_bytes()); // uncompressed size
    central.extend_from_slice(&(name.len() as u16).to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes()); // extra length
    central.extend_from_slice(&0u16.to_le_bytes()); // comment length
    central.extend_from_slice(&0u16.to_le_bytes()); // disk start
    central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
    central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
    central.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    central.extend_from_slice(name);
    archive.extend_from_slice(&central);

    archive.extend_from_slice(b"PK\x05\x06");
    archive.extend_from_slice(&0u16.to_le_bytes()); // this disk
    archive.extend_from_slice(&0u16.to_le_bytes()); // central directory disk
    archive.extend_from_slice(&1u16.to_le_bytes()); // entries on this disk
    archive.extend_from_slice(&1u16.to_le_bytes()); // entries in total
    archive.extend_from_slice(&(central.len() as u32).to_le_bytes());
    archive.extend_from_slice(&central_offset.to_le_bytes());
    archive.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    archive.extend_from_slice(comment);
    archive
}

fn sample_pdf(body: &str) -> Vec<u8> {
    format!("%PDF-1.7\n{body}\ntrailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF").into_bytes()
}

#[test]
fn carver_emits_embedded_zip_and_pdf_artifacts() {
    let zip = sample_zip("note.txt", b"hello", b"archive comment");
    let pdf = sample_pdf("1 0 obj << /Type /Catalog >> endobj");
    let mut data = b"header".to_vec();
    let zip_offset = data.len();
    data.extend_from_slice(&zip);
    data.extend_from_slice(b"between");
    let pdf_offset = data.len();
    data.extend_from_slice(&pdf);
    data.extend_from_slice(b"trailer");

    let mut host = XwfHost::new();
    host.register(Box::new(ArtifactCarver));
    assert!(
        host.manifest("carve-artifacts")
            .unwrap()
            .requests(Capability::EmitArtifact)
    );
    let mut ctx = HostContext::new("case").with_evidence(EvidenceView::new("disk.img", data));
    let report = host.run("carve-artifacts", &mut ctx).unwrap();
    assert_eq!(report.artifacts, 2);
    assert_eq!(
        ctx.artifacts[0].name,
        format!("carved-{zip_offset:08x}.zip")
    );
    assert_eq!(ctx.artifacts[0].content_type, "application/zip");
    assert_eq!(ctx.artifacts[0].bytes, zip);
    assert_eq!(
        ctx.artifacts[1].name,
        format!("carved-{pdf_offset:08x}.pdf")
    );
    assert_eq!(ctx.artifacts[1].content_type, "application/pdf");
    assert_eq!(ctx.artifacts[1].bytes, pdf);
    assert!(ctx.log.iter().any(|line| line.contains("carved 2")));
}

#[test]
fn carver_ignores_truncated_containers() {
    let mut data = b"junkPK\x03\x04payload".to_vec();
    data.extend_from_slice(b"%PDF-1.7 without an end");
    let mut host = XwfHost::new();
    host.register(Box::new(ArtifactCarver));
    let mut ctx = HostContext::new("case").with_evidence(EvidenceView::new("disk.img", data));
    let report = host.run("carve-artifacts", &mut ctx).unwrap();
    assert_eq!(report.artifacts, 0);
    assert!(ctx.artifacts.is_empty());
}

#[test]
fn carver_ignores_a_zip_with_a_bad_end_record() {
    let mut data = b"PK\x03\x04payload".to_vec();
    data.extend_from_slice(b"PK\x05\x06");
    data.extend_from_slice(&[0u8; 16]); // fixed end record
    data.extend_from_slice(&u16::MAX.to_le_bytes()); // comment longer than the evidence
    let mut host = XwfHost::new();
    host.register(Box::new(ArtifactCarver));
    let mut ctx = HostContext::new("case").with_evidence(EvidenceView::new("disk.img", data));
    let report = host.run("carve-artifacts", &mut ctx).unwrap();
    assert_eq!(report.artifacts, 0);
}

#[test]
fn carver_without_evidence_is_error() {
    let mut host = XwfHost::new();
    host.register(Box::new(ArtifactCarver));
    let mut ctx = HostContext::new("case");
    assert_eq!(
        host.run("carve-artifacts", &mut ctx).unwrap_err(),
        XwfError::MissingEvidence
    );
}

#[test]
fn document_adapter_emits_an_artifact() {
    let mut host = XwfHost::new();
    host.register(Box::new(DocumentExtensionAdapter::new(StripNuls)));
    let mut ctx = HostContext::new("case")
        .with_evidence(EvidenceView::new("doc.bin", vec![b'a', 0, b'b', 0]));
    let report = host.run("strip-nuls", &mut ctx).unwrap();
    assert_eq!(report.artifacts, 1);
    assert_eq!(ctx.artifacts[0].name, "document.bin");
    assert_eq!(ctx.artifacts[0].content_type, "application/octet-stream");
    assert_eq!(ctx.artifacts[0].bytes, b"ab");
    assert!(ctx.log.iter().any(|line| line.contains("removed 2")));
}

#[test]
fn finder_without_report_capability_is_denied() {
    struct QuietFinder;
    impl XwfExtension for QuietFinder {
        fn name(&self) -> &str {
            "quiet"
        }
        fn capabilities(&self) -> &[Capability] {
            &[Capability::ReadEvidence]
        }
        fn run(&self, host: &mut HostContext) -> Result<(), XwfError> {
            host.report_finding(None, "quiet", "not allowed")?;
            Ok(())
        }
    }
    let mut host = XwfHost::new();
    host.register(Box::new(QuietFinder));
    let mut ctx =
        HostContext::new("case").with_evidence(EvidenceView::new("mem", b"quiet data".to_vec()));
    assert_eq!(
        host.run("quiet", &mut ctx).unwrap_err(),
        XwfError::MissingCapability(Capability::ReportFinding)
    );
    assert!(ctx.findings.is_empty());
}

#[test]
fn builtins_keep_their_default_capabilities() {
    let host = default_host();
    for manifest in host.manifests() {
        assert!(manifest.requests(Capability::ReadEvidence));
        assert!(manifest.requests(Capability::ReportFinding));
    }
    let _finder = AsciiStringFinder::default();
    let _signature = SignatureFinder;
}
