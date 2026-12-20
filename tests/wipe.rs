//! Tests for secure erasure.

use hexcraft::document::Document;
use hexcraft::wipe::{
    GUTMANN_SUBSET_PASSES, MAX_WIPE_PASSES, WipeDriver, WipeMethod, WipePass, WipePattern,
    WipePlan, verify_wiped_file, wipe_document, wipe_document_with_plan, wipe_file,
};
use std::path::PathBuf;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hexcraft-wipe-{}-{name}.bin", std::process::id()))
}

#[test]
fn wiping_a_document_is_one_undo_step() {
    let mut document = Document::from_bytes(b"hello world".to_vec());
    assert!(wipe_document(&mut document, 0..5, WipePattern::Zero));
    assert_eq!(document.bytes()[..5], [0u8; 5]);
    assert_eq!(document.bytes()[5..], *b" world");
    assert!(document.can_undo());
    document.undo();
    assert_eq!(document.bytes(), b"hello world");
    document.redo();
    assert_eq!(document.bytes()[..5], [0u8; 5]);
}

#[test]
fn wiping_a_document_with_a_plan_is_one_undo_step() {
    let mut document = Document::from_bytes(b"hello world".to_vec());
    let plan = WipePlan::from_passes([WipePass::Ones]);
    assert!(wipe_document_with_plan(&mut document, 0..5, &plan));
    assert_eq!(document.bytes()[..5], [0xFF; 5]);
    assert!(document.can_undo());
    document.undo();
    assert_eq!(document.bytes(), b"hello world");
}

#[test]
fn the_dod_pattern_wipes_in_one_undo_step() {
    let mut document = Document::from_bytes(b"secret".to_vec());
    assert!(wipe_document(&mut document, 0..6, WipePattern::Dod5220_22M));
    assert_eq!(document.len(), 6);
    assert!(document.can_undo());
    document.undo();
    assert_eq!(document.bytes(), b"secret");
}

#[test]
fn read_only_documents_are_refused() {
    let mut document = Document::from_bytes(b"evidence".to_vec());
    document.set_read_only(true);
    assert!(!wipe_document(&mut document, 0..8, WipePattern::Zero));
    assert!(!wipe_document_with_plan(
        &mut document,
        0..8,
        &WipeMethod::Gutmann.plan()
    ));
    assert_eq!(document.bytes(), b"evidence");
    assert!(!document.can_undo());
}

#[test]
fn an_empty_range_changes_nothing() {
    let mut document = Document::from_bytes(b"abc".to_vec());
    assert!(!wipe_document(&mut document, 2..2, WipePattern::Ones));
    assert!(!wipe_document(&mut document, 10..20, WipePattern::Ones));
    assert_eq!(document.bytes(), b"abc");
}

#[test]
fn wiping_a_file_truncates_it_and_verifies() {
    let path = temp_path("file-zero");
    std::fs::write(&path, vec![0x42u8; 10_000]).unwrap();
    let report = wipe_file(&path, WipePattern::Zero).unwrap();
    assert_eq!(report.passes, 1);
    assert_eq!(report.bytes, 10_000);
    assert!(report.verified);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), Vec::<u8>::new());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn the_dod_pattern_makes_three_passes() {
    let path = temp_path("file-dod");
    std::fs::write(&path, b"top secret data").unwrap();
    let report = wipe_file(&path, WipePattern::Dod5220_22M).unwrap();
    assert_eq!(report.passes, 3);
    assert_eq!(report.bytes, 15);
    assert!(report.verified);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn wiping_an_empty_file_succeeds() {
    let path = temp_path("file-empty");
    std::fs::write(&path, b"").unwrap();
    let report = wipe_file(&path, WipePattern::Random(7)).unwrap();
    assert_eq!(report.passes, 1);
    assert_eq!(report.bytes, 0);
    assert!(report.verified);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn random_patterns_differ_between_seeds() {
    let a = WipePattern::Random(1).pass_bytes(0, 64);
    let b = WipePattern::Random(2).pass_bytes(0, 64);
    let a_again = WipePattern::Random(1).pass_bytes(0, 64);
    assert_eq!(a, a_again, "the same seed is reproducible");
    assert_ne!(a, b);
    assert_ne!(a, vec![0u8; 64]);
}

#[test]
fn dod_passes_are_zero_ones_then_random() {
    let pattern = WipePattern::Dod5220_22M;
    assert_eq!(pattern.passes(), 3);
    assert_eq!(pattern.pass_bytes(0, 8), vec![0x00; 8]);
    assert_eq!(pattern.pass_bytes(1, 8), vec![0xFF; 8]);
    let random = pattern.pass_bytes(2, 8);
    assert_ne!(random, vec![0x00; 8]);
    assert_ne!(random, vec![0xFF; 8]);
    assert_eq!(
        pattern.pass_bytes(4, 8),
        pattern.pass_bytes(1, 8),
        "passes past the pattern repeat it"
    );
}

#[test]
fn non_regular_targets_are_refused() {
    let path = temp_path("file-target");
    std::fs::write(&path, b"keep me").unwrap();
    let directory = temp_path("dir-target");
    std::fs::create_dir_all(&directory).unwrap();

    assert!(wipe_file(&directory, WipePattern::Zero).is_err());
    assert!(verify_wiped_file(&directory, &WipeMethod::Zero.plan()).is_err());
    assert_eq!(std::fs::read(&path).unwrap().as_slice(), b"keep me");

    #[cfg(unix)]
    {
        let link = temp_path("link-target");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let error = wipe_file(&link, WipePattern::Zero).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::read(&path).unwrap().as_slice(),
            b"keep me",
            "the symlink target was not touched"
        );
        let _ = std::fs::remove_file(&link);
    }

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&directory);
}

#[test]
fn built_in_methods_have_expected_plans() {
    assert_eq!(WipeMethod::Zero.plan().len(), 1);
    assert_eq!(WipeMethod::Random.plan().len(), 1);
    assert_eq!(WipeMethod::Dod5220_22M.plan().len(), 3);
    let gutmann = WipeMethod::Gutmann.plan();
    assert_eq!(gutmann.len(), GUTMANN_SUBSET_PASSES);
    assert_eq!(
        gutmann,
        WipeMethod::Gutmann.plan(),
        "plans are deterministic"
    );
    assert!(gutmann.passes().contains(&WipePass::Constant(0x55)));
    assert!(gutmann.passes().contains(&WipePass::Constant(0xAA)));
    assert!(
        gutmann
            .passes()
            .contains(&WipePass::Pattern(vec![0x92, 0x49, 0x24]))
    );
    assert!(matches!(
        gutmann.passes().first(),
        Some(WipePass::Random(_))
    ));
    assert!(matches!(gutmann.passes().last(), Some(WipePass::Random(_))));
}

#[test]
fn method_names_round_trip() {
    for method in [
        WipeMethod::Zero,
        WipeMethod::Random,
        WipeMethod::Dod5220_22M,
        WipeMethod::Gutmann,
    ] {
        assert_eq!(WipeMethod::from_name(method.name()), Some(method));
    }
    assert_eq!(
        WipeMethod::from_name(" DoD "),
        Some(WipeMethod::Dod5220_22M)
    );
    assert_eq!(WipeMethod::from_name("custom"), None);
    assert_eq!(WipeMethod::from_name("nonsense"), None);
}

#[test]
fn custom_plans_are_capped_and_never_empty() {
    let plan = WipePlan::from_passes(vec![WipePass::Zero; MAX_WIPE_PASSES + 10]);
    assert_eq!(plan.len(), MAX_WIPE_PASSES);
    assert_eq!(plan.len(), WipePlan::MAX_PASSES);

    let empty = WipePlan::from_passes(Vec::<WipePass>::new());
    assert_eq!(empty.len(), 1);
    assert_eq!(empty.pass_bytes(0, 3), vec![0x00; 3]);
    assert!(!empty.is_empty());
}

#[test]
fn pattern_passes_repeat_over_the_data() {
    let plan = WipePlan::from_passes([WipePass::Pattern(vec![0x92, 0x49, 0x24])]);
    assert_eq!(
        plan.pass_bytes(0, 7),
        vec![0x92, 0x49, 0x24, 0x92, 0x49, 0x24, 0x92]
    );
    let empty_pattern = WipePlan::from_passes([WipePass::Pattern(Vec::new())]);
    assert_eq!(empty_pattern.pass_bytes(0, 3), vec![0x00; 3]);
}

#[test]
fn pass_indices_are_bounds_checked() {
    let plan = WipeMethod::Zero.plan();
    assert_eq!(plan.pass_bytes(1, 4), Vec::<u8>::new());
    assert_eq!(plan.pass_bytes(usize::MAX, 4), Vec::<u8>::new());
}

#[test]
fn plan_verification_compares_the_final_pass() {
    let plan = WipeMethod::Dod5220_22M.plan();
    let final_bytes = plan.final_bytes(64);
    assert!(plan.verify(&final_bytes));
    let mut wrong = final_bytes.clone();
    wrong[0] ^= 0x01;
    assert!(!plan.verify(&wrong));
    assert!(!plan.verify(&[0u8; 64]), "the final pass is random");
}

#[test]
fn memory_wipes_end_with_the_final_pass() {
    let plan = WipeMethod::Gutmann.plan();
    let mut data = vec![0x42u8; 4096];
    let report = WipeDriver::default().wipe_memory(&mut data, &plan).unwrap();
    assert!(report.verified);
    assert_eq!(report.passes, plan.len());
    assert_eq!(report.bytes, 4096);
    assert_eq!(data, plan.final_bytes(4096));
}

#[test]
fn memory_wipes_respect_the_byte_limit() {
    let driver = WipeDriver {
        max_bytes: 16,
        ..WipeDriver::default()
    };
    let mut data = vec![0x42u8; 17];
    let error = driver
        .wipe_memory(&mut data, &WipeMethod::Zero.plan())
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(data, vec![0x42u8; 17], "nothing was written");
}

#[test]
fn file_wipes_respect_the_byte_limit() {
    let path = temp_path("limit");
    let original = vec![0x42u8; 128];
    std::fs::write(&path, &original).unwrap();
    let driver = WipeDriver {
        max_bytes: 64,
        ..WipeDriver::default()
    };
    let error = driver
        .wipe_file(&path, &WipeMethod::Zero.plan())
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_driver_never_exceeds_the_hard_cap() {
    let driver = WipeDriver {
        max_bytes: u64::MAX,
        ..WipeDriver::default()
    };
    assert_eq!(driver.limit(), hexcraft::wipe::MAX_WIPE_BYTES);
}

#[test]
fn a_chunked_file_write_matches_the_whole_pass() {
    // 100 KB crosses the 64 KB write chunk, and the pattern is random, so
    // this fails if a chunk restarts the stream instead of continuing it.
    let path = temp_path("chunks");
    let len = 100_000;
    std::fs::write(&path, vec![0x5Au8; len]).unwrap();
    let plan = WipeMethod::Random.plan();
    let driver = WipeDriver {
        truncate: false,
        ..WipeDriver::default()
    };
    let report = driver.wipe_file(&path, &plan).unwrap();
    assert!(report.verified);
    assert_eq!(std::fs::read(&path).unwrap(), plan.final_bytes(len));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn progress_reports_every_pass() {
    let path = temp_path("progress");
    std::fs::write(&path, vec![0x11u8; 200_000]).unwrap();
    let plan = WipeMethod::Dod5220_22M.plan();
    let mut seen = Vec::new();
    let report = WipeDriver::default()
        .wipe_file_with_progress(&path, &plan, &mut |progress| {
            seen.push(progress.pass);
            assert_eq!(progress.passes, 3);
            assert_eq!(progress.total, 200_000 * 3);
            true
        })
        .unwrap();
    assert!(report.verified);
    assert_eq!(seen.iter().max().copied(), Some(3));
    for pass in 1..=3 {
        assert!(seen.contains(&pass), "pass {pass} missing: {seen:?}");
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn progress_can_abort_a_wipe() {
    let path = temp_path("abort");
    std::fs::write(&path, vec![0x11u8; 100_000]).unwrap();
    let error = WipeDriver::default()
        .wipe_file_with_progress(&path, &WipeMethod::Zero.plan(), &mut |_| false)
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        100_000,
        "an aborted wipe is not truncated"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn verification_without_writing() {
    let path = temp_path("verify");
    let plan = WipeMethod::Dod5220_22M.plan();
    std::fs::write(&path, plan.final_bytes(1000)).unwrap();
    assert!(verify_wiped_file(&path, &plan).unwrap());
    let mut changed = plan.final_bytes(1000);
    changed[500] ^= 0xFF;
    std::fs::write(&path, changed).unwrap();
    assert!(!verify_wiped_file(&path, &plan).unwrap());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_custom_method_wipes_with_its_own_passes() {
    let plan = WipeMethod::Custom(vec![
        WipePass::Constant(0x5A),
        WipePass::Pattern(vec![0x01, 0x02]),
    ])
    .plan();
    assert_eq!(plan.len(), 2);
    let mut data = vec![0u8; 5];
    let report = WipeDriver::default().wipe_memory(&mut data, &plan).unwrap();
    assert!(report.verified);
    assert_eq!(data, vec![0x01, 0x02, 0x01, 0x02, 0x01]);
}

#[test]
fn an_empty_custom_method_still_writes_zeroes() {
    let plan = WipeMethod::Custom(Vec::new()).plan();
    assert_eq!(plan.len(), 1);
    let mut data = vec![0xFFu8; 4];
    WipeDriver::default().wipe_memory(&mut data, &plan).unwrap();
    assert_eq!(data, vec![0u8; 4]);
}
