//! Tests for virtual sector overlays.

use hexcraft::superimpose::{OverlayError, OverlaySet, SectorOverlay};
use std::path::PathBuf;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hexcraft-superimpose-{}-{name}.bin",
        std::process::id()
    ))
}

#[test]
fn restores_a_zeroed_partition_table_signature() {
    // A 512-byte MBR with one partition entry and a zeroed signature, as a
    // bad sector read might leave it.
    let mut base = vec![0u8; 512];
    base[446] = 0x80;
    base[450] = 0x83;
    base[510] = 0x00;
    base[511] = 0x00;

    let mut set = OverlaySet::with_image_size(512);
    let overlay = SectorOverlay::new(510..512, vec![0x55, 0xAA], "mbr signature");
    assert_eq!(set.add(overlay).unwrap(), 0);

    let patched = set.apply(&base);
    assert_eq!(patched.len(), 512);
    assert_eq!(patched[510..], [0x55, 0xAA]);
    assert_eq!(patched[446], 0x80);
    assert_eq!(patched[450], 0x83);
    assert_eq!(base[510..], [0x00, 0x00], "the base image is unchanged");
}

#[test]
fn applies_multiple_overlays() {
    let base = b"0123456789";
    let mut set = OverlaySet::new();
    set.add(SectorOverlay::new(0..2, b"AB".to_vec(), "head"))
        .unwrap();
    set.add(SectorOverlay::new(5..7, b"XY".to_vec(), "middle"))
        .unwrap();
    assert_eq!(set.apply(base), b"AB234XY789");
}

#[test]
fn clamps_targets_past_the_end_of_the_base() {
    let base = [0u8; 10];
    let mut set = OverlaySet::new();
    set.add(SectorOverlay::new(8..16, vec![1, 2, 3, 4], "tail"))
        .unwrap();
    let patched = set.apply(&base);
    assert_eq!(patched[..8], [0u8; 8]);
    assert_eq!(patched[8..], [1, 2]);

    // Entirely past the end: nothing to patch, no panic.
    let mut set = OverlaySet::new();
    set.add(SectorOverlay::new(100..200, vec![9], "far"))
        .unwrap();
    assert_eq!(set.apply(&base), base);
}

#[test]
fn overlapping_targets_are_rejected() {
    let mut set = OverlaySet::new();
    set.add(SectorOverlay::new(0..4, vec![1], "a")).unwrap();
    let error = set.add(SectorOverlay::new(3..8, vec![2], "b")).unwrap_err();
    assert_eq!(error, OverlayError::Overlap { index: 0 });
    assert_eq!(set.len(), 1);
    assert_eq!(set.overlays()[0].label, "a");

    // Adjacent targets do not overlap.
    set.add(SectorOverlay::new(4..8, vec![2], "b")).unwrap();
    assert_eq!(set.len(), 2);
}

#[test]
fn add_validates_source_target_and_image_size() {
    let mut set = OverlaySet::with_image_size(16);
    assert_eq!(
        set.add(SectorOverlay::new(0..4, Vec::new(), "empty source"))
            .unwrap_err(),
        OverlayError::EmptySource
    );
    assert_eq!(
        set.add(SectorOverlay::new(4..4, vec![1], "empty target"))
            .unwrap_err(),
        OverlayError::EmptyTarget
    );
    assert_eq!(
        set.add(SectorOverlay::new(8..24, vec![1], "past the end"))
            .unwrap_err(),
        OverlayError::OutsideImage {
            end: 24,
            image_size: 16
        }
    );
    assert!(set.is_empty());

    set.add(SectorOverlay::new(0..4, vec![1], "ok")).unwrap();
    assert_eq!(
        set.set_image_size(Some(2)).unwrap_err(),
        OverlayError::OutsideImage {
            end: 4,
            image_size: 2
        }
    );
    assert_eq!(set.image_size(), Some(16));
}

#[test]
fn redirect_maps_virtual_offsets_into_the_source() {
    let mut set = OverlaySet::new();
    set.add(SectorOverlay::new(
        10..14,
        vec![0xA, 0xB, 0xC, 0xD],
        "patch",
    ))
    .unwrap();
    assert_eq!(set.redirect(9), None);
    assert_eq!(set.redirect(10), Some((0, 0)));
    assert_eq!(set.redirect(13), Some((0, 3)));
    assert_eq!(set.redirect(14), None);

    // A source shorter than its target has no byte for the tail.
    let mut short = OverlaySet::new();
    short
        .add(SectorOverlay::new(0..4, vec![1, 2], "short"))
        .unwrap();
    assert_eq!(short.redirect(1), Some((0, 1)));
    assert_eq!(short.redirect(2), None);
}

#[test]
fn remove_returns_the_overlay_and_shifts_indices() {
    let mut set = OverlaySet::new();
    set.add(SectorOverlay::new(0..2, vec![1], "a")).unwrap();
    set.add(SectorOverlay::new(2..4, vec![2], "b")).unwrap();
    let removed = set.remove(0).unwrap();
    assert_eq!(removed.label, "a");
    assert_eq!(set.overlays()[0].label, "b");
    assert!(set.remove(5).is_none());
}

#[test]
fn empty_set_round_trips_the_base() {
    let set = OverlaySet::new();
    let base = b"no overlays here";
    assert_eq!(set.apply(base), base.to_vec());
}

#[test]
fn compose_merges_sets_and_rejects_cross_overlaps() {
    let mut first = OverlaySet::with_image_size(16);
    first.add(SectorOverlay::new(0..4, vec![1], "a")).unwrap();
    let mut second = OverlaySet::with_image_size(32);
    second
        .add(SectorOverlay::new(16..20, vec![2], "b"))
        .unwrap();

    let combined = first.compose(&second).unwrap();
    assert_eq!(combined.len(), 2);
    assert_eq!(combined.image_size(), Some(32));
    assert_eq!(first.len(), 1, "the originals stay unchanged");
    assert_eq!(second.len(), 1);

    let mut clash = OverlaySet::new();
    clash.add(SectorOverlay::new(2..6, vec![3], "c")).unwrap();
    assert_eq!(
        first.compose(&clash).unwrap_err(),
        OverlayError::Overlap { index: 0 }
    );
}

#[test]
fn from_file_reads_a_sector_file() {
    let path = temp_path("sector");
    std::fs::write(&path, [0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
    let set = OverlaySet::from_file(&path, 4..8).unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(
        set.overlays()[0].label,
        path.file_name().unwrap().to_string_lossy()
    );
    let patched = set.apply(&[0u8; 8]);
    assert_eq!(patched[4..], [0xDE, 0xAD, 0xBE, 0xEF]);

    // An empty sector file is refused.
    std::fs::write(&path, []).unwrap();
    let error = OverlaySet::from_file(&path, 0..4).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn compose_keeps_size_invariant_when_one_side_unbounded() {
    // A has no image size but an overlay far out.
    let mut a = OverlaySet::new();
    a.add(SectorOverlay::new(100..200, vec![1u8; 100], "far"))
        .unwrap();
    // B has a small image size and no overlays.
    let b = OverlaySet::with_image_size(50);

    let composed = a.compose(&b).unwrap();
    // The composed set must not claim an image size that its own overlays violate.
    if let Some(size) = composed.image_size() {
        for o in composed.overlays() {
            assert!(
                o.target.end <= size,
                "overlay ends at {} past image_size {}",
                o.target.end,
                size
            );
        }
    }
    assert_eq!(composed.overlays().len(), 1);

    // Composing in the other direction must not spuriously reject an overlay
    // that was already accepted.
    let composed2 = b.compose(&a).unwrap();
    assert_eq!(composed2.overlays().len(), 1);
    if let Some(size) = composed2.image_size() {
        for o in composed2.overlays() {
            assert!(o.target.end <= size);
        }
    }
}
