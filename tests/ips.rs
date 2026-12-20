//! Tests for IPS and IPS32 patch export.

use hexcraft::ips::{IpsError, PatchFormat, create_patch};

/// Apply a patch as patchers do: records in order, the file growing with
/// zeros, then the optional IPS truncation length.
fn apply(original: &[u8], patch: &[u8], format: PatchFormat) -> Vec<u8> {
    let (header, end, width): (&[u8], &[u8], usize) = match format {
        PatchFormat::Ips => (b"PATCH", b"EOF", 3),
        PatchFormat::Ips32 => (b"IPS32", b"EEOF", 4),
    };
    assert!(patch.starts_with(header));
    let number = |bytes: &[u8]| {
        bytes
            .iter()
            .fold(0usize, |value, &byte| value << 8 | byte as usize)
    };
    let mut out = original.to_vec();
    let mut at = header.len();
    loop {
        if &patch[at..at + end.len()] == end {
            let rest = &patch[at + end.len()..];
            if !rest.is_empty() {
                assert_eq!(rest.len(), 3);
                out.truncate(number(rest));
            }
            return out;
        }
        let offset = number(&patch[at..at + width]);
        at += width;
        let len = number(&patch[at..at + 2]);
        at += 2;
        assert_ne!(len, 0, "no run-length records are written");
        if out.len() < offset + len {
            out.resize(offset + len, 0);
        }
        out[offset..offset + len].copy_from_slice(&patch[at..at + len]);
        at += len;
    }
}

fn round_trip(original: &[u8], modified: &[u8], format: PatchFormat) -> Vec<u8> {
    let patch = create_patch(original, modified, format).unwrap();
    assert_eq!(apply(original, &patch, format), modified);
    patch
}

#[test]
fn one_changed_byte_is_one_record() {
    let patch = round_trip(b"AAAAAAAA", b"AABAAAAA", PatchFormat::Ips);
    assert_eq!(patch, b"PATCH\x00\x00\x02\x00\x01BEOF");
    let patch = round_trip(b"AAAAAAAA", b"AABAAAAA", PatchFormat::Ips32);
    assert_eq!(patch, b"IPS32\x00\x00\x00\x02\x00\x01BEEOF");
}

#[test]
fn identical_files_make_an_empty_patch() {
    assert_eq!(
        create_patch(b"same", b"same", PatchFormat::Ips).unwrap(),
        b"PATCHEOF"
    );
}

#[test]
fn a_longer_file_appends_and_a_shorter_one_truncates() {
    round_trip(b"abc", b"abcdef", PatchFormat::Ips);
    round_trip(b"abc", b"abc\0\0", PatchFormat::Ips);
    let patch = round_trip(b"abcdef", b"aXc", PatchFormat::Ips);
    assert!(patch.ends_with(b"EOF\x00\x00\x03"));
    assert_eq!(
        create_patch(b"abcdef", b"abc", PatchFormat::Ips32),
        Err(IpsError::CannotTruncate)
    );
}

#[test]
fn long_runs_are_split_into_records_of_at_most_65535_bytes() {
    let original = vec![0u8; 200_000];
    let modified = vec![1u8; 200_000];
    let patch = round_trip(&original, &modified, PatchFormat::Ips);
    assert_eq!(patch.len(), 5 + 4 * 5 + 200_000 + 3);
}

#[test]
fn no_record_starts_at_the_offset_that_reads_as_end_of_patch() {
    const EOF_OFFSET: usize = 0x45_4F46;
    let original = vec![0u8; EOF_OFFSET + 2];
    let mut modified = original.clone();
    modified[EOF_OFFSET] = 7;
    let patch = round_trip(&original, &modified, PatchFormat::Ips);
    assert_eq!(patch, b"PATCH\x45\x4f\x45\x00\x02\x00\x07EOF");

    // A run split just at that offset.
    let mut modified = original.clone();
    modified[EOF_OFFSET - 0xFFFF..].fill(1);
    round_trip(&original, &modified, PatchFormat::Ips);
}

#[test]
fn ips_cannot_address_past_24_bits() {
    let original = vec![0u8; 0x0100_0002];
    let mut modified = original.clone();
    modified[0x0100_0001] = 1;
    assert_eq!(
        create_patch(&original, &modified, PatchFormat::Ips),
        Err(IpsError::OffsetTooLarge {
            offset: 0x0100_0001
        })
    );
    round_trip(&original, &modified, PatchFormat::Ips32);
}
