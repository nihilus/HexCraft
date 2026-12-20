//! Tests for the steganography heuristics.
//!
//! Samples are crafted in memory so each test states exactly which heuristic
//! it exercises: deterministic findings are asserted by offset and kind, the
//! statistical ones only by kind and confidence.

use hexcraft::stegano::{
    Confidence, Finding, FindingKind, analyze, bit_plane_entropy, entropy, extract_lsb,
    lsb_analysis, lsb_bit_planes, lsb_entropy, payload_lsb,
};

fn find(findings: &[Finding], kind: FindingKind) -> Option<&Finding> {
    findings.iter().find(|finding| finding.kind == kind)
}

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|finding| finding.kind).collect()
}

// ---------------------------------------------------------------------------
// Sample builders
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn png_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    let mut crc_input = kind.to_vec();
    crc_input.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    out
}

/// A small PNG; `extra` chunks are inserted between IDAT and IEND.
fn png(extra: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend_from_slice(&png_chunk(
        b"IHDR",
        &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0],
    ));
    out.extend_from_slice(&png_chunk(
        b"IDAT",
        &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
    ));
    for (kind, payload) in extra {
        out.extend_from_slice(&png_chunk(kind, payload));
    }
    out.extend_from_slice(&png_chunk(b"IEND", &[]));
    out
}

fn jpeg_with_comment(comment: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    out.extend_from_slice(&[0xFF, 0xFE]);
    out.extend_from_slice(&((comment.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(comment);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// A minimal stored ZIP archive with one file.
fn zip_stored(name: &str, content: &[u8]) -> Vec<u8> {
    let name = name.as_bytes();
    let crc = crc32(content);
    let size = content.len() as u32;
    let mut out = Vec::new();

    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    out.extend_from_slice(&0u16.to_le_bytes()); // time
    out.extend_from_slice(&0u16.to_le_bytes()); // date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra length
    out.extend_from_slice(name);
    out.extend_from_slice(content);

    let cd_offset = out.len();
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method
    out.extend_from_slice(&0u16.to_le_bytes()); // time
    out.extend_from_slice(&0u16.to_le_bytes()); // date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
    out.extend_from_slice(&0u32.to_le_bytes()); // external attributes
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name);
    let cd_size = out.len() - cd_offset;

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // this disk
    out.extend_from_slice(&0u16.to_le_bytes()); // central directory disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries here
    out.extend_from_slice(&1u16.to_le_bytes()); // entries total
    out.extend_from_slice(&(cd_size as u32).to_le_bytes());
    out.extend_from_slice(&(cd_offset as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length
    out
}

/// A minimal 1x1 GIF with an image and a trailer.
fn minimal_gif() -> Vec<u8> {
    let mut out = b"GIF89a".to_vec();
    out.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0]); // logical screen descriptor
    out.push(0x2C); // image descriptor
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0, 0]);
    out.push(0x02); // LZW minimum code size
    out.extend_from_slice(&[0x02, 0x44, 0x01, 0x00]); // data sub-block and terminator
    out.push(0x3B); // trailer
    out
}

fn bmp(declared_size: u32, pixel_bytes: usize) -> Vec<u8> {
    let mut out = vec![0u8; 54 + pixel_bytes];
    out[0] = b'B';
    out[1] = b'M';
    out[2..6].copy_from_slice(&declared_size.to_le_bytes());
    out[10..14].copy_from_slice(&54u32.to_le_bytes()); // pixel data offset
    out[14..18].copy_from_slice(&40u32.to_le_bytes()); // DIB header size
    out[18..22].copy_from_slice(&10i32.to_le_bytes()); // width
    out[22..26].copy_from_slice(&10i32.to_le_bytes()); // height
    out[26..28].copy_from_slice(&1u16.to_le_bytes()); // planes
    out[28..30].copy_from_slice(&24u16.to_le_bytes()); // bits per pixel
    for (index, byte) in out[54..].iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    out
}

/// Zero-width encoded text: zero-width space is 0, zero-width non-joiner is 1.
fn zero_width_bits(message: &str) -> String {
    message
        .bytes()
        .flat_map(|byte| {
            (0..8).rev().map(move |bit| {
                if (byte >> bit) & 1 == 1 {
                    '\u{200C}'
                } else {
                    '\u{200B}'
                }
            })
        })
        .collect()
}

/// Unicode tag characters spelling `message`.
fn tag_text(message: &str) -> String {
    message
        .chars()
        .map(|character| char::from_u32(0xE0000 + character as u32).unwrap())
        .collect()
}

/// A 64x64 8-bit image whose value histogram is strongly skewed: every value
/// is even, so each `(2k, 2k+1)` pair has one full count and one empty count.
fn synthetic_image() -> Vec<u8> {
    (0..4096)
        .map(|index| (((index * 37) % 128) * 2) as u8)
        .collect()
}

/// The same image with LSBs replaced by a balanced bit sequence: each value
/// occurs 32 times and the flipping pattern splits every pair 16/16.
fn lsb_embedded(clean: &[u8]) -> Vec<u8> {
    clean
        .iter()
        .enumerate()
        .map(|(index, &byte)| byte ^ ((index / 128) % 2) as u8)
        .collect()
}

/// A minimal mono 8-bit PCM WAV holding `samples`.
fn wav(samples: &[u8]) -> Vec<u8> {
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&0u32.to_le_bytes()); // size, filled below
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&8000u32.to_le_bytes()); // sample rate
    out.extend_from_slice(&8000u32.to_le_bytes()); // byte rate
    out.extend_from_slice(&1u16.to_le_bytes()); // block align
    out.extend_from_slice(&8u16.to_le_bytes()); // bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(samples.len() as u32).to_le_bytes());
    out.extend_from_slice(samples);
    let riff_size = (out.len() - 8) as u32;
    out[4..8].copy_from_slice(&riff_size.to_le_bytes());
    out
}

/// A minimal AIFF with one SSND chunk holding `samples`.
fn aiff(samples: &[u8]) -> Vec<u8> {
    let mut out = b"FORM".to_vec();
    out.extend_from_slice(&0u32.to_be_bytes()); // size, filled below
    out.extend_from_slice(b"AIFF");
    out.extend_from_slice(b"COMM");
    out.extend_from_slice(&18u32.to_be_bytes());
    out.extend_from_slice(&[0; 18]);
    out.extend_from_slice(b"SSND");
    out.extend_from_slice(&((8 + samples.len()) as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // offset
    out.extend_from_slice(&0u32.to_be_bytes()); // block size
    out.extend_from_slice(samples);
    if samples.len() % 2 == 1 {
        out.push(0);
    }
    let form_size = (out.len() - 8) as u32;
    out[4..8].copy_from_slice(&form_size.to_be_bytes());
    out
}

/// A minimal Sun/NeXT AU with 8-bit linear samples.
fn au(samples: &[u8]) -> Vec<u8> {
    let mut out = b".snd".to_vec();
    out.extend_from_slice(&24u32.to_be_bytes()); // data offset
    out.extend_from_slice(&(samples.len() as u32).to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes()); // encoding: 8-bit linear
    out.extend_from_slice(&8000u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(samples);
    out
}

/// A BMP whose pixel array is `pixels`.
fn bmp_with_pixels(pixels: &[u8]) -> Vec<u8> {
    let mut out = bmp(54 + pixels.len() as u32, pixels.len());
    out[54..].copy_from_slice(pixels);
    out
}

// ---------------------------------------------------------------------------
// Trailing data and archives
// ---------------------------------------------------------------------------

#[test]
fn png_with_appended_data_reports_trailing_and_embedded_archive() {
    let clean = png(&[]);
    let mut data = clean.clone();
    let mut appended = b"PK\x03\x04".to_vec();
    appended.extend(std::iter::repeat_n(0xABu8, 496));
    data.extend_from_slice(&appended);

    let findings = analyze(&data);
    assert_eq!(
        kinds(&findings),
        vec![FindingKind::TrailingData, FindingKind::EmbeddedArchive]
    );
    let trailing = find(&findings, FindingKind::TrailingData).unwrap();
    assert_eq!(trailing.offset, clean.len());
    assert_eq!(trailing.length, 500);
    assert_eq!(trailing.confidence, Confidence::High);
    assert_eq!(trailing.detail("format"), Some("PNG"));
    let embedded = find(&findings, FindingKind::EmbeddedArchive).unwrap();
    assert_eq!(embedded.offset, clean.len());
    assert_eq!(embedded.detail("signature"), Some("ZIP"));
    // The PK blob is only a header, not a complete archive.
    assert!(find(&findings, FindingKind::AppendedArchive).is_none());
}

#[test]
fn jpeg_with_long_comment_and_appended_zip() {
    let jpeg = jpeg_with_comment(&vec![b'A'; 600]);
    let zip = zip_stored("a", b"hello");
    let mut data = jpeg.clone();
    data.extend_from_slice(&zip);

    let findings = analyze(&data);
    assert_eq!(
        kinds(&findings),
        vec![
            FindingKind::SuspiciousMetadata,
            FindingKind::TrailingData,
            FindingKind::AppendedArchive,
            FindingKind::Polyglot,
            FindingKind::EmbeddedArchive,
        ]
    );
    let comment = find(&findings, FindingKind::SuspiciousMetadata).unwrap();
    assert_eq!(comment.offset, 2);
    assert_eq!(comment.length, 2 + 2 + 600);
    let trailing = find(&findings, FindingKind::TrailingData).unwrap();
    assert_eq!(trailing.offset, jpeg.len());
    assert_eq!(trailing.length, zip.len());
    let appended = find(&findings, FindingKind::AppendedArchive).unwrap();
    assert_eq!(appended.offset, jpeg.len());
    let polyglot = find(&findings, FindingKind::Polyglot).unwrap();
    assert_eq!(polyglot.offset, jpeg.len());
    // Sorted by offset, then kind.
    assert!(
        findings
            .windows(2)
            .all(|pair| (pair[0].offset, pair[0].kind) <= (pair[1].offset, pair[1].kind))
    );
}

#[test]
fn gif_zip_polyglot_is_reported() {
    let gif = minimal_gif();
    let zip = zip_stored("a", b"hello");
    let mut data = gif.clone();
    data.extend_from_slice(&zip);

    let findings = analyze(&data);
    assert_eq!(
        kinds(&findings),
        vec![
            FindingKind::TrailingData,
            FindingKind::AppendedArchive,
            FindingKind::Polyglot,
            FindingKind::EmbeddedArchive,
        ]
    );
    let polyglot = find(&findings, FindingKind::Polyglot).unwrap();
    assert_eq!(polyglot.offset, gif.len());
    assert_eq!(polyglot.detail("first"), Some("GIF"));
    assert_eq!(polyglot.detail("second"), Some("ZIP"));
    let appended = find(&findings, FindingKind::AppendedArchive).unwrap();
    assert_eq!(appended.offset, gif.len());
}

// ---------------------------------------------------------------------------
// Declared sizes
// ---------------------------------------------------------------------------

#[test]
fn bmp_declared_size_smaller_than_file() {
    let data = bmp(54, 300);
    let findings = analyze(&data);
    assert_eq!(
        kinds(&findings),
        vec![FindingKind::SizeMismatch, FindingKind::TrailingData]
    );
    let mismatch = find(&findings, FindingKind::SizeMismatch).unwrap();
    assert_eq!(mismatch.offset, 2);
    assert_eq!(mismatch.length, 4);
    assert_eq!(mismatch.detail("declared"), Some("54"));
    assert_eq!(mismatch.detail("actual"), Some("354"));
    let trailing = find(&findings, FindingKind::TrailingData).unwrap();
    assert_eq!(trailing.offset, 54);
    assert_eq!(trailing.length, 300);
}

#[test]
fn riff_declared_size_smaller_than_file() {
    let mut data = b"RIFF".to_vec();
    data.extend_from_slice(&4u32.to_le_bytes()); // four bytes after the size field
    data.extend_from_slice(b"WAVE");
    data.extend_from_slice(b"junkjunk");
    let findings = analyze(&data);
    assert_eq!(
        kinds(&findings),
        vec![FindingKind::SizeMismatch, FindingKind::TrailingData]
    );
    let mismatch = find(&findings, FindingKind::SizeMismatch).unwrap();
    assert_eq!(mismatch.offset, 4);
    let trailing = find(&findings, FindingKind::TrailingData).unwrap();
    assert_eq!(trailing.offset, 12);
    assert_eq!(trailing.length, 8);
}

// ---------------------------------------------------------------------------
// Hidden text
// ---------------------------------------------------------------------------

#[test]
fn zero_width_text_is_decoded() {
    let text = format!("Hello {} world", zero_width_bits("HI"));
    let findings = analyze(text.as_bytes());
    assert_eq!(kinds(&findings), vec![FindingKind::ZeroWidthText]);
    let finding = find(&findings, FindingKind::ZeroWidthText).unwrap();
    assert_eq!(finding.offset, 6);
    assert_eq!(finding.length, 16 * 3);
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.detail("message"), Some("HI"));
}

#[test]
fn unicode_tag_characters_are_decoded() {
    let text = format!("text {}", tag_text("OK"));
    let findings = analyze(text.as_bytes());
    assert_eq!(kinds(&findings), vec![FindingKind::ZeroWidthText]);
    let finding = find(&findings, FindingKind::ZeroWidthText).unwrap();
    assert_eq!(finding.offset, 5);
    assert_eq!(finding.length, 8);
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.detail("message"), Some("OK"));
}

#[test]
fn whitespace_encoded_text_is_decoded() {
    let mut text = String::new();
    for byte in b"HI" {
        for bit in (0..8).rev() {
            text.push('x');
            text.push(if (byte >> bit) & 1 == 1 { '\t' } else { ' ' });
            text.push('\n');
        }
    }
    let findings = analyze(text.as_bytes());
    assert_eq!(kinds(&findings), vec![FindingKind::WhitespaceText]);
    let finding = find(&findings, FindingKind::WhitespaceText).unwrap();
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.detail("message"), Some("HI"));
}

// ---------------------------------------------------------------------------
// LSB analysis
// ---------------------------------------------------------------------------

#[test]
fn chi_square_distinguishes_lsb_embedding() {
    let clean = synthetic_image();
    let embedded = lsb_embedded(&clean);

    let clean_stats = lsb_analysis(&clean);
    let embedded_stats = lsb_analysis(&embedded);
    assert!(
        clean_stats.p_value < 1e-6,
        "clean p = {}",
        clean_stats.p_value
    );
    assert!(
        embedded_stats.p_value > 0.99,
        "embedded p = {}",
        embedded_stats.p_value
    );

    assert!(find(&analyze(&clean), FindingKind::LsbAnomaly).is_none());
    let findings = analyze(&embedded);
    assert_eq!(kinds(&findings), vec![FindingKind::LsbAnomaly]);
    let anomaly = find(&findings, FindingKind::LsbAnomaly).unwrap();
    assert_eq!(anomaly.confidence, Confidence::High);
    assert_eq!(anomaly.offset, 0);
}

#[test]
fn lsb_helpers_expose_bit_planes() {
    assert_eq!(extract_lsb(&[0b0000_0001, 0b0000_0010], 0), vec![1, 0]);
    assert_eq!(extract_lsb(&[0b1000_0000], 7), vec![1]);
    assert!(extract_lsb(&[0xFF], 8).is_empty());
    let planes = lsb_bit_planes(&[0b1010_1010]);
    for (bit, plane) in planes.iter().enumerate() {
        assert_eq!(plane, &vec![(0b1010_1010u8 >> bit) & 1]);
    }
}

// ---------------------------------------------------------------------------
// Entropy
// ---------------------------------------------------------------------------

#[test]
fn entropy_measures_shannon_information() {
    assert_eq!(entropy(&[]), 0.0);
    assert_eq!(entropy(&[0u8; 1024]), 0.0);
    assert!((entropy(&[0, 1, 0, 1]) - 1.0).abs() < 1e-9);
    let uniform: Vec<u8> = (0..=255).collect();
    assert!((entropy(&uniform) - 8.0).abs() < 1e-9);
}

// ---------------------------------------------------------------------------
// Structure oddities
// ---------------------------------------------------------------------------

#[test]
fn png_chunk_after_iend_is_a_multiple_end_marker() {
    let clean = png(&[]);
    let mut data = clean.clone();
    data.extend_from_slice(&png_chunk(b"IDAT", &[1, 2, 3, 4]));

    let findings = analyze(&data);
    let marker = find(&findings, FindingKind::MultipleEndMarkers).unwrap();
    assert_eq!(marker.offset, clean.len());
    assert_eq!(marker.length, 12 + 4);
    assert_eq!(marker.confidence, Confidence::High);
    assert_eq!(marker.detail("chunk"), Some("IDAT"));
    let trailing = find(&findings, FindingKind::TrailingData).unwrap();
    assert_eq!(trailing.offset, clean.len());
    assert_eq!(trailing.length, 12 + 4);
}

#[test]
fn png_binary_text_chunk_is_suspicious_metadata() {
    let payload = b"Comment\0\x01\x02\x03\x04\x05";
    let data = png(&[(b"tEXt", payload)]);
    let findings = analyze(&data);
    let finding = find(&findings, FindingKind::SuspiciousMetadata).unwrap();
    // Extra chunks sit just before the 12-byte IEND chunk.
    assert_eq!(finding.offset, png(&[]).len() - 12);
    assert_eq!(finding.confidence, Confidence::Medium);
    assert_eq!(finding.detail("chunk"), Some("tEXt"));
}

// ---------------------------------------------------------------------------
// False positives and hostile input
// ---------------------------------------------------------------------------

#[test]
fn clean_files_produce_no_high_confidence_findings() {
    let samples: Vec<(&str, Vec<u8>)> = vec![
        ("png", png(&[])),
        ("jpeg", vec![0xFF, 0xD8, 0xFF, 0xD9]),
        ("gif", minimal_gif()),
        ("zip", zip_stored("a", b"hello")),
    ];
    for (name, data) in samples {
        let findings = analyze(&data);
        assert!(
            findings
                .iter()
                .all(|finding| finding.confidence != Confidence::High),
            "{name}: {findings:?}"
        );
    }
    assert!(analyze(b"hello world\nsecond line\n").is_empty());
}

#[test]
fn hostile_inputs_do_not_panic() {
    let samples: &[&[u8]] = &[
        b"",
        b"\x89PNG\r\n\x1a\n",
        b"\xFF\xD8",
        b"GIF89a",
        b"BM",
        b"RIFF\xFF\xFF\xFF\xFFWAVE",
        b"PK\x03\x04",
        b"%PDF-",
        b"\x7FELF",
        b"MZ",
        b"\x1F\x8B",
        b"PK\x05\x06",
    ];
    for &sample in samples {
        let _ = analyze(sample);
    }

    let mut state = 0x1234_5678u32;
    let mut noise = vec![0u8; 8192];
    for byte in &mut noise {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    let _ = analyze(&noise);

    // Every truncation of a real container.
    let png = png(&[]);
    for end in 0..png.len() {
        let _ = analyze(&png[..end]);
    }
}

// ---------------------------------------------------------------------------
// LSB entropy and payloads
// ---------------------------------------------------------------------------

#[test]
fn bit_plane_entropy_measures_each_plane() {
    assert_eq!(bit_plane_entropy(&[], 0), 0.0);
    assert_eq!(bit_plane_entropy(&[0u8; 64], 0), 0.0);
    assert_eq!(bit_plane_entropy(&[0xFF; 64], 7), 0.0);
    assert_eq!(bit_plane_entropy(&[0, 1, 0, 1], 0), 1.0);
    assert_eq!(bit_plane_entropy(&[0, 2, 0, 2], 1), 1.0);
    assert_eq!(bit_plane_entropy(&[0, 1, 0, 1], 8), 0.0);
    assert_eq!(lsb_entropy(&[0, 1, 0, 1]), 1.0);
    assert_eq!(lsb_entropy(&[0xAA, 0xAA]), 0.0);
}

#[test]
fn bit_plane_entropy_samples_at_most_the_limit() {
    let limit = hexcraft::stegano::LSB_SCAN_BYTES;
    let mut data = vec![0u8; limit];
    data.extend((0..4096).map(|index| (index % 2) as u8));
    // Only the first LSB_SCAN_BYTES bytes are examined, all zero here.
    assert_eq!(lsb_entropy(&data), 0.0);
}

#[test]
fn payload_lsb_finds_image_and_audio_payloads() {
    let samples = synthetic_image();

    let wav_data = wav(&samples);
    let payloads = payload_lsb(&wav_data);
    assert_eq!(payloads.len(), 1, "{payloads:#?}");
    assert_eq!(payloads[0].kind, "WAV audio data");
    assert_eq!(payloads[0].offset, 44);
    assert_eq!(payloads[0].length, samples.len());
    assert!(payloads[0].raw);
    assert_eq!(payloads[0].samples, samples.len());
    assert_eq!(payloads[0].lsb_entropy, 0.0);
    assert_eq!(payloads[0].plane_entropy[0], 0.0);

    let bmp_data = bmp_with_pixels(&samples);
    let payloads = payload_lsb(&bmp_data);
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0].kind, "BMP pixel data");
    assert_eq!(payloads[0].offset, 54);
    assert_eq!(payloads[0].length, samples.len());
    assert!(payloads[0].raw);

    let aiff_data = aiff(&samples);
    let payloads = payload_lsb(&aiff_data);
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0].kind, "AIFF audio data");
    assert_eq!(payloads[0].offset, aiff_data.len() - samples.len());
    assert_eq!(payloads[0].length, samples.len());

    let au_data = au(&samples);
    let payloads = payload_lsb(&au_data);
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0].kind, "AU audio data");
    assert_eq!(payloads[0].offset, 24);
    assert_eq!(payloads[0].length, samples.len());
}

#[test]
fn wav_with_lsb_embedding_reports_the_payload_offset() {
    let clean = synthetic_image();
    let embedded = lsb_embedded(&clean);

    let findings = analyze(&wav(&embedded));
    let anomaly = find(&findings, FindingKind::LsbAnomaly).expect("anomaly");
    assert_eq!(anomaly.offset, 44);
    assert_eq!(anomaly.length, embedded.len());
    assert_eq!(anomaly.confidence, Confidence::High);
    assert_eq!(anomaly.detail("payload"), Some("WAV audio data"));
    assert_eq!(anomaly.detail("lsb_entropy"), Some("1.0000"));

    let findings = analyze(&wav(&clean));
    assert!(
        find(&findings, FindingKind::LsbAnomaly).is_none(),
        "{findings:?}"
    );
}

#[test]
fn bmp_with_lsb_embedding_reports_the_pixel_offset() {
    let clean = synthetic_image();
    let embedded = lsb_embedded(&clean);

    let findings = analyze(&bmp_with_pixels(&embedded));
    let anomaly = find(&findings, FindingKind::LsbAnomaly).expect("anomaly");
    assert_eq!(anomaly.offset, 54);
    assert_eq!(anomaly.detail("payload"), Some("BMP pixel data"));

    let findings = analyze(&bmp_with_pixels(&clean));
    assert!(
        find(&findings, FindingKind::LsbAnomaly).is_none(),
        "{findings:?}"
    );
}

#[test]
fn compressed_payloads_are_listed_but_not_flagged() {
    let idat = synthetic_image();
    let chunk = png_chunk(b"IDAT", &idat);
    let data = png(&[(b"IDAT", &idat)]);
    let payloads = payload_lsb(&data);
    assert_eq!(payloads.len(), 1, "{payloads:#?}");
    assert_eq!(payloads[0].kind, "PNG image data");
    assert!(!payloads[0].raw);
    assert_eq!(payloads[0].offset, png(&[]).len() - 12 + 8);
    assert_eq!(payloads[0].length, idat.len());
    assert_eq!(
        &data[payloads[0].offset..payloads[0].offset + chunk.len() - 12],
        idat.as_slice()
    );
    // Compressed data equalizes LSB pairs by nature, so it is not a finding.
    assert!(find(&analyze(&data), FindingKind::LsbAnomaly).is_none());
}

#[test]
fn payload_offsets_stay_in_bounds() {
    let samples = synthetic_image();
    for container in [
        wav(&samples),
        aiff(&samples),
        au(&samples),
        bmp_with_pixels(&samples),
    ] {
        for payload in payload_lsb(&container) {
            assert!(payload.offset < container.len());
            assert!(payload.offset + payload.length <= container.len());
            assert!(payload.samples <= payload.length);
        }
    }
}

#[test]
fn payload_parsers_tolerate_truncation_and_garbage() {
    let samples: Vec<u8> = (0..1024).map(|index| (index % 251) as u8).collect();
    for container in [
        wav(&samples),
        aiff(&samples),
        au(&samples),
        bmp_with_pixels(&samples),
    ] {
        for end in 0..container.len() {
            let _ = payload_lsb(&container[..end]);
        }
    }
    // Declared sizes far beyond the data are clamped, never trusted.
    let mut greedy_wav = wav(&samples);
    greedy_wav[40..44].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert!(
        payload_lsb(&greedy_wav)
            .iter()
            .all(|payload| { payload.offset + payload.length <= greedy_wav.len() })
    );
    let mut greedy_au = au(&samples);
    greedy_au[8..12].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    assert!(
        payload_lsb(&greedy_au)
            .iter()
            .all(|payload| { payload.offset + payload.length <= greedy_au.len() })
    );
}

// ---------------------------------------------------------------------------
// Trailing data and appended archives, per image format
// ---------------------------------------------------------------------------

fn image_samples() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("JPEG", jpeg_with_comment(b"")),
        ("PNG", png(&[])),
        ("GIF", minimal_gif()),
        ("BMP", bmp(70, 16)),
    ]
}

#[test]
fn trailing_data_after_every_image_eof_is_reported() {
    for (name, image) in image_samples() {
        let mut data = image.clone();
        data.extend_from_slice(&[0x5A; 64]);
        let findings = analyze(&data);
        let trailing = find(&findings, FindingKind::TrailingData)
            .unwrap_or_else(|| panic!("{name}: {findings:?}"));
        assert_eq!(trailing.offset, image.len(), "{name}");
        assert_eq!(trailing.length, 64, "{name}");
        assert_eq!(trailing.detail("format"), Some(name), "{name}");
    }
}

#[test]
fn appended_zip_after_every_image_is_reported() {
    let zip = zip_stored("a", b"hello");
    for (name, image) in image_samples() {
        let mut data = image.clone();
        data.extend_from_slice(&zip);
        let findings = analyze(&data);
        let embedded = find(&findings, FindingKind::EmbeddedArchive)
            .unwrap_or_else(|| panic!("{name}: {findings:?}"));
        assert_eq!(embedded.offset, image.len(), "{name}");
        assert_eq!(embedded.detail("signature"), Some("ZIP"), "{name}");
        let appended = find(&findings, FindingKind::AppendedArchive)
            .unwrap_or_else(|| panic!("{name}: {findings:?}"));
        assert_eq!(appended.offset, image.len(), "{name}");
        assert_eq!(appended.confidence, Confidence::Medium, "{name}");
    }
}

#[test]
fn truncated_zip_is_an_embedded_archive_but_not_a_complete_one() {
    let image = png(&[]);
    let mut zip = zip_stored("a", b"hello");
    zip.truncate(zip.len() - 10);
    let mut data = image.clone();
    data.extend_from_slice(&zip);
    let findings = analyze(&data);
    assert!(find(&findings, FindingKind::EmbeddedArchive).is_some());
    assert!(find(&findings, FindingKind::AppendedArchive).is_none());
}
