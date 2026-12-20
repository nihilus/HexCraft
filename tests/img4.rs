//! IMG4 and IM4P containers around stored, complzss and LZFSE payloads.
//! The containers are built the way `tests/data/macho/make.py` builds its
//! samples; the payloads are hand-encoded literal streams.

use hexcraft::img4::{self, Compression, Img4Error, MAX_UNPACKED_BYTES};

fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if contents.len() < 0x80 {
        out.push(contents.len() as u8);
    } else {
        let digits = (usize::BITS - contents.len().leading_zeros() + 7) / 8;
        out.push(0x80 | digits as u8);
        out.extend_from_slice(&contents.len().to_be_bytes()[8 - digits as usize..]);
    }
    out.extend_from_slice(contents);
    out
}

fn im4p(kind: &str, description: &str, payload: &[u8], keys: Option<&[u8]>) -> Vec<u8> {
    let mut fields = der(0x16, b"IM4P");
    fields.extend(der(0x16, kind.as_bytes()));
    fields.extend(der(0x16, description.as_bytes()));
    fields.extend(der(0x04, payload));
    if let Some(keys) = keys {
        fields.extend(der(0x04, keys));
    }
    der(0x30, &fields)
}

fn img4(kind: &str, description: &str, payload: &[u8]) -> Vec<u8> {
    let inner = der(0x30, &der(0x16, b"IM4M"));
    let manifest = der(0xA0, &inner);
    let mut fields = der(0x16, b"IMG4");
    fields.extend(im4p(kind, description, payload, None));
    fields.extend(manifest);
    der(0x30, &fields)
}

/// An LZFSE stream of uncompressed blocks: `bvx-`, a little-endian count and
/// the literal bytes, closed by the `bvx$` end-of-stream block.
fn lzfse_raw(chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend_from_slice(b"bvx-");
        out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(b"bvx$");
    out
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    b << 16 | a
}

/// A `complzss` file whose compressed data is `packed`, unpacking to `raw`.
fn complzss(raw: &[u8], packed: &[u8]) -> Vec<u8> {
    let mut out = b"complzss".to_vec();
    out.extend(adler32(raw).to_be_bytes());
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend((packed.len() as u32).to_be_bytes());
    out.resize(0x180, 0);
    out.extend_from_slice(packed);
    out
}

/// LZSS literals only: one flag byte with a 1 bit per literal, per eight.
fn lzss_literals(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for group in raw.chunks(8) {
        out.push(((1u16 << group.len()) - 1) as u8);
        out.extend_from_slice(group);
    }
    out
}

#[test]
fn stored_payload_types_pass_through() {
    for kind in ["krnl", "rkrn", "rdtr", "ssh", "ibec", "ibss"] {
        let payload: Vec<u8> = (0..300u32).map(|value| (value % 251) as u8).collect();
        let bytes = im4p(kind, "stored image", &payload, None);
        let image = img4::parse(&bytes).unwrap();
        assert_eq!(image.container, Some("IM4P"), "{kind}");
        assert_eq!(image.kind, kind);
        assert_eq!(image.description, "stored image");
        assert_eq!(image.compression, Compression::None);
        assert!(!image.encrypted);
        assert_eq!(image.payload, payload.as_slice(), "{kind}");
        assert_eq!(image.unpack(), Err(Img4Error::NotCompressed), "{kind}");
    }
}

#[test]
fn lzfse_kernelcache_payloads_unpack() {
    let plain: Vec<u8> = (0..5000u32).map(|value| (value * 7 % 253) as u8).collect();
    for (bytes, container) in [
        (
            im4p("krnl", "test kernel", &lzfse_raw(&[&plain]), None),
            Some("IM4P"),
        ),
        (
            img4(
                "rkrn",
                "recovery kernel",
                &lzfse_raw(&[&plain[..100], &plain[100..]]),
            ),
            Some("IMG4"),
        ),
        (lzfse_raw(&[&plain]), None),
    ] {
        let image = img4::parse(&bytes).unwrap();
        assert_eq!(image.container, container);
        assert_eq!(image.compression, Compression::Lzfse);
        assert_eq!(image.unpack().unwrap(), plain, "{container:?}");
    }
    let bytes = im4p("krnl", "test kernel", &lzfse_raw(&[&plain]), None);
    let image = img4::parse(&bytes).unwrap();
    assert_eq!(
        (image.kind.as_str(), image.description.as_str()),
        ("krnl", "test kernel")
    );
}

#[test]
fn an_empty_lzfse_stream_unpacks_to_nothing() {
    for bytes in [b"bvx$".to_vec(), im4p("rkrn", "empty", b"bvx$", None)] {
        let image = img4::parse(&bytes).unwrap();
        assert_eq!(image.compression, Compression::Lzfse);
        assert_eq!(image.unpack(), Ok(Vec::new()));
    }
}

#[test]
fn complzss_kernelcache_payloads_unpack() {
    let plain: Vec<u8> = (0..5000u32).map(|value| (value * 11 % 241) as u8).collect();
    let packed = complzss(&plain, &lzss_literals(&plain));
    for (bytes, container) in [
        (im4p("krnl", "old kernel", &packed, None), Some("IM4P")),
        (img4("krnl", "old kernel", &packed), Some("IMG4")),
        (packed.clone(), None),
    ] {
        let image = img4::parse(&bytes).unwrap();
        assert_eq!(image.container, container);
        assert_eq!(image.compression, Compression::Lzss);
        assert_eq!(image.compression.name(), "LZSS");
        assert_eq!(image.unpack().unwrap(), plain, "{container:?}");
    }
}

#[test]
fn lzss_back_references_expand() {
    // Three literals, then a match of nine bytes at the first literal: the
    // ring starts at 4096 - 18 filled with spaces, so "abc" sits at 4078.
    let packed = [0x07, b'a', b'b', b'c', 0xEE, 0xF6];
    let file = complzss(b"abcabcabcabc", &packed);
    let bytes = im4p("krnl", "match", &file, None);
    let image = img4::parse(&bytes).unwrap();
    assert_eq!(image.unpack().unwrap(), b"abcabcabcabc");
}

#[test]
fn encrypted_payloads_are_reported_not_unpacked() {
    let payload = [0xABu8; 64];
    let bytes = im4p("krnl", "locked", &payload, Some(b"\x30\x00"));
    let image = img4::parse(&bytes).unwrap();
    assert!(image.encrypted);
    assert_eq!(image.compression, Compression::None);
    assert_eq!(image.payload, payload.as_slice());
    assert_eq!(image.unpack(), Err(Img4Error::Encrypted));
}

#[test]
fn damaged_lzfse_streams_are_refused() {
    // A raw block that promises twenty literals and holds five.
    let mut truncated = b"bvx-".to_vec();
    truncated.extend(20u32.to_le_bytes());
    truncated.extend_from_slice(b"short");
    truncated.extend_from_slice(b"bvx$");
    // A whole raw block with no end-of-stream block after it.
    let mut unterminated = b"bvx-".to_vec();
    unterminated.extend(5u32.to_le_bytes());
    unterminated.extend_from_slice(b"short");
    for payload in [truncated, unterminated] {
        let bytes = im4p("krnl", "damaged", &payload, None);
        let image = img4::parse(&bytes).unwrap();
        assert_eq!(image.compression, Compression::Lzfse);
        assert!(
            matches!(image.unpack(), Err(Img4Error::Corrupt(_))),
            "{payload:?}"
        );
    }
}

#[test]
fn damaged_complzss_files_are_refused() {
    let plain = b"kernelcache bytes";
    let good = complzss(plain, &lzss_literals(plain));
    // A wrong checksum in the header.
    let mut bad_checksum = good.clone();
    bad_checksum[8] ^= 1;
    // A packed size the file does not hold.
    let mut bad_size = good.clone();
    bad_size[16..20].copy_from_slice(&100_000u32.to_be_bytes());
    // A literal the checksum was not taken over.
    let mut bad_literal = good.clone();
    let at = 0x180 + 1;
    bad_literal[at] ^= 1;
    for bytes in [bad_checksum, bad_size, bad_literal] {
        let image = img4::parse(&bytes).unwrap();
        assert!(
            matches!(image.unpack(), Err(Img4Error::Corrupt(_))),
            "{bytes:02x?}"
        );
    }
}

#[test]
fn an_oversized_complzss_header_is_too_large() {
    let mut file = b"complzss".to_vec();
    file.extend(1u32.to_be_bytes());
    file.extend(((MAX_UNPACKED_BYTES + 1) as u32).to_be_bytes());
    file.extend(0u32.to_be_bytes());
    let image = img4::parse(&file).unwrap();
    assert_eq!(image.unpack(), Err(Img4Error::TooLarge));
}

#[test]
fn damaged_containers_do_not_parse() {
    let good = im4p("krnl", "test kernel", b"payload", None);
    let mut truncated = good.clone();
    truncated.truncate(good.len() - 3);
    let mut huge_length = good.clone();
    huge_length[1] = 0x84;
    huge_length.splice(2..2, [0xFF, 0xFF]);
    let wrong_payload = {
        let mut fields = der(0x16, b"IMG4");
        fields.extend(der(0x16, b"IM4M"));
        der(0x30, &fields)
    };
    for bytes in [
        truncated,
        huge_length,
        wrong_payload,
        Vec::new(),
        b"not a container".to_vec(),
    ] {
        assert_eq!(img4::parse(&bytes), None, "{bytes:02x?}");
    }
}

#[test]
fn long_payloads_use_long_form_lengths() {
    let plain: Vec<u8> = (0..70_000u32).map(|value| (value % 509) as u8).collect();
    let bytes = im4p("krnl", "big", &lzfse_raw(&[&plain]), None);
    let image = img4::parse(&bytes).unwrap();
    assert_eq!(image.unpack().unwrap(), plain);
}
