//! Tests for the PDF structure parser.

use hexcraft::checksums::{Algorithm, adler32};
use hexcraft::pdf::{
    FormFieldType, FormValue, Pdf, PdfCryptMethod, PdfEncryptError, PdfError, PdfFilterError,
    PdfRect, PdfStream, PdfValue, PdfWarning, SignatureDigest, XrefKind,
};

/// Build a PDF with a classic xref table. Returns the bytes and the offset
/// of the xref section, for chaining an incremental update.
fn build_pdf(version: &str, objects: &[&str], trailer_extra: &str) -> (Vec<u8>, u64) {
    let objects: Vec<&[u8]> = objects.iter().map(|body| body.as_bytes()).collect();
    build_pdf_objects(version, &objects, trailer_extra)
}

/// [`build_pdf`] for object bodies that are not text, such as stream data.
fn build_pdf_objects(version: &str, objects: &[&[u8]], trailer_extra: &str) -> (Vec<u8>, u64) {
    let mut out = Vec::new();
    out.extend_from_slice(format!("%PDF-{version}\n").as_bytes());
    out.extend_from_slice(b"%\xE2\xE3\xCF\xD3\n");
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len() as u64);
        out.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_offset = out.len() as u64;
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R {trailer_extra}>>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    (out, xref_offset)
}

/// A zlib stream (RFC 1950) around stored DEFLATE blocks, so a test can make
/// FlateDecode input without a compressor.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut chunks = data.chunks(0xffff).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let length = chunk.len() as u16;
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// Bytes of a hex fixture, ignoring whitespace.
fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("hex pair"), 16).expect("hex")
        })
        .collect()
}

/// Parse a one-object document whose object is a stream with `dict_extra`
/// and `data`, and return the stream.
fn stream_pdf(dict_extra: &str, data: &[u8]) -> PdfStream {
    let body = [
        format!("<< /Length {}{dict_extra} >>\nstream\n", data.len()).into_bytes(),
        data.to_vec(),
        b"\nendstream".to_vec(),
    ]
    .concat();
    let (bytes, _) = build_pdf_objects("1.4", &[&body], "");
    let pdf = Pdf::parse(&bytes).expect("one-stream PDF parses");
    pdf.objects()
        .iter()
        .find_map(|object| match &object.value {
            PdfValue::Stream(stream) => Some(stream.clone()),
            _ => None,
        })
        .expect("a stream object")
}

/// Append an incremental update section with new objects and a `/Prev`.
fn append_incremental_update(
    pdf: &mut Vec<u8>,
    first_number: u64,
    bodies: &[&str],
    trailer_extra: &str,
    prev: u64,
) {
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(pdf.len() as u64);
        pdf.extend_from_slice(
            format!("{} 0 obj\n{}\nendobj\n", first_number + index as u64, body).as_bytes(),
        );
    }
    let xref_offset = pdf.len() as u64;
    pdf.extend_from_slice(b"xref\n");
    pdf.extend_from_slice(format!("{first_number} {}\n", bodies.len()).as_bytes());
    for offset in &offsets {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< {trailer_extra} /Prev {prev} >>\nstartxref\n{xref_offset}\n%%EOF\n")
            .as_bytes(),
    );
}

/// A document with a page tree, streams with direct and indirect lengths,
/// an embedded file and an incremental update.
fn sample_document() -> Vec<u8> {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 6 0 R >> >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
        // The data itself contains `endstream`, so only the indirect /Length
        // can delimit it correctly.
        "<< /Length 5 0 R >>\nstream\nHello endstream, PDF!\nendstream",
        "21",
        "<< /Names [(note.txt) 7 0 R] >>",
        "<< /Type /Filespec /F (note.txt) /UF (note.txt) /EF << /F 8 0 R >> >>",
        "<< /Length 14 /Filter /FlateDecode >>\nstream\nembedded bytes\nendstream",
    ];
    let (mut bytes, xref_offset) = build_pdf("1.4", &objects, "");
    append_incremental_update(
        &mut bytes,
        9,
        &["<< /Title (updated) >>"],
        "/Root 1 0 R /Info 9 0 R",
        xref_offset,
    );
    bytes
}

#[test]
fn parses_objects_streams_xref_and_embedded_files() {
    let bytes = sample_document();
    let pdf = Pdf::parse(&bytes).expect("sample document parses");

    assert_eq!(pdf.version(), "1.4");
    assert_eq!(pdf.header_offset(), 0);
    assert!(pdf.binary_comment());
    // Eight objects in the base document, one more in the update.
    assert_eq!(pdf.objects().len(), 9);
    assert_eq!(
        pdf.trailer().get("Root"),
        Some(&PdfValue::Reference {
            number: 1,
            generation: 0
        })
    );
    assert_eq!(
        pdf.trailer().get("Info"),
        Some(&PdfValue::Reference {
            number: 9,
            generation: 0
        })
    );
    assert_eq!(pdf.page_count(), 1);
    assert!(!pdf.is_encrypted());

    // Both the base table and the update section were followed.
    assert_eq!(pdf.xref_entries().len(), 10);
    assert!(pdf.xref_entries().iter().any(|entry| entry.number == 1));
    assert!(
        pdf.xref_entries()
            .iter()
            .any(|entry| entry.number == 9 && entry.kind == XrefKind::InUse)
    );

    let files = pdf.embedded_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "note.txt");
    assert_eq!(files[0].size, 14);
    assert_eq!(files[0].filter.as_deref(), Some("FlateDecode"));
    assert_eq!(pdf.extract(&files[0]), Some(&b"embedded bytes"[..]));

    // The stream with the indirect /Length kept exactly its declared bytes,
    // not the short prefix before the `endstream` inside its data.
    let content = pdf.objects().iter().find_map(|object| match &object.value {
        PdfValue::Stream(stream) if stream.data.as_slice() == &b"Hello endstream, PDF!"[..] => {
            Some(stream)
        }
        _ => None,
    });
    assert!(content.expect("indirect length resolved").data.len() == 21);
}

#[test]
fn parses_four_object_document() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R >>",
        "(just a string)",
    ];
    let (bytes, _) = build_pdf("1.5", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("four objects");
    assert_eq!(pdf.objects().len(), 4);
    assert_eq!(pdf.page_count(), 1);
    assert_eq!(
        pdf.objects()[3].value,
        PdfValue::String(b"just a string".to_vec())
    );
}

#[test]
fn parses_the_token_tree() {
    let objects = [
        "<< /Type /Catalog /Value << /Array [1 2 3] /Hex <4869> /Lit (a\\nb) /Flag true /Nothing null /Ref 1 0 R >> >>",
    ];
    let (bytes, _) = build_pdf("1.7", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("token tree");
    let PdfValue::Dict(catalog) = &pdf.objects()[0].value else {
        panic!("catalog is a dictionary");
    };
    let Some(PdfValue::Dict(value)) = catalog.get("Value") else {
        panic!("nested dictionary");
    };
    assert_eq!(value.get("Hex"), Some(&PdfValue::String(b"Hi".to_vec())));
    assert_eq!(value.get("Lit"), Some(&PdfValue::String(b"a\nb".to_vec())));
    assert_eq!(value.get("Flag"), Some(&PdfValue::Boolean(true)));
    assert_eq!(value.get("Nothing"), Some(&PdfValue::Null));
    assert_eq!(
        value.get("Ref"),
        Some(&PdfValue::Reference {
            number: 1,
            generation: 0
        })
    );
    assert!(matches!(value.get("Array"), Some(PdfValue::Array(items)) if items.len() == 3));
}

#[test]
fn finds_header_after_leading_junk() {
    let (pdf_bytes, _) = build_pdf("1.7", &["<< /Type /Catalog >>"], "");
    let junk = b"JUNK before the header\n".to_vec();
    let mut bytes = junk.clone();
    bytes.extend_from_slice(&pdf_bytes);

    let pdf = Pdf::parse(&bytes).expect("junk before header");
    assert_eq!(pdf.version(), "1.7");
    assert_eq!(pdf.header_offset(), junk.len());
    assert!(pdf.binary_comment());
}

#[test]
fn reports_encryption() {
    let (bytes, _) = build_pdf(
        "1.4",
        &["<< /Type /Catalog >>", "<< /Type /Encrypt >>"],
        "/Encrypt 2 0 R ",
    );
    let pdf = Pdf::parse(&bytes).expect("encrypted document parses");
    assert!(pdf.is_encrypted());
    assert_eq!(
        pdf.trailer().get("Encrypt"),
        Some(&PdfValue::Reference {
            number: 2,
            generation: 0
        })
    );
}

#[test]
fn truncated_documents_do_not_panic() {
    let bytes = sample_document();
    for cut in [10, bytes.len() / 3, bytes.len() / 2, bytes.len() - 3] {
        let cut = cut.min(bytes.len());
        let pdf = Pdf::parse(&bytes[..cut]);
        assert!(pdf.is_ok(), "truncated at {cut} bytes still parses");
    }
}

#[test]
fn rejects_bad_headers() {
    assert!(matches!(Pdf::parse(b""), Err(PdfError::Empty)));
    assert!(matches!(Pdf::parse(b"not a pdf"), Err(PdfError::BadHeader)));
    let mut far = vec![b'x'; 1025];
    far.extend_from_slice(b"%PDF-1.4\n");
    assert!(matches!(Pdf::parse(&far), Err(PdfError::BadHeader)));
}

#[test]
fn parses_cross_reference_stream() {
    let mut out = b"%PDF-1.5\n".to_vec();
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R >>",
    ];
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(out.len() as u32);
        out.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", index + 1, body).as_bytes());
    }
    let xref_offset = out.len() as u32;
    let mut rows = Vec::new();
    let mut push_row = |kind: u8, field2: u32, field3: u16| {
        rows.push(kind);
        rows.extend_from_slice(&field2.to_be_bytes());
        rows.extend_from_slice(&field3.to_be_bytes());
    };
    push_row(0, 0, 65535);
    for offset in &offsets {
        push_row(1, *offset, 0);
    }
    push_row(1, xref_offset, 0);
    out.extend_from_slice(
        format!(
            "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 2] /Index [0 5] /Root 1 0 R /Length {} >>\nstream\n",
            rows.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&rows);
    out.extend_from_slice(b"\nendstream\nendobj\n");
    out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());

    let pdf = Pdf::parse(&out).expect("xref stream");
    assert_eq!(pdf.version(), "1.5");
    assert_eq!(pdf.page_count(), 1);
    assert_eq!(
        pdf.trailer().get("Root"),
        Some(&PdfValue::Reference {
            number: 1,
            generation: 0
        })
    );
    assert_eq!(pdf.xref_entries().len(), 5);
    assert!(
        pdf.xref_entries()
            .iter()
            .any(|entry| entry.number == 4 && entry.kind == XrefKind::InUse)
    );
}

#[test]
fn finds_embedded_files_in_the_catalog() {
    let objects = [
        "<< /Type /Catalog /EmbeddedFiles << /Names [(old.bin) 2 0 R] >> >>",
        "<< /Type /Filespec /F (old.bin) /EF << /F 3 0 R >> >>",
        "<< /Length 3 >>\nstream\nabc\nendstream",
    ];
    let (bytes, _) = build_pdf("1.3", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("catalog-level embedded files");
    let files = pdf.embedded_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "old.bin");
    assert_eq!(files[0].filter, None);
    assert_eq!(pdf.extract(&files[0]), Some(&b"abc"[..]));
}

#[test]
fn decodes_flate_streams() {
    let plain = b"flate-compressed stream contents";
    let stream = stream_pdf(" /Filter /FlateDecode", &zlib_stored(plain));
    assert_eq!(stream.decode().expect("FlateDecode"), plain);

    // A raw DEFLATE stream without the zlib wrapper is tolerated too.
    let raw = stream_pdf(
        " /Filter /FlateDecode",
        // python3: zlib.compressobj(6, zlib.DEFLATED, -15) over "raw".
        &[0x2b, 0x4a, 0x2c, 0x07, 0x00],
    );
    assert_eq!(raw.decode().expect("raw DEFLATE fallback"), b"raw");

    // A wrong Adler-32 trailer still yields the data.
    let mut damaged = zlib_stored(b"damaged trailer");
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    let stream = stream_pdf(" /Filter /FlateDecode", &damaged);
    assert_eq!(stream.decode().expect("bad checksum"), b"damaged trailer");
}

#[test]
fn decodes_ascii_hex_streams() {
    let stream = stream_pdf(" /Filter /ASCIIHexDecode", b"48656c6c6f>");
    assert_eq!(stream.decode().expect("ASCIIHexDecode"), b"Hello");

    // An odd nibble count pads the last byte with a zero nibble.
    let odd = stream_pdf(" /Filter /AHx", b"48 69 7>");
    assert_eq!(odd.decode().expect("odd nibble"), b"Hip");

    let bad = stream_pdf(" /Filter /ASCIIHexDecode", b"48zz>");
    assert!(matches!(
        bad.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));
}

#[test]
fn decodes_ascii85_streams() {
    // python3: base64.a85encode(b"Hello").
    let stream = stream_pdf(" /Filter /ASCII85Decode", b"87cURDZ~>");
    assert_eq!(stream.decode().expect("ASCII85Decode"), b"Hello");

    // `z` is shorthand for four zero bytes and whitespace is ignored.
    let zeros = stream_pdf(" /Filter /A85", b"z\n~>");
    assert_eq!(zeros.decode().expect("zero group"), [0, 0, 0, 0]);

    let lone = stream_pdf(" /Filter /ASCII85Decode", b"8");
    assert!(matches!(
        lone.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));
    let outside = stream_pdf(" /Filter /ASCII85Decode", b"v~>");
    assert!(matches!(
        outside.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));
}

#[test]
fn decodes_run_length_streams() {
    // Three literal bytes, three copies of 'x', end of data.
    let stream = stream_pdf(
        " /Filter /RunLengthDecode",
        &[2, b'a', b'b', b'c', 254, b'x', 128],
    );
    assert_eq!(stream.decode().expect("RunLengthDecode"), b"abcxxx");

    let truncated = stream_pdf(" /Filter /RL", &[5, b'a', b'b']);
    assert!(matches!(
        truncated.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));
}

#[test]
fn decodes_lzw_streams() {
    // clear, 'A', "AA", "AA", end of data, packed as 9-bit codes; the
    // second "AA" is the KwKwK case and the stream decodes to "AAAAA".
    let coded = [0x80, 0x10, 0x60, 0x50, 0x28, 0x08];
    let stream = stream_pdf(" /Filter /LZWDecode", &coded);
    assert_eq!(stream.decode().expect("LZWDecode"), b"AAAAA");

    let no_early_change = stream_pdf(
        " /Filter /LZWDecode /DecodeParms << /EarlyChange 0 >>",
        &coded,
    );
    assert_eq!(no_early_change.decode().expect("EarlyChange 0"), b"AAAAA");

    // clear, code 300 (past the 258-entry table), packed as 9-bit codes.
    let invalid = stream_pdf(" /Filter /LZWDecode", &[0x80, 0x4b, 0x00]);
    assert!(matches!(
        invalid.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));
}

/// An early-change LZW encoder over `bytes(32..127) * 12`; pdfminer's decoder
/// reads it back to the same 1140 bytes. The dictionary crosses 511 entries,
/// so the 9-to-10-bit code width change is exercised.
const LZW_LONG: &str = "
    800804222118904a26138a0522a158b05a2e178c06232198d06a361b8e0723a1d8f07a3e
    1f9008242219108a4623920924a259309a4e27940a25229950aa562b960b25a2d970ba5e
    2f980c26231990ca66339a0d26a359b0da6e379c0e272399d0ea763b9e0f27a3d9f0fa7e
    814120d08854321d10894522d188d4723d20914924d28954b25d30994d26d389d4f27d40
    a15128d48a55329d50a9552ad58ad572bd6081c160f0985c361f1189c562f198dc763f21
    91c964f2995cb65f3199cd66f399dcf67f41a1d168f49a5d369f51a9d56af59add76bf61
    c95932b67cc5ab376dcf5c34373d25db4f79d55f35b7fd860b6785db623738bde63b7f91
    b1e52cd97b4e6ad99db7e82e5a3bae9af1a9bdeb2fdafc0ecb09b5c3ee315bbc6efb20b1
    326b2b2cb4332b5b38b733eb8b44ba34abbb50bd356beb5cc0362c1b68c336ec4b74c637
    ac7b80f0c04e23cb03390f4c14e63db073a0f8c24ea3eb0b3b0fcc34ee3fb0f3c100b86f
    240ae3bd104b96f641ae7be108ba6fa42aebbf10cbb6fe43aefc00e13c70238cf3c10e53
    d70639cf7c20e93e70a3acfbc30ed3f70e3bcffb82f1406e2bcd03b92f5416e6bdd07ba2
    f9426eabed0bbb2fd436eebfd0fc7128cd51247b2b4df14c852dce91748f304f319c9932
    cfd284d311c792acdd144832d4e716c8d2fcf119497323fc8080
";

#[test]
fn decodes_lzw_across_the_code_width_change() {
    let expected: Vec<u8> = (32u8..127).cycle().take(95 * 12).collect();
    let stream = stream_pdf(" /Filter /LZWDecode", &unhex(LZW_LONG));
    assert_eq!(stream.decode().expect("LZW width change"), expected);
}

#[test]
fn decodes_chained_filters_and_predictors() {
    // RunLengthDecode first, then ASCIIHexDecode over its output.
    let run_length = [2u8, b'a', b'b', b'c', 254, b'x', 128];
    let hex: String = run_length
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let stream = stream_pdf(
        " /Filter [/ASCIIHexDecode /RunLengthDecode]",
        format!("{hex}>").as_bytes(),
    );
    assert_eq!(stream.decode().expect("chained filters"), b"abcxxx");

    // Two PNG Up rows of three columns: [1 2 3] then [4 6 8].
    let predicted = [2u8, 1, 2, 3, 2, 3, 4, 5];
    let stream = stream_pdf(
        " /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 3 >>",
        &zlib_stored(&predicted),
    );
    assert_eq!(stream.decode().expect("PNG predictor"), [1, 2, 3, 4, 6, 8]);

    // The same predictor given as the second entry of a /DecodeParms array.
    let hex: String = zlib_stored(&predicted)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let stream = stream_pdf(
        " /Filter [/ASCIIHexDecode /FlateDecode] /DecodeParms [null << /Predictor 12 /Columns 3 >>]",
        format!("{hex}>").as_bytes(),
    );
    assert_eq!(
        stream.decode().expect("chained predictor"),
        [1, 2, 3, 4, 6, 8]
    );

    let truncated = stream_pdf(
        " /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 >>",
        &zlib_stored(&[2, 1, 2]),
    );
    assert!(matches!(
        truncated.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));

    let overflow = stream_pdf(
        " /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 9223372036854775807 >>",
        &zlib_stored(&[0]),
    );
    assert!(matches!(
        overflow.decode(),
        Err(PdfFilterError::BadParams { .. })
    ));
}

/// White CCITT run codes (T.4 Tables 1 and 3) for the encoder below,
/// as `(code, code length, run length)`.
const CCITT_TEST_WHITE: &[(u32, u8, i64)] = &[
    (0b00110101, 8, 0),
    (0b000111, 6, 1),
    (0b0111, 4, 2),
    (0b1000, 4, 3),
    (0b1011, 4, 4),
    (0b1100, 4, 5),
    (0b1110, 4, 6),
    (0b1111, 4, 7),
    (0b10011, 5, 8),
    (0b10100, 5, 9),
    (0b00111, 5, 10),
    (0b01000, 5, 11),
    (0b001000, 6, 12),
    (0b000011, 6, 13),
    (0b110100, 6, 14),
    (0b110101, 6, 15),
    (0b101010, 6, 16),
    (0b101011, 6, 17),
    (0b0100111, 7, 18),
    (0b0001100, 7, 19),
    (0b0001000, 7, 20),
    (0b0010111, 7, 21),
    (0b0000011, 7, 22),
    (0b0000100, 7, 23),
    (0b0101000, 7, 24),
    (0b0101011, 7, 25),
    (0b0010011, 7, 26),
    (0b0100100, 7, 27),
    (0b0011000, 7, 28),
    (0b00000010, 8, 29),
    (0b00000011, 8, 30),
    (0b00011010, 8, 31),
    (0b00011011, 8, 32),
    (0b00010010, 8, 33),
    (0b00010011, 8, 34),
    (0b00010100, 8, 35),
    (0b00010101, 8, 36),
    (0b00010110, 8, 37),
    (0b00010111, 8, 38),
    (0b00101000, 8, 39),
    (0b00101001, 8, 40),
    (0b00101010, 8, 41),
    (0b00101011, 8, 42),
    (0b00101100, 8, 43),
    (0b00101101, 8, 44),
    (0b00000100, 8, 45),
    (0b00000101, 8, 46),
    (0b00001010, 8, 47),
    (0b00001011, 8, 48),
    (0b01010010, 8, 49),
    (0b01010011, 8, 50),
    (0b01010100, 8, 51),
    (0b01010101, 8, 52),
    (0b00100100, 8, 53),
    (0b00100101, 8, 54),
    (0b01011000, 8, 55),
    (0b01011001, 8, 56),
    (0b01011010, 8, 57),
    (0b01011011, 8, 58),
    (0b01001010, 8, 59),
    (0b01001011, 8, 60),
    (0b00110010, 8, 61),
    (0b00110011, 8, 62),
    (0b00110100, 8, 63),
    (0b11011, 5, 64),
    (0b10010, 5, 128),
    (0b010111, 6, 192),
    (0b0110111, 7, 256),
    (0b00110110, 8, 320),
    (0b00110111, 8, 384),
    (0b01100100, 8, 448),
    (0b01100101, 8, 512),
    (0b01101000, 8, 576),
    (0b01100111, 8, 640),
    (0b011001100, 9, 704),
    (0b011001101, 9, 768),
    (0b011010010, 9, 832),
    (0b011010011, 9, 896),
    (0b011010100, 9, 960),
    (0b011010101, 9, 1024),
    (0b011010110, 9, 1088),
    (0b011010111, 9, 1152),
    (0b011011000, 9, 1216),
    (0b011011001, 9, 1280),
    (0b011011010, 9, 1344),
    (0b011011011, 9, 1408),
    (0b010011000, 9, 1472),
    (0b010011001, 9, 1536),
    (0b010011010, 9, 1600),
    (0b011000, 6, 1664),
    (0b010011011, 9, 1728),
    (0b00000001000, 11, 1792),
    (0b00000001100, 11, 1856),
    (0b00000001101, 11, 1920),
    (0b000000010010, 12, 1984),
    (0b000000010011, 12, 2048),
    (0b000000010100, 12, 2112),
    (0b000000010101, 12, 2176),
    (0b000000010110, 12, 2240),
    (0b000000010111, 12, 2304),
    (0b000000011100, 12, 2368),
    (0b000000011101, 12, 2432),
    (0b000000011110, 12, 2496),
    (0b000000011111, 12, 2560),
];

/// Black CCITT run codes (T.4 Tables 2 and 3), in the same form.
const CCITT_TEST_BLACK: &[(u32, u8, i64)] = &[
    (0b0000110111, 10, 0),
    (0b010, 3, 1),
    (0b11, 2, 2),
    (0b10, 2, 3),
    (0b011, 3, 4),
    (0b0011, 4, 5),
    (0b0010, 4, 6),
    (0b00011, 5, 7),
    (0b000101, 6, 8),
    (0b000100, 6, 9),
    (0b0000100, 7, 10),
    (0b0000101, 7, 11),
    (0b0000111, 7, 12),
    (0b00000100, 8, 13),
    (0b00000111, 8, 14),
    (0b000011000, 9, 15),
    (0b0000010111, 10, 16),
    (0b0000011000, 10, 17),
    (0b0000001000, 10, 18),
    (0b00001100111, 11, 19),
    (0b00001101000, 11, 20),
    (0b00001101100, 11, 21),
    (0b00000110111, 11, 22),
    (0b00000101000, 11, 23),
    (0b00000010111, 11, 24),
    (0b00000011000, 11, 25),
    (0b000011001010, 12, 26),
    (0b000011001011, 12, 27),
    (0b000011001100, 12, 28),
    (0b000011001101, 12, 29),
    (0b000001101000, 12, 30),
    (0b000001101001, 12, 31),
    (0b000001101010, 12, 32),
    (0b000001101011, 12, 33),
    (0b000011010010, 12, 34),
    (0b000011010011, 12, 35),
    (0b000011010100, 12, 36),
    (0b000011010101, 12, 37),
    (0b000011010110, 12, 38),
    (0b000011010111, 12, 39),
    (0b000001101100, 12, 40),
    (0b000001101101, 12, 41),
    (0b000011011010, 12, 42),
    (0b000011011011, 12, 43),
    (0b000001010100, 12, 44),
    (0b000001010101, 12, 45),
    (0b000001010110, 12, 46),
    (0b000001010111, 12, 47),
    (0b000001100100, 12, 48),
    (0b000001100101, 12, 49),
    (0b000001010010, 12, 50),
    (0b000001010011, 12, 51),
    (0b000000100100, 12, 52),
    (0b000000110111, 12, 53),
    (0b000000111000, 12, 54),
    (0b000000100111, 12, 55),
    (0b000000101000, 12, 56),
    (0b000001011000, 12, 57),
    (0b000001011001, 12, 58),
    (0b000000101011, 12, 59),
    (0b000000101100, 12, 60),
    (0b000001011010, 12, 61),
    (0b000001100110, 12, 62),
    (0b000001100111, 12, 63),
    (0b0000001111, 10, 64),
    (0b000011001000, 12, 128),
    (0b000011001001, 12, 192),
    (0b000001011011, 12, 256),
    (0b000000110011, 12, 320),
    (0b000000110100, 12, 384),
    (0b000000110101, 12, 448),
    (0b0000001101100, 13, 512),
    (0b0000001101101, 13, 576),
    (0b0000001001010, 13, 640),
    (0b0000001001011, 13, 704),
    (0b0000001001100, 13, 768),
    (0b0000001001101, 13, 832),
    (0b0000001110010, 13, 896),
    (0b0000001110011, 13, 960),
    (0b0000001110100, 13, 1024),
    (0b0000001110101, 13, 1088),
    (0b0000001110110, 13, 1152),
    (0b0000001110111, 13, 1216),
    (0b0000001010010, 13, 1280),
    (0b0000001010011, 13, 1344),
    (0b0000001010100, 13, 1408),
    (0b0000001010101, 13, 1472),
    (0b0000001011010, 13, 1536),
    (0b0000001011011, 13, 1600),
    (0b0000001100100, 13, 1664),
    (0b0000001100101, 13, 1728),
    (0b00000001000, 11, 1792),
    (0b00000001100, 11, 1856),
    (0b00000001101, 11, 1920),
    (0b000000010010, 12, 1984),
    (0b000000010011, 12, 2048),
    (0b000000010100, 12, 2112),
    (0b000000010101, 12, 2176),
    (0b000000010110, 12, 2240),
    (0b000000010111, 12, 2304),
    (0b000000011100, 12, 2368),
    (0b000000011101, 12, 2432),
    (0b000000011110, 12, 2496),
    (0b000000011111, 12, 2560),
];

/// A CCITT bit writer for the test encoder: codes are written most
/// significant bit first, the last byte is zero padded.
struct CcittBitWriter {
    bits: Vec<bool>,
}

impl CcittBitWriter {
    fn new() -> Self {
        CcittBitWriter { bits: Vec::new() }
    }

    fn code(&mut self, code: u32, len: u8) {
        for shift in (0..len).rev() {
            self.bits.push((code >> shift) & 1 == 1);
        }
    }

    fn eol(&mut self) {
        self.code(0b1, 12);
    }

    fn run(&mut self, mut n: usize, black: bool) {
        let table = if black {
            CCITT_TEST_BLACK
        } else {
            CCITT_TEST_WHITE
        };
        while n >= 64 {
            let entry = table
                .iter()
                .filter(|entry| entry.2 >= 64 && entry.2 as usize <= n)
                .max_by_key(|entry| entry.2)
                .expect("a makeup code");
            self.code(entry.0, entry.1);
            n -= entry.2 as usize;
        }
        let entry = table
            .iter()
            .find(|entry| entry.2 == n as i64)
            .expect("a terminating code");
        self.code(entry.0, entry.1);
    }

    fn align(&mut self) {
        while self.bits.len() % 8 != 0 {
            self.bits.push(false);
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in self.bits.chunks(8) {
            let mut byte = 0u8;
            for (index, bit) in chunk.iter().enumerate() {
                if *bit {
                    byte |= 1 << (7 - index);
                }
            }
            out.push(byte);
        }
        out
    }
}

/// Pixels from `#` (black) and `.` (white) rows.
fn ccitt_pixels(rows: &[&str]) -> Vec<Vec<bool>> {
    rows.iter()
        .map(|row| row.chars().map(|ch| ch == '#').collect())
        .collect()
}

/// Packed rows as a CCITTFaxDecode stream decodes them: one bit per
/// pixel, most significant bit first, padding bits zero.
fn ccitt_packed(rows: &[Vec<bool>], black_is_1: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for row in rows {
        for chunk in row.chunks(8) {
            let mut byte = 0u8;
            for (index, is_black) in chunk.iter().enumerate() {
                if *is_black == black_is_1 {
                    byte |= 1 << (7 - index);
                }
            }
            out.push(byte);
        }
    }
    out
}

fn ccitt_first_change(row: &[bool], from: usize, colour: bool) -> usize {
    let mut index = from;
    while index < row.len() && row[index] == colour {
        index += 1;
    }
    index
}

fn ccitt_encode_1d_row(writer: &mut CcittBitWriter, row: &[bool]) {
    let mut x = 0usize;
    let mut is_black = false;
    while x < row.len() {
        let mut run = 0usize;
        while x + run < row.len() && row[x + run] == is_black {
            run += 1;
        }
        writer.run(run, is_black);
        x += run;
        is_black = !is_black;
    }
}

/// The T.6 two-dimensional encoder: pass, vertical (|a1 - b1| <= 3) or
/// horizontal mode, in the form libtiff's Fax3Encode2DRow uses.
fn ccitt_encode_2d_row(writer: &mut CcittBitWriter, row: &[bool], reference: &[bool]) {
    let columns = row.len();
    let mut a0 = 0usize;
    let mut a1 = if row[0] {
        0
    } else {
        ccitt_first_change(row, 0, false)
    };
    let mut b1 = if reference[0] {
        0
    } else {
        ccitt_first_change(reference, 0, false)
    };
    loop {
        let b2 = if b1 >= columns {
            columns
        } else {
            ccitt_first_change(reference, b1, reference[b1])
        };
        if b2 >= a1 {
            let offset = a1 as i64 - b1 as i64;
            if (-3..=3).contains(&offset) {
                match offset {
                    0 => writer.code(0b1, 1),
                    1 => writer.code(0b011, 3),
                    -1 => writer.code(0b010, 3),
                    2 => writer.code(0b000011, 6),
                    -2 => writer.code(0b000010, 6),
                    3 => writer.code(0b0000011, 7),
                    _ => writer.code(0b0000010, 7),
                }
                a0 = a1;
            } else {
                let a2 = if a1 >= columns {
                    columns
                } else {
                    ccitt_first_change(row, a1, row[a1])
                };
                writer.code(0b001, 3);
                let at_a0_black = !(a0 == 0 && a1 == 0) && row[a0];
                if at_a0_black {
                    writer.run(a1 - a0, true);
                    writer.run(a2 - a1, false);
                } else {
                    writer.run(a1 - a0, false);
                    writer.run(a2 - a1, true);
                }
                a0 = a2;
            }
        } else {
            writer.code(0b0001, 4);
            a0 = b2;
        }
        if a0 >= columns {
            break;
        }
        let colour = row[a0];
        a1 = ccitt_first_change(row, a0, colour);
        let after = ccitt_first_change(reference, a0, !colour);
        b1 = if after >= columns {
            columns
        } else {
            ccitt_first_change(reference, after, colour)
        };
    }
}

struct CcittEncodeOptions {
    k: i64,
    end_of_line: bool,
    encoded_byte_align: bool,
    end_of_block: bool,
}

/// Encode `rows` the way a PDF producer would for the given options:
/// Group 3 rows are preceded by an end-of-line (and, for K > 0, a tag
/// bit) when `end_of_line` is set, the end-of-block is the six-EOL
/// return-to-control for Group 3 and the two-EOL EOFB for Group 4.
fn ccitt_encode(rows: &[Vec<bool>], options: &CcittEncodeOptions) -> Vec<u8> {
    let columns = rows.first().map_or(0, Vec::len);
    let mut writer = CcittBitWriter::new();
    let mut reference = vec![false; columns];
    for (index, row) in rows.iter().enumerate() {
        let is_2d = options.k < 0 || (options.k > 0 && index as i64 % options.k != 0);
        if options.k >= 0 {
            if options.end_of_line {
                writer.eol();
            }
            if options.k > 0 {
                writer.code(if is_2d { 0 } else { 1 }, 1);
            }
        }
        if is_2d {
            ccitt_encode_2d_row(&mut writer, row, &reference);
        } else {
            ccitt_encode_1d_row(&mut writer, row);
        }
        reference = row.clone();
        if options.encoded_byte_align {
            writer.align();
        }
    }
    if options.end_of_block {
        if options.k < 0 {
            writer.eol();
            writer.eol();
        } else {
            for _ in 0..6 {
                writer.eol();
                if options.k > 0 {
                    writer.code(1, 1);
                }
            }
        }
    }
    writer.bytes()
}

fn ccitt_random_rows(columns: usize, rows: usize, mut state: u64) -> Vec<Vec<bool>> {
    (0..rows)
        .map(|_| {
            (0..columns)
                .map(|_| {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (state >> 60) % 10 < 3
                })
                .collect()
        })
        .collect()
}

#[test]
fn decodes_ccitt_g3_1d_streams() {
    let patterns: Vec<Vec<&str>> = vec![
        vec!["........", "........", "........"],
        vec!["########", "########"],
        vec!["#.#.#.#.", ".#.#.#.#", "##..##.."],
        vec!["...##...", "..####..", "#......#"],
    ];
    for pattern in &patterns {
        let rows = ccitt_pixels(pattern);
        let columns = rows[0].len();
        let count = rows.len();
        for (end_of_line, end_of_block, with_rows) in [
            (true, true, true),
            (true, true, false),
            (true, false, true),
            (false, false, true),
        ] {
            let data = ccitt_encode(
                &rows,
                &CcittEncodeOptions {
                    k: 0,
                    end_of_line,
                    encoded_byte_align: false,
                    end_of_block,
                },
            );
            let rows_parm = if with_rows {
                format!(" /Rows {count}")
            } else {
                String::new()
            };
            let stream = stream_pdf(
                &format!(
                    " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns {columns}{rows_parm} /EndOfLine {end_of_line} /EndOfBlock {end_of_block} >>"
                ),
                &data,
            );
            assert_eq!(
                stream.decode().expect("Group 3 1-D"),
                ccitt_packed(&rows, false),
                "pattern {pattern:?} eoline={end_of_line} eoblock={end_of_block} rows={with_rows}"
            );
        }
    }

    // Runs past the standard makeup codes, up to the extended ones.
    let mut half = vec![false; 900];
    half.extend(vec![true; 900]);
    let long_rows = vec![vec![false; 1800], vec![true; 1800], half];
    let data = ccitt_encode(
        &long_rows,
        &CcittEncodeOptions {
            k: 0,
            end_of_line: false,
            encoded_byte_align: false,
            end_of_block: false,
        },
    );
    let stream = stream_pdf(
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns 1800 /Rows 3 /EndOfLine false /EndOfBlock false >>",
        &data,
    );
    assert_eq!(
        stream.decode().expect("extended makeup codes"),
        ccitt_packed(&long_rows, false)
    );

    // No /DecodeParms at all: /Columns defaults to 1728, the height is
    // terminated by the return-to-control the encoder appends.
    let default_rows = vec![vec![false; 1728], vec![true; 1728]];
    let data = ccitt_encode(
        &default_rows,
        &CcittEncodeOptions {
            k: 0,
            end_of_line: false,
            encoded_byte_align: false,
            end_of_block: true,
        },
    );
    let stream = stream_pdf(" /Filter /CCITTFaxDecode", &data);
    assert_eq!(
        stream.decode().expect("default parameters"),
        ccitt_packed(&default_rows, false)
    );
}

#[test]
fn decodes_ccitt_g3_2d_streams() {
    let patterns: Vec<Vec<&str>> = vec![
        vec!["........", "........", "########", "########"],
        vec!["...##...", "...##...", "....##..", ".....##."],
        vec![
            "................",
            "..####....####..",
            "..####....####..",
            ".######...####..",
            ".######...#####.",
            "................",
        ],
        vec!["#.#.#.#.#.#.#.#.", ".#.#.#.#.#.#.#.#", "#.#.#.#.#.#.#.#."],
    ];
    let mut images: Vec<Vec<Vec<bool>>> = patterns.iter().map(|p| ccitt_pixels(p)).collect();
    images.push(ccitt_random_rows(64, 12, 0x0123_4567_89ab_cdef));
    for rows in &images {
        let columns = rows[0].len();
        let count = rows.len();
        for k in [1i64, 2, 4] {
            for (end_of_line, end_of_block, with_rows) in [
                (true, true, true),
                (true, true, false),
                (false, false, true),
            ] {
                let data = ccitt_encode(
                    rows,
                    &CcittEncodeOptions {
                        k,
                        end_of_line,
                        encoded_byte_align: false,
                        end_of_block,
                    },
                );
                let rows_parm = if with_rows {
                    format!(" /Rows {count}")
                } else {
                    String::new()
                };
                let stream = stream_pdf(
                    &format!(
                        " /Filter /CCITTFaxDecode /DecodeParms << /K {k} /Columns {columns}{rows_parm} /EndOfLine {end_of_line} /EndOfBlock {end_of_block} >>"
                    ),
                    &data,
                );
                assert_eq!(
                    stream.decode().expect("Group 3 2-D"),
                    ccitt_packed(rows, false),
                    "k={k} eoline={end_of_line} eoblock={end_of_block} rows={with_rows}"
                );
            }
        }
    }
}

#[test]
fn decodes_ccitt_g4_streams() {
    let patterns: Vec<Vec<&str>> = vec![
        vec!["........", "........"],
        vec!["########", "########"],
        vec!["...##...", "....##..", ".....##.", "........"],
        vec!["#.......", ".#......", "..#.....", ".......#"],
        vec![
            "................",
            "..####....####..",
            "..####....####..",
            ".######...####..",
            "................",
        ],
    ];
    let mut images: Vec<Vec<Vec<bool>>> = patterns.iter().map(|p| ccitt_pixels(p)).collect();
    images.push(ccitt_random_rows(48, 10, 0xdead_beef_cafe_f00d));
    for rows in &images {
        let columns = rows[0].len();
        let count = rows.len();

        // With an EOFB, with and without a /Rows the decoder can stop at.
        for with_rows in [true, false] {
            let data = ccitt_encode(
                rows,
                &CcittEncodeOptions {
                    k: -1,
                    end_of_line: false,
                    encoded_byte_align: false,
                    end_of_block: true,
                },
            );
            let rows_parm = if with_rows {
                format!(" /Rows {count}")
            } else {
                String::new()
            };
            let stream = stream_pdf(
                &format!(
                    " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns {columns}{rows_parm} >>"
                ),
                &data,
            );
            assert_eq!(
                stream.decode().expect("Group 4 with EOFB"),
                ccitt_packed(rows, false),
                "rows={with_rows}"
            );
        }

        // No EOFB in the data and no /EndOfBlock entry (its default is
        // true): decoding stops at the /Rows rows.
        let data = ccitt_encode(
            rows,
            &CcittEncodeOptions {
                k: -1,
                end_of_line: false,
                encoded_byte_align: false,
                end_of_block: false,
            },
        );
        let stream = stream_pdf(
            &format!(
                " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns {columns} /Rows {count} >>"
            ),
            &data,
        );
        assert_eq!(
            stream.decode().expect("Group 4 without EOFB"),
            ccitt_packed(rows, false)
        );

        // The same with /EndOfBlock false spelled out.
        let stream = stream_pdf(
            &format!(
                " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns {columns} /Rows {count} /EndOfBlock false >>"
            ),
            &data,
        );
        assert_eq!(
            stream.decode().expect("Group 4 EndOfBlock false"),
            ccitt_packed(rows, false)
        );
    }
}

#[test]
fn decodes_ccitt_black_is_1_and_byte_alignment() {
    // A width that is not a multiple of eight, so the padding bits of
    // the last byte of each row are observable.
    let rows = ccitt_pixels(&[
        ".............",
        "..####..###..",
        "..####..###..",
        "#...........#",
    ]);

    for (k, end_of_line) in [(-1i64, false), (0, true), (2, true)] {
        let data = ccitt_encode(
            &rows,
            &CcittEncodeOptions {
                k,
                end_of_line,
                encoded_byte_align: false,
                end_of_block: true,
            },
        );
        for black_is_1 in [false, true] {
            let stream = stream_pdf(
                &format!(
                    " /Filter /CCITTFaxDecode /DecodeParms << /K {k} /Columns 13 /Rows 4 /EndOfLine {end_of_line} /BlackIs1 {black_is_1} >>"
                ),
                &data,
            );
            assert_eq!(
                stream.decode().expect("BlackIs1"),
                ccitt_packed(&rows, black_is_1),
                "k={k} black_is_1={black_is_1}"
            );
        }
    }

    // Byte-aligned rows: padding after each row's codes, so the next
    // row (or its end-of-line and tag) starts on a byte boundary.
    for (k, end_of_line, end_of_block) in [
        (-1i64, false, true),
        (-1, false, false),
        (0, false, false),
        (0, true, false),
        (0, true, true),
        (2, false, false),
        (2, true, true),
    ] {
        let data = ccitt_encode(
            &rows,
            &CcittEncodeOptions {
                k,
                end_of_line,
                encoded_byte_align: true,
                end_of_block,
            },
        );
        let stream = stream_pdf(
            &format!(
                " /Filter /CCITTFaxDecode /DecodeParms << /K {k} /Columns 13 /Rows 4 /EndOfLine {end_of_line} /EndOfBlock {end_of_block} /EncodedByteAlign true >>"
            ),
            &data,
        );
        assert_eq!(
            stream.decode().expect("EncodedByteAlign"),
            ccitt_packed(&rows, false),
            "k={k} eoline={end_of_line} eoblock={end_of_block}"
        );
    }
}

/// Strips written by libtiff (through Pillow) for the rows below;
/// Pillow's TIFF photometric handling inverts the colours it hands to
/// the fax codec, so these rows are that inverse. libtiff decodes the
/// same strips to these rows.
const CCITT_LIBTIFF_ROWS: &[&str] = &[
    "################################",
    "####.................###########",
    "####.................###########",
    "####.................###.#######",
    "####.................###.#######",
    "####.................###.#######",
    "########################.#######",
    "########################.#######",
];

#[test]
fn decodes_ccitt_libtiff_and_spec_vectors() {
    let rows = ccitt_pixels(CCITT_LIBTIFF_ROWS);
    let expected = ccitt_packed(&rows, false);

    // libtiff Group 3, one-dimensional, an end-of-line before each row
    // and no return-to-control: /Rows terminates the image.
    let g3 = unhex(
        "0013506a0013575850013575850013575c38c004d5d70e3\
         0013575c38c004d40b8e30013502e38c0",
    );
    let stream = stream_pdf(
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns 32 /Rows 8 /EndOfLine true /BlackIs1 false >>",
        &g3,
    );
    assert_eq!(stream.decode().expect("libtiff Group 3"), expected);

    // The same strip with fill bits before each end-of-line (libtiff
    // GROUP3OPT_FILLBITS), which align the end-of-line codes.
    let g3_fill = unhex(
        "00013506a001357585000135758500013575c38c00013575c38c\
         00013575c38c00013502e38c00013502e38c",
    );
    let stream = stream_pdf(
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns 32 /Rows 8 /EndOfLine true /BlackIs1 false >>",
        &g3_fill,
    );
    assert_eq!(
        stream.decode().expect("libtiff Group 3 fill bits"),
        expected
    );

    // libtiff Group 4, terminated by its EOFB.
    let g4 = unhex("26a0d52ebff30ffff8ff001001");
    for parms in [
        " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 32 /Rows 8 /BlackIs1 false >>",
        " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 32 /BlackIs1 false >>",
    ] {
        let stream = stream_pdf(parms, &g4);
        assert_eq!(stream.decode().expect("libtiff Group 4"), expected);
    }

    // A Group 3 2-D (K = 2) stream with end-of-lines, tag bits and a
    // return-to-control, produced by an encoder in this file's style
    // and checked by rendering the same PDF with MuPDF.
    let mr_rows = ccitt_pixels(&[
        "................................",
        "....#################...........",
        "....#################...........",
        "....#################...#.......",
        "....#################...#.......",
        ".....#################...#......",
        "........................#.......",
        "#..............................#",
    ]);
    let mr = unhex(
        "0018d8008d831001d8308001661400760c42f00136cae001a85e0\
         0226a854006003001800c006003",
    );
    let stream = stream_pdf(
        " /Filter /CCITTFaxDecode /DecodeParms << /K 2 /Columns 32 /Rows 8 /EndOfLine true /BlackIs1 false >>",
        &mr,
    );
    assert_eq!(
        stream.decode().expect("Group 3 2-D vector"),
        ccitt_packed(&mr_rows, false)
    );
}

#[test]
fn decodes_ccitt_in_filter_chains() {
    let rows = ccitt_pixels(&["..####..", "..####..", "########"]);
    let data = ccitt_encode(
        &rows,
        &CcittEncodeOptions {
            k: -1,
            end_of_line: false,
            encoded_byte_align: false,
            end_of_block: true,
        },
    );

    // The abbreviated filter name.
    let stream = stream_pdf(
        " /Filter /CCF /DecodeParms << /K -1 /Columns 8 /Rows 3 >>",
        &data,
    );
    assert_eq!(
        stream.decode().expect("CCF abbreviation"),
        ccitt_packed(&rows, false)
    );

    // ASCIIHexDecode before CCITTFaxDecode in the chain.
    let hex: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
    let stream = stream_pdf(
        " /Filter [/ASCIIHexDecode /CCITTFaxDecode] /DecodeParms [null << /K -1 /Columns 8 /Rows 3 >>]",
        format!("{hex}>").as_bytes(),
    );
    assert_eq!(
        stream.decode().expect("ASCIIHex before CCITT"),
        ccitt_packed(&rows, false)
    );

    // RunLengthDecode after CCITTFaxDecode: the bitmap the CCITT filter
    // decodes to is the RunLength encoding of "abcxxx", so the pixels
    // are the bits of those seven bytes and /BlackIs1 makes them pass
    // through unchanged.
    let run_length = [2u8, b'a', b'b', b'c', 254, b'x', 128];
    let bitmap: Vec<bool> = run_length
        .iter()
        .flat_map(|byte| (0..8u8).rev().map(move |shift| (*byte >> shift) & 1 == 1))
        .collect();
    let coded = ccitt_encode(
        &[bitmap],
        &CcittEncodeOptions {
            k: 0,
            end_of_line: false,
            encoded_byte_align: false,
            end_of_block: false,
        },
    );
    let stream = stream_pdf(
        " /Filter [/CCITTFaxDecode /RunLengthDecode] /DecodeParms << /K 0 /Columns 56 /Rows 1 /EndOfLine false /EndOfBlock false /BlackIs1 true >>",
        &coded,
    );
    assert_eq!(stream.decode().expect("RunLength after CCITT"), b"abcxxx");
}

#[test]
fn rejects_corrupt_ccitt_streams() {
    let rows = ccitt_pixels(&["..####..", "..####..", "########"]);
    let g4 = ccitt_encode(
        &rows,
        &CcittEncodeOptions {
            k: -1,
            end_of_line: false,
            encoded_byte_align: false,
            end_of_block: true,
        },
    );
    let g3 = ccitt_encode(
        &rows,
        &CcittEncodeOptions {
            k: 0,
            end_of_line: true,
            encoded_byte_align: false,
            end_of_block: true,
        },
    );
    let g4_parms = " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 8 /Rows 3 >>";
    let g3_parms =
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns 8 /Rows 3 /EndOfLine true >>";

    // Truncated in the middle of a row, and empty where rows are due.
    // The Group 3 stream is mostly its return-to-control, so its cut is
    // three bytes: the first row and a piece of the next end-of-line.
    for (parms, valid, cut_len) in [(g4_parms, &g4, g4.len() / 2), (g3_parms, &g3, 3)] {
        let cut = &valid[..cut_len];
        let stream = stream_pdf(parms, cut);
        assert!(matches!(
            stream.decode(),
            Err(PdfFilterError::CorruptData {
                filter: "CCITTFaxDecode",
                ..
            })
        ));
        let stream = stream_pdf(parms, b"");
        assert!(matches!(
            stream.decode(),
            Err(PdfFilterError::CorruptData {
                filter: "CCITTFaxDecode",
                ..
            })
        ));
        // Every other truncation length is answered, never a panic.
        for end in 0..valid.len() {
            let stream = stream_pdf(parms, &valid[..end]);
            let _ = stream.decode();
        }
    }

    // An all-zero stream has no valid code word and must not stall on
    // the zero run.
    let zeros = stream_pdf(
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns 16 /Rows 2 >>",
        &[0u8; 8],
    );
    assert!(matches!(
        zeros.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));

    // A white run longer than the row.
    let mut writer = CcittBitWriter::new();
    writer.run(9, false);
    let stream = stream_pdf(
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns 8 /Rows 1 >>",
        &writer.bytes(),
    );
    assert!(matches!(
        stream.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));

    // An invalid two-dimensional mode code in the middle of a Group 4
    // row, after a horizontal code has placed one black pixel.
    let mut writer = CcittBitWriter::new();
    writer.code(0b001, 3);
    writer.run(0, false);
    writer.run(1, true);
    writer.code(0, 7);
    let stream = stream_pdf(g4_parms, &writer.bytes());
    assert!(matches!(
        stream.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));

    // A vertical code that moves the changing element past the row end.
    let mut writer = CcittBitWriter::new();
    writer.code(0b0000011, 7);
    let stream = stream_pdf(
        " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 8 /Rows 1 >>",
        &writer.bytes(),
    );
    assert!(matches!(
        stream.decode(),
        Err(PdfFilterError::CorruptData { .. })
    ));

    // Bad parameter values.
    for parms in [
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns 0 >>",
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Columns -8 >>",
        " /Filter /CCITTFaxDecode /DecodeParms << /K 0 /Rows -1 >>",
        " /Filter /CCITTFaxDecode /DecodeParms << /K /G4 >>",
        " /Filter /CCITTFaxDecode /DecodeParms << /BlackIs1 (yes) >>",
    ] {
        let stream = stream_pdf(parms, &[0xff, 0xff]);
        assert!(
            matches!(
                stream.decode(),
                Err(PdfFilterError::BadParams {
                    filter: "CCITTFaxDecode",
                    ..
                })
            ),
            "{parms}"
        );
    }

    // The declared size alone exceeds the decoded-stream cap.
    let stream = stream_pdf(
        " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 100000 /Rows 100000 >>",
        b"",
    );
    assert_eq!(
        stream.decode(),
        Err(PdfFilterError::OutputLimitExceeded {
            limit: 64 * 1024 * 1024
        })
    );
}

#[test]
fn reports_unsupported_filters() {
    let stream = stream_pdf(" /Filter /DCTDecode", b"\xff\xd8\xff");
    assert_eq!(
        stream.decode(),
        Err(PdfFilterError::UnsupportedFilter("DCTDecode".to_string()))
    );

    // A chain longer than the cap is rejected before any of it runs.
    let chain = format!(" /Filter [{}]", "/FlateDecode ".repeat(20));
    let stream = stream_pdf(&chain, b"x");
    assert_eq!(
        stream.decode(),
        Err(PdfFilterError::CorruptData {
            filter: "Filter",
            reason: "too many filters in the chain",
        })
    );
}

#[test]
fn decodes_indirect_filter_references() {
    let data = zlib_stored(b"indirect filter");
    let stream_body = [
        format!("<< /Length {} /Filter 2 0 R >>\nstream\n", data.len()).into_bytes(),
        data,
        b"\nendstream".to_vec(),
    ]
    .concat();
    let objects: [&[u8]; 3] = [b"<< /Type /Catalog >>", b"/FlateDecode", &stream_body];
    let (bytes, _) = build_pdf_objects("1.4", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("indirect filter PDF parses");
    let stream = pdf
        .objects()
        .iter()
        .find_map(|object| match &object.value {
            PdfValue::Stream(stream) => Some(stream),
            _ => None,
        })
        .expect("a stream object");

    // Without the document there is nothing to resolve the reference with.
    assert_eq!(stream.decode(), Err(PdfFilterError::UnresolvedReference));
    assert_eq!(
        pdf.decode_stream(stream).expect("resolved filter"),
        b"indirect filter"
    );
}

#[test]
fn parses_flate_cross_reference_stream() {
    let mut out = b"%PDF-1.5\n".to_vec();
    let bodies = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R >>",
    ];
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(out.len() as u32);
        out.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", index + 1, body).as_bytes());
    }
    let xref_offset = out.len() as u32;
    let mut rows = Vec::new();
    let mut push_row = |kind: u8, field2: u32, field3: u16| {
        rows.push(kind);
        rows.extend_from_slice(&field2.to_be_bytes());
        rows.extend_from_slice(&field3.to_be_bytes());
    };
    push_row(0, 0, 65535);
    for offset in &offsets {
        push_row(1, *offset, 0);
    }
    push_row(1, xref_offset, 0);
    let compressed = zlib_stored(&rows);
    out.extend_from_slice(
        format!(
            "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 2] /Index [0 5] /Root 1 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&compressed);
    out.extend_from_slice(b"\nendstream\nendobj\n");
    out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());

    let pdf = Pdf::parse(&out).expect("Flate xref stream");
    assert_eq!(pdf.version(), "1.5");
    assert_eq!(pdf.page_count(), 1);
    assert_eq!(pdf.xref_entries().len(), 5);
    assert!(
        pdf.xref_entries()
            .iter()
            .any(|entry| entry.number == 4 && entry.kind == XrefKind::InUse)
    );
}

#[test]
fn reads_info_dictionary_and_xmp_metadata() {
    let xmp = b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"></x:xmpmeta>";
    let compressed = zlib_stored(xmp);
    let metadata_body = [
        format!(
            "<< /Type /Metadata /Subtype /XML /Length {} /Filter /FlateDecode >>\nstream\n",
            compressed.len()
        )
        .into_bytes(),
        compressed,
        b"\nendstream".to_vec(),
    ]
    .concat();
    let objects: [&[u8]; 4] = [
        b"<< /Type /Catalog /Metadata 3 0 R >>",
        b"<< /Title (A document) /Author 4 0 R /Subject (Tests) /Keywords (pdf, metadata) /Creator (writer) /Producer (hexcraft) /CreationDate (D:20260101000000Z) /ModDate (D:20260202000000Z) >>",
        &metadata_body,
        b"(Ada)",
    ];
    let (bytes, _) = build_pdf_objects("1.7", &objects, "/Info 2 0 R");

    let pdf = Pdf::parse(&bytes).expect("metadata document");
    let metadata = pdf.metadata();
    assert_eq!(metadata.title().as_deref(), Some("A document"));
    // The /Info values are resolved through indirect references too.
    assert_eq!(metadata.author().as_deref(), Some("Ada"));
    assert_eq!(
        metadata.info.get("Title"),
        Some(&PdfValue::String(b"A document".to_vec()))
    );
    assert_eq!(metadata.subject().as_deref(), Some("Tests"));
    assert_eq!(metadata.keywords().as_deref(), Some("pdf, metadata"));
    assert_eq!(metadata.creator().as_deref(), Some("writer"));
    assert_eq!(metadata.producer().as_deref(), Some("hexcraft"));
    assert_eq!(
        metadata.creation_date().as_deref(),
        Some("D:20260101000000Z")
    );
    assert_eq!(
        metadata.modification_date().as_deref(),
        Some("D:20260202000000Z")
    );
    assert_eq!(metadata.xmp.as_deref(), Some(xmp.as_slice()));

    // No /Info and no XMP stream: an empty metadata record, not an error.
    let (plain, _) = build_pdf("1.4", &["<< /Type /Catalog >>"], "");
    let metadata = Pdf::parse(&plain).expect("plain document").metadata();
    assert!(metadata.info.is_empty());
    assert_eq!(metadata.xmp, None);
}

#[test]
fn extracts_embedded_file_details_and_decoded_data() {
    let plain = b"hello world";
    let compressed = zlib_stored(plain);
    let compressed_len = compressed.len();
    let stream_body = [
        format!(
            "<< /Type /EmbeddedFile /Subtype /text#2Fplain /Params << /Size 11 /ModDate (D:20260101) /CheckSum <00112233445566778899aabbccddeeff> >> /Length {} /Filter /FlateDecode >>\nstream\n",
            compressed.len()
        )
        .into_bytes(),
        compressed,
        b"\nendstream".to_vec(),
    ]
    .concat();
    let objects: [&[u8]; 4] = [
        b"<< /Type /Catalog /Names << /EmbeddedFiles 2 0 R >> >>",
        b"<< /Names [(data.txt) 3 0 R] >>",
        b"<< /Type /Filespec /UF (data.txt) /EF << /UF 4 0 R >> >>",
        &stream_body,
    ];
    let (bytes, _) = build_pdf_objects("1.7", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("embedded file document");

    let files = pdf.embedded_files();
    assert_eq!(files.len(), 1);
    let file = &files[0];
    assert_eq!(file.name, "data.txt");
    assert_eq!(file.size, 11);
    assert_eq!(file.filter.as_deref(), Some("FlateDecode"));
    assert_eq!(file.mime_type.as_deref(), Some("text/plain"));
    assert_eq!(file.modification_date.as_deref(), Some("D:20260101"));
    assert_eq!(
        file.checksum.as_deref(),
        Some(
            &[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ][..]
        )
    );
    assert_eq!(pdf.extract(file).map(<[u8]>::len), Some(compressed_len));
    assert_eq!(
        pdf.extract_decoded(file).expect("decoded embedded file"),
        plain
    );

    let mut missing = file.clone();
    missing.offset = usize::MAX;
    assert_eq!(pdf.extract(&missing), None);
    assert_eq!(
        pdf.extract_decoded(&missing),
        Err(PdfFilterError::MissingStream)
    );
}

#[test]
fn unpacks_object_streams() {
    let bodies = ["<< /Type /Catalog >>", "<< /Title (inside) >>"];
    let header = format!("10 0 12 {} ", bodies[0].len());
    let content = format!("{header}{}{}", bodies[0], bodies[1]);
    let compressed = zlib_stored(content.as_bytes());
    let stream_body = [
        format!(
            "<< /Type /ObjStm /N 2 /First {} /Length {} /Filter /FlateDecode >>\nstream\n",
            header.len(),
            compressed.len()
        )
        .into_bytes(),
        compressed,
        b"\nendstream".to_vec(),
    ]
    .concat();
    let (bytes, _) = build_pdf_objects("1.5", &[&stream_body], "");
    let pdf = Pdf::parse(&bytes).expect("object stream document");

    assert_eq!(pdf.compressed_objects().len(), 2);
    assert_eq!(
        pdf.object(10, 0).map(|object| object.summary()),
        Some("<< /Type /Catalog >>".to_string())
    );
    let inside = &pdf.object(12, 0).expect("compressed object").value;
    let PdfValue::Dict(inside) = inside else {
        panic!("object 12 is a dictionary");
    };
    assert_eq!(
        inside.get("Title"),
        Some(&PdfValue::String(b"inside".to_vec()))
    );
    assert_eq!(pdf.object(11, 0), None);
}

#[test]
fn finds_embedded_files_through_object_streams() {
    let name_tree = "<< /Names [(nested.bin) 3 0 R] >>";
    let filespec = "<< /Type /Filespec /F (nested.bin) /EF << /F 4 0 R >> >>";
    let header = format!("2 0 3 {} ", name_tree.len());
    let content = format!("{header}{name_tree}{filespec}");
    let compressed = zlib_stored(content.as_bytes());
    let object_stream = [
        format!(
            "{} 0 obj\n<< /Type /ObjStm /N 2 /First {} /Length {} /Filter /FlateDecode >>\nstream\n",
            5,
            header.len(),
            compressed.len()
        )
        .into_bytes(),
        compressed,
        b"\nendstream\nendobj".to_vec(),
    ]
    .concat();
    let mut body =
        b"1 0 obj\n<< /Type /Catalog /Names << /EmbeddedFiles 2 0 R >> >>\nendobj\n".to_vec();
    body.extend_from_slice(b"4 0 obj\n<< /Length 5 >>\nstream\nhello\nendstream\nendobj\n");
    body.extend_from_slice(&object_stream);
    let mut bytes = b"%PDF-1.5\n".to_vec();
    bytes.extend_from_slice(&body);
    let pdf = Pdf::parse(&bytes).expect("object stream embedded files");

    let files = pdf.embedded_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "nested.bin");
    assert_eq!(pdf.extract(&files[0]), Some(&b"hello"[..]));
}

#[test]
fn hostile_object_streams_are_capped() {
    // A huge /N and a /First past the decoded data must be skipped, not
    // trusted or panicked on.
    let body = "<< /Type /ObjStm /N 999999999999 /First 9223372036854775807 /Length 4 >>\nstream\n1 0\nendstream";
    let (bytes, _) = build_pdf("1.5", &[body], "");
    let pdf = Pdf::parse(&bytes).expect("hostile object stream parses");
    assert!(pdf.compressed_objects().is_empty());

    // The same with a truncated header pair list.
    let body = "<< /Type /ObjStm /N 4 /First 2 /Length 3 >>\nstream\n1\nendstream";
    let (bytes, _) = build_pdf("1.5", &[body], "");
    let pdf = Pdf::parse(&bytes).expect("truncated object stream parses");
    assert!(pdf.compressed_objects().is_empty());
}

#[test]
fn hostile_and_truncated_streams_do_not_panic() {
    let bytes = sample_document();
    for cut in (0..=bytes.len()).step_by(13) {
        let Ok(pdf) = Pdf::parse(&bytes[..cut]) else {
            continue;
        };
        let _ = pdf.metadata();
        for file in pdf.embedded_files() {
            let _ = pdf.extract_decoded(&file);
        }
        for object in pdf.objects().iter().chain(pdf.compressed_objects()) {
            if let PdfValue::Stream(stream) = &object.value {
                let _ = stream.decode();
                let _ = pdf.decode_stream(stream);
            }
        }
    }
}
/// qpdf 11.9.0 output for the sample document, user password `user`,
/// owner password `owner` (rc4-40.pdf).
const ENCRYPTED_RC4_40: &str = "
    255044462d312e360a25bff7a2fe0a312030206f626a0a3c3c202f4d65746164617461203320302052202f4e616d6573
    203c3c202f456d62656464656446696c6573203420302052203e3e202f5061676573203520302052202f54797065202f
    436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f417574686f72203c66616338396665313032
    3e202f5469746c65203c6538633139356630303238356436396363633231336636623e203e3e0a656e646f626a0a3320
    30206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274797065202f584d4c202f547970
    65202f4d65746164617461202f4c656e67746820313630203e3e0a73747265616d0a78e0ea6bef3505b5135255e9349c
    bd38c7afe255c654a2237c1b48cd5b8b4fd71957ce5991432322a584e36d90dc410301fd622faa76d05ece118b2257ab
    c51d1ac64ce790f48fd4affe19eb2281438624399186e72cb8672fa7b2e49ff75ee29f703255ce6240476aad16d7d0d1
    942771f04ae0fd3ca8ad2607cdc3bde0f1fdab596716a1b74116971c39e7642b8693e8a88ef6fc953a0ad6a024540ecc
    659d656e6473747265616d0a656e646f626a0a342030206f626a0a3c3c202f4e616d6573205b203c3461363737643261
    6663353034316266373339643e203620302052205d203e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e
    742031202f4b696473205b203720302052205d202f54797065202f5061676573203e3e0a656e646f626a0a362030206f
    626a0a3c3c202f4546203c3c202f46203820302052203e3e202f46203c36653334303238316430386338366438663231
    323e202f54797065202f46696c6573706563202f5546203c36653334303238316430386338366438663231323e203e3e
    0a656e646f626a0a372030206f626a0a3c3c202f436f6e74656e7473203920302052202f506172656e74203520302052
    202f54797065202f50616765203e3e0a656e646f626a0a382030206f626a0a3c3c202f46696c746572202f466c617465
    4465636f6465202f53756274797065202f74657874233266706c61696e202f54797065202f456d62656464656446696c
    65202f4c656e677468203237203e3e0a73747265616d0a2591fceffad9e072ef076314242ed966bb04cc7c8712bd4801
    1dda656e6473747265616d0a656e646f626a0a392030206f626a0a3c3c202f46696c746572202f466c6174654465636f
    6465202f4c656e677468203530203e3e0a73747265616d0ab3c24f651f66d534ce3334a07b822cd956b2858219bc0a25
    ba4ce07d8531634feb5ef8288537ac74fd9976ed344c856eb3d3656e6473747265616d0a656e646f626a0a3130203020
    6f626a0a3c3c202f46696c746572202f5374616e64617264202f4c656e677468203430202f4f203c3934653830393434
    313936363261373734343432666230373265336439663139653964313330656330396134643030363165373866653932
    30663761623632663e202f50202d34202f522032202f55203c6231663632353638396263613133353664313235343533
    63343363666137353063303239366235633237316330336631636333353966613635386134666132313e202f56203120
    3e3e0a656e646f626a0a787265660a302031310a303030303030303030302036353533352066200a3030303030303030
    3135203030303030206e200a30303030303030313134203030303030206e200a30303030303030313930203030303030
    206e200a30303030303030343531203030303030206e200a30303030303030353132203030303030206e200a30303030
    303030353731203030303030206e200a30303030303030363830203030303030206e200a303030303030303734332030
    30303030206e200a30303030303030383833203030303030206e200a30303030303031303033203030303030206e200a
    747261696c6572203c3c202f496e666f203220302052202f526f6f74203120302052202f53697a65203131202f494420
    5b3c30303131323233333434353536363737383839396161626263636464656566663e3c343133626364353239386638
    33356639323761383430666331633566343362383e5d202f456e637279707420313020302052203e3e0a737461727478
    7265660a313231300a2525454f460a
";

/// qpdf 11.9.0 output for the sample document, user password `user`,
/// owner password `owner` (rc4-128.pdf).
const ENCRYPTED_RC4_128: &str = "
    255044462d312e360a25bff7a2fe0a312030206f626a0a3c3c202f4d65746164617461203320302052202f4e616d6573
    203c3c202f456d62656464656446696c6573203420302052203e3e202f5061676573203520302052202f54797065202f
    436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f417574686f72203c37373865636631636237
    3e202f5469746c65203c3635383763353064623732323732663463363964396530623e203e3e0a656e646f626a0a3320
    30206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274797065202f584d4c202f547970
    65202f4d65746164617461202f4c656e67746820313630203e3e0a73747265616d0a8ba4f6b07eecfde1586d89a4276c
    f291f6a42b8105397925ba2cb24bddcbd05d09d8058745c3da2085472a5ae60ffd95f072d5a93cc85d55d90ee71d0c21
    0eab55100c1d065de406b4bd41f81298aab7dc3a46bc69f6d928385cdc7ec66837f695bdbf930792b35fda7dcdc53f72
    66232317513e7fcde571ce836d665a2cb295c4c04b60f828b985ea06206f47e12c40e894cc5d57c3bb22c251058eda75
    9873656e6473747265616d0a656e646f626a0a342030206f626a0a3c3c202f4e616d6573205b203c3738383530333062
    3364306337373536613961653e203620302052205d203e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e
    742031202f4b696473205b203720302052205d202f54797065202f5061676573203e3e0a656e646f626a0a362030206f
    626a0a3c3c202f4546203c3c202f46203820302052203e3e202f46203c65383633326136383139336438623063613963
    633e202f54797065202f46696c6573706563202f5546203c65383633326136383139336438623063613963633e203e3e
    0a656e646f626a0a372030206f626a0a3c3c202f436f6e74656e7473203920302052202f506172656e74203520302052
    202f54797065202f50616765203e3e0a656e646f626a0a382030206f626a0a3c3c202f46696c746572202f466c617465
    4465636f6465202f53756274797065202f74657874233266706c61696e202f54797065202f456d62656464656446696c
    65202f4c656e677468203237203e3e0a73747265616d0a1f63ebb02769cf3de56c3b48ad61542e229ce6349cffe7d98f
    213b656e6473747265616d0a656e646f626a0a392030206f626a0a3c3c202f46696c746572202f466c6174654465636f
    6465202f4c656e677468203530203e3e0a73747265616d0a507916fb6067f5678d66d3b671c468a2ebe6c6266074a3cc
    3fd3258557f68c5c0223b256d114a7f06b4c879656753bd3830b656e6473747265616d0a656e646f626a0a3130203020
    6f626a0a3c3c202f46696c746572202f5374616e64617264202f4c656e67746820313238202f4f203c30626133383335
    663838663930333838653734653534353834313235636531343262653064653234633662306433373734366530373562
    3839313735363637313e202f50202d34202f522033202f55203c64373938323339646433343764633361666533646431
    3035313562623538343330313232343536613931626165353133343237336136646231333463383763343e202f562032
    203e3e0a656e646f626a0a787265660a302031310a303030303030303030302036353533352066200a30303030303030
    303135203030303030206e200a30303030303030313134203030303030206e200a303030303030303139302030303030
    30206e200a30303030303030343531203030303030206e200a30303030303030353132203030303030206e200a303030
    30303030353731203030303030206e200a30303030303030363830203030303030206e200a3030303030303037343320
    3030303030206e200a30303030303030383833203030303030206e200a30303030303031303033203030303030206e20
    0a747261696c6572203c3c202f496e666f203220302052202f526f6f74203120302052202f53697a65203131202f4944
    205b3c30303131323233333434353536363737383839396161626263636464656566663e3c3264663936376163633439
    3163333932353630346237306134643162393732303e5d202f456e637279707420313020302052203e3e0a7374617274
    787265660a313231310a2525454f460a
";

/// qpdf 11.9.0 output for the sample document, user password `user`,
/// owner password `owner` (aes-128.pdf).
const ENCRYPTED_AES_128: &str = "
    255044462d312e360a25bff7a2fe0a312030206f626a0a3c3c202f4d65746164617461203320302052202f4e616d6573
    203c3c202f456d62656464656446696c6573203420302052203e3e202f5061676573203520302052202f54797065202f
    436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f417574686f72203c62646465313033303830
    653861616166343533343865383630383938666133653663386566303666356565613163376137613066323333393433
    3162333438393e202f5469746c65203c6666393464653735363234326432333536616465346230643932326465366635
    64336561393534626562363532373862626638373433353930303661356639333e203e3e0a656e646f626a0a33203020
    6f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274797065202f584d4c202f5479706520
    2f4d65746164617461202f4c656e67746820313932203e3e0a73747265616d0a997339d77aec7aac29fda037c205a3fd
    ad2506414ae6657e8e3bfac427c594f05328e2d69ca333f49983db46212ffceb92a1cd57a0d88865187432c173d61d0f
    90b8ca224569df8ae0493d886fbd11ff50de0a1f96ba13917296a8c79b1ac581b5b6becbf1bf165012ed5de8bc4cb459
    3fbbf6971fcbb38ae0e5de5dad0d13a5ac12a294719a10c44ecd21bed44b5b6f72eda2502561c7fea4e5ed27f02c95de
    ada992147fb5d1feb394b32082d4e5670d6abe075352e8c250e4d98ed65ffcac656e6473747265616d0a656e646f626a
    0a342030206f626a0a3c3c202f4e616d6573205b203c3433336264383635393461353337336437653636373738663163
    39653737363766326361363831616138656237346631616633393730353066323665643861363e203620302052205d20
    3e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e742031202f4b696473205b203720302052205d202f54
    797065202f5061676573203e3e0a656e646f626a0a362030206f626a0a3c3c202f4546203c3c202f4620382030205220
    3e3e202f46203c3132613566376662313438303635323964373932653261343636643338623535396463646631643262
    63336639336565326135323336656335313866656435363e202f54797065202f46696c6573706563202f5546203c6166
    393434363632636665323963343262636461646537336133353631633861346334656237393463623666303934386334
    36336231376561646663643138343e203e3e0a656e646f626a0a372030206f626a0a3c3c202f436f6e74656e74732039
    20302052202f506172656e74203520302052202f54797065202f50616765203e3e0a656e646f626a0a382030206f626a
    0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274797065202f74657874233266706c61696e20
    2f54797065202f456d62656464656446696c65202f4c656e677468203438203e3e0a73747265616d0a08b01916d020ce
    cc826cb32d86654ffd801a89d88ef5ab2e491ed3ad4378759f3bd3dea51b82bdb291716bc4ac21127e656e6473747265
    616d0a656e646f626a0a392030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f4c656e6774
    68203830203e3e0a73747265616d0a94ada162e390c4f2574d05b71b64df93863cb32c6f95d8919c3f5f2f47c660155f
    66fdd71bf63e01f60ef4bc326c88eb7b82b368f82d839c51dbfdc6f16bc3236ce81c030a14216a54de2cbb8d407b4c65
    6e6473747265616d0a656e646f626a0a31302030206f626a0a3c3c202f4346203c3c202f5374644346203c3c202f4175
    74684576656e74202f446f634f70656e202f43464d202f4145535632202f4c656e677468203136203e3e203e3e202f46
    696c746572202f5374616e64617264202f4c656e67746820313238202f4f203c30626133383335663838663930333838
    653734653534353834313235636531343262653064653234633662306433373734366530373562383931373536363731
    3e202f50202d34202f522034202f53746d46202f5374644346202f53747246202f5374644346202f55203c6437393832
    333964643334376463336166653364643130353135626235383433303132323435366139316261653531333432373361
    36646231333463383763343e202f562034203e3e0a656e646f626a0a787265660a302031310a30303030303030303030
    2036353533352066200a30303030303030303135203030303030206e200a30303030303030313134203030303030206e
    200a30303030303030323834203030303030206e200a30303030303030353737203030303030206e200a303030303030
    30363832203030303030206e200a30303030303030373431203030303030206e200a3030303030303039333820303030
    3030206e200a30303030303031303031203030303030206e200a30303030303031313632203030303030206e200a3030
    3030303031333132203030303030206e200a747261696c6572203c3c202f496e666f203220302052202f526f6f742031
    20302052202f53697a65203131202f4944205b3c30303131323233333434353536363737383839396161626263636464
    656566663e3c33633862613739316634656165653632363032326639383065363130323266333e5d202f456e63727970
    7420313020302052203e3e0a7374617274787265660a313631320a2525454f460a
";

/// qpdf 11.9.0 output for the sample document, user password `user`,
/// owner password `owner` (aes-256-r5.pdf).
const ENCRYPTED_AES_256_R5: &str = "
    255044462d312e370a25bff7a2fe0a312030206f626a0a3c3c202f457874656e73696f6e73203c3c202f41444245203c
    3c202f4261736556657273696f6e202f312e37202f457874656e73696f6e4c6576656c2033203e3e203e3e202f4d6574
    6164617461203320302052202f4e616d6573203c3c202f456d62656464656446696c6573203420302052203e3e202f50
    61676573203520302052202f54797065202f436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f
    417574686f72203c39353535326332633464333831386534323738386631326264343438393762343638643030383538
    3737396137353163376330336166363630616137356462323e202f5469746c65203c3433383466646235366533356665
    386238323261343663366363626632353139383233373365663933623037633138373562333139653739316632636565
    33323e203e3e0a656e646f626a0a332030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53
    756274797065202f584d4c202f54797065202f4d65746164617461202f4c656e67746820313932203e3e0a7374726561
    6d0aac983392ac771d1039af3a6f80812bf0dd09c521b5037966d93e087f2542ac4192ef0c8e3769036ad7a7b3ee8b67
    a86caea5d0cd003eea21f7457121d7cdf0072d3a2ee761ee672928c768e002afa5e493159581539d70f4fb11c1c9df23
    9a0e63419c7543394a864733f4699d8a4f1aeb646b67400eb45e7e20b1954e0d0a8bc1afb195ba8e60e1175d95705003
    5d157127115191bce4789a47ae27ecafc841fd86c884b3b8d2e7564559d7b5aa2cc9c9d8092de879b2f51bda2fb8eef5
    90b6656e6473747265616d0a656e646f626a0a342030206f626a0a3c3c202f4e616d6573205b203c3133333531386162
    653234306161333031383538633637303735356138636165656634353063623935646533323166663232323161323930
    66393065373930633e203620302052205d203e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e74203120
    2f4b696473205b203720302052205d202f54797065202f5061676573203e3e0a656e646f626a0a362030206f626a0a3c
    3c202f4546203c3c202f46203820302052203e3e202f46203c6431663364326462636362383063326233323366643831
    30383233633865323335306231383633646363656236656665393238653237306661386136633532393e202f54797065
    202f46696c6573706563202f5546203c3438306233663233666165653136633539646230323932333866393130303337
    62383464393261323063633061396336646633666232303239393666316239663e203e3e0a656e646f626a0a37203020
    6f626a0a3c3c202f436f6e74656e7473203920302052202f506172656e74203520302052202f54797065202f50616765
    203e3e0a656e646f626a0a382030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274
    797065202f74657874233266706c61696e202f54797065202f456d62656464656446696c65202f4c656e677468203438
    203e3e0a73747265616d0af48b3a62f86543226c3503af2bf0e9651eef30a0dfae6e17aa4ed23c82d59b287afe5faacc
    2fe1115af13f67eba49de3656e6473747265616d0a656e646f626a0a392030206f626a0a3c3c202f46696c746572202f
    466c6174654465636f6465202f4c656e677468203830203e3e0a73747265616d0a95ee53982c586eb01c135eed503a21
    cde049eaac76dc0c2cf0026f53849327d1454a2e44f9dc88e98ec3094f1994879e9827426442e43ba1e58ddc716cc515
    cd8eac9353060b4f91beb34bfd0e7a38c5656e6473747265616d0a656e646f626a0a31302030206f626a0a3c3c202f43
    46203c3c202f5374644346203c3c202f417574684576656e74202f446f634f70656e202f43464d202f4145535633202f
    4c656e677468203332203e3e203e3e202f46696c746572202f5374616e64617264202f4c656e67746820323536202f4f
    203c65633765623564306536383765366465393661316663636238303336633665636561663766333966653838643765
    303938353236623339366537663538613634626331633437643435366162346533393030633132633163666166326336
    61393e202f4f45203c323966396537613136623038383432336365393062613438343636376266363332303166636136
    386539393131356639393664323866363136386630346266393e202f50202d34202f5065726d73203c35616666356464
    656634626264313836356438633837663163666537383364623e202f522035202f53746d46202f5374644346202f5374
    7246202f5374644346202f55203c64666662396362643462313339343534356133393363626562303836363031383038
    643965643463346563616433626663653662396138623564396661386535313431646166633139363930373363323863
    39333032356330643563366535383e202f5545203c643763353233626636666366613261386463316436643236343439
    383133323434656162616635353233383162333233353563633437383966303063633030353e202f562035203e3e0a65
    6e646f626a0a787265660a302031310a303030303030303030302036353533352066200a303030303030303031352030
    30303030206e200a30303030303030313830203030303030206e200a30303030303030333530203030303030206e200a
    30303030303030363433203030303030206e200a30303030303030373438203030303030206e200a3030303030303038
    3037203030303030206e200a30303030303031303034203030303030206e200a30303030303031303637203030303030
    206e200a30303030303031323238203030303030206e200a30303030303031333738203030303030206e200a74726169
    6c6572203c3c202f496e666f203220302052202f526f6f74203120302052202f53697a65203131202f4944205b3c3030
    3131323233333434353536363737383839396161626263636464656566663e3c38303233306664343434613930303464
    303237396663303966363835376663643e5d202f456e637279707420313020302052203e3e0a7374617274787265660a
    313932360a2525454f460a
";

/// qpdf 11.9.0 output for the sample document, user password `user`,
/// owner password `owner` (aes-256-r6.pdf).
const ENCRYPTED_AES_256_R6: &str = "
    255044462d312e370a25bff7a2fe0a312030206f626a0a3c3c202f457874656e73696f6e73203c3c202f41444245203c
    3c202f4261736556657273696f6e202f312e37202f457874656e73696f6e4c6576656c2038203e3e203e3e202f4d6574
    6164617461203320302052202f4e616d6573203c3c202f456d62656464656446696c6573203420302052203e3e202f50
    61676573203520302052202f54797065202f436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f
    417574686f72203c37313364376561616161643663313166613963386236313536323832633330613935386265396434
    3331313739316133663130343063313864373734653964333e202f5469746c65203c6666396164653366356637313735
    373963623164346364396165313831336636306265386139643930623035396333353737623363333765366166346433
    65643e203e3e0a656e646f626a0a332030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53
    756274797065202f584d4c202f54797065202f4d65746164617461202f4c656e67746820313932203e3e0a7374726561
    6d0af319ff77261b81133bb3cdb6d1259e6cdf35dff96fbd842a1091ee12273a4bc0f062792368ce0421c0f336b2406f
    afb0e421a6518dd4499a8d2a6cfa5f2443ba75a274cb7fd5d7623b355b25d6914b24eef655ccbe20b2a848f4e53eedd7
    82ef1bf151a55f6938bc8950ab44383b891f7c8880d3916cd623b0fe91773e1a00777bb10b2f5aa1555f19705702315f
    cafbf836ea7e415574ab55551326f03d482862bf80c52223e0da23d758fb53d6b65b056ed79aea956ef069e4cdb25ddc
    cdf4656e6473747265616d0a656e646f626a0a342030206f626a0a3c3c202f4e616d6573205b203c6233303935313637
    303339356162313734643739313935393835336536393461623836363761313064623263613037363564383837653536
    34376139633938373e203620302052205d203e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e74203120
    2f4b696473205b203720302052205d202f54797065202f5061676573203e3e0a656e646f626a0a362030206f626a0a3c
    3c202f4546203c3c202f46203820302052203e3e202f46203c3965663530386335636266633135323565663533313532
    31653133353939333337383639333861376632666238316632396336383439343732373535303135613e202f54797065
    202f46696c6573706563202f5546203c3731376337343634663535633035633030343966363566626231663333323664
    64326264616261653063383733643638316233346461303631623639353339383e203e3e0a656e646f626a0a37203020
    6f626a0a3c3c202f436f6e74656e7473203920302052202f506172656e74203520302052202f54797065202f50616765
    203e3e0a656e646f626a0a382030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274
    797065202f74657874233266706c61696e202f54797065202f456d62656464656446696c65202f4c656e677468203438
    203e3e0a73747265616d0a2a5d7bfe5a43aeb9772e425e6b122302be6325f0105edc56f68e95afb810ba2a83062caded
    4c4df1772f2292c9513aa4656e6473747265616d0a656e646f626a0a392030206f626a0a3c3c202f46696c746572202f
    466c6174654465636f6465202f4c656e677468203830203e3e0a73747265616d0af2cfd240e517b3c5a56958d7364f8b
    6e482ea11f32640dad06cd7799b7b354995cc9d6ee3dda8824544f29eb731f53d0926979a0453c56317cf41452c1ef68
    5c46918f644f514966c8885f537a9a47cf656e6473747265616d0a656e646f626a0a31302030206f626a0a3c3c202f43
    46203c3c202f5374644346203c3c202f417574684576656e74202f446f634f70656e202f43464d202f4145535633202f
    4c656e677468203332203e3e203e3e202f46696c746572202f5374616e64617264202f4c656e67746820323536202f4f
    203c30623834336163373534663039663333663562343164326631373437376562333438643532343263656261383361
    336139373936643131646566356338346362393636373165303236653639383334316135633434393261646130323163
    31383e202f4f45203c363464633131333034633631363562363763316366306566373761613965313165623961336663
    653430646637633837303162393861633236333662353561323e202f50202d34202f5065726d73203c31303035393865
    303066323836616362613431376265616338386537313763363e202f522036202f53746d46202f5374644346202f5374
    7246202f5374644346202f55203c33653463396436396531383635373631653836663330626665313632643331633137
    303333386537663131646265326131356565633030666665353135646335336232393434323863343636326438646539
    38356433363033633661626366343e202f5545203c653833306165623631313433316231383730313066383138336563
    313665373132363138643437333631633332313562336639383863336539613765326339363e202f562035203e3e0a65
    6e646f626a0a787265660a302031310a303030303030303030302036353533352066200a303030303030303031352030
    30303030206e200a30303030303030313830203030303030206e200a30303030303030333530203030303030206e200a
    30303030303030363433203030303030206e200a30303030303030373438203030303030206e200a3030303030303038
    3037203030303030206e200a30303030303031303034203030303030206e200a30303030303031303637203030303030
    206e200a30303030303031323238203030303030206e200a30303030303031333738203030303030206e200a74726169
    6c6572203c3c202f496e666f203220302052202f526f6f74203120302052202f53697a65203131202f4944205b3c3030
    3131323233333434353536363737383839396161626263636464656566663e3c38306663663066363534656532636337
    393536353535666539303831646134633e5d202f456e637279707420313020302052203e3e0a7374617274787265660a
    313932360a2525454f460a
";

/// qpdf 11.9.0 output for the sample document, user password `user`,
/// owner password `owner` (aes-128-clear-meta.pdf).
const ENCRYPTED_AES_128_CLEAR_META: &str = "
    255044462d312e360a25bff7a2fe0a312030206f626a0a3c3c202f4d65746164617461203320302052202f4e616d6573
    203c3c202f456d62656464656446696c6573203420302052203e3e202f5061676573203520302052202f54797065202f
    436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f417574686f72203c37643730303663623561
    373762326437316339666462373732663562626261636130376130386639646237646639303430396163376233363039
    6565333633363e202f5469746c65203c3536333737373364666262303566386166663132396136333431636135343637
    31313863306161653930376631353566306338653634346336346231363433613e203e3e0a656e646f626a0a33203020
    6f626a0a3c3c202f53756274797065202f584d4c202f54797065202f4d65746164617461202f4c656e67746820323335
    203e3e0a73747265616d0a3c783a786d706d65746120786d6c6e733a783d2261646f62653a6e733a6d6574612f223e3c
    7264663a52444620786d6c6e733a7264663d22687474703a2f2f7777772e77332e6f72672f313939392f30322f32322d
    7264662d73796e7461782d6e7323223e3c7264663a4465736372697074696f6e20786d6c6e733a64633d22687474703a
    2f2f7075726c2e6f72672f64632f656c656d656e74732f312e312f223e3c64633a7469746c653e536563726574207469
    746c653c2f64633a7469746c653e3c2f7264663a4465736372697074696f6e3e3c2f7264663a5244463e3c2f783a786d
    706d6574613e656e6473747265616d0a656e646f626a0a342030206f626a0a3c3c202f4e616d6573205b203c61366539
    303364373564383566343339356362613935333934613931383134333435343364633935366338366365616566326233
    3036346539626331306338643e203620302052205d203e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e
    742031202f4b696473205b203720302052205d202f54797065202f5061676573203e3e0a656e646f626a0a362030206f
    626a0a3c3c202f4546203c3c202f46203820302052203e3e202f46203c37306437653332613831326334343139303437
    6539396466316632356663316362353464316134633030303631323966653739363533613731343963303334663e202f
    54797065202f46696c6573706563202f5546203c30393434333939616335666166636438386165626361356439653833
    6132633531356263373636313936386130326263656139343337346130353339323730303e203e3e0a656e646f626a0a
    372030206f626a0a3c3c202f436f6e74656e7473203920302052202f506172656e74203520302052202f54797065202f
    50616765203e3e0a656e646f626a0a382030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f
    53756274797065202f74657874233266706c61696e202f54797065202f456d62656464656446696c65202f4c656e6774
    68203438203e3e0a73747265616d0ac8596f04b5de9ddae48f9d25091d9432e854b837b6c5d8b1123f976b2440e5c8ff
    687cfb62f12dbad6bb838b06a4e77d656e6473747265616d0a656e646f626a0a392030206f626a0a3c3c202f46696c74
    6572202f466c6174654465636f6465202f4c656e677468203830203e3e0a73747265616d0a6c85160a439751ef0c9a49
    768b2f1914ebb05e9ced68c93f22e964e4b6428a134e9bf86023da476d264323300740e7ac3c93d3db4416eb0f0cae3a
    38be6bb5e2c4cb5967af737e859dbf4436c378bb88656e6473747265616d0a656e646f626a0a31302030206f626a0a3c
    3c202f4346203c3c202f5374644346203c3c202f417574684576656e74202f446f634f70656e202f43464d202f414553
    5632202f4c656e677468203136203e3e203e3e202f456e63727970744d657461646174612066616c7365202f46696c74
    6572202f5374616e64617264202f4c656e67746820313238202f4f203c30626133383335663838663930333838653734
    6535343538343132356365313432626530646532346336623064333737343665303735623839313735363637313e202f
    50202d34202f522034202f53746d46202f5374644346202f53747246202f5374644346202f55203c3463653436323835
    346538646637386465356638313438353064646239393664303132323435366139316261653531333432373361366462
    31333463383763343e202f562034203e3e0a656e646f626a0a787265660a302031310a30303030303030303030203635
    3533352066200a30303030303030303135203030303030206e200a30303030303030313134203030303030206e200a30
    303030303030323834203030303030206e200a30303030303030353939203030303030206e200a303030303030303730
    34203030303030206e200a30303030303030373633203030303030206e200a3030303030303039363020303030303020
    6e200a30303030303031303233203030303030206e200a30303030303031313834203030303030206e200a3030303030
    3031333334203030303030206e200a747261696c6572203c3c202f496e666f203220302052202f526f6f742031203020
    52202f53697a65203131202f4944205b3c30303131323233333434353536363737383839396161626263636464656566
    663e3c32646162376263636262343066326633336335306237343235363534366233383e5d202f456e63727970742031
    3020302052203e3e0a7374617274787265660a313635370a2525454f460a
";

/// The decoded content stream, embedded file and XMP packet of the
/// encrypted fixtures.
const PLAINTEXT_CONTENT: &[u8] = b"BT /F1 12 Tf (Hello encrypted world) Tj ET";
const PLAINTEXT_EMBEDDED: &[u8] = b"the embedded secret";
const PLAINTEXT_XMP: &[u8] = b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"><rdf:Description xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:title>Secret title</dc:title></rdf:Description></rdf:RDF></x:xmpmeta>";

/// Every fixture except the cleartext-metadata one, with the same passwords.
const ALL_ENCRYPTED: [&str; 5] = [
    ENCRYPTED_RC4_40,
    ENCRYPTED_RC4_128,
    ENCRYPTED_AES_128,
    ENCRYPTED_AES_256_R5,
    ENCRYPTED_AES_256_R6,
];

fn parsed_encrypted(hex: &str) -> Pdf {
    let bytes = unhex(hex);
    Pdf::parse(&bytes).expect("encrypted fixture parses")
}

fn decrypted(hex: &str) -> Pdf {
    let pdf = parsed_encrypted(hex);
    assert!(pdf.is_encrypted());
    pdf.decrypt(b"user")
        .expect("the user password opens the document")
}

/// Replace the value of a `/key <hex>` entry, for hostile mutations.
fn replace_hex_entry(text: &str, key: &str, value: &str) -> String {
    let marker = format!("/{key} <");
    let Some(start) = text.find(&marker) else {
        return text.to_string();
    };
    let value_start = start + marker.len();
    let Some(end) = text[value_start..].find('>') else {
        return text.to_string();
    };
    let mut out = String::new();
    out.push_str(&text[..value_start]);
    out.push_str(value);
    out.push_str(&text[value_start + end..]);
    out
}

#[test]
fn parses_the_encryption_dictionary() {
    let cases = [
        (ENCRYPTED_RC4_40, 1, 2, 40),
        (ENCRYPTED_RC4_128, 2, 3, 128),
        (ENCRYPTED_AES_128, 4, 4, 128),
        (ENCRYPTED_AES_256_R5, 5, 5, 256),
        (ENCRYPTED_AES_256_R6, 5, 6, 256),
    ];
    for (hex, version, revision, key_bits) in cases {
        let pdf = parsed_encrypted(hex);
        let encryption = pdf.encryption().expect("encryption dictionary");
        assert_eq!(encryption.version, version);
        assert_eq!(encryption.revision, revision);
        assert_eq!(encryption.key_bits, key_bits);
        assert!(encryption.encrypt_metadata);
        assert_eq!(encryption.permissions, -4);
        let method = match revision {
            2 | 3 => PdfCryptMethod::Rc4,
            4 => PdfCryptMethod::Aes128,
            _ => PdfCryptMethod::Aes256,
        };
        assert_eq!(encryption.string_method, method);
        assert_eq!(encryption.stream_method, method);
        assert_eq!(encryption.embedded_file_method, method);
        assert_eq!(
            method.label(),
            match revision {
                2 | 3 => "RC4",
                4 => "AES-128",
                _ => "AES-256",
            }
        );
    }
}

#[test]
fn decrypts_every_security_handler_revision() {
    for hex in ALL_ENCRYPTED {
        let pdf = decrypted(hex);
        assert!(!pdf.is_encrypted());

        let metadata = pdf.metadata();
        assert_eq!(metadata.title().as_deref(), Some("Secret title"));
        assert_eq!(metadata.author().as_deref(), Some("Alice"));
        assert_eq!(metadata.xmp.as_deref(), Some(PLAINTEXT_XMP));

        let files = pdf.embedded_files();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "secret.txt");
        assert_eq!(files[0].mime_type.as_deref(), Some("text/plain"));
        assert_eq!(
            pdf.extract_decoded(&files[0])
                .expect("the embedded file decodes")
                .as_slice(),
            PLAINTEXT_EMBEDDED
        );

        let mut saw_content = false;
        for object in pdf.objects() {
            if let PdfValue::Stream(stream) = &object.value
                && let Ok(decoded) = pdf.decode_stream(stream)
            {
                saw_content |= decoded.as_slice() == PLAINTEXT_CONTENT;
            }
        }
        assert!(
            saw_content,
            "the content stream decodes through FlateDecode"
        );
    }
}

#[test]
fn owner_password_also_decrypts() {
    for hex in ALL_ENCRYPTED {
        let pdf = parsed_encrypted(hex);
        assert!(
            pdf.decrypt(b"owner").is_ok(),
            "the owner password opens the document"
        );
    }
}

#[test]
fn wrong_password_is_a_typed_error() {
    for hex in ALL_ENCRYPTED {
        let pdf = parsed_encrypted(hex);
        assert!(matches!(
            pdf.decrypt(b"not the password"),
            Err(PdfEncryptError::WrongPassword)
        ));
        assert!(matches!(
            pdf.decrypt(b""),
            Err(PdfEncryptError::WrongPassword)
        ));
    }
}

#[test]
fn cleartext_metadata_is_not_decrypted_again() {
    let pdf = parsed_encrypted(ENCRYPTED_AES_128_CLEAR_META);
    assert!(
        !pdf.encryption()
            .expect("encryption dictionary")
            .encrypt_metadata
    );
    let pdf = pdf
        .decrypt(b"user")
        .expect("the user password opens the document");
    let metadata = pdf.metadata();
    // The /Info strings are still encrypted and decrypt normally...
    assert_eq!(metadata.title().as_deref(), Some("Secret title"));
    // ...but the metadata stream was left in cleartext by the producer and
    // must not be decrypted a second time.
    assert_eq!(metadata.xmp.as_deref(), Some(PLAINTEXT_XMP));
}

#[test]
fn unencrypted_documents_have_no_encryption() {
    let (bytes, _) = build_pdf("1.4", &["<< /Type /Catalog >>"], "");
    let pdf = Pdf::parse(&bytes).expect("plain document");
    assert_eq!(pdf.encryption(), Err(PdfEncryptError::NotEncrypted));
    assert!(matches!(
        pdf.decrypt(b"user"),
        Err(PdfEncryptError::NotEncrypted)
    ));
}

#[test]
fn hostile_encryption_dictionaries_do_not_panic() {
    let text = String::from_utf8_lossy(&unhex(ENCRYPTED_AES_128)).into_owned();
    let mutations = [
        ("/R 4", "/R 9"),
        ("/V 4", "/V 3"),
        ("/Length 128", "/Length 999999999"),
        ("/StmF /StdCF", "/StmF /Missing"),
        ("/CFM /AESV2", "/CFM /Bogus"),
        ("/Filter /Standard", "/Filter /Custom"),
        ("/Encrypt 10 0 R", "/Encrypt 99 0 R"),
        ("/Encrypt 10 0 R", "/Encrypt << /V 4 >>"),
    ];
    for (from, to) in mutations {
        assert!(text.contains(from), "the fixture contains {from}");
        let mutated = text.replace(from, to);
        let Ok(pdf) = Pdf::parse(mutated.as_bytes()) else {
            continue;
        };
        let _ = pdf.encryption();
        let _ = pdf.decrypt(b"user");
        let _ = pdf.decrypt(b"owner");
    }
}

#[test]
fn truncated_encryption_entries_are_errors() {
    let cases = [
        (ENCRYPTED_AES_128, "O"),
        (ENCRYPTED_AES_128, "U"),
        (ENCRYPTED_AES_256_R6, "O"),
        (ENCRYPTED_AES_256_R6, "U"),
        (ENCRYPTED_AES_256_R6, "UE"),
        (ENCRYPTED_AES_256_R6, "OE"),
    ];
    for (hex, entry) in cases {
        let text = String::from_utf8_lossy(&unhex(hex)).into_owned();
        let mutated = replace_hex_entry(&text, entry, "0011");
        let pdf = Pdf::parse(mutated.as_bytes()).expect("mutated fixture parses");
        assert!(
            pdf.decrypt(b"user").is_err(),
            "a truncated /{entry} is a typed error"
        );
    }
}

#[test]
fn decrypting_truncated_documents_does_not_panic() {
    let bytes = unhex(ENCRYPTED_AES_256_R6);
    for cut in (0..=bytes.len()).step_by(61) {
        let Ok(pdf) = Pdf::parse(&bytes[..cut]) else {
            continue;
        };
        let _ = pdf.encryption();
        let _ = pdf.decrypt(b"user");
        let _ = pdf.decrypt(b"wrong");
    }
    let bytes = unhex(ENCRYPTED_RC4_40);
    for cut in (0..=bytes.len()).step_by(17) {
        let Ok(pdf) = Pdf::parse(&bytes[..cut]) else {
            continue;
        };
        let _ = pdf.encryption();
        let _ = pdf.decrypt(b"user");
        let _ = pdf.decrypt(b"wrong");
    }
}

/// Cut a document at its last classic `xref` keyword: the objects stay, the
/// cross-reference table, trailer and `%%EOF` are gone.
fn without_xref(bytes: &[u8]) -> Vec<u8> {
    let position = bytes
        .windows(6)
        .rposition(|window| window == b"\nxref\n")
        .expect("a cross-reference table")
        + 1;
    bytes[..position].to_vec()
}

/// Point every in-use cross-reference entry at offset 0, keeping the table's
/// shape but not its meaning.
fn zero_xref_offsets(bytes: &mut [u8]) {
    let marker = b" 00000 n";
    let mut index = 0;
    while let Some(position) = bytes[index..]
        .windows(marker.len())
        .position(|window| window == marker)
    {
        let position = index + position;
        if position >= 10 {
            bytes[position - 10..position].fill(b'0');
        }
        index = position + marker.len();
    }
}

#[test]
fn recovers_a_broken_cross_reference_table() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R >>",
    ];
    let (bytes, _) = build_pdf("1.4", &objects, "");
    let damaged = without_xref(&bytes);

    let pdf = Pdf::recover(&damaged).expect("damaged document recovers");
    assert!(pdf.recovered());
    assert!(
        pdf.warnings()
            .iter()
            .any(|warning| matches!(warning, PdfWarning::MissingXref))
    );
    assert!(
        pdf.warnings()
            .iter()
            .any(|warning| matches!(warning, PdfWarning::RebuiltXref { entries } if *entries >= 3))
    );
    assert!(
        pdf.warnings()
            .iter()
            .any(|warning| matches!(warning, PdfWarning::MissingRoot))
    );
    // Every scanned object is listed by the rebuilt table, at its real
    // offset, and resolves even though the damaged xref never named it.
    for object in pdf.objects() {
        let entry = pdf
            .xref_entries()
            .iter()
            .find(|entry| entry.number == object.number)
            .expect("rebuilt entry");
        assert_eq!(entry.kind, XrefKind::InUse);
        assert_eq!(entry.offset as usize, object.offset);
        assert!(pdf.object(object.number, object.generation).is_some());
    }
    assert_eq!(
        pdf.trailer().get("Root"),
        Some(&PdfValue::Reference {
            number: 1,
            generation: 0
        })
    );
    assert_eq!(pdf.page_count(), 1);

    // parse() stays as tolerant as before, but claims no repair.
    let pdf = Pdf::parse(&damaged).expect("damaged document still parses");
    assert!(!pdf.recovered());
    assert!(pdf.warnings().is_empty());
    assert!(pdf.xref_entries().is_empty());
}

#[test]
fn recovers_a_missing_eof_marker() {
    let (bytes, _) = build_pdf("1.4", &["<< /Type /Catalog >>"], "");
    let eof = bytes
        .windows(5)
        .rposition(|window| window == b"%%EOF")
        .expect("an EOF marker");
    let pdf = Pdf::recover(&bytes[..eof]).expect("missing EOF recovers");

    assert!(pdf.recovered());
    assert_eq!(pdf.warnings(), &[PdfWarning::MissingEof][..]);
    // The table and trailer were readable, so nothing was rebuilt.
    assert!(pdf.trailer().get("Root").is_some());
    assert!(!pdf.xref_entries().is_empty());

    let parsed = Pdf::parse(&bytes[..eof]).expect("missing EOF still parses");
    assert!(!parsed.recovered());
}

#[test]
fn recovers_from_a_wrong_root() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 4 0 R >> >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R >>",
        "<< /Names [(note.txt) 5 0 R] >>",
        "<< /Type /Filespec /F (note.txt) /EF << /F 6 0 R >> >>",
        "<< /Length 5 >>\nstream\nhello\nendstream",
    ];
    // /Root points at a page, not at the catalog.
    let (bytes, _) = build_pdf("1.4", &objects, "/Root 3 0 R");
    let pdf = Pdf::recover(&bytes).expect("wrong root recovers");

    assert!(pdf.recovered());
    assert!(pdf.warnings().contains(&PdfWarning::WrongRoot));
    assert_eq!(
        pdf.trailer().get("Root"),
        Some(&PdfValue::Reference {
            number: 1,
            generation: 0
        })
    );
    assert_eq!(pdf.page_count(), 1);
    let files = pdf.embedded_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "note.txt");
    assert_eq!(pdf.extract(&files[0]), Some(&b"hello"[..]));
}

#[test]
fn recovers_a_truncated_document() {
    let bytes = sample_document();
    let cut = bytes.len() * 2 / 3;
    let pdf = Pdf::recover(&bytes[..cut]).expect("truncated document recovers");

    assert!(pdf.recovered());
    assert!(pdf.warnings().contains(&PdfWarning::MissingEof));
    assert!(!pdf.objects().is_empty());
    for object in pdf.objects() {
        assert!(pdf.object(object.number, object.generation).is_some());
    }
    assert!(pdf.metadata().recovered);
}

#[test]
fn recovers_a_truncated_stream_and_keeps_its_data() {
    let mut bytes = b"%PDF-1.4\n".to_vec();
    bytes.extend_from_slice(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n");
    bytes.extend_from_slice(b"2 0 obj\n<< /Length 4096 >>\nstream\nshort data");
    let pdf = Pdf::recover(&bytes).expect("truncated stream recovers");

    assert!(
        pdf.warnings()
            .iter()
            .any(|warning| matches!(warning, PdfWarning::Truncated { .. }))
    );
    let stream = pdf
        .objects()
        .iter()
        .find_map(|object| match &object.value {
            PdfValue::Stream(stream) => Some(stream),
            _ => None,
        })
        .expect("the partial stream");
    assert_eq!(stream.data, b"short data");
}

#[test]
fn salvages_object_streams_and_embedded_files() {
    let filespec = "<< /Type /Filespec /F (hidden.bin) /EF << /F 1 0 R >> >>";
    let header = format!("10 0 {} ", filespec.len());
    let content = format!("{header}{filespec}");
    let compressed = zlib_stored(content.as_bytes());
    let object_stream = [
        format!(
            "<< /Type /ObjStm /N 1 /First {} /Length {} /Filter /FlateDecode >>\nstream\n",
            header.len(),
            compressed.len()
        )
        .into_bytes(),
        compressed,
        b"\nendstream".to_vec(),
    ]
    .concat();
    let objects: [&[u8]; 2] = [b"<< /Length 5 >>\nstream\nhello\nendstream", &object_stream];
    let (bytes, _) = build_pdf_objects("1.5", &objects, "");
    let damaged = without_xref(&bytes);

    let pdf = Pdf::recover(&damaged).expect("object stream document recovers");
    assert!(
        pdf.compressed_objects()
            .iter()
            .any(|object| object.number == 10)
    );
    // No catalog or name tree survives, so the filespec object itself is
    // the only route to the embedded file.
    let files = pdf.embedded_files();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "hidden.bin");
    assert_eq!(pdf.extract(&files[0]), Some(&b"hello"[..]));
}

#[test]
fn salvages_untyped_object_streams_only_when_recovering() {
    let body = "<< /Title (inside) >>";
    let header = format!("7 0 {} ", body.len());
    let content = format!("{header}{body}");
    let compressed = zlib_stored(content.as_bytes());
    let object_stream = [
        format!(
            "<< /N 1 /First {} /Length {} /Filter /FlateDecode >>\nstream\n",
            header.len(),
            compressed.len()
        )
        .into_bytes(),
        compressed,
        b"\nendstream".to_vec(),
    ]
    .concat();
    let objects: [&[u8]; 2] = [b"<< /Type /Catalog >>", &object_stream];
    let (bytes, _) = build_pdf_objects("1.5", &objects, "");

    let pdf = Pdf::parse(&bytes).expect("document parses");
    assert!(pdf.compressed_objects().is_empty());

    let pdf = Pdf::recover(&bytes).expect("document recovers");
    assert_eq!(pdf.compressed_objects().len(), 1);
    assert_eq!(
        pdf.object(7, 0).map(|object| object.summary()),
        Some("<< /Title (string 6 bytes) >>".to_string())
    );
    assert!(
        pdf.warnings()
            .iter()
            .any(|warning| matches!(warning, PdfWarning::DamagedObjectStream { number: 2 }))
    );
}

#[test]
fn recovering_a_valid_document_reports_no_repairs() {
    let bytes = sample_document();
    let pdf = Pdf::recover(&bytes).expect("valid document recovers");

    assert!(!pdf.recovered());
    assert!(pdf.warnings().is_empty());
    let parsed = Pdf::parse(&bytes).expect("valid document parses");
    assert_eq!(pdf.objects(), parsed.objects());
    assert_eq!(pdf.xref_entries(), parsed.xref_entries());
    assert_eq!(pdf.trailer(), parsed.trailer());
    assert_eq!(pdf.page_count(), parsed.page_count());
    assert_eq!(pdf.embedded_files(), parsed.embedded_files());
}

#[test]
fn detects_linearized_documents() {
    let objects = [
        "<< /Linearized 1 /L 2048 /N 1 /First 12 >>",
        "<< /Type /Catalog >>",
    ];
    let (bytes, _) = build_pdf("1.4", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("linearized document parses");
    assert!(pdf.is_linearized());
    assert!(pdf.metadata().linearized);

    let (plain, _) = build_pdf("1.4", &["<< /Type /Catalog >>"], "");
    let pdf = Pdf::parse(&plain).expect("plain document parses");
    assert!(!pdf.is_linearized());
    assert!(!pdf.metadata().linearized);
}

#[test]
fn metadata_exposes_encryption_and_repair_state() {
    let (bytes, _) = build_pdf(
        "1.4",
        &["<< /Type /Catalog >>", "<< /Type /Encrypt >>"],
        "/Encrypt 2 0 R ",
    );
    let metadata = Pdf::parse(&bytes).expect("encrypted document").metadata();
    assert!(metadata.encrypted);
    assert!(!metadata.recovered);

    let (bytes, _) = build_pdf("1.4", &["<< /Type /Catalog >>"], "");
    let eof = bytes
        .windows(5)
        .rposition(|window| window == b"%%EOF")
        .expect("an EOF marker");
    let metadata = Pdf::recover(&bytes[..eof])
        .expect("missing EOF recovers")
        .metadata();
    assert!(metadata.recovered);
    assert!(!metadata.encrypted);
}

#[test]
fn recovery_warnings_are_capped() {
    let bodies: Vec<String> = (0..100)
        .map(|index| format!("<< /Index {index} >>"))
        .collect();
    let objects: Vec<&str> = bodies.iter().map(String::as_str).collect();
    let (mut bytes, _) = build_pdf("1.4", &objects, "");
    zero_xref_offsets(&mut bytes);

    let pdf = Pdf::recover(&bytes).expect("damaged xref recovers");
    assert!(pdf.recovered());
    assert!(pdf.warnings().len() < 100);
    assert_eq!(pdf.warnings().last(), Some(&PdfWarning::TooManyWarnings));
    // The table was rebuilt from the scan all the same.
    assert!(
        pdf.xref_entries()
            .iter()
            .any(|entry| entry.number == 100 && entry.kind == XrefKind::InUse)
    );
}

#[test]
fn recovering_hostile_input_does_not_panic() {
    let bytes = sample_document();
    for cut in (0..=bytes.len()).step_by(7) {
        let Ok(pdf) = Pdf::recover(&bytes[..cut]) else {
            continue;
        };
        let _ = pdf.metadata();
        for file in pdf.embedded_files() {
            let _ = pdf.extract_decoded(&file);
        }
        for object in pdf.objects().iter().chain(pdf.compressed_objects()) {
            if let PdfValue::Stream(stream) = &object.value {
                let _ = stream.decode();
                let _ = pdf.decode_stream(stream);
            }
        }
        for warning in pdf.warnings() {
            let _ = warning.to_string();
        }
    }

    // Object headers with absurd lengths and no terminators.
    let mut hostile = b"%PDF-1.7\n".to_vec();
    for number in 1..200u64 {
        hostile.extend_from_slice(
            format!("{number} 0 obj\n<< /Length 999999 /N 5 /First 3 >>\nstream\n").as_bytes(),
        );
        hostile.extend_from_slice(&[0xFF; 17]);
        hostile.push(b'\n');
    }
    let pdf = Pdf::recover(&hostile).expect("hostile input recovers");
    assert!(pdf.warnings().len() < 100);
    for object in pdf.objects() {
        let _ = object.summary();
    }
}

// ---------------------------------------------------------------------------
// Forms, annotations, signatures and JavaScript
// ---------------------------------------------------------------------------

#[test]
fn extracts_acroform_fields_and_widgets() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 10 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /Annots [4 0 R 6 0 R 7 0 R 9 0 R] >>",
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) /V (Alice) /DV (Bob) /Ff 1 /Rect [10 20 110 60] >>",
        "<< /FT /Ch /T (color) /Opt [(red) (green) [(x) (X label)]] /Kids [6 0 R] >>",
        "<< /Type /Annot /Subtype /Widget /Parent 5 0 R /Rect [0 0 50 50] >>",
        "<< /Type /Annot /Subtype /Widget /FT /Btn /T (agree) /Ff 32768 /V /Yes /Rect [1 1 2 2] >>",
        "<< /FT /Btn /T (group) /Ff 49152 /V /Choice1 /Kids [9 0 R] >>",
        "<< /Type /Annot /Subtype /Widget /Parent 8 0 R /Rect [20 20 40 40] >>",
        "<< /Fields [4 0 R 5 0 R 7 0 R 8 0 R] >>",
    ];
    let (bytes, _) = build_pdf("1.7", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("form PDF parses");

    let fields = pdf.form_fields();
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[0].name, "name");
    assert_eq!(fields[0].field_type, Some(FormFieldType::Text));
    assert_eq!(fields[0].value, Some(FormValue::Text("Alice".to_string())));
    assert_eq!(
        fields[0].default_value,
        Some(FormValue::Text("Bob".to_string()))
    );
    assert_eq!(fields[0].flags, 1);
    assert!(fields[0].options.is_empty());
    assert_eq!(fields[0].widgets.len(), 1);
    assert_eq!(fields[0].widgets[0].page, Some(0));
    assert_eq!(
        fields[0].widgets[0].rect,
        Some(PdfRect {
            x0: 10.0,
            y0: 20.0,
            x1: 110.0,
            y1: 60.0
        })
    );

    assert_eq!(fields[1].name, "color");
    assert_eq!(fields[1].field_type, Some(FormFieldType::Choice));
    assert_eq!(fields[1].options, ["red", "green", "x = X label"]);
    assert_eq!(
        fields[1].widgets[0].rect,
        Some(PdfRect {
            x0: 0.0,
            y0: 0.0,
            x1: 50.0,
            y1: 50.0
        })
    );

    assert_eq!(fields[2].name, "agree");
    assert_eq!(fields[2].field_type, Some(FormFieldType::Button));
    assert_eq!(fields[2].value, Some(FormValue::Name("Yes".to_string())));
    assert_eq!(fields[2].flags, 32768);
    assert_eq!(fields[2].widgets[0].page, Some(0));

    assert_eq!(fields[3].name, "group");
    assert_eq!(fields[3].flags, 49152);
    assert_eq!(
        fields[3].value,
        Some(FormValue::Name("Choice1".to_string()))
    );

    // The widget annotations of the page are linked back to their fields.
    let annotations = pdf.annotations();
    let widgets: Vec<&hexcraft::pdf::Annotation> = annotations
        .iter()
        .filter(|annotation| annotation.subtype == "Widget")
        .collect();
    assert_eq!(widgets.len(), 4);
    assert_eq!(widgets[0].field.as_deref(), Some("name"));
    assert_eq!(widgets[1].field.as_deref(), Some("color"));
    assert_eq!(widgets[2].field.as_deref(), Some("agree"));
    assert_eq!(widgets[3].field.as_deref(), Some("group"));
}

#[test]
fn nested_field_names_and_types_are_inherited() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R >>",
        "<< /FT /Tx /Ff 2 /T (address) /Kids [5 0 R] >>",
        "<< /T (city) /V (Berlin) /Kids [7 0 R] >>",
        "<< /Fields [4 0 R] >>",
        "<< /Subtype /Widget /Parent 5 0 R /Rect [5 5 15 15] >>",
    ];
    let (bytes, _) = build_pdf("1.7", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("nested form PDF parses");
    let fields = pdf.form_fields();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].name, "address");
    assert_eq!(fields[0].field_type, Some(FormFieldType::Text));
    assert_eq!(fields[1].name, "address.city");
    assert_eq!(fields[1].field_type, Some(FormFieldType::Text));
    assert_eq!(fields[1].flags, 2);
    assert_eq!(fields[1].value, Some(FormValue::Text("Berlin".to_string())));
    assert_eq!(fields[1].widgets.len(), 1);
    assert_eq!(fields[1].widgets[0].page, None);
}

#[test]
fn extracts_page_annotations() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        "<< /Type /Page /Parent 2 0 R /Annots [5 0 R 6 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /Annots [7 0 R 8 0 R 9 0 R] >>",
        "<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] /Contents (note text) /T (Reviewer) >>",
        "<< /Type /Annot /Subtype /Link /Rect [0 0 100 20] /A << /URI (https://example.com) >> >>",
        "<< /Subtype /Highlight /Rect [5 5 50 50] /Contents (marked) >>",
        "<< /Subtype /FreeText /Rect [3 4 1 2] /Contents (comment) >>",
        "<< /Subtype /Stamp /Rect [7 7 70 70] /Contents (approved) >>",
    ];
    let (bytes, _) = build_pdf("1.7", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("annotation PDF parses");
    let annotations = pdf.annotations();
    assert_eq!(annotations.len(), 5);
    assert_eq!(annotations[0].page, 0);
    assert_eq!(annotations[0].subtype, "Text");
    assert_eq!(annotations[0].contents.as_deref(), Some("note text"));
    assert_eq!(annotations[0].title.as_deref(), Some("Reviewer"));
    assert_eq!(
        annotations[0].rect,
        Some(PdfRect {
            x0: 10.0,
            y0: 10.0,
            x1: 30.0,
            y1: 30.0
        })
    );
    assert_eq!(annotations[1].page, 0);
    assert_eq!(annotations[1].subtype, "Link");
    assert_eq!(annotations[1].uri.as_deref(), Some("https://example.com"));
    assert_eq!(annotations[2].page, 1);
    assert_eq!(annotations[2].subtype, "Highlight");
    assert_eq!(annotations[2].contents.as_deref(), Some("marked"));
    // A reversed rectangle is normalized.
    assert_eq!(
        annotations[3].rect,
        Some(PdfRect {
            x0: 1.0,
            y0: 2.0,
            x1: 3.0,
            y1: 4.0
        })
    );
    assert_eq!(annotations[4].subtype, "Stamp");
    assert_eq!(annotations[4].contents.as_deref(), Some("approved"));
}

/// A DER TLV with a short or long-form length.
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = body.len();
    if length < 0x80 {
        out.push(length as u8);
    } else if length <= 0xFF {
        out.extend_from_slice(&[0x81, length as u8]);
    } else {
        out.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]);
    }
    out.extend_from_slice(body);
    out
}

/// A minimal CMS SignedData blob that records `message_digest` in its
/// signed messageDigest attribute, with `digest_oid` as the digest algorithm.
fn pkcs7_blob(digest_oid: &[u8], message_digest: &[u8]) -> Vec<u8> {
    let algorithm = der(0x30, &[der(0x06, digest_oid), der(0x05, &[])].concat());
    let signed_attributes = der(
        0xA0,
        &der(
            0x30,
            &[
                der(
                    0x06,
                    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04],
                ),
                der(0x31, &der(0x04, message_digest)),
            ]
            .concat(),
        ),
    );
    let signer_info = der(
        0x30,
        &[
            der(0x02, &[1]),
            der(0x30, &der(0x02, &[1])),
            algorithm.clone(),
            signed_attributes,
            algorithm.clone(),
            der(0x04, &[0u8; 16]),
        ]
        .concat(),
    );
    let signed_data = der(
        0x30,
        &[
            der(0x02, &[1]),
            der(0x31, &algorithm),
            der(
                0x30,
                &der(
                    0x06,
                    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01],
                ),
            ),
            der(0x31, &signer_info),
        ]
        .concat(),
    );
    der(
        0x30,
        &[
            der(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02],
            ),
            der(0xA0, &signed_data),
        ]
        .concat(),
    )
}

fn find_marker(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("fixture marker")
}

/// A one-page document with a signature field. The `/Contents` placeholder is
/// filled with a CMS blob recording the digest of the signed bytes, and
/// `/ByteRange` with ranges over everything but that blob. `tamper` flips a
/// byte after signing; `short_range` leaves the last ten bytes unsigned.
fn signed_document(
    algorithm: Algorithm,
    digest_oid: &[u8],
    tamper: bool,
    short_range: bool,
) -> Vec<u8> {
    let contents_len = 1024;
    let placeholder = "0".repeat(contents_len);
    let signature = format!(
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached \
         /Name (Alice Example) /M (D:20260101120000Z) /Reason (Approved) \
         /Location (Berlin) \
         /ByteRange [0000000000 0000000000 0000000000 0000000000] \
         /Contents <{placeholder}> >>"
    );
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /Annots [5 0 R] >>",
        "<< /FT /Sig /T (Signature1) /V 7 0 R >>",
        "<< /Type /Annot /Subtype /Widget /Parent 4 0 R /Rect [100 100 300 150] >>",
        "<< /Fields [4 0 R] >>",
        signature.as_str(),
    ];
    let (mut bytes, _) = build_pdf("1.7", &objects, "");
    let contents = format!("<{placeholder}>");
    let hex_start = find_marker(&bytes, contents.as_bytes());
    let hex_end = hex_start + contents.len();
    let end = if short_range {
        bytes.len().saturating_sub(10)
    } else {
        bytes.len()
    };
    let last = end.saturating_sub(hex_end);
    // Every field is padded to keep the range as long as the placeholder: the
    // offsets are measured before the splice.
    let range = format!("[{:010} {hex_start:010} {hex_end:010} {last:010}]", 0);
    let range_placeholder = "[0000000000 0000000000 0000000000 0000000000]";
    let range_start = find_marker(&bytes, range_placeholder.as_bytes());
    bytes.splice(
        range_start..range_start + range_placeholder.len(),
        range.bytes(),
    );
    let mut signed = bytes[..hex_start].to_vec();
    signed.extend_from_slice(&bytes[hex_end..]);
    let digest = algorithm.raw(&signed);
    let blob = pkcs7_blob(digest_oid, &digest);
    let mut hex = String::new();
    for byte in &blob {
        hex.push_str(&format!("{byte:02X}"));
    }
    assert!(hex.len() <= contents_len);
    hex.push_str(&"0".repeat(contents_len - hex.len()));
    bytes.splice(hex_start + 1..hex_start + 1 + contents_len, hex.bytes());
    if tamper {
        // The binary comment after the header is inside the signed range but
        // does not affect the structure.
        bytes[10] ^= 0xFF;
    }
    bytes
}

#[test]
fn verifies_signature_byte_range_and_digest() {
    let sha256_oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

    let bytes = signed_document(Algorithm::Sha256, &sha256_oid, false, false);
    let pdf = Pdf::parse(&bytes).expect("signed PDF parses");
    let signatures = pdf.signatures();
    assert_eq!(signatures.len(), 1);
    let signature = &signatures[0];
    assert_eq!(signature.signer.as_deref(), Some("Alice Example"));
    assert_eq!(signature.date.as_deref(), Some("D:20260101120000Z"));
    assert_eq!(signature.reason.as_deref(), Some("Approved"));
    assert_eq!(signature.location.as_deref(), Some("Berlin"));
    assert_eq!(signature.filter.as_deref(), Some("Adobe.PPKLite"));
    assert_eq!(signature.sub_filter.as_deref(), Some("adbe.pkcs7.detached"));
    assert_eq!(signature.byte_range.len(), 2);
    assert_eq!(signature.byte_range[0].0, 0);
    assert_eq!(
        signature.byte_range[1].0 + signature.byte_range[1].1,
        bytes.len()
    );
    assert!(signature.covers_file);
    assert_eq!(signature.digest_algorithm, Some(SignatureDigest::Sha256));
    assert!(signature.digest.is_some());
    assert_eq!(signature.digest, signature.expected_digest);
    assert_eq!(signature.digest_matches, Some(true));

    let tampered = signed_document(Algorithm::Sha256, &sha256_oid, true, false);
    let pdf = Pdf::parse(&tampered).expect("tampered PDF parses");
    let signatures = pdf.signatures();
    let signature = &signatures[0];
    assert!(signature.covers_file);
    assert_eq!(signature.digest_matches, Some(false));

    let short = signed_document(Algorithm::Sha256, &sha256_oid, false, true);
    let pdf = Pdf::parse(&short).expect("short-range PDF parses");
    let signatures = pdf.signatures();
    let signature = &signatures[0];
    assert!(!signature.covers_file);
    assert_eq!(signature.digest_algorithm, Some(SignatureDigest::Sha256));
    assert_eq!(signature.digest_matches, None);
}

#[test]
fn extracts_javascript_actions() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 5 0 R /OpenAction << /S /JavaScript /JS (app.alert\\('open'\\)) /Next << /S /JavaScript /JS (next script) >> >> /Names << /JavaScript 6 0 R >> >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /Annots [4 0 R] >>",
        "<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] /A << /S /JavaScript /JS (annot script) >> >>",
        "<< /Fields [7 0 R] >>",
        "<< /Names [(startup) 8 0 R] >>",
        "<< /FT /Tx /T (name) /AA << /V << /S /JavaScript /JS (validate script) >> >> >>",
        "<< /S /JavaScript /JS 9 0 R >>",
        "<< /Length 13 >>\nstream\nstream script\nendstream",
    ];
    let (bytes, _) = build_pdf("1.7", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("JavaScript PDF parses");
    let actions = pdf.javascript_actions();
    let script = |name: &str| {
        actions
            .iter()
            .find(|action| action.name == name)
            .map(|action| action.script.as_str())
    };
    assert_eq!(script("OpenAction"), Some("app.alert('open')"));
    assert_eq!(script("OpenAction:Next"), Some("next script"));
    assert_eq!(script("startup"), Some("stream script"));
    assert_eq!(script("Annot:Text:0"), Some("annot script"));
    assert_eq!(script("Field:name:V"), Some("validate script"));
}

#[test]
fn hostile_forms_annotations_and_signatures_do_not_panic() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R /OpenAction 8 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /Annots [5 0 R 6 0 R 10 0 R] >>",
        "<< /Fields [7 0 R] >>",
        "<< /Subtype /Widget /Rect [0 0 0 0] /Parent 6 0 R >>",
        "<< /Subtype /Text /Rect [1 2] /Parent 5 0 R /A << /S /JavaScript /JS (loop) /Next 9 0 R >> >>",
        "<< /FT /Tx /T (self) /Kids [7 0 R 4 0 R 5 0 R] /V 999999999999999999999999999 /Ff -1 >>",
        "[8 0 R << /S /JavaScript /JS (array) >>]",
        "<< /S /JavaScript /JS (next) /Next 9 0 R >>",
        "<< /Type /Sig /ByteRange [0 -1 999999999999999999999999 5 7] /Contents <3082FFFF00> >>",
        "<< /Type /Sig /ByteRange [0 10 20 30] /Contents <3080> >>",
    ];
    let (bytes, _) = build_pdf("1.7", &objects, "");
    for cut in (0..=bytes.len()).step_by(11) {
        let Ok(pdf) = Pdf::parse(&bytes[..cut]) else {
            continue;
        };
        let _ = pdf.form_fields();
        let _ = pdf.annotations();
        let _ = pdf.signatures();
        let _ = pdf.javascript_actions();
    }
    let pdf = Pdf::parse(&bytes).expect("hostile form PDF parses");
    assert!(!pdf.form_fields().is_empty());
    let signatures = pdf.signatures();
    assert_eq!(signatures.len(), 2);
    assert!(signatures.iter().all(|signature| !signature.covers_file));
    assert!(
        signatures
            .iter()
            .all(|signature| signature.digest_matches.is_none())
    );
}

#[test]
fn text_extracts_content_stream_text_operators() {
    let content = b"BT (Hello HexCraft) Tj [(Wor) 10 (ld)] TJ (line two) ' <4869> Tj ET";
    let stream = format!(
        "<< /Length {} >>\nstream\n{}\nendstream",
        content.len(),
        String::from_utf8_lossy(content)
    );
    let objects: [&[u8]; 4] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
        stream.as_bytes(),
    ];
    let (bytes, _) = build_pdf_objects("1.4", &objects, "");
    let pdf = Pdf::parse(&bytes).expect("text PDF parses");
    let text = pdf.text_layer();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        vec!["Hello HexCraft", "World", "line two", "Hi"],
        "{text:?}"
    );
}
