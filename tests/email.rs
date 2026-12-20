//! Tests for the read-only email parser: EML, mbox, MSG, DBX, PFC and PST detection.

use hexcraft::email::{EmailError, MailAddress, MailFormat, Mailbox, decode_header_value};
use hexcraft::ole::{ENDOFCHAIN, FATSECT, FREESECT, NOSTREAM, SIGNATURE};

// ---------------------------------------------------------------------------
// EML and mbox samples
// ---------------------------------------------------------------------------

fn sample_eml() -> Vec<u8> {
    concat!(
        "From: Alice <alice@example.com>\n",
        "To: Bob <bob@example.com>\n",
        "Cc: carol@example.com\n",
        "Bcc: dave@example.com\n",
        "Subject: Hello\n",
        "  folded world\n",
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\n",
        "Message-ID: <abc@example.com>\n",
        "MIME-Version: 1.0\n",
        "Content-Type: multipart/mixed; boundary=\"outer\"\n",
        "\n",
        "--outer\n",
        "Content-Type: text/plain; charset=utf-8\n",
        "Content-Transfer-Encoding: quoted-printable\n",
        "\n",
        "Hello=2C world=21\n",
        "Soft=\n",
        "break\n",
        "--outer\n",
        "Content-Type: text/plain\n",
        "Content-Transfer-Encoding: base64\n",
        "\n",
        "QmFzZTY0IGJvZHk=\n",
        "--outer\n",
        "Content-Type: application/octet-stream; name=\"data.bin\"\n",
        "Content-Disposition: attachment; filename=\"data.bin\"\n",
        "Content-Transfer-Encoding: base64\n",
        "\n",
        "AAECAwQ=\n",
        "--outer\n",
        "Content-Type: image/png; name=\"pixel.png\"\n",
        "Content-Disposition: inline\n",
        "Content-Transfer-Encoding: base64\n",
        "\n",
        "iVBORw0KGgo=\n",
        "--outer--\n",
    )
    .as_bytes()
    .to_vec()
}

fn sample_mbox() -> Vec<u8> {
    concat!(
        "From alice@example.com Mon Dec 21 10:00:00 2026\r\n",
        "From: alice@example.com\r\n",
        "To: bob@example.com\r\n",
        "Subject: First\r\n",
        "\r\n",
        "Body one.\r\n",
        "From bob@example.com Mon Dec 21 11:00:00 2026\r\n",
        "From: bob@example.com\r\n",
        "Subject: Second\r\n",
        "Content-Type: text/plain; charset=us-ascii\r\n",
        "\r\n",
        "Body two.\r\n",
    )
    .as_bytes()
    .to_vec()
}

// ---------------------------------------------------------------------------
// A minimal OLE compound-file builder for MSG samples, in the style of
// tests/ole.rs: every stream is small, so all data lives in the mini stream.
// ---------------------------------------------------------------------------

const SECTOR: usize = 512;
const ENTRY: usize = 128;
const MINI: usize = 64;

struct Node {
    name: String,
    data: Option<Vec<u8>>,
    children: Vec<Node>,
}

fn stream(name: &str, data: impl Into<Vec<u8>>) -> Node {
    Node {
        name: name.to_string(),
        data: Some(data.into()),
        children: Vec::new(),
    }
}

fn storage(name: &str, children: Vec<Node>) -> Node {
    Node {
        name: name.to_string(),
        data: None,
        children,
    }
}

struct Flat {
    name: String,
    data: Option<Vec<u8>>,
    child: u32,
    right: u32,
    start_mini: u32,
    size: u64,
}

/// Lay the node tree out as directory entries, siblings linked to the right.
fn flatten(children: &[Node], out: &mut Vec<Flat>) -> u32 {
    if children.is_empty() {
        return NOSTREAM;
    }
    let base = out.len();
    for node in children {
        out.push(Flat {
            name: node.name.clone(),
            data: node.data.clone(),
            child: NOSTREAM,
            right: NOSTREAM,
            start_mini: 0,
            size: 0,
        });
    }
    for (index, node) in children.iter().enumerate() {
        if index + 1 < children.len() {
            out[base + index].right = (base + index + 1) as u32;
        }
        if !node.children.is_empty() {
            out[base + index].child = flatten(&node.children, out);
        }
    }
    base as u32
}

fn sector_offset(sector: usize) -> usize {
    SECTOR + sector * SECTOR
}

fn fat_offset(sector: usize) -> usize {
    sector_offset(0) + sector * 4
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn build_msg(top: Vec<Node>) -> Vec<u8> {
    let mut entries = vec![Flat {
        name: "Root Entry".to_string(),
        data: None,
        child: NOSTREAM,
        right: NOSTREAM,
        start_mini: 0,
        size: 0,
    }];
    entries[0].child = flatten(&top, &mut entries);

    // Mini stream allocation: each stream gets consecutive mini sectors.
    let mut mini_stream: Vec<u8> = Vec::new();
    let mut mini_fat: Vec<u32> = Vec::new();
    for entry in entries.iter_mut().filter(|entry| entry.data.is_some()) {
        let data = entry.data.clone().unwrap_or_default();
        if data.is_empty() {
            continue;
        }
        let start = (mini_stream.len() / MINI) as u32;
        entry.start_mini = start;
        entry.size = data.len() as u64;
        let sectors = data.len().div_ceil(MINI);
        for index in 0..sectors {
            mini_fat.push(if index + 1 < sectors {
                start + index as u32 + 1
            } else {
                ENDOFCHAIN
            });
        }
        mini_stream.extend_from_slice(&data);
        while !mini_stream.len().is_multiple_of(MINI) {
            mini_stream.push(0);
        }
    }
    let mini_size = mini_stream.len();

    let dir_sectors = entries.len().div_ceil(SECTOR / ENTRY);
    let fat_sector = 0;
    let dir_start = 1;
    let mini_fat_start = dir_start + dir_sectors;
    let mini_fat_sectors = mini_fat.len().div_ceil(SECTOR / 4);
    let mini_stream_start = mini_fat_start + mini_fat_sectors;
    let mini_stream_sectors = mini_size.div_ceil(SECTOR);
    let total = mini_stream_start + mini_stream_sectors;
    let mut file = vec![0u8; SECTOR + total * SECTOR];

    // Header.
    file[..8].copy_from_slice(&SIGNATURE);
    put_u16(&mut file, 0x18, 0x3E);
    put_u16(&mut file, 0x1A, 3);
    put_u16(&mut file, 0x1C, 0xFFFE);
    put_u16(&mut file, 0x1E, 9);
    put_u16(&mut file, 0x20, 6);
    put_u32(&mut file, 0x2C, 1);
    put_u32(&mut file, 0x30, dir_start as u32);
    put_u32(&mut file, 0x38, 4096);
    put_u32(
        &mut file,
        0x3C,
        if mini_fat_sectors == 0 {
            ENDOFCHAIN
        } else {
            mini_fat_start as u32
        },
    );
    put_u32(&mut file, 0x40, mini_fat_sectors as u32);
    put_u32(&mut file, 0x44, ENDOFCHAIN);
    put_u32(&mut file, 0x48, 0);
    for index in 0..109 {
        put_u32(&mut file, 0x4C + index * 4, FREESECT);
    }
    put_u32(&mut file, 0x4C, fat_sector as u32);

    // FAT.
    for index in 0..SECTOR / 4 {
        put_u32(&mut file, sector_offset(0) + index * 4, FREESECT);
    }
    put_u32(&mut file, fat_offset(fat_sector), FATSECT);
    for index in 0..dir_sectors {
        let sector = dir_start + index;
        let next = if index + 1 < dir_sectors {
            (sector + 1) as u32
        } else {
            ENDOFCHAIN
        };
        put_u32(&mut file, fat_offset(sector), next);
    }
    for sector in mini_fat_start..mini_fat_start + mini_fat_sectors {
        put_u32(&mut file, fat_offset(sector), ENDOFCHAIN);
    }
    for index in 0..mini_stream_sectors {
        let sector = mini_stream_start + index;
        let next = if index + 1 < mini_stream_sectors {
            (sector + 1) as u32
        } else {
            ENDOFCHAIN
        };
        put_u32(&mut file, fat_offset(sector), next);
    }

    // Mini FAT.
    for sector in 0..mini_fat_sectors {
        for index in 0..SECTOR / 4 {
            put_u32(
                &mut file,
                sector_offset(mini_fat_start + sector) + index * 4,
                FREESECT,
            );
        }
    }
    for (index, value) in mini_fat.iter().enumerate() {
        put_u32(&mut file, sector_offset(mini_fat_start) + index * 4, *value);
    }

    // Mini stream (the root entry's data).
    let base = sector_offset(mini_stream_start);
    file[base..base + mini_stream.len()].copy_from_slice(&mini_stream);

    // Directory entries.
    let root_start = if mini_stream_sectors == 0 {
        ENDOFCHAIN
    } else {
        mini_stream_start as u32
    };
    for (index, entry) in entries.iter().enumerate() {
        let offset = sector_offset(dir_start + index / (SECTOR / ENTRY))
            + (index % (SECTOR / ENTRY)) * ENTRY;
        let units: Vec<u16> = entry.name.encode_utf16().collect();
        let units = &units[..units.len().min(31)];
        for (unit_index, unit) in units.iter().enumerate() {
            put_u16(&mut file, offset + unit_index * 2, *unit);
        }
        put_u16(&mut file, offset + 0x40, ((units.len() + 1) * 2) as u16);
        file[offset + 0x42] = if index == 0 {
            5
        } else if entry.data.is_some() {
            2
        } else {
            1
        };
        file[offset + 0x43] = 1;
        put_u32(&mut file, offset + 0x44, NOSTREAM);
        put_u32(&mut file, offset + 0x48, entry.right);
        put_u32(&mut file, offset + 0x4C, entry.child);
        put_u32(
            &mut file,
            offset + 0x74,
            if index == 0 {
                root_start
            } else {
                entry.start_mini
            },
        );
        put_u64(
            &mut file,
            offset + 0x78,
            if index == 0 {
                mini_size as u64
            } else {
                entry.size
            },
        );
    }
    file
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn sample_msg() -> Vec<u8> {
    build_msg(vec![
        stream("__substg1.0_0037001F", utf16le("MSG subject")),
        stream("__substg1.0_0E06001F", utf16le("Sender Name")),
        stream("__substg1.0_0E04001F", utf16le("bob@example.com")),
        stream("__substg1.0_1000001F", utf16le("Hello from MSG")),
        stream("__substg1.0_0039001E", b"msg-1".to_vec()),
        stream(
            "__substg1.0_0E07001E",
            b"Mon, 21 Dec 2026 10:00:00 +0000".to_vec(),
        ),
        storage(
            "__attach_version1.0_#00000000",
            vec![
                stream("__substg1.0_3707001F", utf16le("report.txt")),
                stream("__substg1.0_3703001E", b"txt".to_vec()),
                stream("__substg1.0_37010102", b"attachment bytes".to_vec()),
            ],
        ),
    ])
}

// ---------------------------------------------------------------------------
// DBX and PFC samples
// ---------------------------------------------------------------------------

/// Build a DBX message database: header, one index page, a message info
/// object per message and a fragment chain holding each message text.
fn build_dbx(messages: &[&[u8]]) -> Vec<u8> {
    build_dbx_entries(messages, false)
}

fn build_dbx_entries(messages: &[&[u8]], indirect: bool) -> Vec<u8> {
    let mut file = vec![0u8; 0x100];
    file[0..8].copy_from_slice(&[0xCF, 0xAD, 0x12, 0xFE, 0xC5, 0xFD, 0x74, 0x6F]);
    put_u32(&mut file, 0xC4, messages.len() as u32);
    let index = file.len();
    put_u32(&mut file, 0xE4, index as u32);
    file.resize(index + 24 + messages.len() * 12, 0);
    file[index + 17] = messages.len() as u8;
    for (number, text) in messages.iter().enumerate() {
        let chunks: Vec<&[u8]> = text.chunks(0x200).collect();
        let mut offsets = Vec::new();
        for chunk in &chunks {
            offsets.push(file.len());
            let mut fragment = vec![0u8; 16];
            fragment.extend_from_slice(chunk);
            file.extend_from_slice(&fragment);
        }
        let Some(&first) = offsets.first() else {
            continue;
        };
        for (position, &offset) in offsets.iter().enumerate() {
            let next = offsets.get(position + 1).copied().unwrap_or(0);
            put_u32(&mut file, offset, offset as u32);
            put_u32(&mut file, offset + 4, 0x200);
            put_u16(&mut file, offset + 8, chunks[position].len() as u16);
            put_u32(&mut file, offset + 12, next as u32);
        }
        let info = file.len();
        let mut object = vec![0u8; 16];
        put_u32(&mut object, 0, number as u32);
        put_u32(&mut object, 4, 4);
        put_u32(&mut object, 8, 1 << 16);
        if indirect {
            put_u32(&mut object, 12, 0x04);
            object.extend_from_slice(&(first as u32).to_le_bytes());
        } else {
            put_u32(&mut object, 12, 0x84 | ((first as u32) << 8));
        }
        file.extend_from_slice(&object);
        put_u32(&mut file, index + 24 + number * 12, info as u32);
    }
    file
}

fn pfc_item(id: u16, kind: u8, data: &[u8]) -> Vec<u8> {
    let mut item = Vec::new();
    item.extend_from_slice(&id.to_le_bytes());
    item.push(kind);
    if matches!(kind, 5 | 7 | 8 | 9) {
        item.extend_from_slice(&(data.len() as u32).to_le_bytes());
    }
    item.extend_from_slice(data);
    item
}

fn pfc_text(id: u16, text: &str) -> Vec<u8> {
    pfc_item(id, 7, text.as_bytes())
}

fn pfc_short(id: u16, value: u16) -> Vec<u8> {
    pfc_item(id, 2, &value.to_le_bytes())
}

fn aolh(items: &[u8]) -> Vec<u8> {
    let mut block = Vec::new();
    block.extend_from_slice(b"AOLH");
    block.extend_from_slice(&((8 + items.len() + 4) as u32).to_le_bytes());
    block.extend_from_slice(items);
    block.extend_from_slice(b"AOLF");
    block
}

fn pfc_record(parts: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = parts.concat();
    let mut record = b"RS\x00\x00".to_vec();
    record.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    record.extend_from_slice(&payload);
    record
}

/// Wrap a data record in a PFC header, index table and one envelope.
fn build_pfc(data: &[u8]) -> Vec<u8> {
    let mut file = vec![0u8; 0x20];
    file[..8].copy_from_slice(b"AOLVM100");
    put_u32(&mut file, 0x10, 0x20);
    file.extend_from_slice(b"RS\x01\x00");
    file.extend_from_slice(&8u32.to_le_bytes());
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(&0x40u32.to_le_bytes());
    file.resize(0x40, 0);
    let envelope = 0x40;
    file.resize(envelope + 0x86, 0);
    file[envelope..envelope + 2].copy_from_slice(b"RS");
    put_u32(&mut file, envelope + 4, 0x7E);
    put_u16(&mut file, envelope + 8, 7);
    put_u32(&mut file, envelope + 0x72, (envelope + 0x86) as u32);
    file.extend_from_slice(data);
    file
}

fn sample_pfc() -> Vec<u8> {
    let metadata: Vec<u8> = [
        pfc_text(6, "alice@example.com"),
        pfc_text(7, "bob@example.com"),
        pfc_text(10, "PFC subject"),
        pfc_text(5, "Mon, 21 Dec 2026 10:00:00 +0000"),
    ]
    .concat();
    let body: Vec<u8> = [pfc_short(12, 0), pfc_text(13, "Hello from PFC")].concat();
    build_pfc(&pfc_record(&[aolh(&metadata), aolh(&body)]))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn parses_eml_headers_bodies_and_attachments() {
    let mailbox = Mailbox::parse(&sample_eml()).unwrap();
    assert_eq!(mailbox.format, MailFormat::Eml);
    assert_eq!(mailbox.messages.len(), 1);
    let message = &mailbox.messages[0];

    assert_eq!(message.from, "Alice <alice@example.com>");
    assert_eq!(message.to, "Bob <bob@example.com>");
    assert_eq!(message.cc, "carol@example.com");
    assert_eq!(message.bcc, "dave@example.com");
    assert_eq!(message.subject, "Hello folded world");
    assert_eq!(message.date, "Mon, 21 Dec 2026 10:00:00 +0000");
    assert_eq!(message.message_id, "<abc@example.com>");

    // Quoted-printable soft break, then a base64 body.
    assert_eq!(message.body, "Hello, world!\nSoftbreak\nBase64 body");
    assert!(message.html_body.is_empty());
    assert!(message.charset.is_empty());

    assert_eq!(message.attachments.len(), 2);
    let binary = &message.attachments[0];
    assert_eq!(binary.name, "data.bin");
    assert_eq!(binary.mime_type, "application/octet-stream");
    assert_eq!(binary.data, vec![0, 1, 2, 3, 4]);
    let image = &message.attachments[1];
    assert_eq!(image.name, "pixel.png");
    assert_eq!(image.mime_type, "image/png");
    assert_eq!(
        image.data,
        vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
    );
}

#[test]
fn parses_nested_multipart_alternative() {
    let raw = concat!(
        "From: a@example.com\n",
        "Content-Type: multipart/mixed; boundary=outer\n",
        "\n",
        "--outer\n",
        "Content-Type: multipart/alternative; boundary=inner\n",
        "\n",
        "--inner\n",
        "Content-Type: text/plain\n",
        "\n",
        "plain text\n",
        "--inner\n",
        "Content-Type: text/html\n",
        "\n",
        "<p>html text</p>\n",
        "--inner--\n",
        "--outer--\n",
    );
    let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
    let message = &mailbox.messages[0];
    assert_eq!(message.body, "plain text");
    assert_eq!(message.html_body, "<p>html text</p>");
}

#[test]
fn notes_declared_charset_and_decodes_latin1() {
    let raw = b"From: a@example.com\nContent-Type: text/plain; charset=windows-1251\nContent-Transfer-Encoding: 8bit\n\n\xcf\xf0\xe8\xe2\xe5\xf2\n";
    let mailbox = Mailbox::parse(raw).unwrap();
    let message = &mailbox.messages[0];
    assert_eq!(message.charset, "windows-1251");
    assert!(!message.body.is_empty());

    let raw = b"From: a@example.com\nContent-Type: text/plain; charset=iso-8859-1\n\ncaf\xe9\n";
    let mailbox = Mailbox::parse(raw).unwrap();
    let message = &mailbox.messages[0];
    assert_eq!(message.body, "caf\u{e9}\n");
    assert!(message.charset.is_empty());
}

#[test]
fn parses_mbox_with_two_messages() {
    let mailbox = Mailbox::parse(&sample_mbox()).unwrap();
    assert_eq!(mailbox.format, MailFormat::Mbox);
    assert_eq!(mailbox.messages.len(), 2);
    assert_eq!(mailbox.messages[0].subject, "First");
    assert_eq!(mailbox.messages[0].from, "alice@example.com");
    assert!(mailbox.messages[0].body.contains("Body one."));
    assert_eq!(mailbox.messages[1].subject, "Second");
    assert_eq!(mailbox.messages[1].from, "bob@example.com");
    assert!(mailbox.messages[1].body.contains("Body two."));
}

#[test]
fn parses_msg_properties_and_attachment() {
    let mailbox = Mailbox::parse(&sample_msg()).unwrap();
    assert_eq!(mailbox.format, MailFormat::Msg);
    assert_eq!(mailbox.messages.len(), 1);
    let message = &mailbox.messages[0];
    assert_eq!(message.subject, "MSG subject");
    assert_eq!(message.from, "Sender Name");
    assert_eq!(message.to, "bob@example.com");
    assert_eq!(message.message_id, "msg-1");
    assert_eq!(message.date, "Mon, 21 Dec 2026 10:00:00 +0000");
    assert_eq!(message.body, "Hello from MSG");
    assert_eq!(message.attachments.len(), 1);
    assert_eq!(message.attachments[0].name, "report.txt");
    assert_eq!(message.attachments[0].mime_type, "text/plain");
    assert_eq!(message.attachments[0].data, b"attachment bytes");
}

#[test]
fn msg_missing_streams_leave_fields_empty() {
    let file = build_msg(vec![stream(
        "__substg1.0_0037001F",
        utf16le("Only subject"),
    )]);
    let mailbox = Mailbox::parse(&file).unwrap();
    let message = &mailbox.messages[0];
    assert_eq!(message.subject, "Only subject");
    assert!(message.from.is_empty());
    assert!(message.to.is_empty());
    assert!(message.body.is_empty());
    assert!(message.attachments.is_empty());
}

#[test]
fn pst_is_reported_as_unsupported() {
    let mut header = b"!BDN".to_vec();
    header.extend_from_slice(&[0u8; 508]);
    match Mailbox::parse(&header).unwrap_err() {
        EmailError::Unsupported(format) => {
            assert_eq!(format, MailFormat::Pst);
            assert!(format.label().contains("PST"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    let displayed = Mailbox::parse(&header).unwrap_err().to_string();
    assert!(displayed.contains("PST"), "{displayed}");
}

#[test]
fn truncated_inputs_do_not_panic() {
    let eml = sample_eml();
    for len in (0..eml.len()).step_by(13) {
        let _ = Mailbox::parse(&eml[..len]);
    }
    let msg = sample_msg();
    for len in (0..msg.len()).step_by(97) {
        let _ = Mailbox::parse(&msg[..len]);
    }
    // A truncated OLE container is an error, never a fake message.
    assert!(matches!(
        Mailbox::parse(&msg[..SECTOR]).unwrap_err(),
        EmailError::Ole(_)
    ));
}

#[test]
fn garbage_is_handled_without_panicking() {
    let garbage: Vec<u8> = (0..4096).map(|index| (index * 37 + 11) as u8).collect();
    let mailbox = Mailbox::parse(&garbage).expect("arbitrary bytes are read as one EML message");
    assert_eq!(mailbox.format, MailFormat::Eml);
    assert_eq!(mailbox.messages.len(), 1);

    assert_eq!(Mailbox::parse(&[]).unwrap_err(), EmailError::Empty);

    // Malformed base64 and quoted-printable survive as best-effort text.
    let raw = b"From: a@example.com\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\nend=\n=G1 =ZZ =\n";
    let mailbox = Mailbox::parse(raw).unwrap();
    let body = &mailbox.messages[0].body;
    assert!(body.starts_with("end"), "{body:?}");
    assert!(body.contains("=G1"), "{body:?}");

    let raw = b"From: a@example.com\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n!!!!\n";
    let mailbox = Mailbox::parse(raw).unwrap();
    assert!(!mailbox.messages[0].body.is_empty());
}

#[test]
fn deeply_nested_multipart_is_capped() {
    let mut raw = String::from("From: a@example.com\n");
    let depth = 64;
    for level in 0..depth {
        raw.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=level{level}\n\n--level{level}\n"
        ));
    }
    raw.push_str("Content-Type: text/plain\n\nbottom\n");
    for level in (0..depth).rev() {
        raw.push_str(&format!("--level{level}--\n"));
    }
    let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
    // The nesting cap stops the descent; the parse still succeeds.
    assert_eq!(mailbox.messages.len(), 1);
}

#[test]
fn parse_mhtml_as_mime() {
    let mhtml = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<html>hi</html>\r\n--b--\r\n";
    let mb = hexcraft::email::parse_mhtml(mhtml).unwrap();
    assert_eq!(mb.messages.len(), 1);
    assert_eq!(mb.messages[0].subject, "hi");
}

#[test]
fn parse_tnef_basic() {
    // minimal TNEF: signature + key + one subject attribute
    let mut data = Vec::new();
    data.extend_from_slice(&0x223E9F78u32.to_le_bytes());
    data.extend_from_slice(&0x1234u16.to_le_bytes()); // key
    // level=1, type=0x0001, id=0x8004 (subject), len=6, "Hello\0", checksum
    data.push(1); // level
    data.extend_from_slice(&0x0001u16.to_le_bytes()); // type
    data.extend_from_slice(&0x8004u16.to_le_bytes()); // id
    let payload = b"Hello\0";
    data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    data.extend_from_slice(payload);
    let sum: u16 = payload.iter().fold(0u16, |a, &b| a.wrapping_add(b as u16));
    data.extend_from_slice(&sum.to_le_bytes());
    let msg = hexcraft::email::parse_tnef(&data).unwrap();
    assert_eq!(msg.key, 0x1234);
    assert_eq!(msg.subject, "Hello");
}

#[test]
fn parse_tnef_bad_signature() {
    let data = vec![0u8; 16];
    assert!(hexcraft::email::parse_tnef(&data).is_err());
}

#[test]
fn parses_dbx_messages() {
    let first =
        b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: DBX one\r\n\r\nHello from DBX";
    let second = b"From: bob@example.com\r\nSubject: DBX two\r\n\r\nSecond DBX body";
    let mailbox = hexcraft::email::Mailbox::parse(&build_dbx(&[first, second])).unwrap();
    assert_eq!(mailbox.format, hexcraft::email::MailFormat::Dbx);
    assert_eq!(mailbox.messages.len(), 2);
    assert_eq!(mailbox.messages[0].from, "alice@example.com");
    assert_eq!(mailbox.messages[0].to, "bob@example.com");
    assert_eq!(mailbox.messages[0].subject, "DBX one");
    assert_eq!(mailbox.messages[0].body, "Hello from DBX");
    assert_eq!(mailbox.messages[1].from, "bob@example.com");
    assert_eq!(mailbox.messages[1].subject, "DBX two");
    assert_eq!(mailbox.messages[1].body, "Second DBX body");
}

#[test]
fn dbx_message_spanning_fragments() {
    let text = format!(
        "From: a@example.com\r\nSubject: Long\r\n\r\n{}",
        "x".repeat(0x250)
    );
    let mailbox = hexcraft::email::Mailbox::parse(&build_dbx(&[text.as_bytes()])).unwrap();
    assert_eq!(mailbox.format, hexcraft::email::MailFormat::Dbx);
    assert_eq!(mailbox.messages.len(), 1);
    assert_eq!(mailbox.messages[0].subject, "Long");
    assert_eq!(mailbox.messages[0].body.len(), 0x250);
}

#[test]
fn dbx_indirect_info_entry() {
    let text = b"From: a@example.com\r\nSubject: indirect\r\n\r\nvia pointer";
    let mailbox = hexcraft::email::Mailbox::parse(&build_dbx_entries(&[text], true)).unwrap();
    assert_eq!(mailbox.messages.len(), 1);
    assert_eq!(mailbox.messages[0].subject, "indirect");
    assert_eq!(mailbox.messages[0].body, "via pointer");
}

#[test]
fn dbx_recovers_fragments_without_index() {
    let text = b"From: a@example.com\r\nSubject: recovered\r\n\r\nscanned body";
    let mut file = build_dbx(&[text]);
    put_u32(&mut file, 0xC4, 0);
    put_u32(&mut file, 0xE4, 0);
    let mailbox = hexcraft::email::Mailbox::parse(&file).unwrap();
    assert_eq!(mailbox.format, hexcraft::email::MailFormat::Dbx);
    assert_eq!(mailbox.messages.len(), 1);
    assert_eq!(mailbox.messages[0].subject, "recovered");
    assert!(mailbox.messages[0].body.contains("scanned body"));
}

#[test]
fn dbx_fragment_cycle_terminates() {
    let text = b"Subject: cycle\r\n\r\nhello";
    let mut file = vec![0u8; 0x180];
    file[0..8].copy_from_slice(&[0xCF, 0xAD, 0x12, 0xFE, 0xC5, 0xFD, 0x74, 0x6F]);
    put_u32(&mut file, 0xC4, 1);
    put_u32(&mut file, 0xE4, 0x100);
    file[0x100 + 17] = 1;
    put_u32(&mut file, 0x100 + 24, 0x120);
    put_u32(&mut file, 0x120 + 8, 1 << 16);
    put_u32(&mut file, 0x120 + 12, 0x84 | (0x140u32 << 8));
    // A fragment whose next pointer is itself.
    put_u32(&mut file, 0x140, 0x140);
    put_u32(&mut file, 0x140 + 4, 0x200);
    put_u16(&mut file, 0x140 + 8, text.len() as u16);
    put_u32(&mut file, 0x140 + 12, 0x140);
    file[0x140 + 16..0x140 + 16 + text.len()].copy_from_slice(text);
    let mailbox = hexcraft::email::Mailbox::parse(&file).unwrap();
    assert_eq!(mailbox.messages.len(), 1);
    assert_eq!(mailbox.messages[0].subject, "cycle");
    assert_eq!(mailbox.messages[0].body, "hello");
}

#[test]
fn dbx_header_only_is_an_empty_mailbox() {
    let mut data = vec![0u8; 32];
    data[0..8].copy_from_slice(&[0xCF, 0xAD, 0x12, 0xFE, 0xC5, 0xFD, 0x74, 0x6F]);
    let mailbox = hexcraft::email::Mailbox::parse(&data).unwrap();
    assert_eq!(mailbox.format, hexcraft::email::MailFormat::Dbx);
    assert!(mailbox.messages.is_empty());
}

#[test]
fn parses_pfc_messages() {
    let mailbox = hexcraft::email::Mailbox::parse(&sample_pfc()).unwrap();
    assert_eq!(mailbox.format, hexcraft::email::MailFormat::Pfc);
    assert_eq!(mailbox.messages.len(), 1);
    let message = &mailbox.messages[0];
    assert_eq!(message.from, "alice@example.com");
    assert_eq!(message.to, "bob@example.com");
    assert_eq!(message.subject, "PFC subject");
    assert_eq!(message.date, "Mon, 21 Dec 2026 10:00:00 +0000");
    assert_eq!(message.body, "Hello from PFC");
}

#[test]
fn pfc_unpacks_zlib_content() {
    // zlib.compress(b"Packed PFC body")
    const PACKED: [u8; 23] = [
        120, 156, 11, 72, 76, 206, 78, 77, 81, 8, 112, 115, 86, 72, 202, 79, 169, 4, 0, 40, 41, 5,
        16,
    ];
    let metadata: Vec<u8> = [pfc_text(10, "Packed subject")].concat();
    let body: Vec<u8> = [pfc_short(12, 256), pfc_item(13, 7, &PACKED)].concat();
    let file = build_pfc(&pfc_record(&[aolh(&metadata), aolh(&body)]));
    let mailbox = hexcraft::email::Mailbox::parse(&file).unwrap();
    assert_eq!(mailbox.messages.len(), 1);
    assert_eq!(mailbox.messages[0].subject, "Packed subject");
    assert_eq!(mailbox.messages[0].body, "Packed PFC body");
}

#[test]
fn pfc_recovers_records_without_index() {
    let mut file = sample_pfc();
    put_u32(&mut file, 0x10, 0);
    let mailbox = hexcraft::email::Mailbox::parse(&file).unwrap();
    assert_eq!(mailbox.format, hexcraft::email::MailFormat::Pfc);
    assert_eq!(mailbox.messages.len(), 1);
    assert_eq!(mailbox.messages[0].subject, "PFC subject");
    assert_eq!(mailbox.messages[0].body, "Hello from PFC");
}

#[test]
fn pfc_header_only_is_an_empty_mailbox() {
    let mailbox = hexcraft::email::Mailbox::parse(b"AOLVM100rest").unwrap();
    assert_eq!(mailbox.format, hexcraft::email::MailFormat::Pfc);
    assert!(mailbox.messages.is_empty());
}

#[test]
fn truncated_dbx_and_pfc_do_not_panic() {
    let dbx = build_dbx(&[b"From: a@example.com\r\nSubject: t\r\n\r\nbody"]);
    for len in (0..dbx.len()).step_by(17) {
        let _ = hexcraft::email::Mailbox::parse(&dbx[..len]);
    }
    let pfc = sample_pfc();
    for len in (0..pfc.len()).step_by(11) {
        let _ = hexcraft::email::Mailbox::parse(&pfc[..len]);
    }
}

// ---------------------------------------------------------------------------
// TNEF and MHTML samples
// ---------------------------------------------------------------------------

fn tnef_attribute(level: u8, kind: u16, id: u16, data: &[u8]) -> Vec<u8> {
    let mut attribute = Vec::new();
    attribute.push(level);
    attribute.extend_from_slice(&kind.to_le_bytes());
    attribute.extend_from_slice(&id.to_le_bytes());
    attribute.extend_from_slice(&(data.len() as u32).to_le_bytes());
    attribute.extend_from_slice(data);
    let sum: u16 = data
        .iter()
        .fold(0u16, |sum, &byte| sum.wrapping_add(byte as u16));
    attribute.extend_from_slice(&sum.to_le_bytes());
    attribute
}

fn tnef_stream(attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut stream = Vec::new();
    stream.extend_from_slice(&0x223E9F78u32.to_le_bytes());
    stream.extend_from_slice(&0x1234u16.to_le_bytes());
    for attribute in attributes {
        stream.extend_from_slice(attribute);
    }
    stream
}

/// One MAPI property in the TNEF property-list encoding.
fn mapi_property(kind: u16, id: u16, value: &[u8]) -> Vec<u8> {
    let mut property = Vec::new();
    property.extend_from_slice(&kind.to_le_bytes());
    property.extend_from_slice(&id.to_le_bytes());
    match kind & !0x1000 {
        0x001E | 0x001F | 0x0102 | 0x000D => {
            property.extend_from_slice(&1u32.to_le_bytes());
            property.extend_from_slice(&(value.len() as u32).to_le_bytes());
            property.extend_from_slice(value);
            while property.len() % 4 != 0 {
                property.push(0);
            }
        }
        _ => {
            property.extend_from_slice(value);
            while property.len() % 4 != 0 {
                property.push(0);
            }
        }
    }
    property
}

fn mapi_list(properties: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    list.extend_from_slice(&(properties.len() as u32).to_le_bytes());
    for property in properties {
        list.extend_from_slice(property);
    }
    list
}

fn trp_from(name: &str, email: &str) -> Vec<u8> {
    let name = format!("{name}\0");
    let email = format!("SMTP:{email}\0");
    let mut trp = Vec::new();
    trp.extend_from_slice(&4u16.to_le_bytes());
    let structure = 8 + name.len() + email.len() + 8;
    trp.extend_from_slice(&(structure as u16).to_le_bytes());
    trp.extend_from_slice(&(name.len() as u16).to_le_bytes());
    trp.extend_from_slice(&(email.len() as u16).to_le_bytes());
    trp.extend_from_slice(name.as_bytes());
    trp.extend_from_slice(email.as_bytes());
    trp.extend_from_slice(&[0u8; 8]);
    trp
}

fn recipient_row(kind: u32, address: &str) -> Vec<u8> {
    mapi_list(&[
        mapi_property(0x0003, 0x0C15, &kind.to_le_bytes()),
        mapi_property(0x001F, 0x39FE, &utf16le(&format!("{address}\0"))),
    ])
}

fn recipient_table(rows: &[Vec<u8>]) -> Vec<u8> {
    let mut table = Vec::new();
    table.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    for row in rows {
        table.extend_from_slice(row);
    }
    table
}

/// The FILETIME of 2026-12-22T10:00:00Z (Unix 1797933600).
fn filetime_2026() -> Vec<u8> {
    ((1_797_933_600u64 + 11_644_473_600) * 10_000_000)
        .to_le_bytes()
        .to_vec()
}

fn sample_mhtml() -> Vec<u8> {
    concat!(
        "From: <Saved by Windows Internet Explorer>\r\n",
        "Subject: MHTML sample\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/related; boundary=\"mhtml\"; type=\"text/html\"\r\n",
        "\r\n",
        "--mhtml\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "Content-Location: http://example.com/mail/index.html\r\n",
        "\r\n",
        "<html><head><link rel=3D\"stylesheet\" href=3D\"style.css\"></head>\r\n",
        "<body><img src=3D\"cid:logo@example.com\"><img src=3D\"images/pic.png\"></body></html>\r\n",
        "--mhtml\r\n",
        "Content-Type: text/css\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "Content-Location: style.css\r\n",
        "\r\n",
        "body { color: red; }\r\n",
        "--mhtml\r\n",
        "Content-Type: image/png\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "Content-Location: http://example.com/mail/logo.png\r\n",
        "Content-ID: <logo@example.com>\r\n",
        "\r\n",
        "iVBORw0KGgo=\r\n",
        "--mhtml\r\n",
        "Content-Type: image/png\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "Content-Location: images/pic.png\r\n",
        "\r\n",
        "AAECAwQ=\r\n",
        "--mhtml--\r\n",
    )
    .as_bytes()
    .to_vec()
}

// ---------------------------------------------------------------------------
// TNEF and MHTML tests
// ---------------------------------------------------------------------------

#[test]
fn tnef_decodes_message_properties() {
    let mapi = mapi_list(&[
        mapi_property(0x001F, 0x0037, &utf16le("MAPI subject\0")),
        mapi_property(0x001F, 0x1013, b"<p>HTML body</p>"),
    ]);
    let stream = tnef_stream(&[
        tnef_attribute(1, 0x0006, 0x9007, &1252u32.to_le_bytes()),
        tnef_attribute(1, 0x0001, 0x8004, b"Direct subject\0"),
        tnef_attribute(1, 0x0000, 0x8000, &trp_from("Alice", "alice@example.com")),
        tnef_attribute(1, 0x0003, 0x8005, &filetime_2026()),
        tnef_attribute(1, 0x0001, 0x8009, b"<id@example.com>\0"),
        tnef_attribute(1, 0x0002, 0x800C, b"Plain body\0"),
        tnef_attribute(
            1,
            0x0006,
            0x9004,
            &recipient_table(&[
                recipient_row(1, "bob@example.com"),
                recipient_row(2, "carol@example.com"),
                recipient_row(3, "dave@example.com"),
            ]),
        ),
        tnef_attribute(1, 0x0006, 0x9003, &mapi),
    ]);
    let message = hexcraft::email::parse_tnef(&stream).unwrap();
    assert_eq!(message.key, 0x1234);
    // Encapsulated MAPI properties win over the direct attributes.
    assert_eq!(message.subject, "MAPI subject");
    assert_eq!(message.from, "Alice <alice@example.com>");
    assert_eq!(message.to, "bob@example.com");
    assert_eq!(message.cc, "carol@example.com");
    assert_eq!(message.bcc, "dave@example.com");
    assert_eq!(message.date, "2026-12-22T10:00:00Z");
    assert_eq!(message.message_id, "<id@example.com>");
    assert_eq!(message.body, "Plain body");
    assert_eq!(message.html_body, "<p>HTML body</p>");
}

#[test]
fn tnef_decodes_attachment_names_and_data() {
    let attachment_props = mapi_list(&[
        mapi_property(0x001F, 0x3707, &utf16le("Long name.txt\0")),
        mapi_property(0x001E, 0x370E, b"text/plain\0"),
        mapi_property(0x0102, 0x3701, b"from mapi"),
    ]);
    let stream = tnef_stream(&[
        tnef_attribute(2, 0x0006, 0x9002, &[0u8; 12]),
        tnef_attribute(2, 0x0001, 0x8010, b"short.txt\0"),
        tnef_attribute(2, 0x0006, 0x800F, b"file one"),
        tnef_attribute(2, 0x0006, 0x9005, &attachment_props),
        tnef_attribute(2, 0x0006, 0x9002, &[0u8; 12]),
        tnef_attribute(2, 0x0001, 0x8010, b"second.bin\0"),
        tnef_attribute(2, 0x0006, 0x800F, &[1, 2]),
    ]);
    let message = hexcraft::email::parse_tnef(&stream).unwrap();
    assert_eq!(message.attachments.len(), 2);
    let first = &message.attachments[0];
    assert_eq!(first.name, "Long name.txt");
    assert_eq!(first.mime_type, "text/plain");
    assert_eq!(first.data, b"file one");
    let second = &message.attachments[1];
    assert_eq!(second.name, "second.bin");
    assert_eq!(second.mime_type, "application/octet-stream");
    assert_eq!(second.data, vec![1, 2]);
}

#[test]
fn an_rtf_escape_can_precede_any_character() {
    let rtf = "{\\rtf1 a\\\u{e9}b}";
    let stream = tnef_stream(&[tnef_attribute(1, 0x0002, 0x9009, rtf.as_bytes())]);
    let message = hexcraft::email::parse_tnef(&stream).unwrap();
    assert_eq!(message.rtf_text(), "ab");
}

#[test]
fn tnef_extracts_the_rtf_body() {
    let mut rtf = b"\x01\x00wrapper".to_vec();
    rtf.extend_from_slice(b"{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}\\pard Hello\\par World}");
    let stream = tnef_stream(&[tnef_attribute(1, 0x0002, 0x9009, &rtf)]);
    let message = hexcraft::email::parse_tnef(&stream).unwrap();
    assert!(
        message.rtf_body.starts_with("{\\rtf"),
        "{:?}",
        message.rtf_body
    );
    let text = message.rtf_text();
    assert!(text.contains("Hello"), "{text:?}");
    assert!(text.contains("World"), "{text:?}");
    assert!(!text.contains("Arial"), "{text:?}");
    assert!(!text.contains("\\par"), "{text:?}");
    // The RTF text stands in when the stream has no plain body.
    assert_eq!(message.body, text);
}

#[test]
fn tnef_attributes_expose_documented_names() {
    let stream = tnef_stream(&[
        tnef_attribute(1, 0x0001, 0x8004, b"Subject\0"),
        tnef_attribute(2, 0x0006, 0x9002, &[0u8; 12]),
    ]);
    let message = hexcraft::email::parse_tnef(&stream).unwrap();
    assert_eq!(message.attributes.len(), 2);
    assert_eq!(message.attributes[0].name(), "attSubject");
    assert_eq!(message.attributes[0].kind_name(), "atpString");
    assert_eq!(message.attributes[1].name(), "attAttachRenddata");
    assert_eq!(message.attributes[1].kind_name(), "atpByte");
}

#[test]
fn tnef_caps_the_attribute_count() {
    let attributes: Vec<Vec<u8>> = (0..5000)
        .map(|index| tnef_attribute(1, 0x0001, 0x8004, format!("{index}\0").as_bytes()))
        .collect();
    let message = hexcraft::email::parse_tnef(&tnef_stream(&attributes)).unwrap();
    assert_eq!(message.attributes.len(), 4096);
}

#[test]
fn tnef_hostile_attributes_do_not_panic() {
    // A declared length past the end stops the walk after the valid attribute.
    let mut stream = tnef_stream(&[tnef_attribute(1, 0x0001, 0x8004, b"Kept\0")]);
    stream.push(1);
    stream.extend_from_slice(&1u16.to_le_bytes());
    stream.extend_from_slice(&0x800C_u16.to_le_bytes());
    stream.extend_from_slice(&u32::MAX.to_le_bytes());
    let message = hexcraft::email::parse_tnef(&stream).unwrap();
    assert_eq!(message.subject, "Kept");

    // A property list that promises more properties than it holds.
    let mut props = u32::MAX.to_le_bytes().to_vec();
    props.extend_from_slice(&0x001Fu16.to_le_bytes());
    props.extend_from_slice(&0x0037u16.to_le_bytes());
    let stream = tnef_stream(&[
        tnef_attribute(1, 0x0006, 0x9003, &props),
        tnef_attribute(2, 0x0006, 0x9002, &[0u8; 12]),
        tnef_attribute(2, 0x0006, 0x800F, &[7; 64]),
    ]);
    let message = hexcraft::email::parse_tnef(&stream).unwrap();
    assert_eq!(message.subject, "");
    assert_eq!(message.attachments.len(), 1);

    // Every truncation of a real stream is read or rejected, never a panic.
    let full = tnef_stream(&[
        tnef_attribute(1, 0x0001, 0x8004, b"Subject\0"),
        tnef_attribute(1, 0x0003, 0x8005, &filetime_2026()),
        tnef_attribute(1, 0x0002, 0x800C, b"Body\0"),
        tnef_attribute(1, 0x0002, 0x9009, b"{\\rtf1 text}"),
        tnef_attribute(2, 0x0006, 0x9002, &[0u8; 12]),
        tnef_attribute(2, 0x0006, 0x800F, &[3; 32]),
    ]);
    for length in (0..full.len()).step_by(5) {
        let _ = hexcraft::email::parse_tnef(&full[..length]);
    }
}

#[test]
fn mhtml_document_resolves_embedded_resources() {
    let document = hexcraft::email::parse_mhtml_document(&sample_mhtml()).unwrap();
    assert_eq!(document.location, "http://example.com/mail/index.html");
    assert_eq!(document.base, "http://example.com/mail/index.html");
    assert!(document.html.contains("<img"), "{:?}", document.html);
    assert_eq!(document.resources.len(), 3);

    let logo = document.resolve("cid:logo@example.com").unwrap();
    assert_eq!(logo.mime_type, "image/png");
    assert_eq!(logo.content_id, "logo@example.com");
    assert_eq!(
        logo.data,
        vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
    );

    let css = document.resolve("style.css").unwrap();
    assert_eq!(css.mime_type, "text/css");
    assert_eq!(css.data, b"body { color: red; }");

    let picture = document.resolve("images/pic.png").unwrap();
    assert_eq!(picture.data, vec![0, 1, 2, 3, 4]);

    let references = document.references();
    assert_eq!(references.len(), 3);
    assert!(
        references
            .iter()
            .all(|reference| reference.resource.is_some()),
        "{references:?}"
    );
    assert!(
        references
            .iter()
            .any(|reference| reference.reference == "cid:logo@example.com")
    );
}

#[test]
fn mhtml_content_base_sets_the_reference_base() {
    let raw = concat!(
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/related; boundary=\"b\"\r\n",
        "\r\n",
        "--b\r\n",
        "Content-Type: text/html\r\n",
        "Content-Base: http://cdn.example.com/assets/\r\n",
        "Content-Location: http://example.com/mail/index.html\r\n",
        "\r\n",
        "<link href=\"app.css\"><img src=\"../img/logo.png\">\r\n",
        "--b\r\n",
        "Content-Type: text/css\r\n",
        "Content-Location: http://cdn.example.com/assets/app.css\r\n",
        "\r\n",
        "body {}\r\n",
        "--b\r\n",
        "Content-Type: image/png\r\n",
        "Content-Location: http://cdn.example.com/img/logo.png\r\n",
        "\r\n",
        "PNG\r\n",
        "--b--\r\n",
    );
    let document = hexcraft::email::parse_mhtml_document(raw.as_bytes()).unwrap();
    assert_eq!(document.location, "http://example.com/mail/index.html");
    assert_eq!(document.base, "http://cdn.example.com/assets/");
    assert_eq!(document.resolve("app.css").unwrap().mime_type, "text/css");
    assert_eq!(
        document.resolve("../img/logo.png").unwrap().mime_type,
        "image/png"
    );
}

#[test]
fn mhtml_without_html_part_is_an_error() {
    let raw = concat!(
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=b\r\n",
        "\r\n",
        "--b\r\n",
        "Content-Type: image/png\r\n",
        "\r\n",
        "PNG\r\n",
        "--b--\r\n",
    );
    match hexcraft::email::parse_mhtml_document(raw.as_bytes()).unwrap_err() {
        EmailError::Malformed(reason) => assert!(reason.contains("HTML"), "{reason}"),
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(
        hexcraft::email::parse_mhtml_document(b"").unwrap_err(),
        EmailError::Empty
    );
}

#[test]
fn mhtml_bare_html_is_one_document() {
    let document =
        hexcraft::email::parse_mhtml_document(b"<html><body>bare</body></html>").unwrap();
    assert!(document.html.contains("bare"));
    assert!(document.resources.is_empty());
    assert!(document.base.is_empty());
}

#[test]
fn truncated_mhtml_does_not_panic() {
    let mhtml = sample_mhtml();
    for length in (0..mhtml.len()).step_by(31) {
        let _ = hexcraft::email::parse_mhtml_document(&mhtml[..length]);
    }
}

// ---------------------------------------------------------------------------
// Header decoding: RFC 2047, RFC 2231 and addresses
// ---------------------------------------------------------------------------

#[test]
fn decodes_rfc2047_base64_words() {
    assert_eq!(decode_header_value("=?UTF-8?B?SGVsbG8=?="), "Hello");
    assert_eq!(decode_header_value("=?utf-8?b?SGVsbG8=?="), "Hello");
    // Adjacent encoded words are joined without the whitespace between them.
    assert_eq!(
        decode_header_value("=?UTF-8?B?SGVs?= \r\n\t =?UTF-8?B?bG8=?="),
        "Hello"
    );
    // Text around the words keeps its spaces.
    assert_eq!(
        decode_header_value("Re: =?UTF-8?B?SGVsbG8=?= there"),
        "Re: Hello there"
    );
    assert_eq!(decode_header_value("plain text stays"), "plain text stays");
}

#[test]
fn decodes_rfc2047_quoted_printable_words() {
    assert_eq!(decode_header_value("=?ISO-8859-1?Q?caf=E9?="), "café");
    assert_eq!(
        decode_header_value("=?utf-8?Q?hello_world?="),
        "hello world"
    );
    assert_eq!(decode_header_value("=?utf-8?q?one=20two?="), "one two");
    // A malformed escape inside a word is kept literally.
    assert_eq!(decode_header_value("=?utf-8?Q?a=ZZb?="), "a=ZZb");
}

#[test]
fn decodes_encoded_word_charsets() {
    assert_eq!(decode_header_value("=?windows-1252?Q?=80uro?="), "€uro");
    assert_eq!(decode_header_value("=?ISO-8859-15?Q?=A4?="), "€");
    assert_eq!(decode_header_value("=?UTF-16LE?B?SABpAA==?="), "Hi");
    assert_eq!(decode_header_value("=?UTF-16BE?B?AEgAaQ==?="), "Hi");
    assert_eq!(decode_header_value("=?UTF-8?B?4oKs?="), "€");
    assert_eq!(
        decode_header_value("=?ISO-8859-1?Q?caf=E9?= =?UTF-8?Q?_cr=C3=A8me?="),
        "café crème"
    );
}

#[test]
fn malformed_encoded_words_stay_literal() {
    for raw in [
        "=?utf-8?X?abc?=",
        "=?utf-8?B?!!!?=",
        "=?utf-8?Q?abc",
        "=?",
        "=?utf-8",
        "=?utf-8?B?",
        "plain",
        "a =? b",
    ] {
        assert_eq!(decode_header_value(raw), raw);
    }
    // Every prefix of a valid word is read without panicking.
    let word = "=?utf-8?B?SGVsbG8=?=";
    for length in 0..=word.len() {
        let _ = decode_header_value(&word[..length]);
    }
}

#[test]
fn decodes_rfc2231_parameter_continuations() {
    let raw = concat!(
        "From: a@example.com\n",
        "Content-Type: multipart/mixed; boundary=b\n",
        "\n",
        "--b\n",
        "Content-Type: application/octet-stream\n",
        "Content-Disposition: attachment;\n",
        " filename*0*=UTF-8''long%20file%20;\n",
        " filename*1=\"name\";\n",
        " filename*2=\".txt\"\n",
        "\n",
        "AAEC\n",
        "--b\n",
        "Content-Type: application/octet-stream; name*=ISO-8859-1''caf%E9.bin\n",
        "Content-Disposition: attachment\n",
        "\n",
        "AAEC\n",
        "--b--\n",
    );
    let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
    let attachments = &mailbox.messages[0].attachments;
    assert_eq!(attachments.len(), 2);
    assert_eq!(attachments[0].name, "long file name.txt");
    assert_eq!(attachments[1].name, "café.bin");
}

#[test]
fn rfc2231_invalid_escapes_are_kept() {
    let raw = concat!(
        "From: a@example.com\n",
        "Content-Type: application/octet-stream; name*=UTF-8''bad%ZZ%41name.bin\n",
        "\n",
        "AAEC\n",
    );
    let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
    assert_eq!(mailbox.messages[0].attachments[0].name, "bad%ZZAname.bin");
}

#[test]
fn encoded_words_decode_attachment_names() {
    let raw = concat!(
        "From: a@example.com\n",
        "Content-Type: application/octet-stream; name=\"=?UTF-8?B?ZGF0YS50eHQ=?=\"\n",
        "\n",
        "AAEC\n",
    );
    let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
    assert_eq!(mailbox.messages[0].attachments[0].name, "data.txt");
}

#[test]
fn transfer_encodings_tolerate_malformed_input() {
    let raw = concat!(
        "From: a@example.com\n",
        "Content-Type: text/plain\n",
        "Content-Transfer-Encoding: quoted-printable\n",
        "\n",
        "soft=  \nbreak and =G1 =Z end=",
    );
    let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
    assert_eq!(mailbox.messages[0].body, "softbreak and =G1 =Z end=");

    for encoded in ["SGVs\n bG8==", "SGVsbG8", "SGVsbG8==", "SGVs!bG8="] {
        let raw = format!(
            "From: a@example.com\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{encoded}\n"
        );
        let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
        assert_eq!(mailbox.messages[0].body, "Hello", "{encoded:?}");
    }

    // Nothing decodable stays as the raw body.
    let raw = b"From: a@example.com\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n!!!!\n";
    let mailbox = Mailbox::parse(raw).unwrap();
    assert_eq!(mailbox.messages[0].body, "!!!!\n");
}

#[test]
fn parses_address_lists_with_names() {
    let list = MailAddress::parse_list(
        "Alice <alice@example.com>, \"Bob, Jr.\" <bob@example.com>, carol@example.com",
    );
    assert_eq!(list.len(), 3);
    assert_eq!(
        list[0],
        MailAddress {
            name: "Alice".into(),
            address: "alice@example.com".into()
        }
    );
    assert_eq!(
        list[1],
        MailAddress {
            name: "Bob, Jr.".into(),
            address: "bob@example.com".into()
        }
    );
    assert_eq!(
        list[2],
        MailAddress {
            name: String::new(),
            address: "carol@example.com".into()
        }
    );
}

#[test]
fn addresses_handle_comments_and_groups() {
    let list = MailAddress::parse_list(
        "carol@example.com (Carol C.), Team: dave@example.com, Erin <erin@example.com>; frank@example.com",
    );
    assert_eq!(list.len(), 4);
    assert_eq!(
        list[0],
        MailAddress {
            name: "Carol C.".into(),
            address: "carol@example.com".into()
        }
    );
    assert_eq!(list[1].address, "dave@example.com");
    assert_eq!(
        list[2],
        MailAddress {
            name: "Erin".into(),
            address: "erin@example.com".into()
        }
    );
    assert_eq!(list[3].address, "frank@example.com");
}

#[test]
fn address_names_decode_encoded_words() {
    let list = MailAddress::parse_list("=?UTF-8?B?SsO2cmc=?= <joerg@example.com>");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "Jörg");
    assert_eq!(list[0].address, "joerg@example.com");

    // A name that decodes to a comma is not split from its address.
    let raw = "From: =?UTF-8?Q?Doe,_John?= <john@example.com>\n\nbody\n";
    let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
    let addresses = mailbox.messages[0].addresses();
    assert_eq!(addresses.from.len(), 1);
    assert_eq!(addresses.from[0].name, "Doe, John");
    assert_eq!(addresses.from[0].address, "john@example.com");
}

#[test]
fn message_fields_decode_encoded_words() {
    let raw = concat!(
        "From: =?ISO-8859-1?Q?Andr=E9?= <andre@example.com>\n",
        "To: =?UTF-8?B?Qm9i?= <bob@example.com>\n",
        "Subject: =?UTF-8?B?4oKs?= =?UTF-8?Q?_rates?=\n",
        "\n",
        "body\n",
    );
    let mailbox = Mailbox::parse(raw.as_bytes()).unwrap();
    let message = &mailbox.messages[0];
    assert_eq!(message.from, "André <andre@example.com>");
    assert_eq!(message.to, "Bob <bob@example.com>");
    assert_eq!(message.subject, "€ rates");
}

#[test]
fn message_addresses_split_the_address_headers() {
    let mailbox = Mailbox::parse(&sample_eml()).unwrap();
    let addresses = mailbox.messages[0].addresses();
    assert_eq!(
        addresses.from,
        vec![MailAddress {
            name: "Alice".into(),
            address: "alice@example.com".into()
        }]
    );
    assert_eq!(addresses.to[0].name, "Bob");
    assert_eq!(addresses.cc[0].address, "carol@example.com");
    assert_eq!(addresses.bcc[0].address, "dave@example.com");
}

#[test]
fn hostile_headers_do_not_panic() {
    let long = "A".repeat(100_000);
    let _ = decode_header_value(&format!("=?utf-8?Q?{long}?="));
    let _ = decode_header_value(&format!("=?utf-8?B?{}?=", "!".repeat(10_000)));
    let _ = decode_header_value(&format!("=?utf-8?Q?{}?=", "=ZZ_".repeat(10_000)));

    let unbalanced = format!(
        "{}{}{}",
        "(".repeat(10_000),
        "\"".repeat(10_000),
        "<".repeat(10_000)
    );
    let _ = MailAddress::parse_list(&unbalanced);

    let many = "a@example.com, ".repeat(10_000);
    assert_eq!(MailAddress::parse_list(&many).len(), 1024);

    let raw = format!("Subject: =?utf-8?Q?{}\n\nbody", "=ZZ".repeat(10_000));
    let _ = Mailbox::parse(raw.as_bytes());

    let raw = format!(
        "Content-Type: application/octet-stream; name*0*=utf-8''{}\n\nbody",
        "%41".repeat(100_000)
    );
    let _ = Mailbox::parse(raw.as_bytes());
}
