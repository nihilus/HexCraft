//! Read-only email parsing: RFC 822/EML, mbox, Outlook MSG, Outlook Express
//! DBX, AOL PFC and PST detection.
//!
//! An EML message is parsed as a MIME tree: headers are unfolded, multipart
//! bodies are split on their boundary, nested parts are followed, and base64
//! and quoted-printable parts are decoded. An mbox file is split on its
//! `From ` separator lines and every message goes through the same parser.
//! MSG files are OLE compound files read through [`crate::ole::CompoundFile`].
//! DBX mailboxes are read through their index pages to the message info
//! records and the 0x200-byte message fragments those chain together. PFC
//! files are read through their index table to the envelope records and the
//! AOLH data records behind them. Both fall back to a bounded scan of the
//! fragments when the index is missing or damaged.
//! PST/OST files are recognized by their magic and rejected with
//! [`EmailError::Unsupported`] instead of being half-read.
//!
//! MHTML aggregate documents are split into their main HTML part and the
//! embedded resources it references, and TNEF (winmail.dat) attributes are
//! decoded into message properties, an RTF body and attachments.
//!
//! Every offset is bounds-checked, every decoder tolerates truncated input,
//! the MIME recursion and part count are capped, and decoded attachments are
//! truncated to a maximum, so hostile input cannot panic or exhaust memory.

use std::collections::HashSet;
use std::fmt;

use crate::encoding::{TextEncoding, base64_decode};
use crate::ole::{CompoundFile, DirEntry, OleError, SIGNATURE as OLE_SIGNATURE};

/// The container a mailbox was read from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MailFormat {
    /// One RFC 822 message, usually with a `.eml` extension.
    #[default]
    Eml,
    /// Several messages concatenated, each after a `From ` separator line.
    Mbox,
    /// An Outlook message stored in an OLE compound file.
    Msg,
    /// A PST/OST mailbox database.
    Pst,
    /// Outlook Express DBX mailbox.
    Dbx,
    /// AOL PFC/Personal Filing Cabinet.
    Pfc,
}

impl MailFormat {
    /// A human-readable name for the format.
    pub fn label(self) -> &'static str {
        match self {
            Self::Eml => "EML",
            Self::Mbox => "mbox",
            Self::Msg => "MSG",
            Self::Pst => "PST/OST",
            Self::Dbx => "DBX",
            Self::Pfc => "PFC",
        }
    }
}

/// A decoded message with its headers, bodies and attachments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub from: String,
    pub to: String,
    pub cc: String,
    /// The Bcc header, kept so a blind copy is not silently lost.
    pub bcc: String,
    pub subject: String,
    pub date: String,
    pub message_id: String,
    /// The decoded `text/plain` body.
    pub body: String,
    /// The decoded `text/html` body.
    pub html_body: String,
    /// Declared charsets of text parts that are not UTF-8, ASCII or Latin-1,
    /// comma-separated. Those parts are decoded as UTF-8 lossily.
    pub charset: String,
    pub attachments: Vec<Attachment>,
}

/// A MIME part that is not a plain or HTML body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attachment {
    /// The `filename` or `name` parameter, when the part declares one.
    pub name: String,
    /// The declared content type, such as `image/png`.
    pub mime_type: String,
    pub data: Vec<u8>,
}

/// Every message read from one input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mailbox {
    pub format: MailFormat,
    pub messages: Vec<Message>,
}

/// Errors returned for empty, broken or deliberately unsupported input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmailError {
    /// There was nothing to parse.
    Empty,
    /// A mailbox was recognized but its structure is broken.
    Malformed(String),
    /// The format is recognized but deliberately not parsed.
    Unsupported(MailFormat),
    /// The OLE container of a MSG file could not be read.
    Ole(OleError),
}

impl fmt::Display for EmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "the input is empty"),
            Self::Malformed(reason) => write!(f, "malformed mailbox: {reason}"),
            Self::Unsupported(format) => {
                write!(f, "{} mailboxes are not supported", format.label())
            }
            Self::Ole(error) => write!(f, "MSG container: {error}"),
        }
    }
}

impl std::error::Error for EmailError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ole(error) => Some(error),
            _ => None,
        }
    }
}

impl Mailbox {
    /// Parse an EML message, an mbox file, an Outlook MSG, an Outlook
    /// Express DBX or AOL PFC mailbox, or detect a PST/OST database.
    pub fn parse(bytes: &[u8]) -> Result<Mailbox, EmailError> {
        if bytes.is_empty() {
            return Err(EmailError::Empty);
        }
        if bytes.starts_with(PST_MAGIC) {
            return Err(EmailError::Unsupported(MailFormat::Pst));
        }
        if bytes.starts_with(DBX_SIGNATURE) {
            return parse_dbx(bytes);
        }
        if is_pfc(bytes) {
            return parse_pfc(bytes);
        }
        if bytes.starts_with(&OLE_SIGNATURE) {
            return parse_msg(bytes);
        }
        if is_mbox(bytes) {
            return Ok(parse_mbox(bytes));
        }
        Ok(Mailbox {
            format: MailFormat::Eml,
            messages: vec![parse_eml(bytes)],
        })
    }
}

/// The PST/OST database signature.
const PST_MAGIC: &[u8] = b"!BDN";

/// Deepest MIME nesting that is followed; deeper parts are not descended into.
const MAX_MIME_DEPTH: usize = 32;
/// Most MIME parts read from one message.
const MAX_PARTS: usize = 4096;
/// Largest decoded attachment kept, in bytes.
const MAX_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;
/// Largest text body kept, in bytes.
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Most messages read from one mbox file.
const MAX_MBOX_MESSAGES: usize = 100_000;

/// The DBX signature of a message database, the first eight header bytes.
const DBX_SIGNATURE: &[u8] = b"\xcf\xad\x12\xfe\xc5\xfd\x74\x6f";
/// The first longword of every DBX file.
const DBX_MAGIC: [u8; 4] = [0xCF, 0xAD, 0x12, 0xFE];
/// Offset of the item count in the DBX file header.
const DBX_ITEM_COUNT: usize = 0xC4;
/// Offset of the root index page pointer in the DBX file header.
const DBX_INDEX_POINTER: usize = 0xE4;
/// Header bytes the DBX reader needs.
const DBX_HEADER_BYTES: usize = DBX_INDEX_POINTER + 4;
/// Bytes of a DBX message fragment, text aside.
const DBX_SEGMENT_BYTES: usize = 0x200;
/// Bytes of a DBX message fragment header before its text.
const DBX_SEGMENT_HEADER: usize = 16;
/// Most index pages followed in one DBX file.
const MAX_DBX_INDEX_PAGES: usize = 65_536;
/// Deepest DBX index page tree followed.
const MAX_DBX_INDEX_DEPTH: usize = 64;
/// Most item entries read from one DBX message info object.
const MAX_DBX_INFO_ITEMS: usize = 64;
/// Largest message assembled from one DBX fragment chain, in bytes.
const MAX_DBX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
/// Most messages read from one DBX file.
const MAX_DBX_MESSAGES: usize = 100_000;

/// The AOL Personal Filing Cabinet signature.
const PFC_MAGIC: &[u8] = b"AOLVM100";
/// Offset of the index table pointer in the PFC header.
const PFC_INDEX_POINTER: usize = 0x10;
/// Bytes of a PFC envelope record.
const PFC_ENVELOPE_BYTES: usize = 0x86;
/// Offset of the data pointer in a PFC envelope record.
const PFC_ENVELOPE_DATA: usize = 0x72;
/// Every PFC record starts with these synchronisation bytes.
const PFC_SYNC: &[u8] = b"RS";
/// Most index entries followed in one PFC file.
const MAX_PFC_RECORDS: usize = 100_000;
/// Most messages read from one PFC file.
const MAX_PFC_MESSAGES: usize = 100_000;
/// Most AOLH subrecords read from one PFC message.
const MAX_PFC_BLOCKS: usize = 4096;
/// Deepest nested packed AOLH content followed.
const MAX_PFC_DEPTH: usize = 8;
/// Largest PFC record or unpacked part kept, in bytes.
const MAX_PFC_RECORD_BYTES: usize = 64 * 1024 * 1024;

/// One header field with its name lowercased and its value unfolded.
#[derive(Clone, Debug, Default)]
struct Headers {
    fields: Vec<(String, String)>,
}

impl Headers {
    /// The first value of a header, which is the one that counts for From,
    /// Subject, Date and Message-ID.
    fn value(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    /// Every value of a header, joined for the address fields.
    fn joined(&self, name: &str) -> String {
        let joined = self
            .fields
            .iter()
            .filter(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        cap_string(joined, MAX_HEADER_BYTES)
    }
}

/// The bodies and attachments collected from a MIME tree.
#[derive(Default)]
struct Sink {
    body: String,
    html: String,
    charsets: Vec<String>,
    attachments: Vec<Attachment>,
    parts: usize,
}

fn parse_eml(bytes: &[u8]) -> Message {
    let (headers, body) = split_message(bytes);
    let mut message = Message {
        from: decode_header_value(&headers.joined("from")),
        to: decode_header_value(&headers.joined("to")),
        cc: decode_header_value(&headers.joined("cc")),
        bcc: decode_header_value(&headers.joined("bcc")),
        subject: decode_header_value(headers.value("subject").unwrap_or("")),
        date: headers.value("date").unwrap_or("").to_string(),
        message_id: headers.value("message-id").unwrap_or("").to_string(),
        ..Message::default()
    };
    let mut sink = Sink::default();
    collect_part(&headers, body, 0, &mut sink);
    message.body = sink.body;
    message.html_body = sink.html;
    message.charset = sink.charsets.join(", ");
    message.attachments = sink.attachments;
    message
}

fn is_mbox(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    bytes.starts_with(b"From ")
}

fn parse_mbox(bytes: &[u8]) -> Mailbox {
    let mut starts = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        if (pos == 0 || bytes[pos - 1] == b'\n') && bytes[pos..].starts_with(b"From ") {
            starts.push(pos);
        }
        match bytes[pos..].iter().position(|&byte| byte == b'\n') {
            Some(offset) => pos += offset + 1,
            None => break,
        }
    }
    let mut messages = Vec::new();
    for (index, &start) in starts.iter().take(MAX_MBOX_MESSAGES).enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(bytes.len());
        let message_start = bytes[start..end]
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|offset| start + offset + 1)
            .unwrap_or(end);
        let chunk = &bytes[message_start..end];
        if chunk.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        messages.push(parse_eml(chunk));
    }
    Mailbox {
        format: MailFormat::Mbox,
        messages,
    }
}

fn parse_msg(bytes: &[u8]) -> Result<Mailbox, EmailError> {
    let compound = CompoundFile::parse(bytes).map_err(EmailError::Ole)?;
    let root = compound
        .root()
        .path()
        .unwrap_or("/Root Entry")
        .trim_end_matches('/')
        .to_string();
    let mut message = Message {
        subject: decode_header_value(&property_text(&compound, &root, "0037")),
        ..Message::default()
    };
    let sender = property_text(&compound, &root, "0E06");
    message.from = decode_header_value(&if sender.is_empty() {
        property_text(&compound, &root, "0C1A")
    } else {
        sender
    });
    message.to = decode_header_value(&property_text(&compound, &root, "0E04"));
    message.cc = decode_header_value(&property_text(&compound, &root, "0E03"));
    message.body = property_text(&compound, &root, "1000");
    message.html_body = property_text(&compound, &root, "1013");
    let message_id = property_text(&compound, &root, "1035");
    message.message_id = if message_id.is_empty() {
        property_text(&compound, &root, "0039")
    } else {
        message_id
    };
    message.date = property_text(&compound, &root, "0E07");
    message.attachments = msg_attachments(&compound);

    Ok(Mailbox {
        format: MailFormat::Msg,
        messages: vec![message],
    })
}

/// Read the attachment storages, leaving a field empty when its stream is
/// missing instead of failing the whole message.
fn msg_attachments(compound: &CompoundFile) -> Vec<Attachment> {
    let mut attachments = Vec::new();
    for storage in compound.entries().iter().filter(|entry| entry.is_storage()) {
        if !storage.name.to_ascii_lowercase().starts_with("__attach_") {
            continue;
        }
        let Some(path) = storage.path() else {
            continue;
        };
        let data = property_stream(compound, path, "3701")
            .map(|entry| entry.data().to_vec())
            .unwrap_or_default();
        let mut name = decode_header_value(&property_text(compound, path, "3707"));
        if name.is_empty() {
            let base = property_text(compound, path, "3704");
            let extension = property_text(compound, path, "3703");
            name = decode_header_value(&join_filename(&base, &extension));
        }
        let declared = property_text(compound, path, "370E");
        let mime_type = if declared.is_empty() {
            guess_mime(&name)
        } else {
            declared
        };
        if data.is_empty() && name.is_empty() {
            continue;
        }
        attachments.push(Attachment {
            name,
            mime_type,
            data: cap_bytes(data, MAX_ATTACHMENT_BYTES),
        });
    }
    attachments
}

fn join_filename(base: &str, extension: &str) -> String {
    let extension = extension.trim_start_matches('.');
    match (base.is_empty(), extension.is_empty()) {
        (true, true) => String::new(),
        (false, true) => base.to_string(),
        (true, false) => extension.to_string(),
        (false, false) => format!("{base}.{extension}"),
    }
}

fn guess_mime(name: &str) -> String {
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    let mime = match extension.as_str() {
        "txt" | "log" | "csv" => "text/plain",
        "html" | "htm" => "text/html",
        "pdf" => "application/pdf",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "zip" => "application/zip",
        "json" => "application/json",
        "xml" => "application/xml",
        _ => "application/octet-stream",
    };
    mime.to_string()
}

/// The property ID of a `__substg1.0_XXXX...` stream name, uppercased.
fn property_id(name: &str) -> Option<String> {
    let upper = name.to_ascii_uppercase();
    let rest = upper.strip_prefix("__SUBSTG1.0_")?;
    if rest.len() >= 4 && rest.as_bytes()[..4].iter().all(u8::is_ascii_hexdigit) {
        Some(rest[..4].to_string())
    } else {
        None
    }
}

/// Prefer the Unicode form of a property over the ANSI form.
fn property_rank(name: &str) -> u8 {
    match name.get(name.len().saturating_sub(4)..) {
        Some("001F") => 0,
        Some("001E") => 1,
        _ => 2,
    }
}

/// Find a property stream that is a direct child of `parent`.
fn property_stream<'a>(compound: &'a CompoundFile, parent: &str, id: &str) -> Option<&'a DirEntry> {
    let parent = parent.trim_end_matches('/');
    compound
        .entries()
        .iter()
        .filter(|entry| entry.is_stream())
        .filter(|entry| {
            entry
                .path()
                .and_then(|path| path.strip_prefix(parent))
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|rest| !rest.contains('/'))
        })
        .filter(|entry| property_id(&entry.name).as_deref() == Some(id))
        .min_by_key(|entry| property_rank(&entry.name))
}

fn property_text(compound: &CompoundFile, parent: &str, id: &str) -> String {
    property_stream(compound, parent, id)
        .map(|entry| decode_property_text(&entry.name, entry.data()))
        .unwrap_or_default()
}

fn decode_property_text(name: &str, data: &[u8]) -> String {
    let suffix = name.get(name.len().saturating_sub(4)..).unwrap_or("");
    match suffix {
        "001F" => TextEncoding::Utf16Le
            .decode(data)
            .trim_end_matches('\0')
            .to_string(),
        "001E" => decode_ansi(data),
        // Binary property kinds: an integer, a FILETIME, an embedded object.
        "000D" | "0040" | "0102" => String::new(),
        _ => decode_unknown_text(data),
    }
}

fn decode_ansi(data: &[u8]) -> String {
    let data = trim_trailing_nuls(data);
    match std::str::from_utf8(data) {
        Ok(text) => text.to_string(),
        Err(_) => TextEncoding::Windows1252.decode(data),
    }
}

fn decode_unknown_text(data: &[u8]) -> String {
    let data = trim_trailing_nuls(data);
    if data.is_empty() {
        return String::new();
    }
    if data.starts_with(&[0xFF, 0xFE]) {
        return TextEncoding::Utf16Le
            .decode(&data[2..])
            .trim_end_matches('\0')
            .to_string();
    }
    if looks_utf16_le(data) {
        return TextEncoding::Utf16Le
            .decode(data)
            .trim_end_matches('\0')
            .to_string();
    }
    if data.contains(&0) {
        // Binary data with no declared kind: do not invent text from it.
        return String::new();
    }
    String::from_utf8_lossy(data).into_owned()
}

fn looks_utf16_le(data: &[u8]) -> bool {
    if data.len() < 4 || !data.len().is_multiple_of(2) {
        return false;
    }
    let pairs = data.len() / 2;
    let high_zeros = data.chunks_exact(2).filter(|pair| pair[1] == 0).count();
    high_zeros * 2 >= pairs
}

fn trim_trailing_nuls(data: &[u8]) -> &[u8] {
    let mut end = data.len();
    while end > 0 && data[end - 1] == 0 {
        end -= 1;
    }
    &data[..end]
}

fn split_message(bytes: &[u8]) -> (Headers, &[u8]) {
    let (header_block, body, separated) = split_header_body(bytes);
    let headers = parse_headers(header_block);
    if headers.fields.is_empty() {
        // No header line at all: the bytes are a bare body, not a header
        // section that happens to precede a blank line.
        return (headers, if separated { bytes } else { body });
    }
    (headers, body)
}

fn split_header_body(bytes: &[u8]) -> (&[u8], &[u8], bool) {
    let mut best: Option<(usize, usize)> = None;
    for (needle, length) in [(&b"\r\n\r\n"[..], 4), (&b"\n\n"[..], 2)] {
        if let Some(index) = find_subslice(bytes, needle)
            && best.is_none_or(|(current, _)| index < current)
        {
            best = Some((index, length));
        }
    }
    match best {
        Some((index, length)) => (&bytes[..index], &bytes[index + length..], true),
        None => (bytes, &[], false),
    }
}

fn parse_headers(block: &[u8]) -> Headers {
    let block = &block[..block.len().min(MAX_HEADER_BLOCK_BYTES)];
    let text = String::from_utf8_lossy(block);
    let mut fields: Vec<(String, String)> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, value)) = fields.last_mut() {
                let line = line.trim();
                if line.is_empty() || value.len() >= MAX_HEADER_BYTES {
                    continue;
                }
                value.push(' ');
                let room = MAX_HEADER_BYTES - value.len();
                value.push_str(cap_str(line, room));
            }
            continue;
        }
        if fields.len() >= MAX_HEADER_FIELDS {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            fields.push((
                cap_str(name.trim(), MAX_HEADER_NAME_BYTES).to_ascii_lowercase(),
                cap_str(value.trim(), MAX_HEADER_BYTES).to_string(),
            ));
        }
    }
    Headers { fields }
}

fn collect_part(headers: &Headers, body: &[u8], depth: usize, sink: &mut Sink) {
    if sink.parts >= MAX_PARTS {
        return;
    }
    sink.parts += 1;

    let content_type = headers.value("content-type").unwrap_or("");
    let (mime, params) = parse_parameterized(content_type);
    let mime = if mime.is_empty() {
        "text/plain".to_string()
    } else {
        mime
    };

    if mime.starts_with("multipart/") {
        let Some(boundary) = param(&params, "boundary") else {
            return;
        };
        if depth >= MAX_MIME_DEPTH {
            return;
        }
        for part in split_multipart(body, boundary) {
            let (part_headers, part_body) = split_message(part);
            collect_part(&part_headers, part_body, depth + 1, sink);
        }
        return;
    }

    let transfer = headers
        .value("content-transfer-encoding")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let data = decode_transfer(body, &transfer);
    let charset = param(&params, "charset").unwrap_or("").to_string();

    let disposition = headers.value("content-disposition").unwrap_or("");
    let (disposition_kind, disposition_params) = parse_parameterized(disposition);
    let is_attachment = disposition_kind == "attachment";
    let filename = decode_header_value(
        param(&disposition_params, "filename")
            .or_else(|| param(&params, "name"))
            .unwrap_or(""),
    );

    match mime.as_str() {
        "text/plain" if !is_attachment => {
            note_charset(&charset, sink);
            let text = decode_text(&data, &charset);
            append_text(&mut sink.body, &text);
        }
        "text/html" if !is_attachment => {
            note_charset(&charset, sink);
            let text = decode_text(&data, &charset);
            append_text(&mut sink.html, &text);
        }
        _ => {
            sink.attachments.push(Attachment {
                name: filename,
                mime_type: mime,
                data: cap_bytes(data, MAX_ATTACHMENT_BYTES),
            });
        }
    }
}

fn parse_parameterized(value: &str) -> (String, Vec<(String, String)>) {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        match character {
            '\\' if quoted && !escaped => escaped = true,
            '"' if !escaped => quoted = !quoted,
            ';' if !quoted => {
                segments.push(&value[start..index]);
                start = index + 1;
            }
            _ => escaped = false,
        }
    }
    segments.push(&value[start..]);

    let mut iter = segments.into_iter();
    let kind = iter.next().unwrap_or("").trim().to_ascii_lowercase();
    let mut params = Vec::new();
    for segment in iter {
        if let Some((name, value)) = segment.split_once('=') {
            let name = name.trim().to_ascii_lowercase();
            if !name.is_empty() {
                params.push((name, unquote(value.trim())));
            }
        }
    }
    assemble_parameter_extensions(&mut params);
    (kind, params)
}

fn unquote(value: &str) -> String {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for character in inner.chars() {
            if escaped {
                out.push(character);
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else {
                out.push(character);
            }
        }
        out
    } else {
        value.to_string()
    }
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    if boundary.is_empty() {
        return parts;
    }
    let delimiter = format!("--{boundary}");
    let delimiter = delimiter.as_bytes();
    let closing = [delimiter, b"--"].concat();
    let mut current: Option<usize> = None;
    let mut pos = 0;
    while pos < body.len() {
        let line_end = body[pos..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|offset| pos + offset)
            .unwrap_or(body.len());
        let mut line = &body[pos..line_end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        let line = trim_ascii_end(line);
        let is_boundary = line == delimiter || line == closing;
        if is_boundary {
            if let Some(start) = current.take() {
                let mut end = pos;
                if end >= 2 && &body[end - 2..end] == b"\r\n" {
                    end -= 2;
                } else if end >= 1 && body[end - 1] == b'\n' {
                    end -= 1;
                }
                parts.push(&body[start..end]);
            }
            if line == closing {
                break;
            }
            current = Some((line_end + 1).min(body.len()));
        }
        if line_end == body.len() {
            break;
        }
        pos = line_end + 1;
    }
    if let Some(start) = current {
        parts.push(&body[start..]);
    }
    parts
}

fn trim_ascii_end(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && line[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &line[..end]
}

fn decode_transfer(body: &[u8], transfer: &str) -> Vec<u8> {
    match transfer {
        "base64" => {
            let text = String::from_utf8_lossy(body);
            decode_base64_lenient(&text).unwrap_or_else(|| body.to_vec())
        }
        "quoted-printable" => decode_quoted_printable(body),
        _ => body.to_vec(),
    }
}

fn decode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] != b'=' {
            out.push(input[index]);
            index += 1;
            continue;
        }
        // A soft break joins the next line; transport padding may sit
        // between the `=` and the newline.
        let mut look = index + 1;
        while matches!(input.get(look), Some(b' ') | Some(b'\t')) {
            look += 1;
        }
        if input.get(look) == Some(&b'\n') {
            index = look + 1;
            continue;
        }
        if input.get(look) == Some(&b'\r') && input.get(look + 1) == Some(&b'\n') {
            index = look + 2;
            continue;
        }
        if let (Some(high), Some(low)) = (
            input.get(index + 1).and_then(|&byte| hex_digit(byte)),
            input.get(index + 2).and_then(|&byte| hex_digit(byte)),
        ) {
            out.push(high << 4 | low);
            index += 3;
        } else {
            // A truncated or invalid escape is kept literally.
            out.push(b'=');
            index += 1;
        }
    }
    out
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_text(data: &[u8], charset: &str) -> String {
    match charset.trim().to_ascii_lowercase().as_str() {
        "iso-8859-1" | "latin1" | "latin-1" => TextEncoding::Latin1.decode(data),
        "windows-1252" | "cp1252" => TextEncoding::Windows1252.decode(data),
        _ => String::from_utf8_lossy(data).into_owned(),
    }
}

fn note_charset(charset: &str, sink: &mut Sink) {
    let normalized = charset.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return;
    }
    if matches!(
        normalized.as_str(),
        "utf-8" | "utf8" | "us-ascii" | "ascii" | "iso-8859-1" | "latin1" | "latin-1"
    ) {
        return;
    }
    if !sink.charsets.iter().any(|known| known == &normalized) {
        sink.charsets.push(normalized);
    }
}

fn append_text(target: &mut String, text: &str) {
    if text.is_empty() || target.len() >= MAX_BODY_BYTES {
        return;
    }
    if !target.is_empty() && !target.ends_with('\n') {
        target.push('\n');
    }
    let room = MAX_BODY_BYTES - target.len();
    let mut end = text.len().min(room);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    target.push_str(&text[..end]);
}

fn cap_bytes(mut data: Vec<u8>, max: usize) -> Vec<u8> {
    if data.len() > max {
        data.truncate(max);
    }
    data
}

fn cap_string(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// ---------------------------------------------------------------------------
// Header decoding: RFC 2047 encoded words, RFC 2231 parameters and addresses
// ---------------------------------------------------------------------------

/// Longest header field value kept, in bytes.
const MAX_HEADER_BYTES: usize = 1024 * 1024;
/// Longest header field name kept, in bytes.
const MAX_HEADER_NAME_BYTES: usize = 1024;
/// Longest header block converted to text, in bytes.
const MAX_HEADER_BLOCK_BYTES: usize = 16 * 1024 * 1024;
/// Most header fields kept from one block.
const MAX_HEADER_FIELDS: usize = 4096;
/// Most addresses returned from one address header.
const MAX_ADDRESSES: usize = 1024;
/// Longest charset name accepted in an encoded word or parameter.
const MAX_ENCODED_CHARSET: usize = 64;
/// Longest payload decoded from one RFC 2047 encoded word.
const MAX_ENCODED_WORD_BYTES: usize = 64 * 1024;
/// Most sections followed in one RFC 2231 continuation.
const MAX_PARAMETER_SECTIONS: usize = 128;
/// Longest RFC 2231 parameter value assembled, in bytes.
const MAX_PARAMETER_BYTES: usize = 64 * 1024;

/// One mailbox from an address header such as `From` or `To`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailAddress {
    /// The display name, with quotes and comments removed and encoded words
    /// decoded.
    pub name: String,
    /// The address itself, without angle brackets or comments.
    pub address: String,
}

/// The address headers of a message, each split into its mailboxes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailAddresses {
    pub from: Vec<MailAddress>,
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub bcc: Vec<MailAddress>,
}

impl Message {
    /// The From, To, Cc and Bcc headers parsed into mailboxes.
    pub fn addresses(&self) -> MailAddresses {
        MailAddresses {
            from: MailAddress::parse_list(&self.from),
            to: MailAddress::parse_list(&self.to),
            cc: MailAddress::parse_list(&self.cc),
            bcc: MailAddress::parse_list(&self.bcc),
        }
    }
}

impl MailAddress {
    /// Split an address header into its mailboxes.
    ///
    /// Quoted display names, comments, group syntax and RFC 2047 encoded
    /// words are handled, empty entries are dropped, and the result is capped
    /// at 1024 addresses.
    pub fn parse_list(value: &str) -> Vec<MailAddress> {
        let value = cap_str(value, MAX_HEADER_BYTES);
        let parts = split_address_list(value);
        let mut addresses = Vec::new();
        let mut index = 0;
        while index < parts.len() && addresses.len() < MAX_ADDRESSES {
            let mut token = parts[index].to_string();
            index += 1;
            // An encoded word can decode to a name containing a comma, which
            // the split already passed; rejoin such a name with its address.
            while index < parts.len()
                && !token.contains('@')
                && !token.contains('<')
                && !token.trim().is_empty()
                && parts[index].contains('<')
            {
                token.push_str(", ");
                token.push_str(parts[index]);
                index += 1;
            }
            if let Some(address) = parse_mail_address(&token) {
                addresses.push(address);
            }
        }
        addresses
    }
}

/// Decode the RFC 2047 encoded words of a header value.
///
/// `=?charset?B?base64?=` and `=?charset?Q?quoted_printable?=` words are
/// decoded in their declared charset through [`crate::encoding`], with `_`
/// standing for a space in the Q form. Whitespace between adjacent encoded
/// words is dropped, as the RFC requires; malformed words are left as they
/// are. The input and output are capped, so hostile headers cannot grow
/// without bound.
pub fn decode_header_value(value: &str) -> String {
    let value = cap_str(value, MAX_HEADER_BYTES);
    let mut out = String::with_capacity(value.len());
    let mut pending_space: Option<String> = None;
    let mut last_encoded = false;
    let mut rest = value;
    while !rest.is_empty() {
        if let Some(word) = parse_encoded_word(rest)
            && let Some(decoded) = word.decode()
        {
            if last_encoded {
                // Whitespace between two encoded words is not text.
                pending_space = None;
            } else if let Some(space) = pending_space.take() {
                out.push_str(&space);
            }
            out.push_str(&decoded);
            rest = &rest[word.consumed..];
            last_encoded = true;
            if out.len() >= MAX_HEADER_BYTES {
                break;
            }
            continue;
        }
        let character = rest.chars().next().unwrap_or(char::REPLACEMENT_CHARACTER);
        if character.is_whitespace() && last_encoded {
            pending_space
                .get_or_insert_with(String::new)
                .push(character);
        } else {
            if let Some(space) = pending_space.take() {
                out.push_str(&space);
            }
            out.push(character);
            last_encoded = false;
        }
        rest = &rest[character.len_utf8()..];
    }
    if let Some(space) = pending_space {
        out.push_str(&space);
    }
    cap_string(out, MAX_HEADER_BYTES)
}

/// One RFC 2047 encoded word found at the start of a string.
struct EncodedWord<'a> {
    charset: &'a str,
    encoding: char,
    payload: &'a str,
    /// Bytes of the source string the word spans.
    consumed: usize,
}

impl EncodedWord<'_> {
    /// The decoded text, or `None` when the payload is not decodable.
    fn decode(&self) -> Option<String> {
        let bytes = match self.encoding {
            'B' => decode_base64_lenient(self.payload)?,
            _ => decode_q_encoding(self.payload),
        };
        Some(decode_charset(&bytes, self.charset))
    }
}

/// Recognize `=?charset?B?...?=` or `=?charset?Q?...?=` at the start of
/// `value`.
fn parse_encoded_word(value: &str) -> Option<EncodedWord<'_>> {
    let rest = value.strip_prefix("=?")?;
    let charset_end = rest.find('?')?;
    if charset_end == 0 || charset_end > MAX_ENCODED_CHARSET {
        return None;
    }
    let charset = &rest[..charset_end];
    if !charset
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'?')
    {
        return None;
    }
    let after = &rest[charset_end + 1..];
    let mut characters = after.char_indices();
    let (_, encoding) = characters.next()?;
    let encoding = encoding.to_ascii_uppercase();
    if !matches!(encoding, 'B' | 'Q') || characters.next()? != (1, '?') {
        return None;
    }
    let payload = &after[2..];
    let payload_end = payload.find("?=")?;
    if payload_end > MAX_ENCODED_WORD_BYTES {
        return None;
    }
    Some(EncodedWord {
        charset,
        encoding,
        payload: &payload[..payload_end],
        consumed: charset_end + payload_end + 7,
    })
}

/// The Q form of an encoded word: quoted-printable with `_` for a space.
fn decode_q_encoding(payload: &str) -> Vec<u8> {
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'_' => {
                out.push(b' ');
                index += 1;
            }
            b'=' => match (
                bytes.get(index + 1).and_then(|&byte| hex_digit(byte)),
                bytes.get(index + 2).and_then(|&byte| hex_digit(byte)),
            ) {
                (Some(high), Some(low)) => {
                    out.push(high << 4 | low);
                    index += 3;
                }
                _ => {
                    out.push(b'=');
                    index += 1;
                }
            },
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    out
}

/// Decode base64, accepting whitespace, missing padding and the URL-safe
/// alphabet, and dropping characters outside it. `None` when nothing
/// decodable is left.
fn decode_base64_lenient(text: &str) -> Option<Vec<u8>> {
    if let Ok(data) = base64_decode(text) {
        return Some(data);
    }
    let mut cleaned = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' | '=' => cleaned.push(character),
            '-' => cleaned.push('+'),
            '_' => cleaned.push('/'),
            _ => {}
        }
    }
    if !cleaned.bytes().any(|byte| byte != b'=') {
        return None;
    }
    base64_decode(&cleaned).ok()
}

/// Decode bytes declared in a header charset through [`crate::encoding`].
/// Unknown charsets are read as UTF-8 when they are valid, Latin-1 otherwise.
fn decode_charset(data: &[u8], charset: &str) -> String {
    let name = charset
        .split('*')
        .next()
        .unwrap_or(charset)
        .trim()
        .to_ascii_lowercase();
    match name.as_str() {
        "utf-8" | "utf8" => {
            TextEncoding::Utf8.decode(data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data))
        }
        "us-ascii" | "ascii" | "ansi_x3.4-1968" => TextEncoding::Utf8.decode(data),
        "iso-8859-1" | "iso8859-1" | "latin1" | "latin-1" | "cp819" => {
            TextEncoding::Latin1.decode(data)
        }
        "windows-1252" | "cp1252" => TextEncoding::Windows1252.decode(data),
        "iso-8859-15" | "iso8859-15" | "latin9" | "latin-9" => TextEncoding::Latin9.decode(data),
        "utf-16le" | "utf16le" => {
            TextEncoding::Utf16Le.decode(data.strip_prefix(&[0xFF, 0xFE]).unwrap_or(data))
        }
        "utf-16be" | "utf16be" => {
            TextEncoding::Utf16Be.decode(data.strip_prefix(&[0xFE, 0xFF]).unwrap_or(data))
        }
        "utf-16" | "utf16" => {
            if let Some(rest) = data.strip_prefix(&[0xFE, 0xFF]) {
                TextEncoding::Utf16Be.decode(rest)
            } else if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
                TextEncoding::Utf16Le.decode(rest)
            } else {
                // RFC 2781: UTF-16 without a byte order mark is big-endian.
                TextEncoding::Utf16Be.decode(data)
            }
        }
        "cp437" | "ibm437" => TextEncoding::ExtendedAscii.decode(data),
        _ => match std::str::from_utf8(data) {
            Ok(text) => text.to_string(),
            Err(_) => TextEncoding::Latin1.decode(data),
        },
    }
}

/// The longest prefix of `value` that fits in `max` bytes on a character
/// boundary.
fn cap_str(value: &str, max: usize) -> &str {
    if value.len() <= max {
        return value;
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Split an address list on the commas and semicolons outside quotes,
/// comments and angle brackets. A group's display name is dropped, leaving
/// its members.
fn split_address_list(value: &str) -> Vec<&str> {
    let bytes = value.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    let mut comment = 0usize;
    let mut angle = 0usize;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
        } else {
            match byte {
                b'\\' if quoted || comment > 0 => escaped = true,
                b'"' if comment == 0 => quoted = !quoted,
                b'(' if !quoted => comment += 1,
                b')' if !quoted && comment > 0 => comment -= 1,
                b'<' if !quoted && comment == 0 => angle += 1,
                b'>' if !quoted && comment == 0 => angle = angle.saturating_sub(1),
                b',' | b';' if !quoted && comment == 0 && angle == 0 => {
                    parts.push(&value[start..index]);
                    start = index + 1;
                }
                b':' if !quoted && comment == 0 && angle == 0 => start = index + 1,
                _ => {}
            }
        }
        index += 1;
    }
    parts.push(&value[start..]);
    parts
}

fn parse_mail_address(token: &str) -> Option<MailAddress> {
    let token = cap_str(token.trim(), MAX_HEADER_BYTES);
    if token.is_empty() {
        return None;
    }
    let (text, comment) = strip_comments(token);
    let text = text.trim();
    let (name, address) = match find_angle_pair(text) {
        Some((open, close)) if close > open => (text[..open].trim(), text[open + 1..close].trim()),
        _ => ("", text),
    };
    let address = clean_address(address);
    if address.is_empty() {
        return None;
    }
    let name = if name.is_empty() {
        comment
    } else {
        name.to_string()
    };
    Some(MailAddress {
        name: clean_display_name(&name),
        address,
    })
}

/// Remove comments from an address, returning the remaining text and the
/// comment text joined with spaces.
fn strip_comments(value: &str) -> (String, String) {
    let mut text = String::with_capacity(value.len());
    let mut comments = String::new();
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for character in value.chars() {
        if escaped {
            if depth > 0 {
                comments.push(character);
            } else {
                text.push('\\');
                text.push(character);
            }
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted || depth > 0 => escaped = true,
            '"' if depth == 0 => {
                quoted = !quoted;
                text.push(character);
            }
            '(' if !quoted => {
                if depth == 0 && !comments.is_empty() {
                    comments.push(' ');
                }
                depth += 1;
            }
            ')' if !quoted && depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    text.push(' ');
                }
            }
            _ if depth > 0 => comments.push(character),
            _ => text.push(character),
        }
    }
    (text, comments.trim().to_string())
}

/// The byte span of the outermost `<...>` pair, ignoring quoted text. An
/// unmatched `<` extends to the end.
fn find_angle_pair(value: &str) -> Option<(usize, usize)> {
    let mut open = None;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '<' if !quoted && open.is_none() => open = Some(index),
            '>' if !quoted => {
                if let Some(open) = open {
                    return Some((open, index));
                }
            }
            _ => {}
        }
    }
    open.map(|open| (open, value.len()))
}

fn clean_address(value: &str) -> String {
    let mut value = value.trim();
    // An obsolete route: "@relay,@other:user@example.com".
    if value.starts_with('@')
        && let Some((_, after)) = value.rsplit_once(':')
    {
        value = after;
    }
    let value = value
        .trim()
        .trim_matches(|character| character == '<' || character == '>');
    unquote(value.trim())
}

fn clean_display_name(value: &str) -> String {
    let unquoted = unquote(value.trim());
    let collapsed = unquoted.split_whitespace().collect::<Vec<_>>().join(" ");
    decode_header_value(&collapsed)
}

/// One section of an RFC 2231 parameter: `name*N` or `name*N*`.
struct ParameterSection {
    position: usize,
    index: Option<usize>,
    extended: bool,
    value: String,
}

/// Split a parameter name into its base name, continuation index and whether
/// the value is extended (`*`): `filename`, `filename*`, `filename*0` and
/// `filename*0*`.
fn split_parameter_name(name: &str) -> (&str, Option<usize>, bool) {
    let (stem, extended) = match name.strip_suffix('*') {
        Some(stem) => (stem, true),
        None => (name, false),
    };
    match stem.rsplit_once('*') {
        Some((base, index)) if !base.is_empty() => match index.parse::<usize>() {
            Ok(index) if index < MAX_PARAMETER_SECTIONS => (base, Some(index), extended),
            _ => (name, None, false),
        },
        _ => (stem, None, extended),
    }
}

/// Join RFC 2231 continuation and extended parameters into plain values,
/// leaving other parameters in place. An assembled value takes the position
/// of the first section.
fn assemble_parameter_extensions(params: &mut Vec<(String, String)>) {
    let mut index = 0;
    while index < params.len() {
        let (base, section, extended) = split_parameter_name(&params[index].0);
        if section.is_none() && !extended {
            index += 1;
            continue;
        }
        let base = base.to_string();
        let mut sections: Vec<ParameterSection> = Vec::new();
        let mut position = 0;
        while position < params.len() {
            let is_member = {
                let (other, _, _) = split_parameter_name(&params[position].0);
                other == base
            };
            if !is_member {
                position += 1;
                continue;
            }
            let (name, value) = params.remove(position);
            let (_, index, extended) = split_parameter_name(&name);
            sections.push(ParameterSection {
                position,
                index,
                extended,
                value,
            });
        }
        let first = sections
            .iter()
            .map(|section| section.position)
            .min()
            .unwrap_or(index);
        sections.sort_by_key(|section| (section.index.unwrap_or(0), section.position));
        let value = assemble_parameter_value(&sections);
        params.insert(first.min(params.len()), (base, value));
        index = first + 1;
    }
}

fn assemble_parameter_value(sections: &[ParameterSection]) -> String {
    let mut bytes = Vec::new();
    let mut charset: Option<String> = None;
    let mut saw_extended = false;
    for section in sections {
        if bytes.len() >= MAX_PARAMETER_BYTES {
            break;
        }
        if section.extended {
            let mut text = section.value.as_str();
            if !saw_extended {
                saw_extended = true;
                if let Some((declared, rest)) = split_parameter_charset(text) {
                    charset = Some(declared.to_string());
                    text = rest;
                }
            }
            bytes.extend(percent_decode_bytes(text));
        } else {
            bytes.extend_from_slice(section.value.as_bytes());
        }
    }
    bytes.truncate(MAX_PARAMETER_BYTES);
    if !saw_extended {
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    decode_charset(&bytes, charset.as_deref().unwrap_or("utf-8"))
}

/// Split the `charset'language'` prefix of an extended parameter value.
fn split_parameter_charset(value: &str) -> Option<(&str, &str)> {
    let first = value.find('\'')?;
    let second = first + 1 + value[first + 1..].find('\'')?;
    let charset = &value[..first];
    if charset.is_empty()
        || charset.len() > MAX_ENCODED_CHARSET
        || !charset
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\'')
    {
        return None;
    }
    Some((charset, &value[second + 1..]))
}

/// Decode `%XX` escapes into bytes, leaving invalid escapes as they are.
fn percent_decode_bytes(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(index + 1).and_then(|&byte| hex_digit(byte)),
                bytes.get(index + 2).and_then(|&byte| hex_digit(byte)),
            )
        {
            out.push(high << 4 | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Outlook Express DBX mailboxes
// ---------------------------------------------------------------------------

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let bytes = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_dbx(bytes: &[u8]) -> Result<Mailbox, EmailError> {
    if !bytes.starts_with(&DBX_MAGIC) {
        return Err(EmailError::Malformed("DBX signature".into()));
    }
    let mut mailbox = Mailbox {
        format: MailFormat::Dbx,
        messages: Vec::new(),
    };
    if bytes.len() < DBX_HEADER_BYTES {
        // A header-only file is an empty mailbox, not a broken one.
        return Ok(mailbox);
    }
    let item_count = u32_at(bytes, DBX_ITEM_COUNT).unwrap_or(0) as usize;
    let index = u32_at(bytes, DBX_INDEX_POINTER).unwrap_or(0);
    let limit = item_count.min(MAX_DBX_MESSAGES);
    if index != 0 && limit > 0 {
        let mut infos = Vec::new();
        let mut pages = HashSet::new();
        dbx_walk_index(bytes, index, 0, limit, &mut pages, &mut infos);
        for info in infos {
            if mailbox.messages.len() >= MAX_DBX_MESSAGES {
                break;
            }
            if let Some(message) = dbx_read_info_message(bytes, info) {
                mailbox.messages.push(message);
            }
        }
    }
    if mailbox.messages.is_empty() {
        mailbox.messages = dbx_scan_messages(bytes);
    }
    Ok(mailbox)
}

/// Follow one index page and the pages it points to, collecting the message
/// info object pointers. The page tree is a linked structure, so pages are
/// visited once and the depth and page count are capped.
fn dbx_walk_index(
    bytes: &[u8],
    page: u32,
    depth: usize,
    limit: usize,
    pages: &mut HashSet<u32>,
    infos: &mut Vec<u32>,
) {
    if page == 0
        || depth > MAX_DBX_INDEX_DEPTH
        || infos.len() >= limit
        || pages.len() >= MAX_DBX_INDEX_PAGES
        || !pages.insert(page)
    {
        return;
    }
    let start = page as usize;
    let Some(header) = bytes.get(start..start.saturating_add(24)) else {
        return;
    };
    let next_table = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let ptr_count = header[17] as usize;
    let index_count = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);
    if index_count > 0 {
        dbx_walk_index(bytes, next_table, depth + 1, limit, pages, infos);
    }
    let mut pos = start.saturating_add(24);
    for _ in 0..ptr_count {
        if infos.len() >= limit {
            return;
        }
        let Some(entry) = bytes.get(pos..pos.saturating_add(12)) else {
            return;
        };
        let index_ptr = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let next = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        let count = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        if index_ptr != 0 {
            infos.push(index_ptr);
        }
        if count > 0 {
            dbx_walk_index(bytes, next, depth + 1, limit, pages, infos);
        }
        pos += 12;
    }
}

fn dbx_read_info_message(bytes: &[u8], info: u32) -> Option<Message> {
    let offset = dbx_message_offset(bytes, info)?;
    let mut visited = HashSet::new();
    let text = dbx_message_text(bytes, offset, &mut visited);
    let text = trim_trailing_nuls(&text);
    if text.is_empty() {
        return None;
    }
    Some(parse_eml(text))
}

/// The file offset of a message's first fragment, from the typed entries of a
/// message info object. Entry kinds 0x84 store the offset in the entry itself,
/// kinds 0x04 point to a longword in the info object's data area.
fn dbx_message_offset(bytes: &[u8], info: u32) -> Option<u32> {
    let start = info as usize;
    let header = bytes.get(start..start.checked_add(12)?)?;
    let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    let raw_count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let mut count = ((raw_count >> 16) & 0xFF) as usize;
    if count == 0 && raw_count != 0 && raw_count < 0x1_0000 {
        // Some writers store the plain entry count instead of the bitfield.
        count = raw_count as usize;
    }
    let count = count
        .min(bytes.len().saturating_sub(start.saturating_add(12)) / 4)
        .min(MAX_DBX_INFO_ITEMS);
    let data_start = start.saturating_add(12).saturating_add(count * 4);
    let data_end = data_start
        .saturating_add(size)
        .min(bytes.len())
        .max(data_start);
    for entry in 0..count {
        let value = u32_at(bytes, start + 12 + entry * 4)?;
        let kind = value as u8;
        let value = (value >> 8) & 0x00FF_FFFF;
        match kind {
            0x84 => return Some(value),
            0x04 => {
                let pointer = data_start.checked_add(value as usize)?;
                if pointer < data_end
                    && let Some(offset) = u32_at(bytes, pointer)
                {
                    return Some(offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// Assemble one message from its fragment chain. Every fragment holds a
/// 16-byte header (own offset, capacity, text length, next offset) and up to
/// 0x200 bytes of text. Cycles and oversized chains stop the walk.
fn dbx_message_text(bytes: &[u8], start: u32, visited: &mut HashSet<usize>) -> Vec<u8> {
    let mut text = Vec::new();
    let mut pos = start as usize;
    while pos != 0 && text.len() < MAX_DBX_MESSAGE_BYTES {
        if pos >= bytes.len() || !visited.insert(pos) {
            break;
        }
        let Some(header) = bytes.get(pos..pos.saturating_add(DBX_SEGMENT_HEADER)) else {
            break;
        };
        let size = u16::from_le_bytes([header[8], header[9]]) as usize;
        let next = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        if size == 0 || size > DBX_SEGMENT_BYTES {
            break;
        }
        let body = pos + DBX_SEGMENT_HEADER;
        let take = size
            .min(bytes.len().saturating_sub(body))
            .min(MAX_DBX_MESSAGE_BYTES - text.len());
        text.extend_from_slice(&bytes[body..body + take]);
        pos = next as usize;
    }
    text
}

/// Recover messages by scanning for fragment headers when the index yields
/// none: a live fragment starts with its own file offset, then the 0x200
/// capacity and a positive text length not above it.
fn dbx_scan_messages(bytes: &[u8]) -> Vec<Message> {
    let mut fragments = Vec::new();
    let mut incoming = HashSet::new();
    let mut pos = 0;
    while pos + DBX_SEGMENT_HEADER <= bytes.len() {
        let own = u32_at(bytes, pos).unwrap_or(0);
        let size = u16_at(bytes, pos + 8).unwrap_or(0);
        let next = u32_at(bytes, pos + 12).unwrap_or(0);
        if own as usize == pos && size > 0 && size as usize <= DBX_SEGMENT_BYTES {
            fragments.push((own, next));
            if next != 0 {
                incoming.insert(next as usize);
            }
            pos += DBX_SEGMENT_HEADER + DBX_SEGMENT_BYTES;
        } else {
            pos += 4;
        }
    }
    fragments.sort_unstable_by_key(|(offset, _)| *offset);
    let mut messages = Vec::new();
    let mut visited = HashSet::new();
    for (start, _) in fragments {
        if messages.len() >= MAX_DBX_MESSAGES {
            break;
        }
        if incoming.contains(&(start as usize)) || visited.contains(&(start as usize)) {
            continue;
        }
        let text = dbx_message_text(bytes, start, &mut visited);
        let text = trim_trailing_nuls(&text);
        if !text.is_empty() {
            messages.push(parse_eml(text));
        }
    }
    messages
}

// ---------------------------------------------------------------------------
// AOL PFC (Personal Filing Cabinet) mailboxes
// ---------------------------------------------------------------------------

fn is_pfc(bytes: &[u8]) -> bool {
    bytes.starts_with(PFC_MAGIC) || bytes.starts_with(b"AOLDB")
}

fn parse_pfc(bytes: &[u8]) -> Result<Mailbox, EmailError> {
    if !is_pfc(bytes) {
        return Err(EmailError::Malformed("PFC signature".into()));
    }
    let mut mailbox = Mailbox {
        format: MailFormat::Pfc,
        messages: Vec::new(),
    };
    if bytes.len() < PFC_INDEX_POINTER + 4 {
        return Ok(mailbox);
    }
    let index = u32_at(bytes, PFC_INDEX_POINTER).unwrap_or(0) as usize;
    let mut seen = HashSet::new();
    for pointer in pfc_index_data_pointers(bytes, index) {
        if mailbox.messages.len() >= MAX_PFC_MESSAGES {
            break;
        }
        if pointer == 0 || !seen.insert(pointer) {
            continue;
        }
        if let Some(message) = pfc_read_message(bytes, pointer as usize) {
            mailbox.messages.push(message);
        }
    }
    if mailbox.messages.is_empty() {
        mailbox.messages = pfc_scan_messages(bytes);
    }
    Ok(mailbox)
}

/// The data record pointers of the envelopes listed by the index table.
fn pfc_index_data_pointers(bytes: &[u8], index: usize) -> Vec<u32> {
    let mut pointers = Vec::new();
    let Some(header) = bytes.get(index..index.saturating_add(12)) else {
        return pointers;
    };
    if !header.starts_with(PFC_SYNC) {
        return pointers;
    }
    let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let count = count
        .min(length / 4)
        .min(MAX_PFC_RECORDS)
        .min(bytes.len().saturating_sub(index.saturating_add(12)) / 4);
    for entry in 0..count {
        let Some(address) = u32_at(bytes, index + 12 + entry * 4) else {
            break;
        };
        let address = address as usize;
        let Some(record) = bytes.get(address..address.saturating_add(PFC_ENVELOPE_BYTES)) else {
            continue;
        };
        if !record.starts_with(PFC_SYNC) {
            continue;
        }
        if record.get(8..12) == Some(b"AOLH") {
            pointers.push(address as u32);
            continue;
        }
        if let Some(data) = u32_at(record, PFC_ENVELOPE_DATA)
            && data != 0
        {
            pointers.push(data);
        }
    }
    pointers
}

fn pfc_read_message(bytes: &[u8], pointer: usize) -> Option<Message> {
    let mut message = Message::default();
    let mut blocks = 0;
    if !pfc_collect(bytes, pointer, 0, &mut message, &mut blocks) || message_is_empty(&message) {
        return None;
    }
    Some(message)
}

fn message_is_empty(message: &Message) -> bool {
    message.from.is_empty()
        && message.to.is_empty()
        && message.cc.is_empty()
        && message.bcc.is_empty()
        && message.subject.is_empty()
        && message.date.is_empty()
        && message.body.is_empty()
        && message.html_body.is_empty()
}

/// Read the AOLH subrecords of one RS record at `pointer`.
fn pfc_collect(
    bytes: &[u8],
    pointer: usize,
    depth: usize,
    message: &mut Message,
    blocks: &mut usize,
) -> bool {
    if depth > MAX_PFC_DEPTH || *blocks >= MAX_PFC_BLOCKS {
        return false;
    }
    let Some(header) = bytes.get(pointer..pointer.saturating_add(8)) else {
        return false;
    };
    if !header.starts_with(PFC_SYNC) {
        return false;
    }
    let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    let length = length.min(MAX_PFC_RECORD_BYTES);
    let end = pointer
        .saturating_add(8)
        .saturating_add(length)
        .min(bytes.len());
    let mut pos = pointer + 8;
    let mut found = false;
    while pos + 8 <= end && *blocks < MAX_PFC_BLOCKS {
        if bytes.get(pos..pos + 4) != Some(b"AOLH") {
            pos += 1;
            continue;
        }
        let block_length = u32_at(bytes, pos + 4).unwrap_or(0) as usize;
        if block_length < 8 || pos.saturating_add(block_length) > end {
            break;
        }
        let block_end = pos + block_length;
        *blocks += 1;
        found = true;
        let items_start = pos + 8;
        let items_end = block_end.saturating_sub(4).max(items_start);
        pfc_parse_items(bytes, items_start, items_end, depth, message, blocks);
        pos = block_end;
    }
    found
}

/// Parse the `item, type, data` fields of one AOLH block.
fn pfc_parse_items(
    bytes: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    message: &mut Message,
    blocks: &mut usize,
) {
    let mut pos = start;
    let mut data_type: Option<u16> = None;
    while pos + 3 <= end {
        let id = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let kind = bytes[pos + 2];
        pos += 3;
        let (data_start, data_end) = match kind {
            1 => (pos, pos + 1),
            2 | 3 => (pos, pos + 2),
            4 => (pos, pos + 4),
            5 | 7 | 8 | 9 => {
                let Some(length) = u32_at(bytes, pos) else {
                    break;
                };
                (pos + 4, (pos + 4).saturating_add(length as usize))
            }
            _ => break,
        };
        if data_end > end || data_end < data_start {
            break;
        }
        let data = &bytes[data_start..data_end];
        pos = data_end;
        match id {
            5 => set_if_empty(&mut message.date, field_text(data)),
            6 => set_if_empty(&mut message.from, field_text(data)),
            7 => append_address(&mut message.to, data),
            8 => append_address(&mut message.cc, data),
            9 => append_address(&mut message.bcc, data),
            10 => set_if_empty(&mut message.subject, field_text(data)),
            12 => data_type = u16_at(data, 0),
            13 => pfc_content(data_type, data, depth, message, blocks),
            _ => {}
        }
    }
}

/// Route one data subrecord by the type the preceding item 12 declared.
fn pfc_content(
    data_type: Option<u16>,
    data: &[u8],
    depth: usize,
    message: &mut Message,
    blocks: &mut usize,
) {
    match data_type.unwrap_or(0) {
        0 => pfc_append_body(message, data),
        4 | 5 => pfc_append_headers(message, data),
        256 => {
            if depth >= MAX_PFC_DEPTH {
                return;
            }
            let Ok(unpacked) = crate::inflate::zlib_decompress(data) else {
                return;
            };
            let unpacked = cap_bytes(unpacked, MAX_PFC_RECORD_BYTES);
            if find_subslice(&unpacked, b"AOLH").is_some() {
                pfc_parse_blocks(&unpacked, depth + 1, message, blocks);
            } else {
                pfc_append_body(message, &unpacked);
            }
        }
        272 | 276 => pfc_append_html(message, data),
        _ => {}
    }
}

/// Parse a bare run of AOLH blocks, as nested packed content holds them.
fn pfc_parse_blocks(
    bytes: &[u8],
    depth: usize,
    message: &mut Message,
    blocks: &mut usize,
) -> usize {
    let mut pos = 0;
    while pos + 8 <= bytes.len() && *blocks < MAX_PFC_BLOCKS {
        if bytes.get(pos..pos + 4) != Some(b"AOLH") {
            pos += 1;
            continue;
        }
        let block_length = u32_at(bytes, pos + 4).unwrap_or(0) as usize;
        if block_length < 8 || pos.saturating_add(block_length) > bytes.len() {
            break;
        }
        let block_end = pos + block_length;
        *blocks += 1;
        let items_start = pos + 8;
        let items_end = block_end.saturating_sub(4).max(items_start);
        pfc_parse_items(bytes, items_start, items_end, depth, message, blocks);
        pos = block_end;
    }
    pos
}

fn pfc_append_body(message: &mut Message, data: &[u8]) {
    let text = pfc_decode(data);
    if text.trim().is_empty() {
        return;
    }
    if looks_like_html(&text) {
        append_text(&mut message.html_body, &text);
    } else {
        append_text(&mut message.body, &text);
    }
}

fn pfc_append_html(message: &mut Message, data: &[u8]) {
    let text = pfc_decode(data);
    if !text.trim().is_empty() {
        append_text(&mut message.html_body, &text);
    }
}

fn pfc_append_headers(message: &mut Message, data: &[u8]) {
    let headers = parse_headers(data);
    set_if_empty(
        &mut message.from,
        decode_header_value(&headers.joined("from")),
    );
    set_if_empty(&mut message.to, decode_header_value(&headers.joined("to")));
    set_if_empty(&mut message.cc, decode_header_value(&headers.joined("cc")));
    set_if_empty(
        &mut message.bcc,
        decode_header_value(&headers.joined("bcc")),
    );
    set_if_empty(
        &mut message.subject,
        decode_header_value(headers.value("subject").unwrap_or("")),
    );
    set_if_empty(
        &mut message.date,
        headers.value("date").unwrap_or("").to_string(),
    );
    set_if_empty(
        &mut message.message_id,
        headers.value("message-id").unwrap_or("").to_string(),
    );
}

fn pfc_decode(data: &[u8]) -> String {
    decode_unknown_text(data)
}

fn field_text(data: &[u8]) -> String {
    decode_header_value(pfc_decode(data).trim())
}

fn append_address(target: &mut String, data: &[u8]) {
    let text = field_text(data);
    if text.is_empty() {
        return;
    }
    if !target.is_empty() {
        target.push_str(", ");
    }
    target.push_str(&text);
}

fn set_if_empty(target: &mut String, value: String) {
    if target.is_empty() && !value.is_empty() {
        *target = value;
    }
}

fn looks_like_html(text: &str) -> bool {
    let lower = text.trim_start().to_ascii_lowercase();
    lower.starts_with("<!doctype")
        || lower.starts_with("<html")
        || lower.contains("<body")
        || lower.contains("<br")
}

/// Recover messages by scanning for RS records that carry AOLH blocks, or
/// bare AOLH blocks, when the index yields none.
fn pfc_scan_messages(bytes: &[u8]) -> Vec<Message> {
    let mut messages = Vec::new();
    let mut pos = 0;
    while pos + 12 <= bytes.len() && messages.len() < MAX_PFC_MESSAGES {
        if bytes.get(pos..pos + 2) == Some(PFC_SYNC)
            && bytes.get(pos + 8..pos + 12) == Some(b"AOLH")
        {
            let length = u32_at(bytes, pos + 4).unwrap_or(0) as usize;
            let mut message = Message::default();
            let mut blocks = 0;
            if pfc_collect(bytes, pos, 0, &mut message, &mut blocks) && !message_is_empty(&message)
            {
                messages.push(message);
            }
            pos = pos.saturating_add(8).saturating_add(length).max(pos + 2);
        } else {
            pos += 1;
        }
    }
    if !messages.is_empty() {
        return messages;
    }
    let mut pos = 0;
    while pos + 8 <= bytes.len() && messages.len() < MAX_PFC_MESSAGES {
        if bytes.get(pos..pos + 4) != Some(b"AOLH") {
            pos += 1;
            continue;
        }
        let mut message = Message::default();
        let mut blocks = 0;
        let consumed = pfc_parse_blocks(&bytes[pos..], 0, &mut message, &mut blocks);
        if blocks > 0 && !message_is_empty(&message) {
            messages.push(message);
        }
        pos += consumed.max(1);
    }
    messages
}

// ---------------------------------------------------------------------------
// TNEF (winmail.dat) attributes and message properties
// ---------------------------------------------------------------------------

/// TNEF signature (LE u32).
pub const TNEF_SIGNATURE: u32 = 0x223E_9F78;

/// Most TNEF attributes read from one stream.
const MAX_TNEF_ATTRIBUTES: usize = 4096;
/// Largest TNEF attribute data kept, in bytes.
const MAX_TNEF_ATTRIBUTE_BYTES: usize = 64 * 1024 * 1024;
/// Largest text field kept from one TNEF property, in bytes.
const MAX_TNEF_FIELD_BYTES: usize = 1024 * 1024;
/// Most MAPI properties read from one property list.
const MAX_TNEF_PROPERTIES: usize = 4096;
/// Most recipients read from one recipient table.
const MAX_TNEF_RECIPIENTS: usize = 1024;
/// Most attachments read from one TNEF stream.
const MAX_TNEF_ATTACHMENTS: usize = 1024;

// TNEF attribute IDs, [MS-OXTNEF] section 2.1.3.2.
const ATT_OWNER: u16 = 0x0000;
const ATT_SENT_FOR: u16 = 0x0001;
const ATT_DELEGATE: u16 = 0x0002;
const ATT_DATE_START: u16 = 0x0006;
const ATT_DATE_END: u16 = 0x0007;
const ATT_AID_OWNER: u16 = 0x0008;
const ATT_REQUEST_RES: u16 = 0x0009;
const ATT_FROM: u16 = 0x8000;
const ATT_SUBJECT: u16 = 0x8004;
const ATT_DATE_SENT: u16 = 0x8005;
const ATT_DATE_RECEIVED: u16 = 0x8006;
const ATT_MESSAGE_STATUS: u16 = 0x8007;
const ATT_MESSAGE_CLASS: u16 = 0x8008;
const ATT_MESSAGE_ID: u16 = 0x8009;
const ATT_PARENT_ID: u16 = 0x800A;
const ATT_CONVERSATION_ID: u16 = 0x800B;
const ATT_BODY: u16 = 0x800C;
const ATT_PRIORITY: u16 = 0x800D;
const ATT_ATTACH_DATA: u16 = 0x800F;
const ATT_ATTACH_TITLE: u16 = 0x8010;
const ATT_ATTACH_META_FILE: u16 = 0x8011;
const ATT_ATTACH_CREATE_DATE: u16 = 0x8012;
const ATT_ATTACH_MODIFY_DATE: u16 = 0x8013;
const ATT_DATE_MODIFIED: u16 = 0x8020;
const ATT_ATTACH_TRANSPORT_FILENAME: u16 = 0x9001;
const ATT_ATTACH_RENDDATA: u16 = 0x9002;
const ATT_MAPI_PROPS: u16 = 0x9003;
const ATT_RECIP_TABLE: u16 = 0x9004;
const ATT_ATTACHMENT: u16 = 0x9005;
const ATT_TNEF_VERSION: u16 = 0x9006;
const ATT_OEM_CODEPAGE: u16 = 0x9007;
const ATT_RTF_DATA: u16 = 0x9009;

// MAPI property IDs carried inside attMAPIProps, attRecipTable and
// attAttachment, [MS-OXPROPS].
const PR_SUBJECT: u16 = 0x0037;
const PR_CLIENT_SUBMIT_TIME: u16 = 0x0039;
const PR_SENT_REPRESENTING_NAME: u16 = 0x0042;
const PR_SENT_REPRESENTING_EMAIL: u16 = 0x0065;
const PR_RECIPIENT_TYPE: u16 = 0x0C15;
const PR_SENDER_NAME: u16 = 0x0C1A;
const PR_SENDER_EMAIL: u16 = 0x0C1F;
const PR_DISPLAY_BCC: u16 = 0x0E02;
const PR_DISPLAY_CC: u16 = 0x0E03;
const PR_DISPLAY_TO: u16 = 0x0E04;
const PR_MESSAGE_DELIVERY_TIME: u16 = 0x0E06;
const PR_BODY: u16 = 0x1000;
const PR_HTML: u16 = 0x1013;
const PR_INTERNET_MESSAGE_ID: u16 = 0x1035;
const PR_DISPLAY_NAME: u16 = 0x3001;
const PR_EMAIL_ADDRESS: u16 = 0x3003;
const PR_ATTACH_DATA_BIN: u16 = 0x3701;
const PR_ATTACH_EXTENSION: u16 = 0x3703;
const PR_ATTACH_FILENAME: u16 = 0x3704;
const PR_ATTACH_LONG_FILENAME: u16 = 0x3707;
const PR_ATTACH_MIME_TAG: u16 = 0x370E;
const PR_SMTP_ADDRESS: u16 = 0x39FE;

// MAPI property types, [MS-OXCDATA] section 2.11.1.
const PT_UNSPECIFIED: u16 = 0x0000;
const PT_NULL: u16 = 0x0001;
const PT_I2: u16 = 0x0002;
const PT_LONG: u16 = 0x0003;
const PT_R4: u16 = 0x0004;
const PT_DOUBLE: u16 = 0x0005;
const PT_CURRENCY: u16 = 0x0006;
const PT_APPTIME: u16 = 0x0007;
const PT_ERROR: u16 = 0x000A;
const PT_BOOLEAN: u16 = 0x000B;
const PT_OBJECT: u16 = 0x000D;
const PT_I8: u16 = 0x0014;
const PT_STRING8: u16 = 0x001E;
const PT_UNICODE: u16 = 0x001F;
const PT_SYSTIME: u16 = 0x0040;
const PT_CLSID: u16 = 0x0048;
const PT_BINARY: u16 = 0x0102;
const PT_MV_FLAG: u16 = 0x1000;

/// A parsed TNEF attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TnefAttribute {
    pub level: u8,
    pub kind: u16,
    pub id: u16,
    pub data: Vec<u8>,
}

impl TnefAttribute {
    /// The documented name of the attribute ID, such as `attSubject`.
    pub fn name(&self) -> &'static str {
        match self.id {
            ATT_OWNER => "attOwner",
            ATT_SENT_FOR => "attSentFor",
            ATT_DELEGATE => "attDelegate",
            ATT_DATE_START => "attDateStart",
            ATT_DATE_END => "attDateEnd",
            ATT_AID_OWNER => "attAidOwner",
            ATT_REQUEST_RES => "attRequestRes",
            ATT_FROM => "attFrom",
            ATT_SUBJECT => "attSubject",
            ATT_DATE_SENT => "attDateSent",
            ATT_DATE_RECEIVED => "attDateRecd",
            ATT_MESSAGE_STATUS => "attMessageStatus",
            ATT_MESSAGE_CLASS => "attMessageClass",
            ATT_MESSAGE_ID => "attMessageID",
            ATT_PARENT_ID => "attParentID",
            ATT_CONVERSATION_ID => "attConversationID",
            ATT_BODY => "attBody",
            ATT_PRIORITY => "attPriority",
            ATT_ATTACH_DATA => "attAttachData",
            ATT_ATTACH_TITLE => "attAttachTitle",
            ATT_ATTACH_META_FILE => "attAttachMetaFile",
            ATT_ATTACH_CREATE_DATE => "attAttachCreateDate",
            ATT_ATTACH_MODIFY_DATE => "attAttachModifyDate",
            ATT_DATE_MODIFIED => "attDateModified",
            ATT_ATTACH_TRANSPORT_FILENAME => "attAttachTransportFilename",
            ATT_ATTACH_RENDDATA => "attAttachRenddata",
            ATT_MAPI_PROPS => "attMAPIProps",
            ATT_RECIP_TABLE => "attRecipTable",
            ATT_ATTACHMENT => "attAttachment",
            ATT_TNEF_VERSION => "attTnefVersion",
            ATT_OEM_CODEPAGE => "attOemCodepage",
            ATT_RTF_DATA => "attRtfData",
            _ => "attUnknown",
        }
    }

    /// The documented name of the attribute type, such as `atpString`.
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            0 => "atpTriples",
            1 => "atpString",
            2 => "atpText",
            3 => "atpDate",
            4 => "atpShort",
            5 => "atpLong",
            6 => "atpByte",
            7 => "atpWord",
            8 => "atpDword",
            9 => "atpMax",
            _ => "atpUnknown",
        }
    }
}

/// A decoded TNEF message: its properties, bodies and attachments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TnefMessage {
    pub key: u16,
    pub attributes: Vec<TnefAttribute>,
    pub subject: String,
    /// The sender, as `Name <address>` when both are known.
    pub from: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    /// The sent date, ISO 8601 UTC, when the stream carries one.
    pub date: String,
    pub message_id: String,
    pub parent_message_id: String,
    pub conversation_id: String,
    /// The plain-text body.
    pub body: String,
    /// The HTML body from the MAPI properties.
    pub html_body: String,
    /// The RTF body, starting at its `{\rtf` header.
    pub rtf_body: String,
    pub attachments: Vec<Attachment>,
}

impl TnefMessage {
    /// The plain text of the RTF body, with its control words removed.
    pub fn rtf_text(&self) -> String {
        rtf_to_text(&self.rtf_body)
    }
}

/// Parse a TNEF (winmail.dat) stream into its message properties, bodies and
/// attachments.
pub fn parse_tnef(bytes: &[u8]) -> Result<TnefMessage, EmailError> {
    if bytes.len() < 6 {
        return Err(EmailError::Malformed("TNEF too short".into()));
    }
    let signature = u32_at(bytes, 0).unwrap_or(0);
    if signature != TNEF_SIGNATURE {
        return Err(EmailError::Malformed("bad TNEF signature".into()));
    }
    let key = u16_at(bytes, 4).unwrap_or(0);
    let mut attributes = Vec::new();
    let mut fields = TnefFields::default();
    let mut attachments = Vec::new();
    let mut attachment: Option<AttachmentBuilder> = None;
    let mut codepage = 0u32;
    let mut pos = 6usize;

    while pos + 9 <= bytes.len() && attributes.len() < MAX_TNEF_ATTRIBUTES {
        let level = bytes[pos];
        let kind = u16_at(bytes, pos + 1).unwrap_or(0);
        let id = u16_at(bytes, pos + 3).unwrap_or(0);
        let length = u32_at(bytes, pos + 5).unwrap_or(0) as usize;
        pos += 9;
        let Some(end) = pos.checked_add(length) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        let data = &bytes[pos..end];
        pos = end;
        // The checksum is tolerated missing at the end of a truncated stream.
        if pos + 2 <= bytes.len() {
            pos += 2;
        }

        match id {
            ATT_OEM_CODEPAGE => codepage = u32_at(data, 0).unwrap_or(0),
            ATT_SUBJECT => set_field(&mut fields.subject, decode_tnef_text(data, codepage)),
            ATT_BODY => set_field(&mut fields.body, decode_tnef_text(data, codepage)),
            ATT_FROM => {
                let (name, email) = parse_trp(data);
                set_field(&mut fields.from_name, name);
                set_field(&mut fields.from_email, email);
            }
            ATT_OWNER | ATT_SENT_FOR => {
                let (name, email) = parse_counted_address(data);
                if fields.from_name.is_empty() {
                    set_field(&mut fields.from_name, name);
                }
                if fields.from_email.is_empty() {
                    set_field(&mut fields.from_email, email);
                }
            }
            ATT_DATE_SENT => set_field(&mut fields.date, filetime_to_string(data)),
            ATT_DATE_RECEIVED | ATT_DATE_MODIFIED => {
                if fields.date.is_empty() {
                    set_field(&mut fields.date, filetime_to_string(data));
                }
            }
            ATT_MESSAGE_ID => set_field(&mut fields.message_id, decode_id_text(data)),
            ATT_PARENT_ID => set_field(&mut fields.parent_message_id, decode_id_text(data)),
            ATT_CONVERSATION_ID => set_field(&mut fields.conversation_id, decode_id_text(data)),
            ATT_RTF_DATA => set_field(&mut fields.rtf_body, extract_rtf(data)),
            ATT_MAPI_PROPS => {
                let (properties, _) = parse_mapi_property_list(data);
                apply_mapi_properties(&properties, &mut fields, codepage);
            }
            ATT_RECIP_TABLE => parse_recipient_table(data, &mut fields, codepage),
            ATT_ATTACH_DATA if level == 2 => {
                let builder = attachment.get_or_insert_with(AttachmentBuilder::default);
                if builder.data.is_empty() {
                    builder.data = cap_bytes(data.to_vec(), MAX_ATTACHMENT_BYTES);
                }
            }
            ATT_ATTACH_TITLE if level == 2 => {
                let builder = attachment.get_or_insert_with(AttachmentBuilder::default);
                set_field(&mut builder.title, decode_tnef_text(data, codepage));
            }
            ATT_ATTACH_TRANSPORT_FILENAME if level == 2 => {
                let builder = attachment.get_or_insert_with(AttachmentBuilder::default);
                set_field(&mut builder.transport, decode_tnef_text(data, codepage));
            }
            ATT_ATTACH_RENDDATA if level == 2 => {
                flush_attachment(&mut attachment, &mut attachments);
                attachment = Some(AttachmentBuilder::default());
            }
            ATT_ATTACHMENT if level == 2 => {
                let (properties, _) = parse_mapi_property_list(data);
                let builder = attachment.get_or_insert_with(AttachmentBuilder::default);
                apply_attachment_properties(builder, &properties, codepage);
            }
            _ => {}
        }

        attributes.push(TnefAttribute {
            level,
            kind,
            id,
            data: cap_bytes(data.to_vec(), MAX_TNEF_ATTRIBUTE_BYTES),
        });
    }
    flush_attachment(&mut attachment, &mut attachments);

    let mut message = TnefMessage {
        key,
        attributes,
        subject: fields.subject,
        from: format_address(&fields.from_name, &fields.from_email),
        to: fields.to,
        cc: fields.cc,
        bcc: fields.bcc,
        date: fields.date,
        message_id: fields.message_id,
        parent_message_id: fields.parent_message_id,
        conversation_id: fields.conversation_id,
        body: fields.body,
        html_body: fields.html_body,
        rtf_body: fields.rtf_body,
        attachments,
    };
    if message.body.is_empty() && !message.rtf_body.is_empty() {
        message.body = rtf_to_text(&message.rtf_body);
    }
    Ok(message)
}

/// The message properties gathered from attributes and MAPI property lists.
#[derive(Default)]
struct TnefFields {
    subject: String,
    from_name: String,
    from_email: String,
    to: String,
    cc: String,
    bcc: String,
    date: String,
    message_id: String,
    parent_message_id: String,
    conversation_id: String,
    body: String,
    html_body: String,
    rtf_body: String,
}

/// One attachment while its attributes are still arriving.
#[derive(Default)]
struct AttachmentBuilder {
    title: String,
    transport: String,
    long_name: String,
    short_name: String,
    extension: String,
    mime_type: String,
    data: Vec<u8>,
}

impl AttachmentBuilder {
    fn finish(self) -> Option<Attachment> {
        let short = join_filename(&self.short_name, &self.extension);
        let transport = self.transport.rsplit(['/', '\\']).next().unwrap_or("");
        let name = [self.long_name, short, self.title, transport.to_string()]
            .into_iter()
            .find(|name| !name.is_empty())
            .unwrap_or_default();
        if name.is_empty() && self.data.is_empty() {
            return None;
        }
        let mime_type = if self.mime_type.is_empty() {
            guess_mime(&name)
        } else {
            self.mime_type
        };
        Some(Attachment {
            name,
            mime_type,
            data: self.data,
        })
    }
}

fn flush_attachment(builder: &mut Option<AttachmentBuilder>, attachments: &mut Vec<Attachment>) {
    let Some(builder) = builder.take() else {
        return;
    };
    if attachments.len() >= MAX_TNEF_ATTACHMENTS {
        return;
    }
    if let Some(attachment) = builder.finish() {
        attachments.push(attachment);
    }
}

/// A MAPI property decoded from a TNEF property list.
struct MapiProperty {
    id: u16,
    data: Vec<u8>,
}

fn align4(value: usize) -> usize {
    value.saturating_add(3) & !3
}

/// The fixed size of a MAPI scalar property type.
fn mapi_scalar_size(kind: u16) -> Option<usize> {
    match kind {
        PT_UNSPECIFIED | PT_NULL => Some(0),
        PT_I2 | PT_BOOLEAN => Some(2),
        PT_LONG | PT_R4 | PT_ERROR => Some(4),
        PT_DOUBLE | PT_CURRENCY | PT_APPTIME | PT_I8 | PT_SYSTIME => Some(8),
        PT_CLSID => Some(16),
        _ => None,
    }
}

/// Read one MAPI property value, advancing `pos` past it and its padding.
/// Multi-valued properties keep their first value.
fn read_mapi_value(data: &[u8], pos: &mut usize, kind: u16) -> Option<Vec<u8>> {
    let multi = kind & PT_MV_FLAG != 0;
    let base = kind & !PT_MV_FLAG;
    if matches!(base, PT_UNSPECIFIED | PT_NULL) {
        return Some(Vec::new());
    }
    if let Some(size) = mapi_scalar_size(base) {
        let stride = align4(size);
        if multi {
            let count = u32_at(data, *pos)? as usize;
            *pos = (*pos).checked_add(4)?;
            if count == 0 {
                return Some(Vec::new());
            }
            let first = data.get(*pos..(*pos).checked_add(size)?)?.to_vec();
            let count = count.min(MAX_TNEF_PROPERTIES);
            *pos = (*pos).checked_add(stride.checked_mul(count)?)?;
            if *pos > data.len() {
                return None;
            }
            Some(first)
        } else {
            let value = data.get(*pos..(*pos).checked_add(size)?)?.to_vec();
            *pos = (*pos).checked_add(stride)?;
            Some(value)
        }
    } else {
        // Variable-length values: a count, then size and data per value.
        if !matches!(base, PT_OBJECT | PT_STRING8 | PT_UNICODE | PT_BINARY) {
            return None;
        }
        let count = u32_at(data, *pos)? as usize;
        *pos = (*pos).checked_add(4)?;
        let count = count.min(MAX_TNEF_PROPERTIES);
        let mut first = Vec::new();
        for index in 0..count {
            let length = u32_at(data, *pos)? as usize;
            *pos = (*pos).checked_add(4)?;
            let value = data.get(*pos..(*pos).checked_add(length)?)?;
            if index == 0 {
                first = cap_bytes(value.to_vec(), MAX_TNEF_FIELD_BYTES);
            }
            *pos = (*pos).checked_add(length)?;
            *pos = align4(*pos);
        }
        Some(first)
    }
}

/// Skip the named-property spec that follows a property ID of 0x8000 or more.
fn skip_named_property(data: &[u8], mut pos: usize) -> Option<usize> {
    pos = pos.checked_add(16)?; // property set GUID
    let id_type = u32_at(data, pos)?;
    pos = pos.checked_add(4)?;
    if id_type == 1 {
        let length = u32_at(data, pos)? as usize;
        pos = pos.checked_add(4)?;
        pos = pos.checked_add(length)?;
        pos = align4(pos);
    } else {
        pos = pos.checked_add(4)?;
    }
    if pos <= data.len() { Some(pos) } else { None }
}

/// Parse a counted MAPI property list and return it with the bytes consumed.
/// A truncated list yields the properties read so far.
fn parse_mapi_property_list(data: &[u8]) -> (Vec<MapiProperty>, usize) {
    let mut properties = Vec::new();
    let count = u32_at(data, 0).unwrap_or(0) as usize;
    let count = count.min(MAX_TNEF_PROPERTIES);
    let mut pos = 4usize;
    for _ in 0..count {
        let Some(kind) = u16_at(data, pos) else { break };
        let Some(id) = u16_at(data, pos + 2) else {
            break;
        };
        pos += 4;
        if id >= 0x8000 {
            let Some(next) = skip_named_property(data, pos) else {
                break;
            };
            pos = next;
        }
        let Some(value) = read_mapi_value(data, &mut pos, kind) else {
            break;
        };
        properties.push(MapiProperty { id, data: value });
    }
    (properties, pos)
}

fn apply_mapi_properties(properties: &[MapiProperty], fields: &mut TnefFields, codepage: u32) {
    for property in properties {
        match property.id {
            PR_SUBJECT => set_field(
                &mut fields.subject,
                decode_tnef_text(&property.data, codepage),
            ),
            PR_SENDER_NAME | PR_SENT_REPRESENTING_NAME => {
                set_field(
                    &mut fields.from_name,
                    decode_tnef_text(&property.data, codepage),
                );
            }
            PR_SENDER_EMAIL | PR_SENT_REPRESENTING_EMAIL => {
                set_field(
                    &mut fields.from_email,
                    decode_tnef_text(&property.data, codepage),
                );
            }
            PR_DISPLAY_TO => set_field(&mut fields.to, decode_tnef_text(&property.data, codepage)),
            PR_DISPLAY_CC => set_field(&mut fields.cc, decode_tnef_text(&property.data, codepage)),
            PR_DISPLAY_BCC => {
                set_field(&mut fields.bcc, decode_tnef_text(&property.data, codepage))
            }
            PR_CLIENT_SUBMIT_TIME => {
                set_field(&mut fields.date, filetime_to_string(&property.data))
            }
            PR_MESSAGE_DELIVERY_TIME => {
                if fields.date.is_empty() {
                    set_field(&mut fields.date, filetime_to_string(&property.data));
                }
            }
            PR_INTERNET_MESSAGE_ID => {
                set_field(
                    &mut fields.message_id,
                    decode_tnef_text(&property.data, codepage),
                );
            }
            PR_BODY => set_field(&mut fields.body, decode_tnef_text(&property.data, codepage)),
            PR_HTML => set_field(
                &mut fields.html_body,
                decode_html_property(&property.data, codepage),
            ),
            _ => {}
        }
    }
}

fn apply_attachment_properties(
    builder: &mut AttachmentBuilder,
    properties: &[MapiProperty],
    codepage: u32,
) {
    for property in properties {
        match property.id {
            PR_ATTACH_LONG_FILENAME => set_field(
                &mut builder.long_name,
                decode_tnef_text(&property.data, codepage),
            ),
            PR_ATTACH_FILENAME => set_field(
                &mut builder.short_name,
                decode_tnef_text(&property.data, codepage),
            ),
            PR_ATTACH_EXTENSION => set_field(
                &mut builder.extension,
                decode_tnef_text(&property.data, codepage),
            ),
            PR_ATTACH_MIME_TAG => set_field(
                &mut builder.mime_type,
                decode_tnef_text(&property.data, codepage),
            ),
            PR_ATTACH_DATA_BIN if builder.data.is_empty() => {
                builder.data = cap_bytes(property.data.clone(), MAX_ATTACHMENT_BYTES);
            }
            _ => {}
        }
    }
}

/// Read the recipient rows and sort their addresses into To, Cc and Bcc by
/// the recipient type property.
fn parse_recipient_table(data: &[u8], fields: &mut TnefFields, codepage: u32) {
    let rows = u32_at(data, 0).unwrap_or(0) as usize;
    let rows = rows.min(MAX_TNEF_RECIPIENTS);
    let mut pos = 4usize;
    for _ in 0..rows {
        let Some(rest) = data.get(pos..) else { break };
        let (properties, consumed) = parse_mapi_property_list(rest);
        if consumed == 0 {
            break;
        }
        pos = pos.saturating_add(consumed);
        let mut recipient_type = 1u32;
        let mut address = String::new();
        let mut display = String::new();
        for property in &properties {
            match property.id {
                PR_RECIPIENT_TYPE => {
                    recipient_type = read_int(&property.data).unwrap_or(1).max(0) as u32;
                }
                PR_SMTP_ADDRESS => {
                    set_field(&mut address, decode_tnef_text(&property.data, codepage));
                }
                PR_EMAIL_ADDRESS => {
                    if address.is_empty() {
                        set_field(&mut address, decode_tnef_text(&property.data, codepage));
                    }
                }
                PR_DISPLAY_NAME => {
                    set_field(&mut display, decode_tnef_text(&property.data, codepage));
                }
                _ => {}
            }
        }
        if address.is_empty() {
            address = display;
        }
        if address.is_empty() {
            continue;
        }
        let target = match recipient_type {
            2 => &mut fields.cc,
            3 => &mut fields.bcc,
            _ => &mut fields.to,
        };
        append_recipient(target, &address);
    }
}

fn append_recipient(target: &mut String, address: &str) {
    if target.len() >= MAX_TNEF_FIELD_BYTES {
        return;
    }
    if !target.is_empty() {
        target.push_str(", ");
    }
    target.push_str(address);
    if target.len() > MAX_TNEF_FIELD_BYTES {
        let mut end = MAX_TNEF_FIELD_BYTES;
        while end > 0 && !target.is_char_boundary(end) {
            end -= 1;
        }
        target.truncate(end);
    }
}

/// Read a little-endian integer of 1, 2, 4 or 8 bytes.
fn read_int(data: &[u8]) -> Option<i64> {
    match data.len() {
        1 => Some(data[0] as i64),
        2 => Some(u16::from_le_bytes([data[0], data[1]]) as i64),
        4 => Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as i64),
        8 => Some(u64::from_le_bytes(data[..8].try_into().ok()?) as i64),
        _ => None,
    }
}

/// Decode the TRP structure of attFrom: a header, then the sender's display
/// name and `TYPE:address` string, then eight empty bytes.
fn parse_trp(data: &[u8]) -> (String, String) {
    let trpid = u16_at(data, 0).unwrap_or(0);
    if trpid != 0x0004 {
        return (String::new(), String::new());
    }
    let name_length = u16_at(data, 4).unwrap_or(0) as usize;
    let email_length = u16_at(data, 6).unwrap_or(0) as usize;
    let name_start = 8usize;
    let email_start = name_start.saturating_add(name_length);
    let name = data.get(name_start..email_start).unwrap_or_default();
    let email = data
        .get(email_start..email_start.saturating_add(email_length))
        .unwrap_or_default();
    (
        decode_tnef_text(name, 0),
        split_address_type(decode_tnef_text(email, 0)),
    )
}

/// Decode the counted display-name and address strings of attOwner and
/// attSentFor.
fn parse_counted_address(data: &[u8]) -> (String, String) {
    let Some(name_length) = u16_at(data, 0) else {
        return (String::new(), String::new());
    };
    let name_start = 2usize;
    let name_end = name_start.saturating_add(name_length as usize);
    let Some(name) = data.get(name_start..name_end) else {
        return (String::new(), String::new());
    };
    let Some(address_length) = u16_at(data, name_end) else {
        return (String::new(), String::new());
    };
    let address_start = name_end + 2;
    let address = data
        .get(address_start..address_start.saturating_add(address_length as usize))
        .unwrap_or_default();
    (
        decode_tnef_text(name, 0),
        split_address_type(decode_tnef_text(address, 0)),
    )
}

/// Strip a `TYPE:` prefix such as `SMTP:` from an address.
fn split_address_type(address: String) -> String {
    match address.split_once(':') {
        Some((kind, rest))
            if !kind.is_empty()
                && kind
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) =>
        {
            rest.trim().to_string()
        }
        _ => address.trim().to_string(),
    }
}

fn format_address(name: &str, email: &str) -> String {
    match (name.is_empty(), email.is_empty()) {
        (true, true) => String::new(),
        (false, true) => name.to_string(),
        (true, false) => email.to_string(),
        (false, false) => format!("{name} <{email}>"),
    }
}

fn set_field(target: &mut String, value: String) {
    if !value.is_empty() {
        *target = cap_string(value, MAX_TNEF_FIELD_BYTES);
    }
}

/// Decode a TNEF string in its declared OEM code page, a Unicode property or
/// a UTF-16 stream, capped to one field.
fn decode_tnef_text(data: &[u8], codepage: u32) -> String {
    if data.is_empty() {
        return String::new();
    }
    // Detect UTF-16 on the untrimmed bytes: a trailing NUL terminator is a
    // whole code unit, and trimming single zero bytes would break the pairs.
    let text = if data.starts_with(&[0xFF, 0xFE]) {
        TextEncoding::Utf16Le.decode(&data[2..])
    } else if codepage == 1200 || looks_utf16_le(data) {
        TextEncoding::Utf16Le.decode(data)
    } else {
        let data = trim_trailing_nuls(data);
        let data = data.split(|&byte| byte == 0).next().unwrap_or(data);
        match std::str::from_utf8(data) {
            Ok(text) => text.to_string(),
            Err(_) => match codepage {
                437 => TextEncoding::ExtendedAscii.decode(data),
                28591 | 819 => TextEncoding::Latin1.decode(data),
                _ => TextEncoding::Windows1252.decode(data),
            },
        }
    };
    cap_string(
        text.trim_end_matches('\0').to_string(),
        MAX_TNEF_FIELD_BYTES,
    )
}

/// Decode a message or attachment ID: UTF-16 and UTF-8 text as text, anything
/// else as uppercase hex since search keys are binary.
fn decode_id_text(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    if looks_utf16_le(data) {
        let text = TextEncoding::Utf16Le.decode(data);
        return cap_string(
            text.trim_end_matches('\0').to_string(),
            MAX_TNEF_FIELD_BYTES,
        );
    }
    let data = trim_trailing_nuls(data);
    if let Ok(text) = std::str::from_utf8(data)
        && text.chars().all(|c| !c.is_control() || c.is_whitespace())
    {
        return cap_string(text.to_string(), MAX_TNEF_FIELD_BYTES);
    }
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut hex = String::with_capacity(data.len().min(MAX_TNEF_FIELD_BYTES / 2) * 2);
    for &byte in data.iter().take(MAX_TNEF_FIELD_BYTES / 2) {
        hex.push(DIGITS[(byte >> 4) as usize] as char);
        hex.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    hex
}

/// Decode a PR_HTML value: raw HTML, or a MIME part whose body is the HTML.
fn decode_html_property(data: &[u8], codepage: u32) -> String {
    let text = decode_tnef_text(data, codepage);
    if text.trim_start().starts_with('<') {
        return text;
    }
    let (headers, body) = split_message(data);
    if headers.fields.is_empty() {
        return text;
    }
    let (_, params) = parse_parameterized(headers.value("content-type").unwrap_or(""));
    let charset = param(&params, "charset").unwrap_or("");
    cap_string(decode_text(body, charset), MAX_TNEF_FIELD_BYTES)
}

/// Convert a FILETIME to an ISO 8601 UTC timestamp; empty when it is zero or
/// outside the years 1 to 9999.
fn filetime_to_string(data: &[u8]) -> String {
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const SECONDS_1601_TO_1970: u64 = 11_644_473_600;
    let Some(ticks) = data
        .get(..8)
        .and_then(|raw| <[u8; 8]>::try_from(raw).ok())
        .map(u64::from_le_bytes)
    else {
        return String::new();
    };
    if ticks == 0 {
        return String::new();
    }
    let seconds = ticks / TICKS_PER_SECOND;
    if seconds < SECONDS_1601_TO_1970 {
        return String::new();
    }
    let unix = seconds - SECONDS_1601_TO_1970;
    let days = (unix / 86_400) as i64;
    let remainder = unix % 86_400;
    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return String::new();
    }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        remainder / 3600,
        remainder % 3600 / 60,
        remainder % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = (shifted - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let month = month as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Extract the `{\rtf...}` body from attRtfData, which some writers precede
/// with a wrapper or binary bytes.
fn extract_rtf(data: &[u8]) -> String {
    let data = trim_trailing_nuls(data);
    let Some(start) = find_ascii_case_insensitive(data, b"{\\rtf") else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&data[start..]);
    cap_string(
        text.trim_end_matches('\0').to_string(),
        MAX_TNEF_FIELD_BYTES,
    )
}

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

/// Reduce an RTF body to plain text: groups, control words, hex escapes,
/// `\uN` Unicode escapes and destination groups that hold no text.
fn rtf_to_text(rtf: &str) -> String {
    let bytes = rtf.as_bytes();
    let mut out = String::new();
    let mut depth = 0usize;
    let mut skip_depth: Option<usize> = None;
    let mut skip_next = false;
    let mut index = 0usize;
    while index < bytes.len() && out.len() < MAX_TNEF_FIELD_BYTES {
        match bytes[index] {
            b'{' => {
                depth += 1;
                index += 1;
            }
            b'}' => {
                if skip_depth == Some(depth) {
                    skip_depth = None;
                }
                depth = depth.saturating_sub(1);
                index += 1;
            }
            b'\\' => {
                index += 1;
                let Some(&next) = bytes.get(index) else {
                    break;
                };
                match next {
                    b'\\' | b'{' | b'}' => {
                        if skip_depth.is_none() {
                            out.push(next as char);
                        }
                        index += 1;
                    }
                    b'\'' => {
                        if let (Some(high), Some(low)) = (
                            bytes.get(index + 1).and_then(|&byte| hex_digit(byte)),
                            bytes.get(index + 2).and_then(|&byte| hex_digit(byte)),
                        ) {
                            if skip_depth.is_none() {
                                out.push_str(&TextEncoding::Windows1252.decode(&[high << 4 | low]));
                            }
                            index += 3;
                        } else {
                            index += 1;
                        }
                    }
                    b'*' => {
                        skip_next = true;
                        index += 1;
                    }
                    _ if next.is_ascii_alphabetic() => {
                        let start = index;
                        while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
                            index += 1;
                        }
                        let word = &rtf[start..index];
                        let mut parameter: Option<i32> = None;
                        let negative = bytes.get(index) == Some(&b'-');
                        if negative {
                            index += 1;
                        }
                        let digits = index;
                        while index < bytes.len() && bytes[index].is_ascii_digit() {
                            index += 1;
                        }
                        if index > digits {
                            parameter = rtf[digits..index]
                                .parse::<i32>()
                                .ok()
                                .map(|value| if negative { -value } else { value });
                        }
                        if bytes.get(index) == Some(&b' ') {
                            index += 1;
                        }
                        if skip_next {
                            skip_depth = Some(depth);
                            skip_next = false;
                            continue;
                        }
                        if skip_depth.is_some() {
                            continue;
                        }
                        match word {
                            "par" | "line" | "sect" | "page" => out.push('\n'),
                            "tab" => out.push('\t'),
                            "u" => {
                                if let Some(value) = parameter {
                                    let value =
                                        if value < 0 { value + 0x10000 } else { value } as u32;
                                    if let Some(character) = char::from_u32(value) {
                                        out.push(character);
                                    }
                                    // The ANSI fallback character is not text.
                                    if bytes.get(index) == Some(&b'?') {
                                        index += 1;
                                    }
                                }
                            }
                            "fonttbl" | "colortbl" | "stylesheet" | "info" | "pict" | "object"
                            | "header" | "footer" | "generator" | "listtable"
                            | "listoverridetable" | "rsidtbl" | "themedata"
                            | "colorschememapping" | "latentstyles"
                                if depth > 0 =>
                            {
                                skip_depth = Some(depth);
                            }
                            _ => {}
                        }
                    }
                    _ => index += rtf[index..].chars().next().map_or(1, char::len_utf8),
                }
            }
            b'\r' | b'\n' => index += 1,
            byte => {
                if skip_depth.is_none() {
                    if byte.is_ascii() {
                        out.push(byte as char);
                    } else if let Some(character) = rtf[index..].chars().next() {
                        out.push(character);
                        index += character.len_utf8();
                        continue;
                    }
                }
                index += 1;
            }
        }
    }
    cap_string(out, MAX_TNEF_FIELD_BYTES)
}

// ---------------------------------------------------------------------------
// MHTML (MIME encapsulation of aggregate HTML documents)
// ---------------------------------------------------------------------------

/// Longest MHTML location or Content-ID kept, in bytes.
const MAX_MHTML_LOCATION: usize = 8192;
/// Most references extracted from one HTML part.
const MAX_HTML_REFERENCES: usize = 4096;

/// A resource embedded in an MHTML document, such as an image or a style
/// sheet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MhtmlResource {
    /// The resolved Content-Location, or the part's declared name when it has
    /// none.
    pub location: String,
    /// The Content-ID without its angle brackets, when the part declares one.
    pub content_id: String,
    /// The declared content type, such as `image/png`.
    pub mime_type: String,
    /// The decoded bytes, capped at [`MAX_ATTACHMENT_BYTES`].
    pub data: Vec<u8>,
}

/// A reference found in an MHTML HTML part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MhtmlReference {
    /// The reference as written, such as `cid:logo` or `style.css`.
    pub reference: String,
    /// The index of the resource it resolves to in
    /// [`MhtmlDocument::resources`], when one matches.
    pub resource: Option<usize>,
}

/// An MHTML document: its main HTML part and the resources embedded with it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MhtmlDocument {
    /// The Content-Location of the main HTML part, when it declares one.
    pub location: String,
    /// The base reference resolution starts from: the HTML part's
    /// Content-Base, else its Content-Location.
    pub base: String,
    /// The decoded main HTML document.
    pub html: String,
    /// Every other part, in the order it appeared.
    pub resources: Vec<MhtmlResource>,
}

impl MhtmlDocument {
    /// Resolve a reference from the HTML, such as `cid:logo` or
    /// `../style.css`, to one of the embedded resources.
    pub fn resolve(&self, reference: &str) -> Option<&MhtmlResource> {
        self.matching_resource(reference)
            .map(|index| &self.resources[index])
    }

    /// The references in the HTML document, in order, each with the resource
    /// it resolves to.
    pub fn references(&self) -> Vec<MhtmlReference> {
        html_references(&self.html)
            .into_iter()
            .map(|reference| {
                let resource = self.matching_resource(&reference);
                MhtmlReference {
                    reference,
                    resource,
                }
            })
            .collect()
    }

    fn matching_resource(&self, reference: &str) -> Option<usize> {
        let reference = reference.trim();
        if reference.is_empty() || reference.starts_with('#') {
            return None;
        }
        if let Some(rest) = strip_prefix_ignore_case(reference, "cid:") {
            return self.resource_by_content_id(rest);
        }
        let resolved = resolve_location(&self.base, reference);
        self.resource_by_location(&resolved)
            .or_else(|| self.resource_by_location(reference))
            .or_else(|| self.resource_by_content_id(reference))
    }

    fn resource_by_content_id(&self, value: &str) -> Option<usize> {
        let value = value.trim().trim_start_matches('<').trim_end_matches('>');
        if value.is_empty() {
            return None;
        }
        let decoded = percent_decode_lossy(value);
        let matches = |candidate: &str| {
            !candidate.is_empty()
                && (candidate == value
                    || candidate.eq_ignore_ascii_case(value)
                    || percent_decode_lossy(candidate) == decoded)
        };
        self.resources
            .iter()
            .position(|resource| matches(&resource.content_id))
            .or_else(|| {
                self.resources
                    .iter()
                    .position(|resource| matches(&resource.location))
            })
    }

    fn resource_by_location(&self, value: &str) -> Option<usize> {
        let value = strip_fragment(value.trim());
        if value.is_empty() {
            return None;
        }
        let decoded = percent_decode_lossy(value);
        let matches = |candidate: &str| {
            let candidate = strip_fragment(candidate);
            !candidate.is_empty()
                && (candidate == value
                    || candidate.eq_ignore_ascii_case(value)
                    || percent_decode_lossy(candidate) == decoded)
        };
        self.resources.iter().position(|resource| {
            if matches(&resource.location) {
                return true;
            }
            if resource.location.is_empty() {
                return false;
            }
            // A relative Content-Location is only meaningful next to the
            // HTML part's base, so try it resolved as well.
            let resolved = resolve_location(&self.base, &resource.location);
            resolved != resource.location && matches(&resolved)
        })
    }
}

/// One leaf MIME part of an MHTML aggregate, before the main HTML part is
/// chosen.
struct MhtmlPart {
    mime_type: String,
    location: String,
    content_id: String,
    base: String,
    charset: String,
    data: Vec<u8>,
    is_attachment: bool,
}

/// Parse an MHTML file into its main HTML document and embedded resources.
///
/// The MIME tree is followed like any message, but every part keeps its
/// Content-Base and Content-Location so `cid:` and relative references can be
/// resolved. Input that is not MIME at all is read as one bare HTML document.
pub fn parse_mhtml_document(bytes: &[u8]) -> Result<MhtmlDocument, EmailError> {
    if bytes.is_empty() {
        return Err(EmailError::Empty);
    }
    if looks_like_bare_html(bytes) {
        return Ok(MhtmlDocument {
            html: cap_string(String::from_utf8_lossy(bytes).into_owned(), MAX_BODY_BYTES),
            ..MhtmlDocument::default()
        });
    }
    let (headers, body) = split_message(bytes);
    let base = headers
        .value("content-base")
        .unwrap_or("")
        .trim()
        .to_string();
    let mut parts = Vec::new();
    let mut count = 0usize;
    mhtml_collect(&headers, body, &base, 0, &mut count, &mut parts);
    let main = parts
        .iter()
        .position(|part| part.mime_type == "text/html" && !part.is_attachment)
        .or_else(|| parts.iter().position(|part| part.mime_type == "text/html"));
    let Some(main) = main else {
        return Err(EmailError::Malformed("MHTML has no HTML part".into()));
    };
    let mut document = MhtmlDocument::default();
    for (index, part) in parts.into_iter().enumerate() {
        if index == main {
            document.location = part.location;
            document.base = part.base;
            document.html = cap_string(decode_text(&part.data, &part.charset), MAX_BODY_BYTES);
        } else {
            document.resources.push(MhtmlResource {
                location: part.location,
                content_id: part.content_id,
                mime_type: part.mime_type,
                data: part.data,
            });
        }
    }
    Ok(document)
}

fn looks_like_bare_html(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map(|index| &bytes[index..])
        .unwrap_or_default();
    start.starts_with(b"<")
}

fn mhtml_collect(
    headers: &Headers,
    body: &[u8],
    inherited_base: &str,
    depth: usize,
    count: &mut usize,
    parts: &mut Vec<MhtmlPart>,
) {
    if *count >= MAX_PARTS || depth > MAX_MIME_DEPTH {
        return;
    }
    *count += 1;

    let content_type = headers.value("content-type").unwrap_or("");
    let (mime, params) = parse_parameterized(content_type);
    let mime = if mime.is_empty() {
        "text/plain".to_string()
    } else {
        mime
    };

    // Content-Base wins for resolving references, then Content-Location,
    // then whatever the enclosing part established ([RFC 2557]).
    let content_base = headers.value("content-base").unwrap_or("").trim();
    let own_base = if content_base.is_empty() {
        inherited_base.to_string()
    } else {
        resolve_location(inherited_base, content_base)
    };
    let location = headers
        .value("content-location")
        .map(|value| resolve_location(&own_base, value.trim()))
        .unwrap_or_default();
    let base = if !content_base.is_empty() {
        own_base
    } else if !location.is_empty() {
        location.clone()
    } else {
        own_base
    };

    if mime.starts_with("multipart/") {
        let Some(boundary) = param(&params, "boundary") else {
            return;
        };
        for part in split_multipart(body, boundary) {
            let (part_headers, part_body) = split_message(part);
            mhtml_collect(&part_headers, part_body, &base, depth + 1, count, parts);
        }
        return;
    }

    let transfer = headers
        .value("content-transfer-encoding")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let data = decode_transfer(body, &transfer);
    let disposition = headers.value("content-disposition").unwrap_or("");
    let (disposition_kind, disposition_params) = parse_parameterized(disposition);
    let filename = decode_header_value(
        param(&disposition_params, "filename")
            .or_else(|| param(&params, "name"))
            .unwrap_or(""),
    );
    let location = if location.is_empty() && !filename.is_empty() {
        resolve_location(&base, &filename)
    } else {
        location
    };
    parts.push(MhtmlPart {
        mime_type: mime,
        location: cap_string(location, MAX_MHTML_LOCATION),
        content_id: cap_string(
            clean_content_id(headers.value("content-id").unwrap_or("")),
            MAX_MHTML_LOCATION,
        ),
        base,
        charset: param(&params, "charset").unwrap_or("").to_string(),
        data: cap_bytes(data, MAX_ATTACHMENT_BYTES),
        is_attachment: disposition_kind == "attachment",
    });
}

fn clean_content_id(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_string()
}

/// Resolve `reference` against `base` following RFC 3986 section 5.2, enough
/// for MHTML locations: scheme, authority, path, query and fragment.
fn resolve_location(base: &str, reference: &str) -> String {
    let reference = reference.trim();
    if reference.is_empty() {
        return strip_fragment(base).to_string();
    }
    if has_url_scheme(reference) {
        return reference.to_string();
    }
    let (prefix, base_path) = split_base(base);
    if let Some(network) = reference.strip_prefix("//") {
        let scheme = prefix.split("://").next().unwrap_or("");
        let scheme = if scheme.is_empty() {
            String::new()
        } else {
            format!("{scheme}:")
        };
        return format!("{scheme}//{}", normalize_path(network));
    }
    if reference.starts_with('/') {
        return format!("{prefix}{}", normalize_path(reference));
    }
    let base_path = strip_query_fragment(base_path);
    let directory = match base_path.rfind('/') {
        Some(index) => &base_path[..=index],
        None => "",
    };
    let merged = format!("{directory}{reference}");
    format!("{prefix}{}", normalize_path(&merged))
}

/// Split a URL into the scheme and authority prefix and the path, the path
/// starting with `/` when there is an authority.
fn split_base(base: &str) -> (&str, &str) {
    let base = base.trim();
    if let Some(scheme_end) = base.find("://") {
        let after = scheme_end + 3;
        return match base[after..].find('/') {
            Some(slash) => (&base[..after + slash], &base[after + slash..]),
            None => (base, "/"),
        };
    }
    if let Some(rest) = base.strip_prefix("//")
        && let Some(slash) = rest.find('/')
    {
        return (&base[..2 + slash], &base[2 + slash..]);
    }
    ("", base)
}

fn has_url_scheme(value: &str) -> bool {
    let Some(colon) = value.find(':') else {
        return false;
    };
    let scheme = &value[..colon];
    scheme.len() > 1
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Remove `.` and `..` segments from a path, keeping a query or fragment.
fn normalize_path(path: &str) -> String {
    let (path, suffix) = split_query_suffix(path);
    let absolute = path.starts_with('/');
    let trailing = path.ends_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => match segments.last() {
                Some(&last) if last != ".." => {
                    segments.pop();
                }
                _ if !absolute => segments.push(".."),
                _ => {}
            },
            other => segments.push(other),
        }
    }
    let mut out = String::new();
    if absolute {
        out.push('/');
    }
    out.push_str(&segments.join("/"));
    if trailing && !out.ends_with('/') {
        out.push('/');
    }
    out.push_str(suffix);
    out
}

/// Split off a query or fragment suffix at the first `?` or `#`.
fn split_query_suffix(path: &str) -> (&str, &str) {
    match path.find(['?', '#']) {
        Some(index) => (&path[..index], &path[index..]),
        None => (path, ""),
    }
}

fn strip_query_fragment(value: &str) -> &str {
    split_query_suffix(value).0
}

fn strip_fragment(value: &str) -> &str {
    match value.find('#') {
        Some(index) => &value[..index],
        None => value,
    }
}

fn percent_decode_lossy(value: &str) -> String {
    String::from_utf8_lossy(&percent_decode_bytes(value)).into_owned()
}

fn starts_with_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = value.as_bytes();
    let prefix = prefix.as_bytes();
    if !prefix.is_empty()
        && bytes.len() >= prefix.len()
        && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        value.get(prefix.len()..)
    } else {
        None
    }
}

/// The `src`, `href`, `background` and `poster` attribute values and the
/// `url(...)` targets of an HTML part, deduplicated and capped.
fn html_references(html: &str) -> Vec<String> {
    const NAMES: [&[u8]; 4] = [b"src", b"href", b"background", b"poster"];
    let bytes = html.as_bytes();
    let mut references = Vec::new();
    let mut seen = HashSet::new();
    let mut index = 0usize;
    while index < bytes.len() && references.len() < MAX_HTML_REFERENCES {
        let boundary = index == 0
            || bytes[index - 1].is_ascii_whitespace()
            || matches!(bytes[index - 1], b'<' | b'"' | b'\'' | b'=');
        let mut value_start = None;
        if boundary {
            for name in NAMES {
                if starts_with_ignore_case(&bytes[index..], name) {
                    let after = index + name.len();
                    if after < bytes.len()
                        && (bytes[after].is_ascii_whitespace() || bytes[after] == b'=')
                    {
                        value_start = Some(after);
                        break;
                    }
                }
            }
        }
        if let Some(mut pos) = value_start {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if bytes.get(pos) == Some(&b'=') {
                pos += 1;
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                let (value, next) = match bytes.get(pos) {
                    Some(&quote) if quote == b'"' || quote == b'\'' => {
                        let end = bytes[pos + 1..]
                            .iter()
                            .position(|&byte| byte == quote)
                            .map(|offset| pos + 1 + offset)
                            .unwrap_or(bytes.len());
                        (&bytes[pos + 1..end], end.saturating_add(1))
                    }
                    Some(_) => {
                        let end = bytes[pos..]
                            .iter()
                            .position(|&byte| byte.is_ascii_whitespace() || byte == b'>')
                            .map(|offset| pos + offset)
                            .unwrap_or(bytes.len());
                        (&bytes[pos..end], end)
                    }
                    None => (&[][..], pos),
                };
                push_reference(&mut references, &mut seen, value);
                index = next.max(index + 1);
                continue;
            }
        }
        if starts_with_ignore_case(&bytes[index..], b"url(") {
            let start = index + 4;
            let end = bytes[start..]
                .iter()
                .position(|&byte| byte == b')')
                .map(|offset| start + offset)
                .unwrap_or(bytes.len());
            let mut value = String::from_utf8_lossy(&bytes[start..end])
                .trim()
                .to_string();
            if value.len() >= 2
                && ((value.starts_with('"') && value.ends_with('"'))
                    || (value.starts_with('\'') && value.ends_with('\'')))
            {
                value = value[1..value.len() - 1].to_string();
            }
            if !value.is_empty() && seen.insert(value.clone()) {
                references.push(value);
            }
            index = end.saturating_add(1);
            continue;
        }
        index += 1;
    }
    references
}

fn push_reference(references: &mut Vec<String>, seen: &mut HashSet<String>, value: &[u8]) {
    if references.len() >= MAX_HTML_REFERENCES {
        return;
    }
    let value = String::from_utf8_lossy(value).trim().to_string();
    if !value.is_empty() && seen.insert(value.clone()) {
        references.push(value);
    }
}

/// Parse an MHTML file (MIME encapsulation of aggregate HTML). MHTML is a
/// standard MIME message; this returns the parsed mailbox with the MHTML body
/// and embedded parts exposed as attachments/bodies. Use
/// [`parse_mhtml_document`] for the main HTML part and its resources.
pub fn parse_mhtml(bytes: &[u8]) -> Result<Mailbox, EmailError> {
    Mailbox::parse(bytes)
}
