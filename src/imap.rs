//! Cloud Mail access over IMAP4rev1, read-only by construction.
//!
//! [`ImapClient`] is a blocking IMAP client over a plain `TcpStream` or a
//! rustls `StreamOwned`: implicit TLS (port 993 style), STARTTLS upgrade, or
//! plaintext on loopback only (see [`TlsMode`]). It logs in with `LOGIN`,
//! opens mailboxes with `EXAMINE` — never `SELECT` — and, once a mailbox is
//! examined, searches and fetches messages by UID with `BODY.PEEK[]` only,
//! including partial ranges (`BODY.PEEK[]<offset.length>`) for oversized
//! messages.
//! There is deliberately no code path that sends `SELECT`, `EXPUNGE`,
//! `STORE`, `COPY`, `APPEND` or a non-PEEK `BODY[]`, so a session cannot
//! change server-side flags or message state: the forensic read-only
//! guarantee is enforced by the command set itself, not by a flag a caller
//! could forget. A server that does not answer `EXAMINE` with `[READ-ONLY]`
//! is still only ever examined.
//!
//! Authentication is `LOGIN` (username/password) only. Servers that require
//! OAuth2 (`AUTHENTICATE XOAUTH2` / `OAUTHBEARER`, as Gmail and Microsoft
//! 365 do) are not supported; this client targets lab and self-hosted
//! servers, and app-password accounts where the operator issued one.
//!
//! Everything the server sends is untrusted: line, literal, message and
//! response-count caps bound every allocation, a literal length is checked
//! against the cap before any buffer is sized from it, credentials and
//! search text containing CR or LF are rejected before anything is sent,
//! and hostile input becomes an [`ImapError`], never a panic. TLS-before-
//! `LOGIN` is enforced inside the client: on a STARTTLS connection a login
//! attempted before the upgrade is refused locally.
//!
//! Fetched bytes are raw RFC 822; hand them to
//! [`crate::email::Mailbox::parse`] and archive the `.eml` plus its hash as
//! evidence.
//!
//! The `SINCE`/`BEFORE`/`ON` search keys are day-granular (RFC 3501
//! §6.4.4): there is no time-of-day in a search date, so callers needing a
//! finer cut must post-filter fetched messages themselves.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// Most bytes one fetched message (or one literal) may carry.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Most bytes in one protocol line (a literal announcement included).
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Most untagged responses accepted for one command.
pub const MAX_RESPONSES: usize = 10_000;

/// Most mailboxes one [`ImapClient::list_mailboxes`] call returns.
pub const MAX_MAILBOXES: usize = 10_000;

/// Longest mailbox name sent in a command.
pub const MAX_MAILBOX_BYTES: usize = 200;

/// Most criteria one [`SearchQuery::Or`] may combine.
pub const MAX_OR_CRITERIA: usize = 1000;

/// Longest header field name a [`SearchQuery::Header`] may name.
pub const MAX_HEADER_FIELD_BYTES: usize = 256;

/// Socket read and write timeout for one connection.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Why an IMAP operation failed.
#[derive(Debug)]
pub enum ImapError {
    /// The stream failed.
    Io(io::Error),
    /// TLS setup or handshake failed (the message is rustls's).
    Tls(String),
    /// The server greeting is not `* OK`.
    BadGreeting(String),
    /// The stream ended in the middle of a message.
    Truncated(&'static str),
    /// A line, literal or message exceeds its cap.
    TooLarge {
        what: &'static str,
        len: usize,
        limit: usize,
    },
    /// One command drew more responses than accepted.
    TooManyResponses(usize),
    /// A response does not fit the protocol subset this client speaks.
    Protocol(String),
    /// The server refused a command (tagged `NO` or `BAD`).
    CommandRejected {
        tag: String,
        status: String,
        text: String,
    },
    /// The server does not advertise `STARTTLS`.
    MissingStarttls,
    /// Unread bytes were buffered when the STARTTLS upgrade was due.
    BufferedBytesAtUpgrade(usize),
    /// An argument would corrupt the command line (CR/LF, empty, too long).
    InvalidInput(&'static str),
    /// Plaintext was asked for a host that is not loopback.
    PlaintextRefused,
    /// `login` was attempted before TLS on a connection that requires it.
    TlsRequiredBeforeLogin,
    /// A search or fetch needs an examined mailbox first.
    NotExamined,
    /// The connection is not authenticated.
    NotAuthenticated,
    /// A fetch answered with a different UID than requested.
    UidMismatch {
        expected: u32,
        received: Option<u32>,
    },
    /// A mailbox changed under the session (its UIDVALIDITY moved).
    MailboxChanged,
}

impl fmt::Display for ImapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Tls(message) => write!(f, "TLS error: {message}"),
            Self::BadGreeting(text) => {
                write!(f, "the server did not send an IMAP greeting: {text}")
            }
            Self::Truncated(what) => {
                write!(
                    f,
                    "the server closed the connection in the middle of a {what}"
                )
            }
            Self::TooLarge { what, len, limit } => {
                write!(f, "the {what} is {len} bytes, over the {limit}-byte limit")
            }
            Self::TooManyResponses(limit) => {
                write!(
                    f,
                    "the server sent more than {limit} responses to one command"
                )
            }
            Self::Protocol(message) => write!(f, "protocol error: {message}"),
            Self::CommandRejected { tag, status, text } => {
                write!(f, "the server refused command {tag} ({status}): {text}")
            }
            Self::MissingStarttls => f.write_str("the server does not advertise STARTTLS"),
            Self::BufferedBytesAtUpgrade(count) => {
                write!(f, "{count} buffered bytes at the STARTTLS upgrade")
            }
            Self::InvalidInput(what) => write!(f, "invalid {what}"),
            Self::PlaintextRefused => f.write_str("refusing plaintext IMAP to a non-loopback host"),
            Self::TlsRequiredBeforeLogin => {
                f.write_str("TLS must be established before LOGIN on this connection")
            }
            Self::NotExamined => f.write_str("no mailbox has been examined yet"),
            Self::NotAuthenticated => f.write_str("the connection is not logged in"),
            Self::UidMismatch { expected, received } => match received {
                Some(received) => {
                    write!(f, "the fetch answered UID {received}, expected {expected}")
                }
                None => write!(f, "the fetch carried no UID, expected {expected}"),
            },
            Self::MailboxChanged => {
                f.write_str("the mailbox UIDVALIDITY changed during the session")
            }
        }
    }
}

impl std::error::Error for ImapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ImapError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated("stream")
        } else {
            Self::Io(error)
        }
    }
}

/// How a connection is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    /// TLS from the first byte (the usual port 993).
    Implicit,
    /// Plaintext greeting and `STARTTLS`, then TLS; `LOGIN` before the
    /// upgrade completes is refused by the client.
    StartTls,
    /// No TLS. Refused for any host that does not resolve only to loopback
    /// addresses; a lab-relay convenience, not a transport for credentials
    /// leaving the machine.
    PlaintextLoopbackOnly,
}

/// Which part of a message [`ImapClient::fetch_message`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchSection {
    /// The whole RFC 822 message (`BODY.PEEK[]`).
    Full,
    /// Just the header block (`BODY.PEEK[HEADER.FIELDS (...)]`).
    Headers,
    /// A byte range of the message (`BODY.PEEK[]<offset.length>`), answered
    /// as `BODY[]<offset>` with at most `length` bytes. `length` must be
    /// nonzero and at most [`MAX_MESSAGE_BYTES`]; the server may return
    /// fewer bytes when the message ends before the requested range.
    Partial {
        /// First byte of the range.
        offset: u32,
        /// Most bytes to return.
        length: u32,
    },
}

/// The search subset (UID search).
///
/// Date keys compare the calendar day of a message's server-assigned
/// `INTERNALDATE` as the server interprets it — not the `Date` header, not
/// the client's timezone, and with no time-of-day. `SINCE d` keeps the whole
/// of day `d`, `BEFORE d` keeps strictly before day `d` (day `d` itself is
/// excluded, so an inclusive last day is spelled with the following day as
/// `BEFORE`), and `ON d` keeps only day `d`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchQuery<'a> {
    /// Every message in the mailbox (`ALL`).
    All,
    /// Messages whose `INTERNALDATE` day is on or after the `dd-Mon-yyyy`
    /// date (`SINCE <date>`, inclusive of that day).
    Since(&'a str),
    /// Messages whose `INTERNALDATE` day is strictly before the
    /// `dd-Mon-yyyy` date (`BEFORE <date>`, exclusive of that day).
    Before(&'a str),
    /// Messages whose `INTERNALDATE` day is the `dd-Mon-yyyy` date
    /// (`ON <date>`).
    On(&'a str),
    /// `SINCE` and/or `BEFORE`, combined as an implicit AND. At least one
    /// bound must be present; the dates are in `dd-Mon-yyyy` form. With
    /// `since >= before` the range matches nothing, which the server
    /// reports as an empty result rather than an error.
    DateRange {
        /// Inclusive lower bound (`SINCE`), when present.
        since: Option<&'a str>,
        /// Exclusive upper bound (`BEFORE`), when present.
        before: Option<&'a str>,
    },
    /// Messages whose `From` header contains the text.
    From(&'a str),
    /// Messages whose `Subject` header contains the text.
    Subject(&'a str),
    /// Messages whose `To` header contains the text (`TO`).
    To(&'a str),
    /// Messages whose `Cc` header contains the text (`CC`).
    Cc(&'a str),
    /// Messages whose `Bcc` header contains the text (`BCC`).
    Bcc(&'a str),
    /// Messages whose body contains the text (`BODY`, headers excluded).
    Body(&'a str),
    /// Messages whose headers or body contain the text (`TEXT`).
    Text(&'a str),
    /// Messages whose `<field>` header contains the text
    /// (`HEADER <field> <text>`); the field name goes on the wire bare,
    /// so it must be a plain printable token (see the validator).
    Header(&'a str, &'a str),
    /// Disjunction of the given criteria (`OR`, folded pairwise): matches
    /// when any one of them matches. At least one criterion is required
    /// and at most [`MAX_OR_CRITERIA`] may be combined; a single entry
    /// encodes as that criterion alone, with no `OR` wrapper.
    Or(&'a [SearchQuery<'a>]),
}

/// What [`ImapClient::examine`] learned about a mailbox.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExamineInfo {
    /// Messages in the mailbox (`* n EXISTS`).
    pub exists: u32,
    /// Unseen-count companion (`* n RECENT`).
    pub recent: u32,
    /// The mailbox UIDVALIDITY; UIDs are only meaningful under it.
    pub uidvalidity: Option<u32>,
    /// The `[PERMANENTFLAGS ...]` line, when the server sends one.
    pub permanentflags: String,
    /// Whether the tagged reply carried `[READ-ONLY]`.
    pub read_only: bool,
}

/// The headers of one message, parsed from a header fetch by
/// [`crate::email::Mailbox::parse`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailHeaders {
    pub from: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub date: String,
    pub message_id: String,
}

/// Overwrite secret material; `black_box` keeps the wipe from being
/// optimised out (the same helper shape as `filevault`'s).
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// Cut server-controlled text down before it lands in an error or a log.
fn bounded(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// The transport under a session: plaintext socket, TLS stream, or the
/// `None` placeholder held only while STARTTLS swaps one for the other.
enum Transport {
    Plain(TcpStream),
    Tls(rustls::StreamOwned<rustls::ClientConnection, TcpStream>),
    None,
}

impl Read for Transport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Plain(stream) => stream.read(buffer),
            Transport::Tls(stream) => stream.read(buffer),
            Transport::None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "no transport")),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Transport::Plain(stream) => stream.write(buffer),
            Transport::Tls(stream) => stream.write(buffer),
            Transport::None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "no transport")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Transport::Plain(stream) => stream.flush(),
            Transport::Tls(stream) => stream.flush(),
            Transport::None => Ok(()),
        }
    }
}

/// What one command drew back: the untagged lines, the tagged reply text,
/// and at most one literal (the FETCH payload) with the line that bore it.
#[derive(Debug)]
#[doc(hidden)]
pub struct CommandResult {
    pub untagged: Vec<String>,
    pub tagged_text: String,
    pub literal_prefix: String,
    pub literal: Option<Vec<u8>>,
}

/// The protocol core over any byte stream. Generic so the parser can be run
/// over a `Cursor` in tests; [`ImapClient`] fixes the stream to
/// [`Transport`].
#[doc(hidden)]
pub struct Session<S: Read + Write> {
    stream: S,
    buffer: Vec<u8>,
    buffer_pos: usize,
    tag_seq: u32,
}

impl<S: Read + Write> Session<S> {
    #[doc(hidden)]
    pub fn new(stream: S) -> Self {
        Session {
            stream,
            buffer: Vec::new(),
            buffer_pos: 0,
            tag_seq: 0,
        }
    }

    /// Compact the consumed prefix and read one chunk. Returns the count
    /// read; 0 is EOF.
    fn fill(&mut self) -> Result<usize, ImapError> {
        if self.buffer_pos > 0 {
            self.buffer.drain(..self.buffer_pos);
            self.buffer_pos = 0;
        }
        let mut chunk = [0u8; 8192];
        let read = self.stream.read(&mut chunk)?;
        if self.buffer.len() + read > MAX_MESSAGE_BYTES + MAX_LINE_BYTES + chunk.len() {
            return Err(ImapError::TooLarge {
                what: "buffered data",
                len: self.buffer.len() + read,
                limit: MAX_MESSAGE_BYTES,
            });
        }
        self.buffer.extend_from_slice(&chunk[..read]);
        Ok(read)
    }

    /// Read one line without its terminator, capped at [`MAX_LINE_BYTES`].
    fn read_line(&mut self) -> Result<Vec<u8>, ImapError> {
        let mut out: Vec<u8> = Vec::new();
        loop {
            if self.buffer_pos < self.buffer.len() {
                let rest = &self.buffer[self.buffer_pos..];
                match rest.iter().position(|&byte| byte == b'\n') {
                    Some(newline) => {
                        let end = self.buffer_pos + newline;
                        if out.len() + (end - self.buffer_pos) > MAX_LINE_BYTES {
                            return Err(ImapError::TooLarge {
                                what: "line",
                                len: out.len() + (end - self.buffer_pos),
                                limit: MAX_LINE_BYTES,
                            });
                        }
                        out.extend_from_slice(&self.buffer[self.buffer_pos..end]);
                        self.buffer_pos = end + 1;
                        if out.last() == Some(&b'\r') {
                            out.pop();
                        }
                        return Ok(out);
                    }
                    None => {
                        if out.len() + rest.len() > MAX_LINE_BYTES {
                            return Err(ImapError::TooLarge {
                                what: "line",
                                len: out.len() + rest.len(),
                                limit: MAX_LINE_BYTES,
                            });
                        }
                        out.extend_from_slice(rest);
                        self.buffer_pos = self.buffer.len();
                    }
                }
            }
            if self.fill()? == 0 {
                return Err(ImapError::Truncated("line"));
            }
        }
    }

    /// Read exactly `count` bytes (a literal body), capped by the caller.
    fn read_bytes(&mut self, count: usize) -> Result<Vec<u8>, ImapError> {
        let mut out: Vec<u8> = Vec::with_capacity(count);
        while out.len() < count {
            if self.buffer_pos < self.buffer.len() {
                let take = (self.buffer.len() - self.buffer_pos).min(count - out.len());
                out.extend_from_slice(&self.buffer[self.buffer_pos..self.buffer_pos + take]);
                self.buffer_pos += take;
                continue;
            }
            if self.fill()? == 0 {
                return Err(ImapError::Truncated("literal"));
            }
        }
        Ok(out)
    }

    /// Require the `* OK` greeting; anything else (including a hostile
    /// banner) is a typed refusal carrying a bounded copy of the line.
    #[doc(hidden)]
    pub fn greeting(&mut self) -> Result<String, ImapError> {
        let line = self.read_line()?;
        let text = String::from_utf8_lossy(&line).into_owned();
        if !text.starts_with("* OK") {
            return Err(ImapError::BadGreeting(bounded(&text, 120)));
        }
        Ok(text)
    }

    fn next_tag(&mut self) -> String {
        self.tag_seq = self.tag_seq.wrapping_add(1);
        format!("a{}", self.tag_seq)
    }

    /// Send one command line and collect replies until its tagged line.
    fn command(&mut self, command: &str) -> Result<CommandResult, ImapError> {
        if command.contains('\r') || command.contains('\n') {
            return Err(ImapError::InvalidInput("command"));
        }
        let tag = self.next_tag();
        let mut line = Vec::with_capacity(tag.len() + command.len() + 3);
        line.extend_from_slice(tag.as_bytes());
        line.push(b' ');
        line.extend_from_slice(command.as_bytes());
        line.extend_from_slice(b"\r\n");
        self.stream.write_all(&line)?;
        self.stream.flush()?;
        self.read_until_tagged(&tag)
    }

    /// Like [`Session::command`] but for a caller-built byte string (the
    /// LOGIN line, which carries the password and is wiped after sending).
    fn command_bytes(&mut self, command: &[u8]) -> Result<CommandResult, ImapError> {
        if command.contains(&b'\r') || command.contains(&b'\n') {
            return Err(ImapError::InvalidInput("command"));
        }
        let tag = self.next_tag();
        let mut line = Vec::with_capacity(tag.len() + command.len() + 3);
        line.extend_from_slice(tag.as_bytes());
        line.push(b' ');
        line.extend_from_slice(command);
        line.extend_from_slice(b"\r\n");
        self.stream.write_all(&line)?;
        self.stream.flush()?;
        self.read_until_tagged(&tag)
    }

    /// Collect untagged lines (one of which may announce a `{n}` literal)
    /// until the tagged completion for `tag`.
    #[doc(hidden)]
    pub fn read_until_tagged(&mut self, tag: &str) -> Result<CommandResult, ImapError> {
        let tagged_prefix = format!("{tag} ");
        let mut untagged: Vec<String> = Vec::new();
        let mut literal: Option<Vec<u8>> = None;
        let mut literal_prefix = String::new();
        // Open parens of untagged responses not yet closed. A FETCH whose
        // `)` arrives on its own line (after the CRLF that ends the literal
        // remainder) leaves this above zero until that line is consumed.
        let mut paren_depth: i64 = 0;
        loop {
            if untagged.len() >= MAX_RESPONSES {
                return Err(ImapError::TooManyResponses(untagged.len()));
            }
            let raw = self.read_line()?;
            let text = String::from_utf8_lossy(&raw).into_owned();
            if let Some(count) = parse_literal_len(&text) {
                if count > MAX_MESSAGE_BYTES {
                    return Err(ImapError::TooLarge {
                        what: "literal",
                        len: count,
                        limit: MAX_MESSAGE_BYTES,
                    });
                }
                if literal.is_some() {
                    // One command here carries at most one literal (a FETCH
                    // payload). Refuse a second rather than silently
                    // dropping the first.
                    return Err(ImapError::Protocol(
                        "a second literal in one command".to_string(),
                    ));
                }
                let bytes = self.read_bytes(count)?;
                paren_depth = (paren_depth + paren_delta(&text)).max(0);
                literal_prefix = text.clone();
                literal = Some(bytes);
                untagged.push(text);
                // The rest of the FETCH line after the literal (usually ")").
                // Some servers put a CRLF between the literal and that `)`,
                // leaving it on the next line; the depth check below then
                // accepts it as the FETCH terminator instead of rejecting it.
                let rest = self.read_line()?;
                let rest = String::from_utf8_lossy(&rest).into_owned();
                paren_depth = (paren_depth + paren_delta(&rest)).max(0);
                continue;
            }
            if let Some(rest) = text.strip_prefix(&tagged_prefix) {
                let (status, message) = match rest.split_once(' ') {
                    Some((status, message)) => (status, message),
                    None => (rest, ""),
                };
                if status.eq_ignore_ascii_case("OK") {
                    return Ok(CommandResult {
                        untagged,
                        tagged_text: message.to_string(),
                        literal_prefix,
                        literal,
                    });
                }
                return Err(ImapError::CommandRejected {
                    tag: tag.to_string(),
                    status: bounded(status, 16),
                    text: bounded(message, 200),
                });
            }
            if text == "+" || text.starts_with("+ ") {
                return Err(ImapError::Protocol(format!(
                    "unexpected continuation response: {}",
                    bounded(&text, 120)
                )));
            }
            // A `)` alone on a line (or a blank line) while a parenthesised
            // FETCH is still open terminates/continues that response; it is
            // not a stray line. Outside an open response it stays an error.
            let trimmed = text.trim();
            if paren_depth > 0 && (trimmed.is_empty() || trimmed.starts_with(')')) {
                paren_depth = (paren_depth + paren_delta(&text)).max(0);
                untagged.push(text);
                continue;
            }
            if !text.starts_with('*') {
                return Err(ImapError::Protocol(format!(
                    "unrecognised response line: {}",
                    bounded(&text, 120)
                )));
            }
            paren_depth = (paren_depth + paren_delta(&text)).max(0);
            untagged.push(text);
        }
    }

    fn capability(&mut self) -> Result<Vec<String>, ImapError> {
        let result = self.command("CAPABILITY")?;
        let mut caps: Vec<String> = Vec::new();
        for line in &result.untagged {
            if let Some(rest) = line.to_ascii_uppercase().strip_prefix("* CAPABILITY ") {
                caps.extend(rest.split_whitespace().map(str::to_string));
            }
        }
        if let Some(rest) = result
            .tagged_text
            .to_ascii_uppercase()
            .strip_prefix("[CAPABILITY ")
        {
            caps.extend(
                rest.trim_end_matches(']')
                    .split_whitespace()
                    .map(str::to_string),
            );
        }
        Ok(caps)
    }

    /// `LOGIN` with a caller-built, already-validated line. The password in
    /// `line` is wiped here on every path, success or refusal.
    fn login_line(&mut self, line: &mut [u8]) -> Result<(), ImapError> {
        let result = self.command_bytes(line);
        wipe(line);
        result?;
        Ok(())
    }

    fn examine(&mut self, mailbox: &str) -> Result<ExamineInfo, ImapError> {
        validate_mailbox(mailbox)?;
        let wire = encode_mailbox_name(mailbox);
        if wire.len() > MAX_MAILBOX_BYTES {
            return Err(ImapError::InvalidInput("mailbox name"));
        }
        let command = format!("EXAMINE {}", quoted_or_bare(&wire));
        let result = self.command(&command)?;
        let mut info = ExamineInfo::default();
        info.read_only = result
            .tagged_text
            .to_ascii_uppercase()
            .contains("READ-ONLY");
        for line in &result.untagged {
            if let Some(value) = parse_count(line, "EXISTS") {
                info.exists = value;
            }
            if let Some(value) = parse_count(line, "RECENT") {
                info.recent = value;
            }
            if info.uidvalidity.is_none() {
                info.uidvalidity = extract_bracket_u32(line, "UIDVALIDITY");
            }
            if line.contains("[PERMANENTFLAGS") {
                info.permanentflags = bounded(line, 200);
            }
        }
        Ok(info)
    }

    fn list(&mut self) -> Result<Vec<String>, ImapError> {
        let result = self.command("LIST \"\" \"*\"")?;
        let mut out: Vec<String> = Vec::new();
        for line in &result.untagged {
            if line.to_ascii_uppercase().starts_with("* LIST ") {
                if out.len() >= MAX_MAILBOXES {
                    return Err(ImapError::TooManyResponses(MAX_MAILBOXES));
                }
                if let Some(name) = last_token(line) {
                    out.push(decode_mailbox_name(&name));
                }
            }
        }
        Ok(out)
    }

    fn uid_search(&mut self, criteria: &str) -> Result<Vec<u32>, ImapError> {
        let result = self.command(&format!("UID SEARCH {criteria}"))?;
        let mut out: Vec<u32> = Vec::new();
        for line in &result.untagged {
            if let Some(rest) = line.strip_prefix("* SEARCH") {
                for token in rest.split_whitespace() {
                    match token.parse::<u32>() {
                        Ok(uid) => out.push(uid),
                        Err(_) => {
                            return Err(ImapError::Protocol(format!(
                                "a non-numeric SEARCH result: {}",
                                bounded(token, 40)
                            )));
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// `UID FETCH ... BODY.PEEK[...]`: the literal bytes and the line that
    /// announced them (its `UID n` is verified by the caller).
    fn fetch_literal(
        &mut self,
        uid: u32,
        section: FetchSection,
    ) -> Result<(String, Vec<u8>), ImapError> {
        let item = match section {
            FetchSection::Full => "BODY.PEEK[]".to_string(),
            FetchSection::Headers => {
                "BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO CC BCC DATE MESSAGE-ID)]".to_string()
            }
            FetchSection::Partial { offset, length } => {
                if length == 0 || length as usize > MAX_MESSAGE_BYTES {
                    return Err(ImapError::InvalidInput("partial fetch length"));
                }
                format!("BODY.PEEK[]<{offset}.{length}>")
            }
        };
        let result = self.command(&format!("UID FETCH {uid} (UID {item})"))?;
        let bytes = result
            .literal
            .ok_or_else(|| ImapError::Protocol("FETCH without a literal".to_string()))?;
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(ImapError::TooLarge {
                what: "message",
                len: bytes.len(),
                limit: MAX_MESSAGE_BYTES,
            });
        }
        let prefix = result.literal_prefix;
        if let FetchSection::Partial { offset, length } = section {
            let upper = prefix.to_ascii_uppercase();
            if let Some(index) = upper.find("BODY[]<") {
                let rest = &prefix[index + "BODY[]<".len()..];
                let origin = rest
                    .find('>')
                    .and_then(|end| rest[..end].parse::<u32>().ok());
                if origin != Some(offset) {
                    return Err(ImapError::Protocol(format!(
                        "partial FETCH answered origin {}, requested {offset}",
                        origin.map_or_else(|| "none".to_string(), |value| value.to_string())
                    )));
                }
            } else if offset != 0 {
                return Err(ImapError::Protocol(format!(
                    "partial FETCH response carried no origin, requested {offset}"
                )));
            }
            if bytes.len() > length as usize {
                return Err(ImapError::Protocol(format!(
                    "partial FETCH returned {} bytes, over the requested {length}",
                    bytes.len()
                )));
            }
        }
        Ok((prefix, bytes))
    }

    fn logout(&mut self) {
        let _ = self.command("LOGOUT");
    }
}

/// A mailbox opened with `EXAMINE`, pinned by its UIDVALIDITY.
struct Examined {
    name: String,
    uidvalidity: u32,
}

/// A read-only IMAP client: `LOGIN`, `EXAMINE`, `LIST`, UID `SEARCH` and
/// UID `FETCH` with `BODY.PEEK[]`, then `LOGOUT`. See the module docs for
/// the transport and authentication limits.
pub struct ImapClient {
    session: Session<Transport>,
    mode: TlsMode,
    tls_active: bool,
    authenticated: bool,
    examined: Option<Examined>,
}

impl ImapClient {
    /// Connect to `host`:`port` under `mode`, verify the webpki roots, and
    /// read the greeting (for STARTTLS also upgrade and re-read CAPABILITY).
    /// Does not log in; call [`ImapClient::login`].
    pub fn connect(host: &str, port: u16, mode: TlsMode) -> Result<Self, ImapError> {
        Self::connect_with_config(host, port, mode, default_config()?)
    }

    /// Connect with a caller-supplied TLS configuration (for example one
    /// trusting a single additional root, as tests do with a local CA).
    /// Plaintext connections ignore the configuration.
    pub fn connect_with_config(
        host: &str,
        port: u16,
        mode: TlsMode,
        config: Arc<rustls::ClientConfig>,
    ) -> Result<Self, ImapError> {
        validate_host(host)?;
        if mode == TlsMode::PlaintextLoopbackOnly {
            require_loopback(host)?;
        }
        let stream = connect_socket(host, port)?;
        match mode {
            TlsMode::Implicit => {
                let mut client = ImapClient {
                    session: Session::new(Transport::Tls(tls_stream(stream, host, &config)?)),
                    mode,
                    tls_active: true,
                    authenticated: false,
                    examined: None,
                };
                client.session.greeting()?;
                Ok(client)
            }
            TlsMode::StartTls => {
                let mut client = ImapClient {
                    session: Session::new(Transport::Plain(stream)),
                    mode,
                    tls_active: false,
                    authenticated: false,
                    examined: None,
                };
                client.session.greeting()?;
                client.upgrade(host, &config)?;
                Ok(client)
            }
            TlsMode::PlaintextLoopbackOnly => {
                let mut client = ImapClient {
                    session: Session::new(Transport::Plain(stream)),
                    mode,
                    tls_active: false,
                    authenticated: false,
                    examined: None,
                };
                client.session.greeting()?;
                Ok(client)
            }
        }
    }

    /// Whether this connection is protected by TLS.
    pub fn is_tls(&self) -> bool {
        self.tls_active
    }

    /// The server's advertised capabilities, upper case as sent.
    pub fn capability(&mut self) -> Result<Vec<String>, ImapError> {
        self.session.capability()
    }

    /// Log in with `LOGIN`. Refused before TLS on a STARTTLS connection.
    /// The password copy this builds is wiped after sending; the caller's
    /// own string stays the caller's to wipe.
    pub fn login(&mut self, user: &str, password: &str) -> Result<(), ImapError> {
        validate_credential(user, "user name")?;
        validate_credential(password, "password")?;
        if self.mode == TlsMode::StartTls && !self.tls_active {
            return Err(ImapError::TlsRequiredBeforeLogin);
        }
        let mut line = format!(
            "LOGIN \"{}\" \"{}\"",
            escape_quoted(user),
            escape_quoted(password)
        )
        .into_bytes();
        self.session.login_line(&mut line)?;
        self.authenticated = true;
        Ok(())
    }

    /// Open `mailbox` (a Unicode name, sent as modified UTF-7 per RFC 3501
    /// §5.1.3) read-only with `EXAMINE` and pin its UIDVALIDITY.
    /// Required before UID search and fetch. Examining a different mailbox
    /// replaces the pin; re-examining the same mailbox under a moved
    /// UIDVALIDITY is a [`ImapError::MailboxChanged`] refusal, since UIDs
    /// already handed out would no longer mean the same messages.
    pub fn examine(&mut self, mailbox: &str) -> Result<ExamineInfo, ImapError> {
        self.require_authenticated()?;
        let info = self.session.examine(mailbox)?;
        let uidvalidity = info
            .uidvalidity
            .ok_or_else(|| ImapError::Protocol("EXAMINE without UIDVALIDITY".to_string()))?;
        if let Some(current) = &self.examined {
            if current.name == mailbox && current.uidvalidity != uidvalidity {
                return Err(ImapError::MailboxChanged);
            }
        }
        self.examined = Some(Examined {
            name: mailbox.to_string(),
            uidvalidity,
        });
        Ok(info)
    }

    /// Every mailbox the server lists (`LIST "" "*"`), decoded from the
    /// server's modified UTF-7 names to Unicode.
    pub fn list_mailboxes(&mut self) -> Result<Vec<String>, ImapError> {
        self.require_authenticated()?;
        self.session.list()
    }

    /// UID-search the examined mailbox, examining `mailbox` first when it
    /// is not the one currently open. Returns UIDs under the examined
    /// mailbox's UIDVALIDITY.
    pub fn search(&mut self, mailbox: &str, query: SearchQuery<'_>) -> Result<Vec<u32>, ImapError> {
        self.require_authenticated()?;
        let criteria = search_criteria(&query)?;
        let needs_examine = match &self.examined {
            Some(examined) => examined.name != mailbox,
            None => true,
        };
        if needs_examine {
            self.examine(mailbox)?;
        }
        self.session.uid_search(&criteria)
    }

    /// Fetch one message by UID from the examined mailbox: the whole RFC
    /// 822 bytes for [`FetchSection::Full`], the header block for
    /// [`FetchSection::Headers`], or the requested byte range for
    /// [`FetchSection::Partial`] (at most `length` bytes, or fewer at the
    /// end of the message). The returned UID in the FETCH prefix must match
    /// the request.
    pub fn fetch_message(&mut self, uid: u32, section: FetchSection) -> Result<Vec<u8>, ImapError> {
        self.require_authenticated()?;
        let _examined = self.examined.as_ref().ok_or(ImapError::NotExamined)?;
        let (prefix, bytes) = self.session.fetch_literal(uid, section)?;
        let received = parse_uid_in_fetch(&prefix);
        if received != Some(uid) {
            return Err(ImapError::UidMismatch {
                expected: uid,
                received,
            });
        }
        Ok(bytes)
    }

    /// Fetch and parse one message's headers (subject, from, to, date,
    /// message-id) from the examined mailbox.
    pub fn fetch_headers(&mut self, uid: u32) -> Result<MailHeaders, ImapError> {
        let bytes = self.fetch_message(uid, FetchSection::Headers)?;
        let mailbox = crate::email::Mailbox::parse(&bytes)
            .map_err(|error| ImapError::Protocol(format!("unparsable headers: {error}")))?;
        let message = mailbox
            .messages
            .into_iter()
            .next()
            .ok_or_else(|| ImapError::Protocol("headers held no message".to_string()))?;
        Ok(MailHeaders {
            from: message.from,
            to: message.to,
            cc: message.cc,
            bcc: message.bcc,
            subject: message.subject,
            date: message.date,
            message_id: message.message_id,
        })
    }

    /// Log out and let the server close. Errors are ignored: the session is
    /// over either way.
    pub fn logout(&mut self) {
        self.session.logout();
        self.authenticated = false;
        self.examined = None;
    }

    fn require_authenticated(&self) -> Result<(), ImapError> {
        if self.authenticated {
            Ok(())
        } else {
            Err(ImapError::NotAuthenticated)
        }
    }

    /// The STARTTLS negotiation: capability, command, buffered-bytes guard,
    /// transport swap, fresh capability.
    fn upgrade(&mut self, host: &str, config: &Arc<rustls::ClientConfig>) -> Result<(), ImapError> {
        let caps = self.session.capability()?;
        if !caps.iter().any(|cap| cap.eq_ignore_ascii_case("STARTTLS")) {
            return Err(ImapError::MissingStarttls);
        }
        self.session.command("STARTTLS")?;
        let buffered = self.session.buffer.len() - self.session.buffer_pos;
        if buffered > 0 {
            return Err(ImapError::BufferedBytesAtUpgrade(buffered));
        }
        let taken = std::mem::replace(&mut self.session.stream, Transport::None);
        let plain = match taken {
            Transport::Plain(stream) => stream,
            _ => {
                return Err(ImapError::Protocol(
                    "STARTTLS on a non-plaintext transport".to_string(),
                ));
            }
        };
        self.session.stream = Transport::Tls(tls_stream(plain, host, config)?);
        self.session.buffer.clear();
        self.session.buffer_pos = 0;
        self.tls_active = true;
        self.session.capability()?;
        Ok(())
    }
}

/// Connect with the house timeouts, trying each resolved address.
fn connect_socket(host: &str, port: u16) -> Result<TcpStream, ImapError> {
    let mut last_error: Option<io::Error> = None;
    for address in (host, port)
        .to_socket_addrs()
        .map_err(|error| ImapError::Io(error))?
    {
        match TcpStream::connect_timeout(&address, IO_TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(IO_TIMEOUT))?;
                stream.set_write_timeout(Some(IO_TIMEOUT))?;
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.map_or_else(
        || {
            ImapError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "no address for host",
            ))
        },
        ImapError::Io,
    ))
}

/// Wrap a socket in a client TLS stream for `host`.
fn tls_stream(
    stream: TcpStream,
    host: &str,
    config: &Arc<rustls::ClientConfig>,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, ImapError> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| ImapError::InvalidInput("server name"))?;
    let connection = rustls::ClientConnection::new((*config).clone(), name)
        .map_err(|error| ImapError::Tls(error.to_string()))?;
    Ok(rustls::StreamOwned::new(connection, stream))
}

/// The default `ring`-provider configuration trusting the bundled webpki
/// roots (Mozilla's set, static and platform-uniform).
pub fn default_config() -> Result<Arc<rustls::ClientConfig>, ImapError> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    ring_config(roots)
}

/// A `ring`-provider configuration trusting exactly `roots`, DER certificates
/// (for a local test CA or an operator-pinned root).
pub fn config_with_roots(
    roots_der: impl IntoIterator<Item = Vec<u8>>,
) -> Result<Arc<rustls::ClientConfig>, ImapError> {
    let mut roots = rustls::RootCertStore::empty();
    for der in roots_der {
        roots
            .add(rustls::pki_types::CertificateDer::from(der))
            .map_err(|error| ImapError::Tls(format!("add root: {error}")))?;
    }
    ring_config(roots)
}

fn ring_config(roots: rustls::RootCertStore) -> Result<Arc<rustls::ClientConfig>, ImapError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| ImapError::Tls(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// A host usable in a command or as a TLS server name.
fn validate_host(host: &str) -> Result<(), ImapError> {
    if host.is_empty()
        || host.len() > 253
        || host.contains('\r')
        || host.contains('\n')
        || host.contains('\0')
        || host.contains(|c: char| c.is_whitespace())
    {
        return Err(ImapError::InvalidInput("host"));
    }
    Ok(())
}

/// Refuse plaintext unless every address `host` resolves to is loopback.
fn require_loopback(host: &str) -> Result<(), ImapError> {
    let mut any = false;
    for address in (host, 0)
        .to_socket_addrs()
        .map_err(|_| ImapError::PlaintextRefused)?
    {
        any = true;
        if !address.ip().is_loopback() {
            return Err(ImapError::PlaintextRefused);
        }
    }
    if any {
        Ok(())
    } else {
        Err(ImapError::PlaintextRefused)
    }
}

#[doc(hidden)]
pub fn validate_credential(value: &str, what: &'static str) -> Result<(), ImapError> {
    if value.is_empty()
        || value.len() > 4096
        || value.contains('\r')
        || value.contains('\n')
        || value.contains('\0')
    {
        return Err(ImapError::InvalidInput(what));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_mailbox(mailbox: &str) -> Result<(), ImapError> {
    if mailbox.is_empty()
        || mailbox.len() > MAX_MAILBOX_BYTES
        || mailbox.contains('\r')
        || mailbox.contains('\n')
        || mailbox.contains('\0')
    {
        return Err(ImapError::InvalidInput("mailbox name"));
    }
    Ok(())
}

/// Encode a Unicode mailbox name in IMAP's modified UTF-7 (RFC 3501
/// §5.1.3): printable ASCII stays literal except `&` (`&-`), and non-ASCII
/// runs (including surrogate pairs) are base64 with `,` standing for `/`,
/// wrapped in `&` … `-`.
pub fn encode_mailbox_name(name: &str) -> String {
    fn flush(out: &mut String, units: &mut Vec<u16>) {
        if units.is_empty() {
            return;
        }
        let mut bytes = Vec::with_capacity(units.len() * 2);
        for unit in units.drain(..) {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        out.push('&');
        for ch in base64_encode(&bytes).chars() {
            out.push(if ch == '/' { ',' } else { ch });
        }
        out.push('-');
    }

    let mut out = String::new();
    let mut units: Vec<u16> = Vec::new();
    for ch in name.chars() {
        if ch == '&' {
            flush(&mut out, &mut units);
            out.push_str("&-");
        } else if (' '..='~').contains(&ch) {
            flush(&mut out, &mut units);
            out.push(ch);
        } else {
            let mut buffer = [0u16; 2];
            units.extend_from_slice(ch.encode_utf16(&mut buffer));
        }
    }
    flush(&mut out, &mut units);
    out
}

/// Decode an IMAP modified UTF-7 mailbox name (RFC 3501 §5.1.3) to Unicode.
/// `&-` is a literal `&`. A shifted run that is not valid modified base64
/// (or has an odd byte count) is kept literally rather than dropped.
pub fn decode_mailbox_name(wire: &str) -> String {
    let mut out = String::new();
    let mut rest = wire;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(end) = after.find('-') else {
            out.push_str(&rest[amp..]);
            return out;
        };
        if end == 0 {
            out.push('&');
        } else {
            let shifted = &after[..end];
            match decode_modified_base64(shifted) {
                Some(bytes) if bytes.len() % 2 == 0 => {
                    let units: Vec<u16> = bytes
                        .chunks_exact(2)
                        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                        .collect();
                    out.push_str(&String::from_utf16_lossy(&units));
                }
                _ => out.push_str(&rest[amp..amp + 2 + end]),
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Base64 without `=` padding; the caller maps `/` to `,` for IMAP's
/// modified UTF-7.
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

/// Decode one modified-base64 run (`,` stands for `/`, no padding on the
/// wire) back to bytes; `None` on anything that is not in the alphabet.
fn decode_modified_base64(text: &str) -> Option<Vec<u8>> {
    let mut values: Vec<u8> = Vec::with_capacity(text.len());
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b',' => 63,
            _ => return None,
        };
        values.push(value);
    }
    if values.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let b3 = u32::from(*chunk.get(3).unwrap_or(&0));
        let triple = (b0 << 18) | (b1 << 12) | (b2 << 6) | b3;
        out.push((triple >> 16) as u8);
        if chunk.len() > 2 {
            out.push((triple >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(triple as u8);
        }
    }
    Some(out)
}

/// A mailbox argument: bare when it is a plain atom, quoted-string when it
/// carries characters an atom cannot (spaces, quotes, brackets).
#[doc(hidden)]
pub fn quoted_or_bare(mailbox: &str) -> String {
    let bare = !mailbox.is_empty()
        && mailbox.bytes().all(|byte| {
            // IMAP atom specials plus the quote and backslash we escape.
            !matches!(
                byte,
                b' ' | b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']' | b'\r' | b'\n'
            ) && byte > 0x20
                && byte < 0x7f
        });
    if bare {
        mailbox.to_string()
    } else {
        format!("\"{}\"", escape_quoted(mailbox))
    }
}

/// Escape a quoted-string body: backslash and quote get a backslash first.
fn escape_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// The wire form of a [`SearchQuery`], validated before anything is sent:
/// CR/LF can never reach a command line through a search text. Multiple
/// date keys are space-separated, which RFC 3501 reads as an implicit AND.
#[doc(hidden)]
pub fn search_criteria(query: &SearchQuery<'_>) -> Result<String, ImapError> {
    match query {
        SearchQuery::All => Ok("ALL".to_string()),
        SearchQuery::Since(date) => {
            validate_search_date(date, "SINCE date (dd-Mon-yyyy)")?;
            Ok(format!("SINCE {date}"))
        }
        SearchQuery::Before(date) => {
            validate_search_date(date, "BEFORE date (dd-Mon-yyyy)")?;
            Ok(format!("BEFORE {date}"))
        }
        SearchQuery::On(date) => {
            validate_search_date(date, "ON date (dd-Mon-yyyy)")?;
            Ok(format!("ON {date}"))
        }
        SearchQuery::DateRange { since, before } => {
            let mut criteria = String::new();
            if let Some(date) = since {
                validate_search_date(date, "SINCE date (dd-Mon-yyyy)")?;
                criteria.push_str(&format!("SINCE {date}"));
            }
            if let Some(date) = before {
                validate_search_date(date, "BEFORE date (dd-Mon-yyyy)")?;
                if !criteria.is_empty() {
                    criteria.push(' ');
                }
                criteria.push_str(&format!("BEFORE {date}"));
            }
            if criteria.is_empty() {
                return Err(ImapError::InvalidInput(
                    "date range needs a SINCE or BEFORE date",
                ));
            }
            Ok(criteria)
        }
        SearchQuery::From(text) => text_criterion("FROM", text),
        SearchQuery::Subject(text) => text_criterion("SUBJECT", text),
        SearchQuery::To(text) => text_criterion("TO", text),
        SearchQuery::Cc(text) => text_criterion("CC", text),
        SearchQuery::Bcc(text) => text_criterion("BCC", text),
        SearchQuery::Body(text) => text_criterion("BODY", text),
        SearchQuery::Text(text) => text_criterion("TEXT", text),
        SearchQuery::Header(field, text) => {
            validate_header_field(field)?;
            validate_search_text(text)?;
            Ok(format!("HEADER {field} \"{}\"", escape_quoted(text)))
        }
        SearchQuery::Or(criteria) => {
            if criteria.is_empty() || criteria.len() > MAX_OR_CRITERIA {
                return Err(ImapError::InvalidInput("OR criteria count (1..=1000)"));
            }
            // `OR` takes exactly two operands, so fold pairwise:
            // `OR (OR (a) (b)) (c)`. Parentheses keep each operand a
            // single search key however compound it already is.
            let mut iter = criteria.iter();
            let first = iter.next().expect("count checked above");
            let mut combined = search_criteria(first)?;
            for next in iter {
                let encoded = search_criteria(next)?;
                combined = format!("OR ({combined}) ({encoded})");
            }
            Ok(combined)
        }
    }
}

/// One `<KEY> "<text>"` criterion, validated like every other search text.
fn text_criterion(key: &'static str, text: &str) -> Result<String, ImapError> {
    validate_search_text(text)?;
    Ok(format!("{key} \"{}\"", escape_quoted(text)))
}

/// A `HEADER` field name goes on the wire bare, so it must be a printable
/// token an atom can carry: no spaces, controls, quotes, brackets or the
/// colon that separates a field name from its value.
fn validate_header_field(field: &str) -> Result<(), ImapError> {
    let ok = !field.is_empty()
        && field.len() <= MAX_HEADER_FIELD_BYTES
        && field.bytes().all(|byte| {
            (0x21..=0x7e).contains(&byte)
                && !matches!(
                    byte,
                    b'(' | b')' | b'%' | b'*' | b'"' | b'\\' | b'[' | b']' | b'{' | b'}' | b':'
                )
        });
    if ok {
        Ok(())
    } else {
        Err(ImapError::InvalidInput("HEADER field name"))
    }
}

fn validate_search_text(text: &str) -> Result<(), ImapError> {
    if text.is_empty()
        || text.len() > 4096
        || text.contains('\r')
        || text.contains('\n')
        || text.contains('\0')
    {
        return Err(ImapError::InvalidInput("search text"));
    }
    Ok(())
}

/// A `dd-Mon-yyyy` search date (RFC 3501 §6.4.4): two digits, an English
/// three-letter month (any case), four digits, and a day that exists in
/// that month of that year. Regional or numeric forms are refused, so a
/// malformed date can never reach the wire as a different search.
fn validate_search_date(date: &str, what: &'static str) -> Result<(), ImapError> {
    let bytes = date.as_bytes();
    let invalid = || ImapError::InvalidInput(what);
    if bytes.len() != 11 || bytes.get(2) != Some(&b'-') || bytes.get(6) != Some(&b'-') {
        return Err(invalid());
    }
    let digits = |range: std::ops::Range<usize>| -> Result<u32, ImapError> {
        let mut value: u32 = 0;
        for &byte in &bytes[range] {
            if !byte.is_ascii_digit() {
                return Err(invalid());
            }
            value = value * 10 + u32::from(byte - b'0');
        }
        Ok(value)
    };
    let day = digits(0..2)?;
    let year = digits(7..11)?;
    let month_text = date.get(3..6).ok_or_else(invalid)?;
    if !month_text.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(invalid());
    }
    let month = match month_text.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return Err(invalid()),
    };
    if year == 0 || day == 0 || day > days_in_month(year, month) {
        return Err(invalid());
    }
    Ok(())
}

/// Days in `month` (1-12) of `year`, Gregorian leap rule.
fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Net `(` minus `)` in a protocol line, for tracking an open FETCH reply.
fn paren_delta(line: &str) -> i64 {
    line.bytes().fold(0i64, |depth, byte| match byte {
        b'(' => depth + 1,
        b')' => depth - 1,
        _ => depth,
    })
}

/// The `{n}` of a literal announcement at the end of a FETCH-shaped line,
/// if the line carries one. Anything else ending in a brace group (a
/// greeting, a quoted mailbox named `{3}`) is not a literal to us.
#[doc(hidden)]
pub fn parse_literal_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_end();
    if !trimmed.ends_with('}') {
        return None;
    }
    let open = trimmed.rfind('{')?;
    let inside = &trimmed[open + 1..trimmed.len() - 1];
    if inside.is_empty() || inside.len() > 10 || !inside.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !(trimmed.contains("BODY[") || trimmed.starts_with("* ")) {
        return None;
    }
    inside.parse::<usize>().ok()
}

/// `* 12 EXISTS` / `* 0 RECENT` as a count.
#[doc(hidden)]
pub fn parse_count(line: &str, keyword: &str) -> Option<u32> {
    let mut words = line.split_whitespace();
    if words.next()? != "*" {
        return None;
    }
    let count: u32 = words.next()?.parse().ok()?;
    if words.next() == Some(keyword) {
        Some(count)
    } else {
        None
    }
}

/// The `UID n` of a FETCH prefix line.
#[doc(hidden)]
pub fn parse_uid_in_fetch(line: &str) -> Option<u32> {
    let upper = line.to_ascii_uppercase();
    let index = upper.find("UID ")?;
    let rest = &line[index + 4..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

#[doc(hidden)]
pub fn extract_bracket_u32(line: &str, key: &str) -> Option<u32> {
    let pattern = format!("[{key} ");
    let index = line.find(&pattern)?;
    let rest = &line[index + pattern.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// The mailbox of a `* LIST ...` line: its last token, quoted or bare.
/// Quoted-string escapes (`\"` and `\\`) are decoded.
#[doc(hidden)]
pub fn last_token(line: &str) -> Option<String> {
    let trimmed = line.trim_end();
    let mut token_start = None;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, ch) in trimmed.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch.is_whitespace() {
            token_start = None;
        } else {
            if token_start.is_none() {
                token_start = Some(index);
            }
            if ch == '"' {
                in_quotes = true;
            }
        }
    }
    let raw = &trimmed[token_start?..];
    let Some(inner) = raw.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) else {
        return Some(raw.to_string());
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            } else {
                out.push('\\');
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}
