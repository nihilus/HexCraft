//! Remote evidence access over the network (NBD).
//!
//! [`NbdClient`] is a read-only client for the Network Block Device protocol,
//! the open and documented way to reach a disk image or a physical disk
//! exported by another machine: a portable substitute for a proprietary
//! remote agent such as F-Response. It performs the fixed newstyle handshake,
//! negotiates an export with `NBD_OPT_GO` (falling back to
//! `NBD_OPT_EXPORT_NAME`), can list exports with `NBD_OPT_LIST`, and then
//! issues bounded `NBD_CMD_READ` requests, accepting both simple and
//! structured replies.
//!
//! Everything the server sends is untrusted: lengths and offsets are
//! bounds-checked before they are used, string lengths, option counts and
//! reply chunk counts are capped, and hostile input becomes an [`NbdError`],
//! never a panic or an unbounded allocation. The client never writes to the
//! export.

use std::fmt;
use std::io::{self, Read, Write};

/// Most bytes one [`NbdClient::read_at`] call requests from the server.
///
/// A larger buffer is served up to this many bytes and the caller continues at
/// the next offset. It also caps the server's advertised maximum block size.
pub const MAX_READ_BYTES: usize = 32 * 1024 * 1024;

/// Sector size reported when the server advertises no usable block size.
pub const DEFAULT_SECTOR_SIZE: u32 = 512;

/// Longest export name accepted, for connecting and for listed exports.
pub const MAX_EXPORT_NAME_BYTES: usize = 4096;

/// Most exports one [`list_exports`] call returns.
pub const MAX_LIST_EXPORTS: usize = 1024;

/// Most option replies accepted for one negotiation option.
const MAX_NEGOTIATION_REPLIES: usize = 64;

/// Most bytes accepted in one option reply payload.
const MAX_OPTION_REPLY_BYTES: usize = 64 * 1024;

/// Most structured reply chunks accepted for one read request.
const MAX_REPLY_CHUNKS: usize = 1024;

/// Most bytes a reply chunk may carry beyond the requested data: chunk
/// headers, error messages and unknown chunk types.
const MAX_REPLY_OVERHEAD: usize = 128 * 1024;

// Server greeting.
const NBD_MAGIC: u64 = 0x4e42_444d_4147_4943;
const NBD_OPTS_MAGIC: u64 = 0x4948_4156_454f_5054;

// Handshake flags.
const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1;
const NBD_FLAG_NO_ZEROES: u16 = 2;
const NBD_FLAG_C_FIXED_NEWSTYLE: u32 = 1;
const NBD_FLAG_C_NO_ZEROES: u32 = 2;

// Option negotiation.
const NBD_OPT_EXPORT_NAME: u32 = 1;
const NBD_OPT_ABORT: u32 = 2;
const NBD_OPT_LIST: u32 = 3;
const NBD_OPT_GO: u32 = 7;
const NBD_OPT_STRUCTURED_REPLY: u32 = 8;
const NBD_REP_MAGIC: u64 = 0x0003_e889_0455_65a9;
const NBD_REP_ACK: u32 = 1;
const NBD_REP_SERVER: u32 = 2;
const NBD_REP_INFO: u32 = 3;
const NBD_REP_ERR_UNSUP: u32 = 0x8000_0001;
const NBD_REP_FLAG_ERROR: u32 = 0x8000_0000;
const NBD_INFO_EXPORT: u16 = 0;
const NBD_INFO_NAME: u16 = 1;
const NBD_INFO_DESCRIPTION: u16 = 2;
const NBD_INFO_BLOCK_SIZE: u16 = 3;

// Transmission flags.
const NBD_FLAG_HAS_FLAGS: u16 = 1;
const NBD_FLAG_READ_ONLY: u16 = 2;

// Transmission phase.
const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;
const NBD_STRUCTURED_REPLY_MAGIC: u32 = 0x668e_33ef;
const NBD_CMD_READ: u16 = 0;
const NBD_CMD_DISC: u16 = 2;
const NBD_REPLY_FLAG_DONE: u16 = 1;
const NBD_REPLY_TYPE_OFFSET_DATA: u16 = 1;
const NBD_REPLY_TYPE_OFFSET_HOLE: u16 = 2;
const NBD_REPLY_TYPE_ERROR: u16 = 0x8001;
const NBD_REPLY_TYPE_ERROR_OFFSET: u16 = 0x8002;

// Transmission error codes.
const NBD_EPERM: u32 = 1;
const NBD_EIO: u32 = 5;
const NBD_ENOMEM: u32 = 12;
const NBD_EINVAL: u32 = 22;
const NBD_ENOSPC: u32 = 28;
const NBD_EOVERFLOW: u32 = 75;
const NBD_ENOTSUP: u32 = 95;
const NBD_ESHUTDOWN: u32 = 108;

/// Why an NBD operation failed.
#[derive(Debug)]
pub enum NbdError {
    /// The stream failed.
    Io(io::Error),
    /// The stream ended in the middle of a message.
    Truncated,
    /// The server greeting is not NBDMAGIC/IHAVEOPT.
    BadGreeting,
    /// The server does not offer the fixed newstyle handshake.
    MissingFixedNewstyle(u16),
    /// An export name is longer than accepted.
    ExportNameTooLong { length: usize, limit: usize },
    /// An outgoing option payload does not fit the protocol's length field.
    PayloadTooLong(usize),
    /// An option reply starts with the wrong magic.
    BadOptionMagic(u64),
    /// An option reply names an option that was not asked.
    OptionMismatch { expected: u32, received: u32 },
    /// An option reply payload is larger than accepted.
    ReplyTooLarge { length: u32, limit: usize },
    /// An option reply type the client does not handle.
    UnknownReply { option: u32, reply: u32 },
    /// The server refused an option.
    OptionRefused { option: u32, reply: u32 },
    /// The server accepted the export negotiation without describing it.
    MissingExportInfo,
    /// The server's block size constraints are inconsistent.
    InvalidBlockSize {
        minimum: u32,
        preferred: u32,
        maximum: u32,
    },
    /// A negotiation sent more replies than accepted.
    TooManyReplies(usize),
    /// A listed export count would exceed the cap.
    TooManyExports(usize),
    /// A transmission reply starts with the wrong magic.
    BadReplyMagic(u32),
    /// A reply carries a handle that was not sent.
    HandleMismatch { expected: u64, received: u64 },
    /// The server failed the request.
    ServerError { code: u32, message: Option<String> },
    /// A write was refused: this client is read-only.
    ReadOnly,
    /// The client was disconnected already.
    Disconnected,
    /// One read was answered with more chunks than accepted.
    TooManyChunks(usize),
    /// A structured reply chunk covers bytes outside the request.
    ReplyOutOfRange { offset: u64, length: usize },
    /// A reply delivered fewer bytes than the request asked for.
    ShortReply { wanted: usize, delivered: usize },
    /// A reply is malformed for its type.
    MalformedReply(&'static str),
}

impl fmt::Display for NbdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Truncated => {
                f.write_str("the server closed the connection in the middle of a message")
            }
            Self::BadGreeting => f.write_str("the server did not send the NBD newstyle greeting"),
            Self::MissingFixedNewstyle(flags) => {
                write!(
                    f,
                    "the server handshake flags {flags:#06x} lack fixed newstyle"
                )
            }
            Self::ExportNameTooLong { length, limit } => {
                write!(
                    f,
                    "the export name is {length} bytes, over the {limit}-byte limit"
                )
            }
            Self::PayloadTooLong(length) => {
                write!(
                    f,
                    "an option payload of {length} bytes does not fit the protocol"
                )
            }
            Self::BadOptionMagic(magic) => {
                write!(
                    f,
                    "the option reply magic {magic:#x} is not the NBD option reply magic"
                )
            }
            Self::OptionMismatch { expected, received } => {
                write!(
                    f,
                    "the server replied to option {received}, expected {expected}"
                )
            }
            Self::ReplyTooLarge { length, limit } => write!(
                f,
                "the server announced {length} bytes of reply data, over the {limit}-byte limit"
            ),
            Self::UnknownReply { option, reply } => write!(
                f,
                "the server sent reply {reply:#x} for option {option}, which the client does not handle"
            ),
            Self::OptionRefused { option, reply } => {
                write!(
                    f,
                    "the server refused option {option} with reply {reply:#x}"
                )
            }
            Self::MissingExportInfo => f.write_str(
                "the server accepted the export negotiation without describing the export",
            ),
            Self::InvalidBlockSize {
                minimum,
                preferred,
                maximum,
            } => write!(
                f,
                "the server block sizes are inconsistent: minimum {minimum}, preferred {preferred}, maximum {maximum}"
            ),
            Self::TooManyReplies(limit) => {
                write!(
                    f,
                    "the server sent more than {limit} option replies for one option"
                )
            }
            Self::TooManyExports(limit) => {
                write!(f, "the server lists more than {limit} exports")
            }
            Self::BadReplyMagic(magic) => {
                write!(f, "the reply magic {magic:#010x} is not an NBD reply magic")
            }
            Self::HandleMismatch { expected, received } => {
                write!(
                    f,
                    "the server replied with handle {received}, expected {expected}"
                )
            }
            Self::ServerError { code, message } => {
                write!(
                    f,
                    "the server failed the request: {} ({code})",
                    error_name(*code)
                )?;
                if let Some(message) = message {
                    write!(f, ": {message}")?;
                }
                Ok(())
            }
            Self::ReadOnly => f.write_str("this client is read-only"),
            Self::Disconnected => f.write_str("the connection was disconnected"),
            Self::TooManyChunks(limit) => {
                write!(
                    f,
                    "the server sent more than {limit} structured reply chunks for one read"
                )
            }
            Self::ReplyOutOfRange { offset, length } => write!(
                f,
                "a {length}-byte reply chunk at offset {offset} is outside the request"
            ),
            Self::ShortReply { wanted, delivered } => {
                write!(f, "the reply delivered {delivered} of {wanted} bytes")
            }
            Self::MalformedReply(reason) => write!(f, "malformed reply: {reason}"),
        }
    }
}

impl std::error::Error for NbdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for NbdError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// The NBD name of an error code, for messages.
fn error_name(code: u32) -> &'static str {
    match code {
        NBD_EPERM => "NBD_EPERM",
        NBD_EIO => "NBD_EIO",
        NBD_ENOMEM => "NBD_ENOMEM",
        NBD_EINVAL => "NBD_EINVAL",
        NBD_ENOSPC => "NBD_ENOSPC",
        NBD_EOVERFLOW => "NBD_EOVERFLOW",
        NBD_ENOTSUP => "NBD_ENOTSUP",
        NBD_ESHUTDOWN => "NBD_ESHUTDOWN",
        _ => "unknown NBD error",
    }
}

/// One export a server offers, as returned by [`list_exports`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NbdExport {
    /// The export name to pass to [`NbdClient::connect`].
    pub name: String,
    /// The server's description, when it sends one.
    pub description: Option<String>,
}

/// A read-only NBD client over any stream that reads and writes.
///
/// Writes are refused: the client only issues `NBD_CMD_READ` (and
/// `NBD_CMD_DISC` on [`disconnect`](NbdClient::disconnect)).
pub struct NbdClient<S> {
    stream: S,
    size: u64,
    sector_size: u32,
    read_only: bool,
    max_request: usize,
    next_handle: u64,
    disconnected: bool,
}

impl<S> NbdClient<S> {
    /// The export size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The sector size: the server's minimum block size when it is at least
    /// 512, otherwise [`DEFAULT_SECTOR_SIZE`].
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Whether the server marked the export read-only.
    ///
    /// The client never writes to the export whatever this reports.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
}

impl<S: Read + Write> NbdClient<S> {
    /// Open an export on a connected stream.
    ///
    /// `export` is the export name; the empty string asks for the server's
    /// default export. The stream is usually a `TcpStream` to the server's
    /// port, but any `Read + Write` works.
    pub fn connect(mut stream: S, export: &str) -> Result<NbdClient<S>, NbdError> {
        if export.len() > MAX_EXPORT_NAME_BYTES {
            return Err(NbdError::ExportNameTooLong {
                length: export.len(),
                limit: MAX_EXPORT_NAME_BYTES,
            });
        }
        let handshake = Handshake::start(&mut stream)?;
        negotiate_structured_replies(&mut stream)?;
        let info = match negotiate_go(&mut stream, export)? {
            Some(info) => info,
            None => negotiate_export_name(&mut stream, export, handshake.no_zeroes)?,
        };
        let sector_size = match info.block {
            Some(block) if block.minimum >= DEFAULT_SECTOR_SIZE => block.minimum,
            _ => DEFAULT_SECTOR_SIZE,
        };
        let max_request = match info.block {
            Some(block) if block.maximum != 0 => (block.maximum as usize).min(MAX_READ_BYTES),
            _ => MAX_READ_BYTES,
        };
        let read_only =
            info.flags & NBD_FLAG_HAS_FLAGS != 0 && info.flags & NBD_FLAG_READ_ONLY != 0;
        Ok(NbdClient {
            stream,
            size: info.size,
            sector_size,
            read_only,
            max_request,
            next_handle: 1,
            disconnected: false,
        })
    }

    /// Read up to `buffer.len()` bytes at `offset`.
    ///
    /// Returns a short count at the end of the export, when the buffer is
    /// larger than [`MAX_READ_BYTES`], or when the server's maximum block size
    /// is smaller; the caller continues at `offset + count`. Returns zero at
    /// or past the end of the export, and fills the buffer completely within
    /// the export or returns an error.
    pub fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, NbdError> {
        if self.disconnected {
            return Err(NbdError::Disconnected);
        }
        if offset >= self.size {
            return Ok(0);
        }
        let available = self.size - offset;
        let wanted = (buffer.len() as u64)
            .min(available)
            .min(self.max_request as u64);
        let length = wanted as usize;
        if length == 0 {
            return Ok(0);
        }
        let handle = self.take_handle();
        self.send_request(NBD_CMD_READ, handle, offset, length as u32)?;
        self.read_reply(handle, offset, &mut buffer[..length])?;
        Ok(length)
    }

    /// Refuse a write: this client is read-only.
    ///
    /// The request is never sent, so the server cannot be changed through it.
    pub fn write_at(&mut self, _offset: u64, _data: &[u8]) -> Result<(), NbdError> {
        Err(NbdError::ReadOnly)
    }

    /// Send `NBD_CMD_DISC` and end the session.
    ///
    /// The server closes the connection and sends no reply. Calling this on a
    /// disconnected client does nothing, so it is safe to repeat.
    pub fn disconnect(&mut self) -> Result<(), NbdError> {
        if self.disconnected {
            return Ok(());
        }
        let handle = self.take_handle();
        self.send_request(NBD_CMD_DISC, handle, 0, 0)?;
        self.disconnected = true;
        Ok(())
    }

    fn take_handle(&mut self) -> u64 {
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1);
        handle
    }

    fn send_request(
        &mut self,
        kind: u16,
        handle: u64,
        offset: u64,
        length: u32,
    ) -> Result<(), NbdError> {
        let mut header = Vec::with_capacity(28);
        header.extend_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        header.extend_from_slice(&0u16.to_be_bytes()); // command flags
        header.extend_from_slice(&kind.to_be_bytes());
        header.extend_from_slice(&handle.to_be_bytes());
        header.extend_from_slice(&offset.to_be_bytes());
        header.extend_from_slice(&length.to_be_bytes());
        write_bytes(&mut self.stream, &header)
    }

    /// Read one reply for `handle`, filling `buffer`.
    ///
    /// A simple reply carries the whole buffer. A structured reply is a
    /// sequence of chunks until one sets `NBD_REPLY_FLAG_DONE`; data and hole
    /// chunks must stay inside the request, and the chunks must cover it.
    fn read_reply(&mut self, handle: u64, offset: u64, buffer: &mut [u8]) -> Result<(), NbdError> {
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut pending_error: Option<NbdError> = None;
        let mut chunks = 0usize;
        loop {
            chunks += 1;
            if chunks > MAX_REPLY_CHUNKS {
                return Err(NbdError::TooManyChunks(MAX_REPLY_CHUNKS));
            }
            let magic = read_u32(&mut self.stream)?;
            match magic {
                NBD_SIMPLE_REPLY_MAGIC => {
                    if chunks > 1 {
                        return Err(NbdError::MalformedReply(
                            "a simple reply after a structured chunk",
                        ));
                    }
                    let code = read_u32(&mut self.stream)?;
                    let received = read_u64(&mut self.stream)?;
                    if received != handle {
                        return Err(NbdError::HandleMismatch {
                            expected: handle,
                            received,
                        });
                    }
                    if code != 0 {
                        return Err(NbdError::ServerError {
                            code,
                            message: None,
                        });
                    }
                    read_exact(&mut self.stream, buffer)?;
                    return Ok(());
                }
                NBD_STRUCTURED_REPLY_MAGIC => {
                    let flags = read_u16(&mut self.stream)?;
                    let kind = read_u16(&mut self.stream)?;
                    let received = read_u64(&mut self.stream)?;
                    if received != handle {
                        return Err(NbdError::HandleMismatch {
                            expected: handle,
                            received,
                        });
                    }
                    let length = read_u32(&mut self.stream)?;
                    let limit = buffer.len().saturating_add(MAX_REPLY_OVERHEAD);
                    if length as usize > limit {
                        return Err(NbdError::ReplyTooLarge { length, limit });
                    }
                    let mut payload = vec![0u8; length as usize];
                    read_exact(&mut self.stream, &mut payload)?;
                    match kind {
                        NBD_REPLY_TYPE_OFFSET_DATA => {
                            let chunk_offset = be_u64_at(&payload, 0).ok_or(
                                NbdError::MalformedReply("an offset/data chunk without its offset"),
                            )?;
                            let data = payload.get(8..).unwrap_or_default();
                            let (start, end) =
                                chunk_range(offset, buffer.len(), chunk_offset, data.len())?;
                            buffer[start..end].copy_from_slice(data);
                            ranges.push((start, end));
                        }
                        NBD_REPLY_TYPE_OFFSET_HOLE => {
                            if payload.len() != 12 {
                                return Err(NbdError::MalformedReply(
                                    "an offset/hole chunk of the wrong length",
                                ));
                            }
                            let chunk_offset = be_u64_at(&payload, 0).ok_or(
                                NbdError::MalformedReply("an offset/hole chunk without its offset"),
                            )?;
                            let hole = be_u32_at(&payload, 8).ok_or(NbdError::MalformedReply(
                                "an offset/hole chunk without its length",
                            ))? as usize;
                            let (start, end) =
                                chunk_range(offset, buffer.len(), chunk_offset, hole)?;
                            buffer[start..end].fill(0);
                            ranges.push((start, end));
                        }
                        NBD_REPLY_TYPE_ERROR | NBD_REPLY_TYPE_ERROR_OFFSET => {
                            let error = parse_error_chunk(kind, &payload)?;
                            if pending_error.is_none() {
                                pending_error = Some(error);
                            }
                        }
                        _ => {}
                    }
                    if flags & NBD_REPLY_FLAG_DONE != 0 {
                        if let Some(error) = pending_error {
                            return Err(error);
                        }
                        break;
                    }
                }
                other => return Err(NbdError::BadReplyMagic(other)),
            }
        }
        ranges.sort_unstable();
        let mut delivered = 0usize;
        for (start, end) in ranges {
            if start > delivered {
                break;
            }
            delivered = delivered.max(end);
        }
        if delivered < buffer.len() {
            return Err(NbdError::ShortReply {
                wanted: buffer.len(),
                delivered,
            });
        }
        Ok(())
    }
}

/// List the exports a server offers.
///
/// Performs the newstyle handshake, sends `NBD_OPT_LIST`, and ends the
/// negotiation with `NBD_OPT_ABORT`; the server closes the stream afterwards.
pub fn list_exports<S: Read + Write>(stream: &mut S) -> Result<Vec<NbdExport>, NbdError> {
    Handshake::start(stream)?;
    send_option(stream, NBD_OPT_LIST, &[])?;
    let mut exports = Vec::new();
    loop {
        let reply = read_option_reply(stream)?;
        if reply.option != NBD_OPT_LIST {
            return Err(NbdError::OptionMismatch {
                expected: NBD_OPT_LIST,
                received: reply.option,
            });
        }
        if reply.reply & NBD_REP_FLAG_ERROR != 0 {
            return Err(NbdError::OptionRefused {
                option: NBD_OPT_LIST,
                reply: reply.reply,
            });
        }
        match reply.reply {
            NBD_REP_ACK => break,
            NBD_REP_SERVER => {
                if exports.len() >= MAX_LIST_EXPORTS {
                    return Err(NbdError::TooManyExports(MAX_LIST_EXPORTS));
                }
                exports.push(parse_export(&reply.payload)?);
            }
            other => {
                return Err(NbdError::UnknownReply {
                    option: NBD_OPT_LIST,
                    reply: other,
                });
            }
        }
    }
    send_option(stream, NBD_OPT_ABORT, &[])?;
    let reply = read_option_reply(stream)?;
    if reply.option != NBD_OPT_ABORT {
        return Err(NbdError::OptionMismatch {
            expected: NBD_OPT_ABORT,
            received: reply.option,
        });
    }
    if reply.reply != NBD_REP_ACK {
        return Err(NbdError::UnknownReply {
            option: NBD_OPT_ABORT,
            reply: reply.reply,
        });
    }
    Ok(exports)
}

/// What the server greeting negotiated.
struct Handshake {
    /// The server promised not to pad the `NBD_OPT_EXPORT_NAME` reply.
    no_zeroes: bool,
}

impl Handshake {
    fn start<S: Read + Write>(stream: &mut S) -> Result<Handshake, NbdError> {
        if read_u64(stream)? != NBD_MAGIC {
            return Err(NbdError::BadGreeting);
        }
        if read_u64(stream)? != NBD_OPTS_MAGIC {
            return Err(NbdError::BadGreeting);
        }
        let flags = read_u16(stream)?;
        if flags & NBD_FLAG_FIXED_NEWSTYLE == 0 {
            return Err(NbdError::MissingFixedNewstyle(flags));
        }
        let no_zeroes = flags & NBD_FLAG_NO_ZEROES != 0;
        let mut client_flags = NBD_FLAG_C_FIXED_NEWSTYLE;
        if no_zeroes {
            client_flags |= NBD_FLAG_C_NO_ZEROES;
        }
        write_bytes(stream, &client_flags.to_be_bytes())?;
        Ok(Handshake { no_zeroes })
    }
}

/// What the export negotiation learned.
#[derive(Default)]
struct ExportInfo {
    size: u64,
    flags: u16,
    block: Option<BlockSizes>,
    /// Whether an `NBD_INFO_EXPORT` reply was seen.
    described: bool,
}

impl ExportInfo {
    /// Apply one `NBD_REP_INFO` payload.
    fn apply(&mut self, payload: &[u8]) -> Result<(), NbdError> {
        let kind = be_u16_at(payload, 0)
            .ok_or(NbdError::MalformedReply("an info reply without its type"))?;
        let data = payload.get(2..).unwrap_or_default();
        match kind {
            NBD_INFO_EXPORT => {
                self.size = be_u64_at(data, 0)
                    .ok_or(NbdError::MalformedReply("a short export info reply"))?;
                self.flags = be_u16_at(data, 8)
                    .ok_or(NbdError::MalformedReply("a short export info reply"))?;
                self.described = true;
            }
            NBD_INFO_BLOCK_SIZE => {
                let minimum = be_u32_at(data, 0)
                    .ok_or(NbdError::MalformedReply("a short block size reply"))?;
                let preferred = be_u32_at(data, 4)
                    .ok_or(NbdError::MalformedReply("a short block size reply"))?;
                let maximum = be_u32_at(data, 8)
                    .ok_or(NbdError::MalformedReply("a short block size reply"))?;
                validate_block_sizes(minimum, preferred, maximum)?;
                self.block = Some(BlockSizes { minimum, maximum });
            }
            // Name and description are informational, and unknown info types
            // are ignored; their payloads were already capped.
            NBD_INFO_NAME | NBD_INFO_DESCRIPTION => {}
            _ => {}
        }
        Ok(())
    }
}

/// The block size constraints an export advertises that the client uses.
#[derive(Clone, Copy, Debug)]
struct BlockSizes {
    minimum: u32,
    maximum: u32,
}

/// Check that advertised block sizes are powers of two in ascending order.
fn validate_block_sizes(minimum: u32, preferred: u32, maximum: u32) -> Result<(), NbdError> {
    let invalid = NbdError::InvalidBlockSize {
        minimum,
        preferred,
        maximum,
    };
    if minimum == 0 || !minimum.is_power_of_two() {
        return Err(invalid);
    }
    if preferred != 0 && (!preferred.is_power_of_two() || preferred < minimum) {
        return Err(invalid);
    }
    if maximum != 0 && (!maximum.is_power_of_two() || maximum < preferred.max(minimum)) {
        return Err(invalid);
    }
    Ok(())
}

/// One option reply: the option it answers, its type and its payload.
struct OptionReply {
    option: u32,
    reply: u32,
    payload: Vec<u8>,
}

/// Ask the server for structured replies; a server that refuses is fine.
fn negotiate_structured_replies<S: Read + Write>(stream: &mut S) -> Result<(), NbdError> {
    send_option(stream, NBD_OPT_STRUCTURED_REPLY, &[])?;
    let reply = read_option_reply(stream)?;
    if reply.option != NBD_OPT_STRUCTURED_REPLY {
        return Err(NbdError::OptionMismatch {
            expected: NBD_OPT_STRUCTURED_REPLY,
            received: reply.option,
        });
    }
    if reply.reply == NBD_REP_ACK || reply.reply & NBD_REP_FLAG_ERROR != 0 {
        return Ok(());
    }
    Err(NbdError::UnknownReply {
        option: NBD_OPT_STRUCTURED_REPLY,
        reply: reply.reply,
    })
}

/// Negotiate an export with `NBD_OPT_GO`.
///
/// Returns `Ok(None)` when the server does not support the option, so the
/// caller can fall back to `NBD_OPT_EXPORT_NAME`.
fn negotiate_go<S: Read + Write>(
    stream: &mut S,
    export: &str,
) -> Result<Option<ExportInfo>, NbdError> {
    let name_length = u32::try_from(export.len()).map_err(|_| NbdError::ExportNameTooLong {
        length: export.len(),
        limit: MAX_EXPORT_NAME_BYTES,
    })?;
    let mut payload = Vec::with_capacity(export.len() + 8);
    payload.extend_from_slice(&name_length.to_be_bytes());
    payload.extend_from_slice(export.as_bytes());
    payload.extend_from_slice(&2u16.to_be_bytes());
    payload.extend_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
    payload.extend_from_slice(&NBD_INFO_BLOCK_SIZE.to_be_bytes());
    send_option(stream, NBD_OPT_GO, &payload)?;

    let mut info = ExportInfo::default();
    let mut replies = 0usize;
    loop {
        replies += 1;
        if replies > MAX_NEGOTIATION_REPLIES {
            return Err(NbdError::TooManyReplies(MAX_NEGOTIATION_REPLIES));
        }
        let reply = read_option_reply(stream)?;
        if reply.option != NBD_OPT_GO {
            return Err(NbdError::OptionMismatch {
                expected: NBD_OPT_GO,
                received: reply.option,
            });
        }
        if reply.reply & NBD_REP_FLAG_ERROR != 0 {
            if reply.reply == NBD_REP_ERR_UNSUP {
                return Ok(None);
            }
            return Err(NbdError::OptionRefused {
                option: NBD_OPT_GO,
                reply: reply.reply,
            });
        }
        match reply.reply {
            NBD_REP_ACK => break,
            NBD_REP_INFO => info.apply(&reply.payload)?,
            other => {
                return Err(NbdError::UnknownReply {
                    option: NBD_OPT_GO,
                    reply: other,
                });
            }
        }
    }
    if !info.described {
        return Err(NbdError::MissingExportInfo);
    }
    Ok(Some(info))
}

/// Negotiate an export with the older `NBD_OPT_EXPORT_NAME`.
fn negotiate_export_name<S: Read + Write>(
    stream: &mut S,
    export: &str,
    no_zeroes: bool,
) -> Result<ExportInfo, NbdError> {
    send_option(stream, NBD_OPT_EXPORT_NAME, export.as_bytes())?;
    let size = read_u64(stream)?;
    let flags = read_u16(stream)?;
    if !no_zeroes {
        let mut padding = [0u8; 124];
        read_exact(stream, &mut padding)?;
    }
    Ok(ExportInfo {
        size,
        flags,
        block: None,
        described: true,
    })
}

/// Parse the payload of one `NBD_REP_SERVER` reply.
fn parse_export(payload: &[u8]) -> Result<NbdExport, NbdError> {
    let name_length = be_u32_at(payload, 0).ok_or(NbdError::MalformedReply(
        "a listed export without its name length",
    ))? as usize;
    if name_length > MAX_EXPORT_NAME_BYTES {
        return Err(NbdError::ExportNameTooLong {
            length: name_length,
            limit: MAX_EXPORT_NAME_BYTES,
        });
    }
    let end = 4usize
        .checked_add(name_length)
        .ok_or(NbdError::MalformedReply(
            "a listed export with an overflowing name length",
        ))?;
    let name = payload.get(4..end).ok_or(NbdError::MalformedReply(
        "a listed export shorter than its name",
    ))?;
    let description = &payload[end..];
    Ok(NbdExport {
        name: String::from_utf8_lossy(name).into_owned(),
        description: if description.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(description).into_owned())
        },
    })
}

/// Send one option request: magic, option, payload length, payload.
fn send_option<S: Write>(stream: &mut S, option: u32, payload: &[u8]) -> Result<(), NbdError> {
    let length =
        u32::try_from(payload.len()).map_err(|_| NbdError::PayloadTooLong(payload.len()))?;
    let mut header = Vec::with_capacity(16);
    header.extend_from_slice(&NBD_OPTS_MAGIC.to_be_bytes());
    header.extend_from_slice(&option.to_be_bytes());
    header.extend_from_slice(&length.to_be_bytes());
    write_bytes(stream, &header)?;
    write_bytes(stream, payload)
}

/// Read one option reply, capping its payload.
fn read_option_reply<S: Read>(stream: &mut S) -> Result<OptionReply, NbdError> {
    let magic = read_u64(stream)?;
    if magic != NBD_REP_MAGIC {
        return Err(NbdError::BadOptionMagic(magic));
    }
    let option = read_u32(stream)?;
    let reply = read_u32(stream)?;
    let length = read_u32(stream)?;
    if length as usize > MAX_OPTION_REPLY_BYTES {
        return Err(NbdError::ReplyTooLarge {
            length,
            limit: MAX_OPTION_REPLY_BYTES,
        });
    }
    let mut payload = vec![0u8; length as usize];
    read_exact(stream, &mut payload)?;
    Ok(OptionReply {
        option,
        reply,
        payload,
    })
}

/// The range a structured chunk covers, relative to the request.
fn chunk_range(
    request_offset: u64,
    request_length: usize,
    chunk_offset: u64,
    chunk_length: usize,
) -> Result<(usize, usize), NbdError> {
    let out_of_range = || NbdError::ReplyOutOfRange {
        offset: chunk_offset,
        length: chunk_length,
    };
    let Some(relative) = chunk_offset.checked_sub(request_offset) else {
        return Err(out_of_range());
    };
    let start = usize::try_from(relative).map_err(|_| out_of_range())?;
    let end = start.checked_add(chunk_length).ok_or_else(out_of_range)?;
    if end > request_length {
        return Err(out_of_range());
    }
    Ok((start, end))
}

/// The error an `NBD_REPLY_TYPE_ERROR[_OFFSET]` chunk reports.
fn parse_error_chunk(kind: u16, payload: &[u8]) -> Result<NbdError, NbdError> {
    let code =
        be_u32_at(payload, 0).ok_or(NbdError::MalformedReply("an error chunk without its code"))?;
    let message_length = be_u16_at(payload, 4).ok_or(NbdError::MalformedReply(
        "an error chunk without its message length",
    ))? as usize;
    let message_end = 6usize
        .checked_add(message_length)
        .ok_or(NbdError::MalformedReply(
            "an error chunk with an overflowing message length",
        ))?;
    let message = payload.get(6..message_end).ok_or(NbdError::MalformedReply(
        "an error chunk shorter than its message",
    ))?;
    let mut message = String::from_utf8_lossy(message).into_owned();
    if kind == NBD_REPLY_TYPE_ERROR_OFFSET {
        let at = be_u64_at(payload, message_end).ok_or(NbdError::MalformedReply(
            "an error/offset chunk without its offset",
        ))?;
        message = format!("{message} (at offset {at})");
    }
    Ok(NbdError::ServerError {
        code,
        message: if message.is_empty() {
            None
        } else {
            Some(message)
        },
    })
}

fn read_exact(reader: &mut impl Read, buffer: &mut [u8]) -> Result<(), NbdError> {
    reader.read_exact(buffer).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            NbdError::Truncated
        } else {
            NbdError::Io(error)
        }
    })
}

fn read_u16(reader: &mut impl Read) -> Result<u16, NbdError> {
    let mut bytes = [0u8; 2];
    read_exact(reader, &mut bytes)?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_u32(reader: &mut impl Read) -> Result<u32, NbdError> {
    let mut bytes = [0u8; 4];
    read_exact(reader, &mut bytes)?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64(reader: &mut impl Read) -> Result<u64, NbdError> {
    let mut bytes = [0u8; 8];
    read_exact(reader, &mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

fn write_bytes(writer: &mut impl Write, bytes: &[u8]) -> Result<(), NbdError> {
    writer.write_all(bytes).map_err(NbdError::Io)?;
    writer.flush().map_err(NbdError::Io)
}

fn be_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let array: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(array))
}

fn be_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let array: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(array))
}

fn be_u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let array: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_be_bytes(array))
}
