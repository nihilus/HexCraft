//! AFF4 image containers.
//!
//! An AFF4 Standard container is a ZIP archive holding a
//! `container.description` Turtle document and data streams named
//! `aff4://<uuid>/<stream>`. The description names an `aff4:Image`, the stream
//! holding its bytes (usually an `aff4:Map`), the chunk size and count, the
//! compression method and the logical image size.
//!
//! [`Aff4::open`] parses the container, [`Aff4::images`] lists the images it
//! describes and [`Aff4::read`] reassembles one. [`Aff4Reader`] opens one
//! image for positional reads, decompressing only the Map chunks a read
//! touches. A Map stream is a sequence of entries
//! `[target offset: u64 BE][length: u32 BE][data]`, each chunk being stored,
//! zlib or raw deflate, bzip2 or Snappy compressed.
//!
//! An image is not capped by default: it may be as large as the media it
//! represents. [`Aff4Limits`] sets optional limits, a zero field meaning no
//! limit, and the allocation for one decompressed chunk always stays bounded.
//!
//! An encrypted stream (`aff4:EncryptedStream` with an
//! `aff4:PasswordWrappedKeyBag` reached through `aff4:keyBag`) is read with a
//! password: [`Aff4::open_with_password`] /
//! [`Aff4Reader::open_with_password`]. The bag's salt and iteration count feed
//! PBKDF2-HMAC-SHA256, whose output unwraps (RFC 3394) the volume encryption
//! key; each stored chunk is then AES-XTS-decrypted before decompression,
//! with the chunk's ordinal in its stored stream as the little-endian tweak.
//! Without a password an encrypted image reports
//! [`Aff4Error::PasswordRequired`]; a wrong one [`Aff4Error::WrongPassword`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use crate::inflate::{InflateError, inflate_with_limit};
use crate::luks::{aes_key_unwrap, aes_xts_decrypt, pbkdf2_hmac_sha256};
use crate::zip::{ZipArchive, ZipEntry, ZipError};

/// The largest `container.description` accepted, to bound a hostile archive.
const MAX_DESCRIPTION_SIZE: usize = 16 * 1024 * 1024;

/// The default limit on one image's logical size: 0, no limit.
///
/// [`Aff4Limits::max_image_size`] overrides it. A non-zero value bounds one
/// image, never the media as a whole.
pub const MAX_IMAGE_SIZE: u64 = 0;

/// The largest single decompressed chunk.
const MAX_CHUNK_SIZE: usize = 64 * 1024 * 1024;

/// Optional limits for opening an AFF4 container.
///
/// A zero field means no limit, which is the default: the media is read at its
/// full size. The per-structure bounds (one chunk, the chunk count, the
/// description, the image count) always apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aff4Limits {
    /// Largest logical image accepted, in bytes; 0 means no limit.
    pub max_image_size: u64,
    /// Largest ZIP entry holding a data or Map stream, in bytes; 0 means no
    /// limit.
    pub max_stream_size: u64,
}

impl Default for Aff4Limits {
    fn default() -> Self {
        Self {
            max_image_size: MAX_IMAGE_SIZE,
            max_stream_size: 0,
        }
    }
}

impl Aff4Limits {
    /// Whether `size` exceeds the configured image limit.
    fn image_exceeds(&self, size: u64) -> bool {
        self.max_image_size > 0 && size > self.max_image_size
    }
}

/// The most Map entries accepted from one stream.
const MAX_CHUNKS: u64 = 1_000_000;

/// The most RDF triples accepted from a description.
const MAX_TRIPLES: usize = 1_000_000;

/// The most `aff4:Image` objects listed.
const MAX_IMAGES: usize = 4096;

/// How many `aff4:dataStream` hops one image may take before it is a cycle.
const MAX_REFERENCE_DEPTH: usize = 16;

/// The most PBKDF2 iterations accepted from a key bag, so a hostile
/// container cannot spend unbounded time deriving a key. The reference
/// `PasswordWrappedKeyBag` uses 147256.
const MAX_PBKDF2_ITERATIONS: u64 = 10_000_000;

/// Shortest and longest key-bag salt accepted; the reference uses 16 bytes.
const MIN_SALT_SIZE: usize = 8;
const MAX_SALT_SIZE: usize = 64;

/// Largest wrapped key accepted; a 32-byte volume key wraps to 40 bytes.
const MAX_WRAPPED_KEY_SIZE: usize = 512;

/// Chunk size an encrypted plain stream uses when none is declared, the
/// `aff4:EncryptedStream` default in the reference implementation.
const DEFAULT_ENCRYPTION_CHUNK_SIZE: usize = 512;

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
const XSD_DOUBLE: &str = "http://www.w3.org/2001/XMLSchema#double";
const XSD_BOOLEAN: &str = "http://www.w3.org/2001/XMLSchema#boolean";

/// Everything that can stop an AFF4 container from being opened or read.
#[derive(Debug)]
pub enum Aff4Error {
    /// The container is not a readable ZIP archive.
    Zip(ZipError),
    /// No `container.description` entry exists.
    MissingDescription,
    /// Several `container.description` entries exist and none is exact.
    MultipleDescriptions,
    /// `container.description` is not valid UTF-8.
    DescriptionNotUtf8,
    /// The Turtle document is malformed.
    Turtle { line: usize, message: String },
    /// The description holds more triples than accepted.
    TooManyTriples(usize),
    /// A stream or image is larger than the reader accepts.
    TooLarge {
        what: &'static str,
        size: u64,
        limit: u64,
    },
    /// A Map stream holds more chunks than accepted.
    TooManyChunks(u64),
    /// An `aff4:Image` object is incomplete or has an invalid property.
    InvalidImage(String),
    /// A stream the description names is not in the container.
    MissingStream(String),
    /// A stream name matches more than one ZIP entry.
    AmbiguousStream(String),
    /// `aff4:dataStream` references form a cycle.
    Cycle(String),
    /// A Map stream is malformed.
    InvalidMap(String),
    /// A Map entry places a chunk outside the image.
    InvalidOffset { offset: u64, length: u64, size: u64 },
    /// A decompressed chunk disagrees with the declared chunk geometry.
    InvalidChunk(String),
    /// The compression method is not one the reader implements.
    UnsupportedCompression(String),
    /// The image is encrypted and no password was supplied.
    PasswordRequired,
    /// The password did not unwrap the key bag (RFC 3394 integrity).
    WrongPassword,
    /// The encryption/key-bag description is malformed or incomplete.
    InvalidEncryption(String),
    /// The encryption method or key-bag type is not implemented.
    UnsupportedEncryption(String),
    /// An encrypted chunk could not be decrypted.
    Decryption(String),
    /// A chunk could not be decompressed.
    Decompression(String),
    /// The data stream is shorter than the declared image.
    SizeMismatch { expected: u64, actual: u64 },
    /// The image does not belong to this container.
    UnknownImage(String),
    /// The output file could not be written.
    Io(std::io::Error),
}

impl fmt::Display for Aff4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zip(error) => write!(f, "ZIP container: {error}"),
            Self::MissingDescription => f.write_str("no container.description entry"),
            Self::MultipleDescriptions => {
                f.write_str("several container.description entries and no exact one")
            }
            Self::DescriptionNotUtf8 => f.write_str("container.description is not UTF-8"),
            Self::Turtle { line, message } => {
                write!(f, "container.description line {line}: {message}")
            }
            Self::TooManyTriples(count) => {
                write!(f, "the description has more than {count} triples")
            }
            Self::TooLarge { what, size, limit } => {
                write!(f, "the {what} is {size} bytes, over the {limit}-byte limit")
            }
            Self::TooManyChunks(count) => write!(f, "the Map stream has more than {count} chunks"),
            Self::InvalidImage(reason) => write!(f, "invalid aff4:Image: {reason}"),
            Self::MissingStream(stream) => write!(f, "the stream {stream} is not in the container"),
            Self::AmbiguousStream(stream) => {
                write!(f, "the stream {stream} matches several ZIP entries")
            }
            Self::Cycle(stream) => write!(f, "the stream references form a cycle at {stream}"),
            Self::InvalidMap(reason) => write!(f, "invalid Map stream: {reason}"),
            Self::InvalidOffset {
                offset,
                length,
                size,
            } => write!(
                f,
                "a {length}-byte chunk at offset {offset} does not fit the {size}-byte image"
            ),
            Self::InvalidChunk(reason) => write!(f, "invalid chunk: {reason}"),
            Self::UnsupportedCompression(method) => {
                write!(f, "unsupported compression method {method}")
            }
            Self::PasswordRequired => {
                f.write_str("the image is encrypted and no password was supplied")
            }
            Self::WrongPassword => f.write_str("the password does not unwrap the key bag"),
            Self::InvalidEncryption(reason) => {
                write!(f, "invalid encryption description: {reason}")
            }
            Self::UnsupportedEncryption(feature) => {
                write!(f, "unsupported encryption: {feature}")
            }
            Self::Decryption(reason) => write!(f, "cannot decrypt a chunk: {reason}"),
            Self::Decompression(reason) => write!(f, "cannot decompress a chunk: {reason}"),
            Self::SizeMismatch { expected, actual } => write!(
                f,
                "the data stream is {actual} bytes, shorter than the {expected}-byte image"
            ),
            Self::UnknownImage(urn) => write!(f, "the image {urn} is not in this container"),
            Self::Io(error) => write!(f, "I/O error: {error}"),
        }
    }
}

impl std::error::Error for Aff4Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Zip(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ZipError> for Aff4Error {
    fn from(error: ZipError) -> Self {
        Self::Zip(error)
    }
}

/// The compression applied to the chunks of an image stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Aff4Compression {
    /// Chunks hold the image bytes as they are.
    Stored,
    /// zlib (RFC 1950) or raw DEFLATE (RFC 1951).
    Deflate,
    /// bzip2.
    Bzip2,
    /// Raw Snappy block.
    Snappy,
    /// A method named by the description that the reader does not implement.
    Other(String),
}

impl fmt::Display for Aff4Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stored => f.write_str("stored"),
            Self::Deflate => f.write_str("deflate"),
            Self::Bzip2 => f.write_str("bzip2"),
            Self::Snappy => f.write_str("snappy"),
            Self::Other(method) => f.write_str(method),
        }
    }
}

/// A password-wrapped key bag: how the volume encryption key is wrapped.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EncryptionInfo {
    /// The key-bag object, when one is named.
    keybag: Option<String>,
    salt: Vec<u8>,
    iterations: u32,
    /// The PBKDF2 output size, which is also the wrap key size in bytes.
    key_size: usize,
    wrapped_key: Vec<u8>,
}

impl EncryptionInfo {
    /// Derive the wrap key from `password` and unwrap the volume key.
    ///
    /// PBKDF2-HMAC-SHA256 over the password bytes produces the RFC 3394
    /// wrap key; a failed integrity check is reported as a wrong password,
    /// as a tampered wrapped key gives the same failure.
    fn unlock(&self, password: &[u8]) -> Result<Vec<u8>, Aff4Error> {
        let mut kek = vec![0u8; self.key_size];
        pbkdf2_hmac_sha256(password, &self.salt, self.iterations, &mut kek)
            .map_err(|error| Aff4Error::InvalidEncryption(error.to_string()))?;
        let vek = aes_key_unwrap(&kek, &self.wrapped_key);
        for byte in kek.iter_mut() {
            *byte = 0;
        }
        let vek = vek.map_err(|_| Aff4Error::WrongPassword)?;
        if !matches!(vek.len(), 32 | 48 | 64) {
            return Err(Aff4Error::InvalidEncryption(format!(
                "the unwrapped volume key is {} bytes, not an AES-XTS key",
                vek.len()
            )));
        }
        Ok(vek)
    }
}

/// AES-XTS-decrypt one stored chunk in place, tweak = chunk ordinal.
fn decrypt_chunk(key: &[u8], chunk_index: u64, data: &mut [u8]) -> Result<(), Aff4Error> {
    if data.len() < 16 || !data.len().is_multiple_of(16) {
        return Err(Aff4Error::Decryption(format!(
            "an encrypted chunk is {} bytes, not a multiple of 16",
            data.len()
        )));
    }
    aes_xts_decrypt(key, chunk_index, data)
        .map_err(|error| Aff4Error::Decryption(error.to_string()))
}

/// Decrypt a copy of one stored chunk.
fn decrypt_chunk_copy(key: &[u8], chunk_index: u64, data: &[u8]) -> Result<Vec<u8>, Aff4Error> {
    let mut plain = data.to_vec();
    decrypt_chunk(key, chunk_index, &mut plain)?;
    Ok(plain)
}

/// Decrypt a plain encrypted stream, `unit` bytes (one chunk) at a time.
fn decrypt_stream_units(mut data: Vec<u8>, unit: usize, key: &[u8]) -> Result<Vec<u8>, Aff4Error> {
    if unit == 0 || !unit.is_multiple_of(16) {
        return Err(Aff4Error::InvalidEncryption(format!(
            "the encrypted chunk size {unit} is not a multiple of 16"
        )));
    }
    for (index, chunk) in data.chunks_mut(unit).enumerate() {
        decrypt_chunk(key, index as u64, chunk)?;
    }
    Ok(data)
}

/// One image described by the container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aff4Image {
    /// The image object's URN.
    pub urn: String,
    /// The logical image size, from `aff4:size` (0 when not declared).
    pub size: u64,
    /// The chunk size, from `aff4:chunkSize` (0 when not declared).
    pub chunk_size: u64,
    /// The chunk count, from `aff4:chunkCount` (0 when not declared).
    pub chunk_count: u64,
    /// The sector size, from `aff4:sectorSize` (0 when not declared).
    pub sector_size: u32,
    /// The compression of the stream's chunks.
    pub compression: Aff4Compression,
    /// The `aff4:dataStream` object.
    stream: String,
    /// The Map stream, when the data stream or the image names one.
    map: Option<String>,
    /// The password-wrapped key bag, when the image is encrypted.
    encryption: Option<EncryptionInfo>,
}

impl Aff4Image {
    /// Whether the image's chunks are encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.encryption.is_some()
    }
}

/// A summary of the triples in `container.description`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aff4Metadata {
    /// The declared prefix bindings, sorted by prefix.
    pub prefixes: Vec<(String, String)>,
    /// How many triples the description holds.
    pub triple_count: usize,
    /// The image URNs.
    pub images: Vec<String>,
    /// The data and Map stream URNs the description names.
    pub streams: Vec<String>,
}

/// An opened AFF4 container.
pub struct Aff4 {
    archive: ZipArchive,
    store: TurtleStore,
    images: Vec<Aff4Image>,
    limits: Aff4Limits,
    /// Unwrapped volume keys by image URN, for images opened with a password.
    keys: BTreeMap<String, Vec<u8>>,
}

impl Aff4 {
    /// Open an AFF4 container held in memory, with no size limits.
    ///
    /// An encrypted image is listed but not read: [`Aff4::read`] then reports
    /// [`Aff4Error::PasswordRequired`]. Use [`Aff4::open_with_password`].
    pub fn open(bytes: &[u8]) -> Result<Aff4, Aff4Error> {
        Self::open_with_limits(bytes, Aff4Limits::default())
    }

    /// [`Aff4::open`] with explicit limits.
    pub fn open_with_limits(bytes: &[u8], limits: Aff4Limits) -> Result<Aff4, Aff4Error> {
        Self::open_inner(bytes, limits, None)
    }

    /// Open an AFF4 container, unwrapping its key bags with `password`.
    ///
    /// An unencrypted container opens as without a password. A wrong
    /// password reports [`Aff4Error::WrongPassword`].
    pub fn open_with_password(bytes: &[u8], password: &[u8]) -> Result<Aff4, Aff4Error> {
        Self::open_inner(bytes, Aff4Limits::default(), Some(password))
    }

    /// [`Aff4::open_with_password`] with explicit limits.
    pub fn open_with_limits_and_password(
        bytes: &[u8],
        limits: Aff4Limits,
        password: &[u8],
    ) -> Result<Aff4, Aff4Error> {
        Self::open_inner(bytes, limits, Some(password))
    }

    fn open_inner(
        bytes: &[u8],
        limits: Aff4Limits,
        password: Option<&[u8]>,
    ) -> Result<Aff4, Aff4Error> {
        let archive = ZipArchive::parse(bytes)?;
        let entry = description_entry(&archive)?;
        let description = read_zip_entry(&archive, entry, MAX_DESCRIPTION_SIZE as u64)?;
        let text = std::str::from_utf8(&description).map_err(|_| Aff4Error::DescriptionNotUtf8)?;
        let store = TurtleParser::parse(text)?;
        let mut container = Aff4 {
            archive,
            store,
            images: Vec::new(),
            limits,
            keys: BTreeMap::new(),
        };
        container.images = container.collect_images()?;
        if let Some(password) = password {
            container.unlock_with_password(password)?;
        }
        Ok(container)
    }

    /// Unwrap every encrypted image's key bag with `password`.
    ///
    /// Unencrypted images are unaffected, so supplying a password for a
    /// container that needs none is not an error.
    pub fn unlock_with_password(&mut self, password: &[u8]) -> Result<(), Aff4Error> {
        let mut unlocked = Vec::new();
        for image in &self.images {
            if let Some(encryption) = &image.encryption {
                unlocked.push((image.urn.clone(), encryption.unlock(password)?));
            }
        }
        for (urn, key) in unlocked {
            self.keys.insert(urn, key);
        }
        Ok(())
    }

    /// The volume key for `image`: the stored one, or one unwrapped with
    /// `password`; `None` for an unencrypted image.
    fn encryption_key(
        &self,
        image: &Aff4Image,
        password: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, Aff4Error> {
        let Some(encryption) = &image.encryption else {
            return Ok(None);
        };
        if let Some(key) = self.keys.get(&image.urn) {
            return Ok(Some(key.clone()));
        }
        match password {
            Some(password) => Ok(Some(encryption.unlock(password)?)),
            None => Err(Aff4Error::PasswordRequired),
        }
    }

    /// The images the container describes.
    pub fn images(&self) -> Vec<Aff4Image> {
        self.images.clone()
    }

    /// Reassemble one image, as returned by [`Aff4::images`].
    ///
    /// The result is exactly `aff4:size` bytes for a Map stream, with holes
    /// zero-filled. It is bounded only by [`Aff4Limits::max_image_size`] when
    /// one is configured, and by memory: the allocation is fallible, so an
    /// impossible declared size is an error rather than an abort. Use
    /// [`Aff4Reader`] to read a large image without holding it all.
    pub fn read(&self, image: &Aff4Image) -> Result<Vec<u8>, Aff4Error> {
        let descriptor = self
            .images
            .iter()
            .find(|candidate| candidate.urn == image.urn)
            .ok_or_else(|| Aff4Error::UnknownImage(image.urn.clone()))?;
        let (stream, is_map) = self.resolve_stream(descriptor)?;
        let key = self.encryption_key(descriptor, None)?;
        if is_map {
            self.read_map(
                &stream,
                &descriptor.compression,
                descriptor.chunk_size,
                descriptor.chunk_count,
                descriptor.size,
                key.as_deref(),
            )
        } else {
            self.read_plain(
                &stream,
                &descriptor.compression,
                descriptor.chunk_size,
                descriptor.size,
                key.as_deref(),
            )
        }
    }

    /// A summary of the container's triples.
    pub fn metadata(&self) -> Aff4Metadata {
        let mut streams = Vec::new();
        for triple in &self.store.triples {
            let Some(_subject) = triple.subject.iri() else {
                continue;
            };
            match local_name(&triple.predicate) {
                "dataStream" | "map" => {
                    if let Some(stream) = triple.object.iri() {
                        push_unique(&mut streams, stream);
                    }
                }
                _ => {}
            }
        }
        Aff4Metadata {
            prefixes: self
                .store
                .prefixes
                .iter()
                .map(|(prefix, iri)| (prefix.clone(), iri.clone()))
                .collect(),
            triple_count: self.store.triples.len(),
            images: self.images.iter().map(|image| image.urn.clone()).collect(),
            streams,
        }
    }

    /// Follow `aff4:dataStream` from an image to the stream holding its bytes,
    /// and say whether that stream is a Map.
    fn resolve_stream(&self, image: &Aff4Image) -> Result<(String, bool), Aff4Error> {
        let mut current = image.stream.clone();
        let mut visited: Vec<String> = Vec::new();
        let mut is_map = image.map.is_some();
        for _ in 0..MAX_REFERENCE_DEPTH {
            if visited.iter().any(|seen| seen == &current) {
                return Err(Aff4Error::Cycle(current));
            }
            visited.push(current.clone());
            is_map |= self.store.is_type(&current, "Map");
            match self.entry_for(&current)? {
                Some(_) => return Ok((current, is_map)),
                None => match self.store.first_iri(&current, "dataStream") {
                    Some(next) => current = next.to_string(),
                    None => return Err(Aff4Error::MissingStream(current)),
                },
            }
        }
        Err(Aff4Error::Cycle(current))
    }

    /// Read a non-Map data stream.
    fn read_plain(
        &self,
        iri: &str,
        compression: &Aff4Compression,
        chunk_size: u64,
        size: u64,
        key: Option<&[u8]>,
    ) -> Result<Vec<u8>, Aff4Error> {
        let data = self.read_stream(iri)?;
        let data = match key {
            Some(key) => {
                let unit = if chunk_size > 0 {
                    usize::try_from(chunk_size).map_err(|_| Aff4Error::TooLarge {
                        what: "chunk size",
                        size: chunk_size,
                        limit: MAX_CHUNK_SIZE as u64,
                    })?
                } else {
                    DEFAULT_ENCRYPTION_CHUNK_SIZE
                };
                decrypt_stream_units(data, unit, key)?
            }
            None => data,
        };
        // The declared size is the most the image can need; a stream that
        // decodes shorter is rejected below, before anything is truncated.
        // Without a declared size only a configured image limit bounds it.
        let limit = if size > 0 {
            usize::try_from(size).map_err(|_| Aff4Error::TooLarge {
                what: "image",
                size,
                limit: usize::MAX as u64,
            })?
        } else if self.limits.max_image_size > 0 {
            usize::try_from(self.limits.max_image_size).unwrap_or(usize::MAX)
        } else {
            usize::MAX
        };
        let mut output = decompress(compression, &data, limit)?;
        if size > 0 {
            if (output.len() as u64) < size {
                return Err(Aff4Error::SizeMismatch {
                    expected: size,
                    actual: output.len() as u64,
                });
            }
            output.truncate(limit);
        }
        Ok(output)
    }

    /// Reassemble a Map stream: `[offset: u64 BE][length: u32 BE][data]`.
    fn read_map(
        &self,
        iri: &str,
        compression: &Aff4Compression,
        chunk_size: u64,
        chunk_count: u64,
        size: u64,
        key: Option<&[u8]>,
    ) -> Result<Vec<u8>, Aff4Error> {
        if self.limits.image_exceeds(size) {
            return Err(Aff4Error::TooLarge {
                what: "image",
                size,
                limit: self.limits.max_image_size,
            });
        }
        let map = self.read_stream(iri)?;
        MapIndex::parse(map, chunk_count, size)?.assemble(compression, chunk_size, size, key)
    }

    /// The bytes of a stream's ZIP entry, bounded by
    /// [`Aff4Limits::max_stream_size`] when one is configured.
    fn read_stream(&self, iri: &str) -> Result<Vec<u8>, Aff4Error> {
        let entry = self
            .entry_for(iri)?
            .ok_or_else(|| Aff4Error::MissingStream(iri.to_string()))?;
        read_zip_entry(&self.archive, entry, self.limits.max_stream_size)
    }

    /// The ZIP entry a stream URN names, if any.
    ///
    /// A URN may be stored verbatim as the entry name, or the entries may use
    /// the container's own UUID; the path after `aff4://<authority>/` is then
    /// matched against the entry names.
    fn entry_for(&self, iri: &str) -> Result<Option<&ZipEntry>, Aff4Error> {
        if let Some(entry) = self.archive.entry_by_name(iri)
            && !entry.is_directory()
        {
            return Ok(Some(entry));
        }
        let path = stream_path(iri);
        if path.is_empty() {
            return Ok(None);
        }
        let mut matches = self
            .archive
            .entries()
            .iter()
            .filter(|entry| !entry.is_directory() && entry_path_matches(&entry.name, path));
        let first = matches.next();
        if first.is_some() && matches.next().is_some() {
            return Err(Aff4Error::AmbiguousStream(iri.to_string()));
        }
        Ok(first)
    }

    fn collect_images(&self) -> Result<Vec<Aff4Image>, Aff4Error> {
        let mut urns = self.store.subjects_of_type("Image");
        urns.sort_unstable();
        urns.dedup();
        if urns.len() > MAX_IMAGES {
            return Err(Aff4Error::TooLarge {
                what: "image count",
                size: urns.len() as u64,
                limit: MAX_IMAGES as u64,
            });
        }
        urns.into_iter()
            .map(|urn| self.describe_image(urn))
            .collect()
    }

    fn describe_image(&self, urn: &str) -> Result<Aff4Image, Aff4Error> {
        let stream = self
            .store
            .first_iri(urn, "dataStream")
            .ok_or_else(|| Aff4Error::InvalidImage(format!("{urn} has no aff4:dataStream")))?;
        if stream == urn {
            return Err(Aff4Error::Cycle(urn.to_string()));
        }
        let map = if self.store.is_type(stream, "Map") {
            Some(stream.to_string())
        } else {
            self.store.first_iri(urn, "map").map(str::to_string)
        };
        let mut sources = vec![urn, stream];
        if let Some(map) = map.as_deref()
            && map != stream
        {
            sources.push(map);
        }
        let size = self.first_integer(&sources, "size")?.unwrap_or(0);
        let chunk_size = self.first_integer(&sources, "chunkSize")?.unwrap_or(0);
        let chunk_count = self.first_integer(&sources, "chunkCount")?.unwrap_or(0);
        let sector_size = self.first_integer(&sources, "sectorSize")?.unwrap_or(0);
        let sector_size = u32::try_from(sector_size).map_err(|_| {
            Aff4Error::InvalidImage(format!("sectorSize {sector_size} does not fit in 32 bits"))
        })?;
        if sector_size != 0
            && (!sector_size.is_power_of_two() || !(512..=65536).contains(&sector_size))
        {
            return Err(Aff4Error::InvalidImage(format!(
                "sectorSize {sector_size} is not a power of two between 512 and 65536"
            )));
        }
        if self.limits.image_exceeds(size) {
            return Err(Aff4Error::TooLarge {
                what: "image",
                size,
                limit: self.limits.max_image_size,
            });
        }
        // One chunk is decompressed at a time, so its size is the bound that
        // matters, not the size of the whole image.
        if chunk_size > MAX_CHUNK_SIZE as u64 {
            return Err(Aff4Error::TooLarge {
                what: "chunk size",
                size: chunk_size,
                limit: MAX_CHUNK_SIZE as u64,
            });
        }
        if chunk_count > MAX_CHUNKS {
            return Err(Aff4Error::TooManyChunks(chunk_count));
        }
        let compression = self
            .first_compression(&sources)
            .unwrap_or(Aff4Compression::Stored);
        let encryption = self.describe_encryption(&sources, stream)?;
        Ok(Aff4Image {
            urn: urn.to_string(),
            size,
            chunk_size,
            chunk_count,
            sector_size,
            compression,
            stream: stream.to_string(),
            map,
            encryption,
        })
    }

    fn first_integer(&self, sources: &[&str], property: &str) -> Result<Option<u64>, Aff4Error> {
        for source in sources {
            if let Some(term) = self.store.first_object(source, property) {
                let value = term.literal().ok_or_else(|| {
                    Aff4Error::InvalidImage(format!("{property} of {source} is not a literal"))
                })?;
                let parsed = value.trim().parse::<u64>().map_err(|_| {
                    Aff4Error::InvalidImage(format!(
                        "{property} of {source} is not an unsigned integer: {value}"
                    ))
                })?;
                return Ok(Some(parsed));
            }
        }
        Ok(None)
    }

    fn first_compression(&self, sources: &[&str]) -> Option<Aff4Compression> {
        for source in sources {
            for property in ["stored", "compressionMethod", "compression"] {
                if let Some(term) = self.store.first_object(source, property) {
                    let text = match term {
                        Term::Iri(iri) => iri.as_str(),
                        Term::Literal { value, .. } => value.as_str(),
                        Term::Blank(_) => continue,
                    };
                    return Some(classify_compression(text));
                }
            }
        }
        None
    }

    /// The key bag encrypting an image, when the description names one.
    ///
    /// Encryption is marked by an `aff4:EncryptedStream` type, an
    /// `aff4:keyBag` or `aff4:encryption` link, or an encryption-method
    /// property on the image, its stream or its Map. The bag itself carries
    /// `aff4:salt`, `aff4:iterations`, `aff4:keySizeInBytes` and
    /// `aff4:wrappedKey` as hex-binary values.
    fn describe_encryption(
        &self,
        sources: &[&str],
        stream: &str,
    ) -> Result<Option<EncryptionInfo>, Aff4Error> {
        let mut marked = sources
            .iter()
            .any(|source| self.store.is_type(source, "EncryptedStream"));
        let mut candidates: Vec<String> = Vec::new();
        for source in sources {
            for property in ["keyBag", "encryption"] {
                for term in self.store.objects(source, property) {
                    marked = true;
                    if let Some(iri) = term.iri() {
                        push_unique(&mut candidates, iri);
                    }
                }
            }
        }
        candidates.extend(sources.iter().map(|source| (*source).to_string()));
        for source in sources {
            for property in ["encryptionMethod", "encryptionAlgorithm"] {
                if let Some(term) = self.store.first_object(source, property) {
                    marked = true;
                    let text = match term {
                        Term::Iri(iri) => iri.as_str(),
                        Term::Literal { value, .. } => value.as_str(),
                        Term::Blank(_) => continue,
                    };
                    let lower = text.to_ascii_lowercase();
                    if !(lower.contains("xts")
                        || lower.contains("1619")
                        || lower.contains("4493450"))
                    {
                        return Err(Aff4Error::UnsupportedEncryption(text.to_string()));
                    }
                }
            }
        }
        let mut unsupported_bag = false;
        for candidate in &candidates {
            if self.store.is_type(candidate, "PublicKeyEncryptedKeyBag")
                || self.store.is_type(candidate, "CertEncryptedKeyBag")
            {
                unsupported_bag = true;
                continue;
            }
            if let Some(info) = self.describe_keybag(candidate)? {
                return Ok(Some(info));
            }
        }
        if unsupported_bag {
            return Err(Aff4Error::UnsupportedEncryption(
                "a certificate key bag; a password key bag is required".into(),
            ));
        }
        if marked {
            return Err(Aff4Error::InvalidEncryption(format!(
                "the encrypted stream {stream} has no password key bag \
                 (aff4:keyBag with aff4:salt, aff4:iterations and aff4:wrappedKey)"
            )));
        }
        Ok(None)
    }

    /// The key-bag fields on `subject`, when it carries any of them.
    fn describe_keybag(&self, subject: &str) -> Result<Option<EncryptionInfo>, Aff4Error> {
        let salt = self.hex_property(subject, "salt")?;
        let wrapped_key = self.hex_property(subject, "wrappedKey")?;
        if salt.is_none() && wrapped_key.is_none() {
            return Ok(None);
        }
        let salt = salt.ok_or_else(|| {
            Aff4Error::InvalidEncryption(format!("the key bag {subject} has no aff4:salt"))
        })?;
        if !(MIN_SALT_SIZE..=MAX_SALT_SIZE).contains(&salt.len()) {
            return Err(Aff4Error::InvalidEncryption(format!(
                "the key bag salt is {} bytes, outside {MIN_SALT_SIZE}..={MAX_SALT_SIZE}",
                salt.len()
            )));
        }
        let wrapped_key = wrapped_key.ok_or_else(|| {
            Aff4Error::InvalidEncryption(format!("the key bag {subject} has no aff4:wrappedKey"))
        })?;
        if wrapped_key.len() < 24
            || !wrapped_key.len().is_multiple_of(8)
            || wrapped_key.len() > MAX_WRAPPED_KEY_SIZE
        {
            return Err(Aff4Error::InvalidEncryption(format!(
                "the wrapped key is {} bytes, not an RFC 3394 wrapped key",
                wrapped_key.len()
            )));
        }
        let iterations = self
            .encryption_integer(subject, "iterations")?
            .ok_or_else(|| {
                Aff4Error::InvalidEncryption(format!(
                    "the key bag {subject} has no aff4:iterations"
                ))
            })?;
        if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
            return Err(Aff4Error::InvalidEncryption(format!(
                "the PBKDF2 iteration count {iterations} is outside 1..={MAX_PBKDF2_ITERATIONS}"
            )));
        }
        let iterations = u32::try_from(iterations).map_err(|_| {
            Aff4Error::InvalidEncryption(format!(
                "the PBKDF2 iteration count {iterations} does not fit in 32 bits"
            ))
        })?;
        let key_size = self
            .encryption_integer(subject, "keySizeInBytes")?
            .unwrap_or(32);
        if !matches!(key_size, 16 | 24 | 32) {
            return Err(Aff4Error::InvalidEncryption(format!(
                "the key size {key_size} bytes is not an AES key size"
            )));
        }
        Ok(Some(EncryptionInfo {
            keybag: Some(subject.to_string()),
            salt,
            iterations,
            key_size: key_size as usize,
            wrapped_key,
        }))
    }

    /// An integer property of a key bag, in the encryption error domain.
    fn encryption_integer(&self, subject: &str, property: &str) -> Result<Option<u64>, Aff4Error> {
        let Some(term) = self.store.first_object(subject, property) else {
            return Ok(None);
        };
        let value = term.literal().ok_or_else(|| {
            Aff4Error::InvalidEncryption(format!("{property} of {subject} is not a literal"))
        })?;
        value.trim().parse::<u64>().map(Some).map_err(|_| {
            Aff4Error::InvalidEncryption(format!(
                "{property} of {subject} is not an unsigned integer: {value}"
            ))
        })
    }

    /// A hex-binary property of a key bag, decoded from its hex text.
    fn hex_property(&self, subject: &str, property: &str) -> Result<Option<Vec<u8>>, Aff4Error> {
        let Some(term) = self.store.first_object(subject, property) else {
            return Ok(None);
        };
        let value = term.literal().ok_or_else(|| {
            Aff4Error::InvalidEncryption(format!("{property} of {subject} is not a literal"))
        })?;
        decode_hex(value.trim(), property).map(Some)
    }
}

/// Decode even-length hex text for an encryption property.
fn decode_hex(text: &str, property: &str) -> Result<Vec<u8>, Aff4Error> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    if !text.len().is_multiple_of(2) {
        return Err(Aff4Error::InvalidEncryption(format!(
            "the {property} has an odd hex length"
        )));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        let digit = |byte: u8| (byte as char).to_digit(16);
        let (Some(high), Some(low)) = (digit(pair[0]), digit(pair[1])) else {
            return Err(Aff4Error::InvalidEncryption(format!(
                "the {property} is not hex"
            )));
        };
        out.push(((high << 4) | low) as u8);
    }
    Ok(out)
}

/// An AFF4 image opened for positional reads.
///
/// [`Aff4Reader::open`] opens the first image of a container, or
/// [`Aff4Reader::from_image`] one chosen from [`Aff4::images`]. Reads address
/// the logical image, never return bytes past [`Aff4Reader::len`], and only
/// decompress the Map chunks they touch; holes between chunks read as zeros.
pub struct Aff4Reader {
    image: Aff4Image,
    stream: Stream,
    /// The unwrapped volume key, when the image is encrypted.
    encryption_key: Option<Vec<u8>>,
}

impl fmt::Debug for Aff4Reader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aff4Reader")
            .field("urn", &self.image.urn)
            .field("len", &self.len())
            .field("sector_size", &self.sector_size())
            .finish_non_exhaustive()
    }
}

enum Stream {
    /// A plain data stream, decompressed once at open.
    Plain(Vec<u8>),
    /// A Map stream indexed by chunk.
    Map(MapIndex),
}

/// A Map stream with its chunk headers parsed.
struct MapIndex {
    map: Vec<u8>,
    entries: Vec<MapEntry>,
    /// Whether entries are ordered by target, so a read can stop early.
    sorted: bool,
}

/// One Map entry: where the chunk lands and where its data sits in the map.
struct MapEntry {
    target: u64,
    start: usize,
    len: usize,
}

impl Aff4Reader {
    /// Open the first image of an AFF4 container held in memory, with no size
    /// limits.
    ///
    /// An encrypted first image reports [`Aff4Error::PasswordRequired`];
    /// use [`Aff4Reader::open_with_password`].
    pub fn open(bytes: &[u8]) -> Result<Aff4Reader, Aff4Error> {
        Self::open_with_limits(bytes, Aff4Limits::default())
    }

    /// [`Aff4Reader::open`] with explicit limits.
    pub fn open_with_limits(bytes: &[u8], limits: Aff4Limits) -> Result<Aff4Reader, Aff4Error> {
        Self::open_inner(bytes, limits, None)
    }

    /// Open the first image, unwrapping its key bag with `password`.
    ///
    /// An unencrypted image opens as without a password.
    pub fn open_with_password(bytes: &[u8], password: &[u8]) -> Result<Aff4Reader, Aff4Error> {
        Self::open_inner(bytes, Aff4Limits::default(), Some(password))
    }

    /// [`Aff4Reader::open_with_password`] with explicit limits.
    pub fn open_with_limits_and_password(
        bytes: &[u8],
        limits: Aff4Limits,
        password: &[u8],
    ) -> Result<Aff4Reader, Aff4Error> {
        Self::open_inner(bytes, limits, Some(password))
    }

    fn open_inner(
        bytes: &[u8],
        limits: Aff4Limits,
        password: Option<&[u8]>,
    ) -> Result<Aff4Reader, Aff4Error> {
        let container = Aff4::open_inner(bytes, limits, password)?;
        let image =
            container.images.first().cloned().ok_or_else(|| {
                Aff4Error::InvalidImage("the container describes no image".into())
            })?;
        Self::from_image(&container, &image)
    }

    /// Open one image, as returned by [`Aff4::images`], from a container
    /// opened without a password or already unlocked with one.
    pub fn from_image(container: &Aff4, image: &Aff4Image) -> Result<Aff4Reader, Aff4Error> {
        Self::from_image_inner(container, image, None)
    }

    /// [`Aff4Reader::from_image`] with this image's password.
    pub fn from_image_with_password(
        container: &Aff4,
        image: &Aff4Image,
        password: &[u8],
    ) -> Result<Aff4Reader, Aff4Error> {
        Self::from_image_inner(container, image, Some(password))
    }

    fn from_image_inner(
        container: &Aff4,
        image: &Aff4Image,
        password: Option<&[u8]>,
    ) -> Result<Aff4Reader, Aff4Error> {
        let descriptor = container
            .images
            .iter()
            .find(|candidate| candidate.urn == image.urn)
            .ok_or_else(|| Aff4Error::UnknownImage(image.urn.clone()))?
            .clone();
        let (stream_iri, is_map) = container.resolve_stream(&descriptor)?;
        let encryption_key = container.encryption_key(&descriptor, password)?;
        let stream = if is_map {
            if container.limits.image_exceeds(descriptor.size) {
                return Err(Aff4Error::TooLarge {
                    what: "image",
                    size: descriptor.size,
                    limit: container.limits.max_image_size,
                });
            }
            if let Aff4Compression::Other(method) = &descriptor.compression {
                return Err(Aff4Error::UnsupportedCompression(method.clone()));
            }
            let map = container.read_stream(&stream_iri)?;
            let index = MapIndex::parse(map, descriptor.chunk_count, descriptor.size)?;
            // Without a declared size the length of an image with data is
            // unknown; an empty Map is the one case that is unambiguous.
            if descriptor.size == 0 && !index.entries.is_empty() {
                return Err(Aff4Error::InvalidImage(format!(
                    "{} does not declare its size",
                    descriptor.urn
                )));
            }
            Stream::Map(index)
        } else {
            Stream::Plain(container.read_plain(
                &stream_iri,
                &descriptor.compression,
                descriptor.chunk_size,
                descriptor.size,
                encryption_key.as_deref(),
            )?)
        };
        Ok(Aff4Reader {
            image: descriptor,
            stream,
            encryption_key,
        })
    }

    /// Size of the logical image in bytes.
    pub fn len(&self) -> u64 {
        match &self.stream {
            Stream::Plain(data) => data.len() as u64,
            Stream::Map(_) => self.image.size,
        }
    }

    /// Whether the logical image is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The sector size the description declares, or 0 when it declares none.
    pub fn sector_size(&self) -> u32 {
        self.image.sector_size
    }

    /// Read up to `buffer.len()` bytes at logical offset `offset`.
    ///
    /// Returns a short count only at the end of the image, and zero at or past
    /// it. Within the image the buffer is filled completely or an error is
    /// returned.
    pub fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize, Aff4Error> {
        let size = self.len();
        if offset >= size {
            return Ok(0);
        }
        let take =
            usize::try_from((size - offset).min(buffer.len() as u64)).unwrap_or(buffer.len());
        if take == 0 {
            return Ok(0);
        }
        match &self.stream {
            Stream::Plain(data) => {
                let start = usize::try_from(offset).map_err(|_| Aff4Error::InvalidOffset {
                    offset,
                    length: take as u64,
                    size,
                })?;
                let end = start.checked_add(take).ok_or(Aff4Error::InvalidOffset {
                    offset,
                    length: take as u64,
                    size,
                })?;
                let slice = data.get(start..end).ok_or(Aff4Error::InvalidOffset {
                    offset,
                    length: take as u64,
                    size,
                })?;
                buffer[..take].copy_from_slice(slice);
            }
            Stream::Map(index) => {
                index.read_at(
                    &self.image.compression,
                    self.image.chunk_size,
                    size,
                    offset,
                    &mut buffer[..take],
                    self.encryption_key.as_deref(),
                )?;
            }
        }
        Ok(take)
    }
}

impl MapIndex {
    /// Parse and bounds-check the chunk headers of a Map stream.
    fn parse(map: Vec<u8>, chunk_count: u64, size: u64) -> Result<MapIndex, Aff4Error> {
        let mut entries = Vec::new();
        let mut position = 0usize;
        while position < map.len() {
            let header = map
                .get(position..position.saturating_add(12))
                .ok_or_else(|| Aff4Error::InvalidMap("a chunk header is truncated".into()))?;
            let target = u64::from_be_bytes([
                header[0], header[1], header[2], header[3], header[4], header[5], header[6],
                header[7],
            ]);
            let length =
                u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
            position += 12;
            let end = position.checked_add(length).ok_or_else(|| {
                Aff4Error::InvalidMap("a chunk length overflows the stream".into())
            })?;
            map.get(position..end).ok_or_else(|| {
                Aff4Error::InvalidMap("a chunk extends past the Map stream".into())
            })?;
            entries.push(MapEntry {
                target,
                start: position,
                len: length,
            });
            position = end;
            let chunks = entries.len() as u64;
            if chunks > MAX_CHUNKS || (chunk_count > 0 && chunks > chunk_count) {
                return Err(Aff4Error::TooManyChunks(chunks));
            }
            // A declared size bounds every chunk target; without one the
            // chunks themselves are the only structure to check.
            if size > 0 && target >= size {
                return Err(Aff4Error::InvalidOffset {
                    offset: target,
                    length: length as u64,
                    size,
                });
            }
        }
        let sorted = entries
            .windows(2)
            .all(|pair| pair[0].target <= pair[1].target);
        Ok(MapIndex {
            map,
            entries,
            sorted,
        })
    }

    /// Reassemble the whole logical image, as [`Aff4::read`] does.
    fn assemble(
        &self,
        compression: &Aff4Compression,
        chunk_size: u64,
        size: u64,
        key: Option<&[u8]>,
    ) -> Result<Vec<u8>, Aff4Error> {
        // The declared size comes from the container, so the allocation is
        // fallible: a hostile size is an error, not an abort.
        let mut output = Vec::new();
        if size > 0 {
            let length = usize::try_from(size).map_err(|_| Aff4Error::TooLarge {
                what: "image",
                size,
                limit: usize::MAX as u64,
            })?;
            output
                .try_reserve_exact(length)
                .map_err(|_| out_of_memory(size))?;
            output.resize(length, 0);
        }
        for (index, entry) in self.entries.iter().enumerate() {
            let stored = &self.map[entry.start..entry.start + entry.len];
            let decrypted;
            let chunk: &[u8] = match key {
                Some(key) => {
                    decrypted = decrypt_chunk_copy(key, index as u64, stored)?;
                    &decrypted
                }
                None => stored,
            };
            let available = if size > 0 {
                size - entry.target
            } else {
                u64::MAX.saturating_sub(entry.target)
            };
            let data = decompress(
                compression,
                chunk,
                chunk_limit(available, chunk_size) as usize,
            )?;
            if chunk_size > 0 && data.len() as u64 > chunk_size {
                return Err(Aff4Error::InvalidChunk(format!(
                    "{} bytes expand past the {chunk_size}-byte chunk size",
                    data.len()
                )));
            }
            let start = usize::try_from(entry.target).map_err(|_| Aff4Error::InvalidOffset {
                offset: entry.target,
                length: data.len() as u64,
                size,
            })?;
            let finish = start
                .checked_add(data.len())
                .ok_or(Aff4Error::InvalidOffset {
                    offset: entry.target,
                    length: data.len() as u64,
                    size,
                })?;
            if finish > output.len() {
                if size > 0 {
                    return Err(Aff4Error::InvalidOffset {
                        offset: entry.target,
                        length: data.len() as u64,
                        size,
                    });
                }
                let needed = finish - output.len();
                output
                    .try_reserve(needed)
                    .map_err(|_| out_of_memory(finish as u64))?;
                output.resize(finish, 0);
            }
            output[start..finish].copy_from_slice(&data);
        }
        Ok(output)
    }

    /// Read part of a sized image, zero-filling holes.
    fn read_at(
        &self,
        compression: &Aff4Compression,
        chunk_size: u64,
        size: u64,
        offset: u64,
        buffer: &mut [u8],
        key: Option<&[u8]>,
    ) -> Result<(), Aff4Error> {
        buffer.fill(0);
        let end = offset
            .checked_add(buffer.len() as u64)
            .ok_or(Aff4Error::InvalidOffset {
                offset,
                length: buffer.len() as u64,
                size,
            })?;
        for (index, entry) in self.entries.iter().enumerate() {
            if self.sorted && entry.target >= end {
                break;
            }
            // The longest the chunk can be once decompressed; skip it when
            // even that ends before the read.
            let available = size.saturating_sub(entry.target);
            let limit = chunk_limit(available, chunk_size);
            if entry
                .target
                .checked_add(limit)
                .is_none_or(|chunk_end| chunk_end <= offset)
            {
                continue;
            }
            let stored = &self.map[entry.start..entry.start + entry.len];
            let decrypted;
            let chunk: &[u8] = match key {
                Some(key) => {
                    decrypted = decrypt_chunk_copy(key, index as u64, stored)?;
                    &decrypted
                }
                None => stored,
            };
            let data = decompress(compression, chunk, limit as usize)?;
            if chunk_size > 0 && data.len() as u64 > chunk_size {
                return Err(Aff4Error::InvalidChunk(format!(
                    "{} bytes expand past the {chunk_size}-byte chunk size",
                    data.len()
                )));
            }
            let chunk_end =
                entry
                    .target
                    .checked_add(data.len() as u64)
                    .ok_or(Aff4Error::InvalidOffset {
                        offset: entry.target,
                        length: data.len() as u64,
                        size,
                    })?;
            if chunk_end > size {
                return Err(Aff4Error::InvalidOffset {
                    offset: entry.target,
                    length: data.len() as u64,
                    size,
                });
            }
            let from = entry.target.max(offset);
            let to = chunk_end.min(end);
            if from >= to {
                continue;
            }
            let source_start =
                usize::try_from(from - entry.target).map_err(|_| Aff4Error::InvalidOffset {
                    offset: entry.target,
                    length: data.len() as u64,
                    size,
                })?;
            let buffer_start =
                usize::try_from(from - offset).map_err(|_| Aff4Error::InvalidOffset {
                    offset,
                    length: buffer.len() as u64,
                    size,
                })?;
            let count = usize::try_from(to - from).map_err(|_| Aff4Error::InvalidOffset {
                offset,
                length: buffer.len() as u64,
                size,
            })?;
            let source = data
                .get(source_start..source_start.saturating_add(count))
                .ok_or_else(|| {
                    Aff4Error::InvalidChunk("a chunk is shorter than its entry".into())
                })?;
            let buffer_len = buffer.len() as u64;
            let destination = buffer
                .get_mut(buffer_start..buffer_start.saturating_add(count))
                .ok_or(Aff4Error::InvalidOffset {
                    offset,
                    length: buffer_len,
                    size,
                })?;
            destination.copy_from_slice(source);
        }
        Ok(())
    }
}

/// The error a failed allocation for `size` bytes reports.
fn out_of_memory(size: u64) -> Aff4Error {
    Aff4Error::Io(std::io::Error::new(
        std::io::ErrorKind::OutOfMemory,
        format!("a {size}-byte image does not fit in memory"),
    ))
}

/// The most bytes a chunk may expand to: what is left of the image, the chunk
/// size, and the per-chunk cap.
fn chunk_limit(available: u64, chunk_size: u64) -> u64 {
    available.min(MAX_CHUNK_SIZE as u64).min(if chunk_size > 0 {
        chunk_size
    } else {
        available
    })
}

/// Whether the bytes look like an AFF4 container: a ZIP with a
/// `container.description` entry.
pub fn is_aff4(bytes: &[u8]) -> bool {
    let Ok(archive) = ZipArchive::parse(bytes) else {
        return false;
    };
    archive
        .entries()
        .iter()
        .any(|entry| !entry.is_directory() && is_description_name(&entry.name))
}

fn is_description_name(name: &str) -> bool {
    name == "container.description" || name.ends_with("/container.description")
}

fn description_entry(archive: &ZipArchive) -> Result<&ZipEntry, Aff4Error> {
    let matches: Vec<&ZipEntry> = archive
        .entries()
        .iter()
        .filter(|entry| !entry.is_directory() && is_description_name(&entry.name))
        .collect();
    match matches.as_slice() {
        [] => Err(Aff4Error::MissingDescription),
        [entry] => Ok(entry),
        _ => matches
            .iter()
            .find(|entry| entry.name == "container.description")
            .copied()
            .ok_or(Aff4Error::MultipleDescriptions),
    }
}

/// Read one ZIP entry, bounded by `limit` when it is non-zero.
///
/// The entry's declared size is checked against the limit before anything is
/// allocated, and the decoded bytes are checked again afterwards. A zero
/// limit accepts the whole entry, never more than the archive declares.
fn read_zip_entry(
    archive: &ZipArchive,
    entry: &ZipEntry,
    limit: u64,
) -> Result<Vec<u8>, Aff4Error> {
    if limit > 0 && entry.uncompressed_size > limit {
        return Err(Aff4Error::TooLarge {
            what: "ZIP entry",
            size: entry.uncompressed_size,
            limit,
        });
    }
    // Ask for as much as the entry declares, so a container larger than the
    // ZIP reader's own default can still be read. An entry whose sizes live
    // only in a data descriptor keeps that default.
    let declared = entry.uncompressed_size.max(entry.compressed_size);
    let cap = match (limit, declared) {
        (0, 0) => crate::zip::MAX_ENTRY_SIZE,
        (0, declared) => usize::try_from(declared).unwrap_or(usize::MAX),
        (limit, declared) => usize::try_from(limit.max(declared)).unwrap_or(usize::MAX),
    };
    let data = match archive.read_with_limit(entry, cap) {
        Ok(data) => data,
        Err(ZipError::UnsupportedMethod(_)) => archive.read_recovered_with_limit(entry, cap)?,
        // The ZIP reader refused the entry at its own per-entry default. The
        // sizes are known, so decode it directly with our larger bound; an
        // entry sized only by a data descriptor has nothing to retry with.
        Err(ZipError::LimitExceeded) if declared > 0 => {
            archive.read_recovered_with_limit(entry, cap)?
        }
        Err(error) => return Err(error.into()),
    };
    if limit > 0 && data.len() as u64 > limit {
        return Err(Aff4Error::TooLarge {
            what: "ZIP entry",
            size: data.len() as u64,
            limit,
        });
    }
    Ok(data)
}

fn stream_path(iri: &str) -> &str {
    let rest = iri.split_once("://").map_or(iri, |(_, rest)| rest);
    let rest = rest.split_once('/').map_or("", |(_, path)| path);
    rest.split(['#', '?']).next().unwrap_or(rest)
}

fn entry_path_matches(name: &str, path: &str) -> bool {
    name == path
        || name
            .strip_suffix(path)
            .is_some_and(|prefix| prefix.ends_with('/'))
}

fn classify_compression(iri: &str) -> Aff4Compression {
    match local_name(iri).to_ascii_lowercase().as_str() {
        "deflate" | "zlib" | "zlibcompressor" | "deflatecompressor" => Aff4Compression::Deflate,
        "bzip2" | "bz2" | "bzip2compressor" => Aff4Compression::Bzip2,
        "snappy" | "snappycompressor" => Aff4Compression::Snappy,
        "stored" | "store" | "none" | "null" | "nullcompressor" | "uncompressed" => {
            Aff4Compression::Stored
        }
        _ => Aff4Compression::Other(iri.to_string()),
    }
}

fn decompress(method: &Aff4Compression, data: &[u8], limit: usize) -> Result<Vec<u8>, Aff4Error> {
    match method {
        Aff4Compression::Stored => {
            if data.len() > limit {
                return Err(Aff4Error::TooLarge {
                    what: "chunk",
                    size: data.len() as u64,
                    limit: limit as u64,
                });
            }
            Ok(data.to_vec())
        }
        Aff4Compression::Deflate => deflate_bounded(data, limit)
            .map_err(|error| Aff4Error::Decompression(error.to_string())),
        Aff4Compression::Bzip2 => bzip2_bounded(data, limit)
            .map_err(|error| Aff4Error::Decompression(format!("bzip2: {error}"))),
        Aff4Compression::Snappy => {
            crate::compress::decompress_as(crate::compress::Compression::Snappy, data, limit)
                .map_err(|error| Aff4Error::Decompression(format!("snappy: {error}")))
        }
        Aff4Compression::Other(method) => Err(Aff4Error::UnsupportedCompression(method.clone())),
    }
}

/// Inflate a zlib or raw DEFLATE chunk, bounded by `limit`.
fn deflate_bounded(data: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    let looks_zlib = data.len() >= 2
        && data[0] & 0x0f == 8
        && data[0] >> 4 <= 7
        && (u16::from(data[0]) << 8 | u16::from(data[1])) % 31 == 0
        && data[1] & 0x20 == 0;
    if !looks_zlib {
        return inflate_with_limit(data, limit);
    }
    let output = inflate_with_limit(&data[2..], limit)?;
    let trailer = data
        .get(data.len().saturating_sub(4)..)
        .filter(|trailer| trailer.len() == 4)
        .ok_or(InflateError::Truncated)?;
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let actual = crate::checksums::adler32(&output);
    if expected != actual {
        return Err(InflateError::ZlibChecksumMismatch { expected, actual });
    }
    Ok(output)
}

/// Decompress bzip2, refusing to expand past `limit` bytes.
fn bzip2_bounded(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let decoder = bzip2::read::BzDecoder::new(data);
    let mut limited = decoder.take(limit as u64 + 1);
    let mut output = Vec::new();
    limited
        .read_to_end(&mut output)
        .map_err(|error| error.to_string())?;
    if output.len() > limit {
        return Err(format!("expands past the {limit}-byte limit"));
    }
    Ok(output)
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|existing| existing == value) {
        list.push(value.to_string());
    }
}

// ---------------------------------------------------------------------------
// Turtle

#[derive(Clone, Debug, PartialEq, Eq)]
enum Term {
    Iri(String),
    Blank(String),
    Literal {
        value: String,
        datatype: Option<String>,
        language: Option<String>,
    },
}

impl Term {
    fn iri(&self) -> Option<&str> {
        match self {
            Self::Iri(iri) => Some(iri),
            _ => None,
        }
    }

    fn literal(&self) -> Option<&str> {
        match self {
            Self::Literal { value, .. } => Some(value),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Triple {
    subject: Term,
    predicate: String,
    object: Term,
}

struct TurtleStore {
    prefixes: BTreeMap<String, String>,
    triples: Vec<Triple>,
}

impl TurtleStore {
    fn objects<'a>(&'a self, subject: &str, predicate: &str) -> Vec<&'a Term> {
        self.triples
            .iter()
            .filter(|triple| {
                triple.subject.iri() == Some(subject) && local_name(&triple.predicate) == predicate
            })
            .map(|triple| &triple.object)
            .collect()
    }

    fn first_object<'a>(&'a self, subject: &str, predicate: &str) -> Option<&'a Term> {
        self.triples
            .iter()
            .find(|triple| {
                triple.subject.iri() == Some(subject) && local_name(&triple.predicate) == predicate
            })
            .map(|triple| &triple.object)
    }

    fn first_iri(&self, subject: &str, predicate: &str) -> Option<&str> {
        self.objects(subject, predicate)
            .into_iter()
            .find_map(Term::iri)
    }

    fn subjects_of_type(&self, type_name: &str) -> Vec<&str> {
        self.triples
            .iter()
            .filter(|triple| {
                triple.predicate == RDF_TYPE
                    && triple
                        .object
                        .iri()
                        .is_some_and(|iri| local_name(iri).eq_ignore_ascii_case(type_name))
            })
            .filter_map(|triple| triple.subject.iri())
            .collect()
    }

    fn is_type(&self, subject: &str, type_name: &str) -> bool {
        self.triples.iter().any(|triple| {
            triple.subject.iri() == Some(subject)
                && triple.predicate == RDF_TYPE
                && triple
                    .object
                    .iri()
                    .is_some_and(|iri| local_name(iri).eq_ignore_ascii_case(type_name))
        })
    }
}

fn local_name(iri: &str) -> &str {
    iri.rsplit(['#', '/']).next().unwrap_or(iri)
}

struct TurtleParser<'a> {
    text: &'a [u8],
    pos: usize,
    line: usize,
    prefixes: BTreeMap<String, String>,
    base: Option<String>,
    triples: Vec<Triple>,
    anonymous: usize,
}

impl<'a> TurtleParser<'a> {
    fn parse(text: &str) -> Result<TurtleStore, Aff4Error> {
        let mut parser = TurtleParser {
            text: text.as_bytes(),
            pos: 0,
            line: 1,
            prefixes: BTreeMap::new(),
            base: None,
            triples: Vec::new(),
            anonymous: 0,
        };
        loop {
            parser.skip_ws();
            if parser.peek().is_none() {
                break;
            }
            parser.parse_statement()?;
        }
        Ok(TurtleStore {
            prefixes: parser.prefixes,
            triples: parser.triples,
        })
    }

    fn peek(&self) -> Option<u8> {
        self.text.get(self.pos).copied()
    }

    fn error<T>(&self, message: impl Into<String>) -> Result<T, Aff4Error> {
        Err(Aff4Error::Turtle {
            line: self.line,
            message: message.into(),
        })
    }

    fn skip_ws(&mut self) {
        loop {
            while let Some(byte) = self.peek() {
                if byte == b'\n' {
                    self.line += 1;
                    self.pos += 1;
                } else if byte.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'#') {
                while let Some(byte) = self.peek() {
                    if byte == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn starts_with(&self, needle: &[u8]) -> bool {
        self.text
            .get(self.pos..self.pos.saturating_add(needle.len()))
            == Some(needle)
    }

    fn starts_with_word(&self, word: &str) -> bool {
        let bytes = word.as_bytes();
        if !self.starts_with(bytes) {
            return false;
        }
        self.text
            .get(self.pos + bytes.len())
            .is_none_or(|byte| byte.is_ascii_whitespace())
    }

    fn take_word(&mut self) -> String {
        let start = self.pos;
        while self.peek().is_some_and(|byte| byte.is_ascii_alphabetic()) {
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.text[start..self.pos]).into_owned()
    }

    fn expect(&mut self, byte: u8, message: &str) -> Result<(), Aff4Error> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            self.error(message)
        }
    }

    fn next_char(&mut self) -> Result<char, Aff4Error> {
        let rest = std::str::from_utf8(&self.text[self.pos..]).map_err(|_| Aff4Error::Turtle {
            line: self.line,
            message: "invalid UTF-8".into(),
        })?;
        let ch = rest.chars().next().ok_or(Aff4Error::Turtle {
            line: self.line,
            message: "unexpected end of the description".into(),
        })?;
        self.pos += ch.len_utf8();
        Ok(ch)
    }

    fn parse_statement(&mut self) -> Result<(), Aff4Error> {
        let at = self.peek() == Some(b'@');
        if at
            || self.starts_with_word("prefix")
            || self.starts_with_word("base")
            || self.starts_with_word("PREFIX")
            || self.starts_with_word("BASE")
        {
            return self.parse_directive(at);
        }
        let subject = self.parse_subject()?;
        self.parse_predicate_object_list(&subject)?;
        self.skip_ws();
        self.expect(b'.', "expected '.' after the statement")
    }

    fn parse_directive(&mut self, at: bool) -> Result<(), Aff4Error> {
        if at {
            self.pos += 1;
        }
        let word = self.take_word().to_ascii_lowercase();
        match word.as_str() {
            "prefix" => {
                self.skip_ws();
                let mut name = String::new();
                let mut closed = false;
                while let Some(byte) = self.peek() {
                    if byte == b':' {
                        self.pos += 1;
                        closed = true;
                        break;
                    }
                    if !is_name_byte(byte) {
                        return self.error("invalid prefix label");
                    }
                    name.push(byte as char);
                    self.pos += 1;
                }
                if !closed {
                    return self.error("a prefix label must end with ':'");
                }
                self.skip_ws();
                let iri = self.parse_iri()?;
                self.prefixes.insert(name, iri);
                self.skip_ws();
                if self.peek() == Some(b'.') {
                    self.pos += 1;
                }
                Ok(())
            }
            "base" => {
                self.skip_ws();
                let iri = self.parse_iri()?;
                self.base = Some(iri);
                self.skip_ws();
                if self.peek() == Some(b'.') {
                    self.pos += 1;
                }
                Ok(())
            }
            _ => self.error(format!("unknown directive @{word}")),
        }
    }

    fn parse_subject(&mut self) -> Result<Term, Aff4Error> {
        let term = self.parse_node()?;
        match term {
            Term::Iri(_) | Term::Blank(_) => Ok(term),
            Term::Literal { .. } => self.error("a literal cannot be a subject"),
        }
    }

    /// A term in subject or object position, including `[...]` blank nodes.
    fn parse_node(&mut self) -> Result<Term, Aff4Error> {
        self.skip_ws();
        if self.peek() == Some(b'[') {
            self.pos += 1;
            let subject = Term::Blank(format!("_:anon{}", self.anonymous));
            self.anonymous += 1;
            self.skip_ws();
            if self.peek() != Some(b']') {
                self.parse_predicate_object_list(&subject)?;
                self.skip_ws();
            }
            self.expect(b']', "expected ']' to close a blank node")?;
            return Ok(subject);
        }
        self.parse_term()
    }

    fn parse_predicate_object_list(&mut self, subject: &Term) -> Result<(), Aff4Error> {
        loop {
            let predicate = self.parse_predicate()?;
            loop {
                let object = self.parse_node()?;
                if self.triples.len() >= MAX_TRIPLES {
                    return Err(Aff4Error::TooManyTriples(MAX_TRIPLES));
                }
                self.triples.push(Triple {
                    subject: subject.clone(),
                    predicate: predicate.clone(),
                    object,
                });
                self.skip_ws();
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws();
                } else {
                    break;
                }
            }
            self.skip_ws();
            while self.peek() == Some(b';') {
                self.pos += 1;
                self.skip_ws();
            }
            if matches!(self.peek(), None | Some(b'.') | Some(b']')) {
                break;
            }
        }
        Ok(())
    }

    fn parse_predicate(&mut self) -> Result<String, Aff4Error> {
        self.skip_ws();
        if self.peek() == Some(b'a') {
            let next = self.text.get(self.pos + 1).copied();
            if next.is_none_or(is_term_delimiter) {
                self.pos += 1;
                return Ok(RDF_TYPE.to_string());
            }
        }
        match self.parse_term()? {
            Term::Iri(iri) => Ok(iri),
            _ => self.error("a predicate must be an IRI"),
        }
    }

    fn parse_term(&mut self) -> Result<Term, Aff4Error> {
        self.skip_ws();
        match self.peek() {
            Some(b'<') => Ok(Term::Iri(self.parse_iri()?)),
            Some(b'"') | Some(b'\'') => self.parse_literal(),
            Some(b'_') if self.starts_with(b"_:") => self.parse_blank(),
            Some(byte) if byte.is_ascii_digit() => self.parse_number(),
            Some(b'+') | Some(b'-') => self.parse_number(),
            Some(_) if self.starts_with_word("true") || self.starts_with_word("false") => {
                let value = self.take_word().to_ascii_lowercase();
                Ok(Term::Literal {
                    value,
                    datatype: Some(XSD_BOOLEAN.to_string()),
                    language: None,
                })
            }
            Some(_) => self.parse_prefixed_name(),
            None => self.error("unexpected end of the description"),
        }
    }

    fn parse_iri(&mut self) -> Result<String, Aff4Error> {
        self.expect(b'<', "expected '<' to start an IRI")?;
        let mut iri = String::new();
        loop {
            match self.peek() {
                None => return self.error("unterminated IRI"),
                Some(b'>') => {
                    self.pos += 1;
                    break;
                }
                Some(b'\n') | Some(b'\r') => {
                    return self.error("a newline inside an IRI");
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let ch = self.parse_unicode_escape()?;
                    iri.push(ch);
                }
                Some(_) => {
                    let ch = self.next_char()?;
                    iri.push(ch);
                }
            }
        }
        if let Some(base) = &self.base {
            iri = resolve_iri(base, &iri);
        }
        Ok(iri)
    }

    fn parse_unicode_escape(&mut self) -> Result<char, Aff4Error> {
        let digits = match self.peek() {
            Some(b'u') => 4,
            Some(b'U') => 8,
            _ => return self.error("only \\u and \\U escapes are allowed here"),
        };
        self.pos += 1;
        let mut value = 0u32;
        for _ in 0..digits {
            let Some(byte) = self.peek() else {
                return self.error("truncated unicode escape");
            };
            let Some(digit) = (byte as char).to_digit(16) else {
                return self.error("invalid unicode escape");
            };
            value = value * 16 + digit;
            self.pos += 1;
        }
        char::from_u32(value).ok_or(Aff4Error::Turtle {
            line: self.line,
            message: "invalid unicode scalar value".into(),
        })
    }

    fn parse_escape(&mut self, value: &mut String) -> Result<(), Aff4Error> {
        match self.peek() {
            Some(b'u') | Some(b'U') => {
                let ch = self.parse_unicode_escape()?;
                value.push(ch);
                Ok(())
            }
            Some(byte) => {
                self.pos += 1;
                let ch = match byte {
                    b't' => '\t',
                    b'b' => '\u{8}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b'f' => '\u{c}',
                    b'"' => '"',
                    b'\'' => '\'',
                    b'\\' => '\\',
                    _ => return self.error("unknown string escape"),
                };
                value.push(ch);
                Ok(())
            }
            None => self.error("truncated string escape"),
        }
    }

    fn parse_literal(&mut self) -> Result<Term, Aff4Error> {
        let quote = self.peek().unwrap_or(b'"');
        let long = self.text.get(self.pos..self.pos.saturating_add(3))
            == Some([quote, quote, quote].as_slice());
        self.pos += if long { 3 } else { 1 };
        let mut value = String::new();
        loop {
            if long {
                if self.starts_with(&[quote, quote, quote]) {
                    self.pos += 3;
                    break;
                }
            } else if self.peek() == Some(quote) {
                self.pos += 1;
                break;
            }
            match self.peek() {
                None => return self.error("unterminated string literal"),
                Some(b'\\') => {
                    self.pos += 1;
                    self.parse_escape(&mut value)?;
                }
                Some(b'\n') => {
                    if !long {
                        return self.error("a newline inside a short string literal");
                    }
                    self.line += 1;
                    value.push('\n');
                    self.pos += 1;
                }
                Some(_) => {
                    let ch = self.next_char()?;
                    value.push(ch);
                }
            }
        }
        let mut language = None;
        let mut datatype = None;
        if self.peek() == Some(b'@') {
            self.pos += 1;
            let start = self.pos;
            while self
                .peek()
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                self.pos += 1;
            }
            if self.pos == start {
                return self.error("empty language tag");
            }
            language = Some(String::from_utf8_lossy(&self.text[start..self.pos]).into_owned());
        } else if self.starts_with(b"^^") {
            self.pos += 2;
            match self.parse_term()? {
                Term::Iri(iri) => datatype = Some(iri),
                _ => return self.error("a datatype must be an IRI"),
            }
        }
        Ok(Term::Literal {
            value,
            datatype,
            language,
        })
    }

    fn parse_blank(&mut self) -> Result<Term, Aff4Error> {
        self.pos += 2;
        let start = self.pos;
        while self.peek().is_some_and(|byte| !is_term_delimiter(byte)) {
            self.pos += 1;
        }
        if self.pos == start {
            return self.error("empty blank node label");
        }
        Ok(Term::Blank(format!(
            "_:{}",
            String::from_utf8_lossy(&self.text[start..self.pos])
        )))
    }

    fn parse_number(&mut self) -> Result<Term, Aff4Error> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'+') | Some(b'-')) {
            self.pos += 1;
        }
        let mut float = false;
        let mut digits = 0;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.pos += 1;
            digits += 1;
        }
        if digits == 0 {
            return self.error("expected a digit after the sign");
        }
        if self.peek() == Some(b'.')
            && self
                .text
                .get(self.pos + 1)
                .is_some_and(|byte| byte.is_ascii_digit())
        {
            float = true;
            self.pos += 1;
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            let mut look = self.pos + 1;
            if matches!(self.text.get(look), Some(b'+') | Some(b'-')) {
                look += 1;
            }
            if self
                .text
                .get(look)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                float = true;
                self.pos = look;
                while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
        }
        let value = String::from_utf8_lossy(&self.text[start..self.pos]).into_owned();
        let datatype = if float { XSD_DOUBLE } else { XSD_INTEGER };
        Ok(Term::Literal {
            value,
            datatype: Some(datatype.to_string()),
            language: None,
        })
    }

    fn parse_prefixed_name(&mut self) -> Result<Term, Aff4Error> {
        let start = self.pos;
        while self.peek().is_some_and(is_name_byte) {
            self.pos += 1;
        }
        let prefix = String::from_utf8_lossy(&self.text[start..self.pos]).into_owned();
        if self.peek() != Some(b':') {
            return self.error("expected a prefixed name");
        }
        self.pos += 1;
        let local_start = self.pos;
        while self.peek().is_some_and(|byte| !is_term_delimiter(byte)) {
            self.pos += 1;
        }
        let local = String::from_utf8_lossy(&self.text[local_start..self.pos]).into_owned();
        let Some(namespace) = self.prefixes.get(&prefix) else {
            return self.error(format!("unknown prefix '{prefix}:'"));
        };
        let mut iri = format!("{namespace}{local}");
        if let Some(base) = &self.base {
            iri = resolve_iri(base, &iri);
        }
        Ok(Term::Iri(iri))
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte >= 0x80
}

fn is_term_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(byte, b';' | b',' | b'.' | b'[' | b']' | b'(' | b')' | b'#')
}

fn resolve_iri(base: &str, iri: &str) -> String {
    if iri.contains(':') {
        return iri.to_string();
    }
    if iri.starts_with('#') || base.ends_with('/') || base.ends_with('#') {
        return format!("{base}{iri}");
    }
    format!("{base}/{iri}")
}

// ---------------------------------------------------------------------------
// Writing

/// Options for [`write_aff4`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteOptions {
    /// zlib-compress every Map chunk instead of storing it.
    pub compression: bool,
}

/// The chunk size the writer uses: 64 KiB, a multiple of 512.
const WRITE_CHUNK_SIZE: usize = 64 * 1024;

const AFF4_DEFLATE: &str =
    "https://github.com/aff4/StandardCompressionMethod/blob/main/README.md#deflate";
const AFF4_UNCOMPRESSED: &str = "http://aff4.org/Schema#Uncompressed";

/// Write `bytes` as an AFF4 container to `path`, returning the bytes written.
///
/// The container is a deterministic ZIP: fixed timestamps, a fixed entry order
/// and a UUID derived from the content, so the same input and options always
/// produce the same file. The image is one Map stream of 64 KiB chunks with
/// holes for all-zero chunks, each chunk zlib-compressed when
/// [`WriteOptions::compression`] is set. The ZIP format the container uses
/// bounds the written archive at 4 GiB.
pub fn write_aff4(bytes: &[u8], path: &Path, options: WriteOptions) -> Result<u64, Aff4Error> {
    let size = bytes.len() as u64;
    let uuid = image_uuid(bytes);
    let (map, chunk_count) = aff4_map_stream(bytes, options.compression)?;
    let description = aff4_description(
        &uuid,
        size,
        WRITE_CHUNK_SIZE as u64,
        chunk_count,
        options.compression,
    );
    let stream = format!("aff4://{uuid}/image.dd");
    let entries: [(&str, &[u8]); 2] = [
        ("container.description", description.as_bytes()),
        (stream.as_str(), map.as_slice()),
    ];
    let container = build_zip(&entries)?;
    std::fs::write(path, &container).map_err(Aff4Error::Io)?;
    Ok(container.len() as u64)
}

/// Index the image as Map entries: `[target: u64 BE][length: u32 BE][data]`.
fn aff4_map_stream(bytes: &[u8], compression: bool) -> Result<(Vec<u8>, u64), Aff4Error> {
    let mut map = Vec::new();
    let mut chunks = 0u64;
    for (index, chunk) in bytes.chunks(WRITE_CHUNK_SIZE).enumerate() {
        if chunk.iter().all(|&byte| byte == 0) {
            continue; // a hole: the declared size covers it
        }
        let data = if compression {
            zlib_compress(chunk)
        } else {
            chunk.to_vec()
        };
        let length = u32::try_from(data.len()).map_err(|_| Aff4Error::TooLarge {
            what: "chunk",
            size: data.len() as u64,
            limit: u64::from(u32::MAX),
        })?;
        let target = index as u64 * WRITE_CHUNK_SIZE as u64;
        map.extend_from_slice(&target.to_be_bytes());
        map.extend_from_slice(&length.to_be_bytes());
        map.extend_from_slice(&data);
        chunks += 1;
    }
    Ok((map, chunks))
}

fn aff4_description(
    uuid: &str,
    size: u64,
    chunk_size: u64,
    chunk_count: u64,
    compression: bool,
) -> String {
    let stored = if compression {
        AFF4_DEFLATE
    } else {
        AFF4_UNCOMPRESSED
    };
    format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         @prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
         @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
         \n\
         <aff4://{uuid}> a aff4:Container .\n\
         \n\
         <aff4://{uuid}/image> a aff4:Image ;\n\
             aff4:dataStream <aff4://{uuid}/image.dd> ;\n\
             aff4:map <aff4://{uuid}/image.dd> ;\n\
             aff4:size \"{size}\"^^xsd:integer ;\n\
             aff4:chunkSize {chunk_size} ;\n\
             aff4:chunkCount {chunk_count} ;\n\
             aff4:stored <{stored}> .\n\
         \n\
         <aff4://{uuid}/image.dd> a aff4:ImageStream, aff4:Map, aff4:MapStream ;\n\
             aff4:chunkSize {chunk_size} ;\n\
             aff4:chunkCount {chunk_count} ;\n\
             aff4:size \"{size}\"^^xsd:integer ;\n\
             aff4:stored <{stored}> .\n"
    )
}

/// A UUID derived from the image content, so equal images name equal streams.
fn image_uuid(bytes: &[u8]) -> String {
    let digest = crate::checksums::Algorithm::Md5.raw(bytes);
    let mut uuid = [0u8; 16];
    let taken = digest.len().min(uuid.len());
    uuid[..taken].copy_from_slice(&digest[..taken]);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0],
        uuid[1],
        uuid[2],
        uuid[3],
        uuid[4],
        uuid[5],
        uuid[6],
        uuid[7],
        uuid[8],
        uuid[9],
        uuid[10],
        uuid[11],
        uuid[12],
        uuid[13],
        uuid[14],
        uuid[15]
    )
}

/// The CRC-32 ZIP entries carry.
fn zip_crc32(data: &[u8]) -> u32 {
    let digest = crate::checksums::Algorithm::Crc32.raw(data);
    u32::from_be_bytes(digest.try_into().unwrap_or([0; 4]))
}

/// A ZIP archive of stored entries with fixed timestamps, so equal input gives
/// equal bytes.
fn build_zip(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Aff4Error> {
    let count = u16::try_from(entries.len()).map_err(|_| Aff4Error::TooLarge {
        what: "ZIP entry count",
        size: entries.len() as u64,
        limit: u64::from(u16::MAX),
    })?;
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let name_len = u16::try_from(name.len()).map_err(|_| Aff4Error::TooLarge {
            what: "ZIP entry name",
            size: name.len() as u64,
            limit: u64::from(u16::MAX),
        })?;
        let size = u32::try_from(data.len()).map_err(|_| Aff4Error::TooLarge {
            what: "ZIP entry",
            size: data.len() as u64,
            limit: u64::from(u32::MAX),
        })?;
        let offset = u32::try_from(out.len()).map_err(|_| Aff4Error::TooLarge {
            what: "ZIP archive",
            size: out.len() as u64,
            limit: u64::from(u32::MAX),
        })?;
        let crc = zip_crc32(data);

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0x21u16.to_le_bytes()); // date: 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra length
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&0x0314u16.to_le_bytes()); // made by Unix
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // method
        central.extend_from_slice(&0u16.to_le_bytes()); // time
        central.extend_from_slice(&0x21u16.to_le_bytes()); // date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = u32::try_from(out.len()).map_err(|_| Aff4Error::TooLarge {
        what: "ZIP archive",
        size: out.len() as u64,
        limit: u64::from(u32::MAX),
    })?;
    out.extend_from_slice(&central);
    let central_size = u32::try_from(central.len()).map_err(|_| Aff4Error::TooLarge {
        what: "ZIP central directory",
        size: central.len() as u64,
        limit: u64::from(u32::MAX),
    })?;
    let total = out.len() as u64 + 22;
    if total > u64::from(u32::MAX) {
        return Err(Aff4Error::TooLarge {
            what: "ZIP archive",
            size: total,
            limit: u64::from(u32::MAX),
        });
    }
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

// ---------------------------------------------------------------------------
// zlib compression

/// Compress `data` into a zlib stream (RFC 1950) with one fixed-Huffman
/// DEFLATE block (RFC 1951).
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&deflate_fixed(data));
    out.extend_from_slice(&crate::checksums::adler32(data).to_be_bytes());
    out
}

/// Longest LZ77 match a DEFLATE length can name.
const MAX_MATCH: usize = 258;
/// Shortest LZ77 match a DEFLATE length can name.
const MIN_MATCH: usize = 3;
/// The LZ77 window a DEFLATE decoder keeps.
const MATCH_WINDOW: usize = 32 * 1024;
/// Hash table size for match finding.
const HASH_BITS: u32 = 15;
/// How many earlier positions one match search examines.
const MAX_CHAIN: usize = 64;

fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut bits = BitWriter::default();
    bits.write_bits(1, 1); // final block
    bits.write_bits(1, 2); // fixed Huffman codes

    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; MATCH_WINDOW];
    let mut position = 0usize;
    while position < data.len() {
        let mut best_len = 0usize;
        let mut best_distance = 0usize;
        if position + MIN_MATCH <= data.len() {
            let hash = match_hash(data, position);
            let mut candidate = head[hash];
            let mut chain = 0usize;
            while candidate != usize::MAX && chain < MAX_CHAIN {
                let distance = position - candidate;
                if distance > MATCH_WINDOW {
                    break;
                }
                let max = MAX_MATCH.min(data.len() - position);
                let mut length = 0usize;
                while length < max && data[candidate + length] == data[position + length] {
                    length += 1;
                }
                if length > best_len {
                    best_len = length;
                    best_distance = distance;
                    if length == max {
                        break;
                    }
                }
                candidate = prev[candidate % MATCH_WINDOW];
                chain += 1;
            }
        }
        if best_len >= MIN_MATCH {
            write_length(&mut bits, best_len);
            write_distance(&mut bits, best_distance);
        } else {
            write_code(&mut bits, u32::from(data[position]));
            best_len = 1;
        }
        let last = position + best_len;
        while position < last {
            if position + MIN_MATCH <= data.len() {
                let hash = match_hash(data, position);
                prev[position % MATCH_WINDOW] = head[hash];
                head[hash] = position;
            }
            position += 1;
        }
    }
    write_code(&mut bits, 256); // end of block
    bits.align();
    bits.out
}

/// Hash of the three bytes at `position`, which must have three bytes left.
fn match_hash(data: &[u8], position: usize) -> usize {
    let value = (u32::from(data[position]) << 16)
        | (u32::from(data[position + 1]) << 8)
        | u32::from(data[position + 2]);
    (value.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
}

/// The fixed-Huffman literal/length code for `symbol`.
fn write_code(bits: &mut BitWriter, symbol: u32) {
    match symbol {
        0..=143 => bits.write_huffman(0x30 + symbol, 8),
        144..=255 => bits.write_huffman(0x190 + symbol - 144, 9),
        256..=279 => bits.write_huffman(symbol - 256, 7),
        280..=287 => bits.write_huffman(0xC0 + symbol - 280, 8),
        _ => {}
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

fn write_length(bits: &mut BitWriter, length: usize) {
    let index = LENGTH_BASE
        .iter()
        .rposition(|&base| usize::from(base) <= length)
        .unwrap_or(0);
    write_code(bits, 257 + index as u32);
    let extra = LENGTH_EXTRA[index];
    if extra > 0 {
        bits.write_bits((length - usize::from(LENGTH_BASE[index])) as u32, extra);
    }
}

const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn write_distance(bits: &mut BitWriter, distance: usize) {
    let index = DISTANCE_BASE
        .iter()
        .rposition(|&base| usize::from(base) <= distance)
        .unwrap_or(0);
    bits.write_huffman(index as u32, 5);
    let extra = DISTANCE_EXTRA[index];
    if extra > 0 {
        bits.write_bits((distance - usize::from(DISTANCE_BASE[index])) as u32, extra);
    }
}

/// A DEFLATE bit sink: bits are packed least significant bit first.
#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    bits: u32,
    count: u8,
}

impl BitWriter {
    /// Write the low `count` bits of `value`, least significant bit first.
    fn write_bits(&mut self, value: u32, count: u8) {
        let mask = (1u32 << count) - 1;
        self.bits |= (value & mask) << self.count;
        self.count += count;
        while self.count >= 8 {
            self.out.push(self.bits as u8);
            self.bits >>= 8;
            self.count -= 8;
        }
    }

    /// Write a Huffman code, which DEFLATE orders most significant bit first.
    fn write_huffman(&mut self, code: u32, count: u8) {
        let mut reversed = 0u32;
        for index in 0..count {
            reversed |= ((code >> index) & 1) << (count - 1 - index);
        }
        self.write_bits(reversed, count);
    }

    /// Pad the last byte with zero bits.
    fn align(&mut self) {
        if self.count > 0 {
            self.out.push(self.bits as u8);
            self.bits = 0;
            self.count = 0;
        }
    }
}
