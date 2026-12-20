//! Docker artifacts: overlay2 storage, image layer stacks and container config.
//!
//! [`DockerRoot::open`] accepts a Docker data root (`/var/lib/docker`), an
//! `overlay2` storage directory, or a `docker save` image tar. On a data root
//! it reads the overlay2 layout ([`Overlay2`]: `<id>/diff`, `work`, `merged`
//! and the `l/` link map), `repositories.json` (at the root or under
//! `image/overlay2/`), the `image/overlay2/layerdb` metadata (`cache-id`,
//! `diff`, `parent`, `size`) and every `containers/<id>/config.v2.json` with
//! its `hostconfig.json`.
//!
//! [`DockerRoot::layers`] resolves an image id or tag to its ordered layer
//! stack (base first), mapping the image config's `rootfs.diff_ids` to layerdb
//! chain ids and overlay2 cache ids. [`DockerRoot::read_file`] reads one path
//! through that stack, upper layers winning, honouring `.wh.<name>` whiteouts
//! and `.wh..wh..opq` opaque directories, and refusing absolute or `..` paths
//! and symlinked components, so a hostile layer cannot escape its diff
//! directory.
//!
//! Image tars (`layer.tar` members of a `docker save` archive) are read
//! through [`crate::tar`], and their layers resolve through the same whiteout
//! rules. Every walk is capped ([`MAX_STACK_LAYERS`], [`MAX_LAYER_ENTRIES`],
//! [`MAX_FILE_BYTES`] and friends): hostile input yields an empty result or an
//! error, never a panic.

use crate::tar::{Archive as TarArchive, ArchiveEntry, EntryKind};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Layers one image stack may hold.
pub const MAX_STACK_LAYERS: usize = 1024;
/// Layer directories (or layerdb entries) one storage root is scanned for.
pub const MAX_STORAGE_LAYERS: usize = 100_000;
/// Entries indexed from one tar layer.
pub const MAX_LAYER_ENTRIES: usize = 200_000;
/// Bytes one file may have when read through the stack.
pub const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Bytes of one JSON metadata file.
pub const MAX_JSON_BYTES: usize = 16 * 1024 * 1024;
/// Images listed from one root.
pub const MAX_IMAGES: usize = 100_000;
/// Containers listed from one root.
pub const MAX_CONTAINERS: usize = 100_000;
/// Bytes of an image save tar accepted by [`DockerRoot::open_tar`].
pub const MAX_TAR_BYTES: u64 = 512 * 1024 * 1024;
/// Environment entries kept from one container config.
pub const MAX_ENV_ENTRIES: usize = 65_536;
/// Mounts kept from one container config.
pub const MAX_MOUNTS: usize = 4096;
/// Depth a tar hard-link chain is followed.
const MAX_LINK_DEPTH: usize = 16;
/// Deepest JSON nesting accepted.
const MAX_JSON_DEPTH: usize = 64;

/// A failure opening a Docker root or image tar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DockerError {
    /// The filesystem or image tar could not be read.
    Io(io::ErrorKind),
    /// The path holds neither a Docker data root nor an image tar.
    NotARoot,
    /// A metadata file is not valid JSON.
    Json(&'static str),
    /// The image tar is damaged.
    Archive(crate::tar::ArchiveError),
    /// Some input exceeds a parser cap.
    TooLarge(&'static str),
}

impl fmt::Display for DockerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DockerError::Io(kind) => write!(f, "reading the Docker root failed: {kind:?}"),
            DockerError::NotARoot => f.write_str("not a Docker data root or image tar"),
            DockerError::Json(what) => write!(f, "malformed JSON in {what}"),
            DockerError::Archive(error) => write!(f, "the image tar is damaged: {error}"),
            DockerError::TooLarge(what) => write!(f, "{what} exceeds the size limit"),
        }
    }
}

impl std::error::Error for DockerError {}

impl From<io::Error> for DockerError {
    fn from(error: io::Error) -> Self {
        DockerError::Io(error.kind())
    }
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

/// A JSON value, enough of one to read Docker's metadata files.
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(values) => Some(values),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(fields) => Some(fields),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn expect(&mut self, wanted: u8) -> Result<(), &'static str> {
        if self.next() == Some(wanted) {
            Ok(())
        } else {
            Err("unexpected byte")
        }
    }

    fn value(&mut self) -> Result<Json, &'static str> {
        self.skip_whitespace();
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nested too deeply");
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err("unexpected JSON value"),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, &'static str> {
        if self
            .bytes
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(word.as_bytes()))
        {
            self.pos += word.len();
            Ok(value)
        } else {
            Err("unknown JSON literal")
        }
    }

    fn object(&mut self) -> Result<Json, &'static str> {
        self.expect(b'{')?;
        self.depth += 1;
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            fields.push((key, value));
            self.skip_whitespace();
            match self.next() {
                Some(b',') => {}
                Some(b'}') => break,
                _ => return Err("unterminated JSON object"),
            }
        }
        self.depth -= 1;
        Ok(Json::Object(fields))
    }

    fn array(&mut self) -> Result<Json, &'static str> {
        self.expect(b'[')?;
        self.depth += 1;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.skip_whitespace();
            match self.next() {
                Some(b',') => {}
                Some(b']') => break,
                _ => return Err("unterminated JSON array"),
            }
        }
        self.depth -= 1;
        Ok(Json::Array(values))
    }

    fn number(&mut self) -> Result<Json, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON number");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON number");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid JSON number")?;
        Ok(Json::Number)
    }

    fn string(&mut self) -> Result<String, &'static str> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.next() {
                None => return Err("unterminated JSON string"),
                Some(b'"') => {
                    return String::from_utf8(out).map_err(|_| "invalid UTF-8 in JSON string");
                }
                Some(b'\\') => match self.next() {
                    Some(b'"') => out.push(b'"'),
                    Some(b'\\') => out.push(b'\\'),
                    Some(b'/') => out.push(b'/'),
                    Some(b'b') => out.push(0x08),
                    Some(b'f') => out.push(0x0C),
                    Some(b'n') => out.push(b'\n'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'u') => {
                        let unit = self.hex4()?;
                        let code = if (0xD800..=0xDBFF).contains(&unit) {
                            if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                return Err("unpaired surrogate in JSON string");
                            }
                            let low = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("unpaired surrogate in JSON string");
                            }
                            0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                        } else {
                            unit
                        };
                        let character =
                            char::from_u32(code).ok_or("invalid unicode escape in JSON string")?;
                        let mut encoded = [0u8; 4];
                        out.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
                    }
                    _ => return Err("invalid escape in JSON string"),
                },
                Some(byte) if byte < 0x20 => return Err("control character in JSON string"),
                Some(byte) => out.push(byte),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, &'static str> {
        let mut value = 0u32;
        for _ in 0..4 {
            let digit = self.next().ok_or("truncated unicode escape")?;
            let digit = (digit as char)
                .to_digit(16)
                .ok_or("invalid unicode escape")?;
            value = value * 16 + digit;
        }
        Ok(value)
    }
}

fn parse_json_bytes(bytes: &[u8]) -> Option<Json> {
    if bytes.len() > MAX_JSON_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut parser = JsonParser::new(text);
    let value = parser.value().ok()?;
    parser.skip_whitespace();
    (parser.pos == parser.bytes.len()).then_some(value)
}

// ---------------------------------------------------------------------------
// Digests and paths
// ---------------------------------------------------------------------------

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(DIGITS[usize::from(byte >> 4)] as char);
        text.push(DIGITS[usize::from(byte & 0x0F)] as char);
    }
    text
}

fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Normalize an image or layer reference to lowercase `sha256:<hex>` where the
/// value is a bare hex digest.
fn normalize_image_id(value: &str) -> String {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return value;
    }
    match value.strip_prefix("sha256:") {
        Some(hex) if is_hex(hex) => format!("sha256:{hex}"),
        Some(_) => value,
        None if is_hex(&value) => format!("sha256:{value}"),
        None => value,
    }
}

/// Normalize a digest read from layerdb, accepting both the prefixed and the
/// bare hex spelling.
fn normalize_digest(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("sha256:") {
        Some(lower)
    } else if is_hex(&lower) {
        Some(format!("sha256:{lower}"))
    } else {
        Some(lower)
    }
}

/// Split a reference into repository and tag; a reference without a tag means
/// `latest`, and a registry port is not mistaken for one.
fn split_reference(reference: &str) -> (&str, &str) {
    match reference.rfind(':') {
        Some(index) if !reference[index + 1..].contains('/') => {
            (&reference[..index], &reference[index + 1..])
        }
        _ => (reference, "latest"),
    }
}

/// Normalize a path inside a layer: relative, `/`-separated, no `.` or `..`,
/// no empty components. `None` when the path is absolute, escapes upward or is
/// empty.
fn normalize_layer_path(path: &str) -> Option<String> {
    if path.starts_with('/') {
        return None;
    }
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => return None,
            name => components.push(name),
        }
    }
    (!components.is_empty()).then(|| components.join("/"))
}

/// Normalize a path a caller asks for. A leading `/` means the container's
/// root, so it is stripped; `..` and empty paths are still refused.
fn normalize_lookup_path(path: &str) -> Option<String> {
    normalize_layer_path(path.trim_start_matches('/'))
}

fn path_components(path: &str) -> Option<Vec<&str>> {
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => return None,
            name => components.push(name),
        }
    }
    (!components.is_empty()).then_some(components)
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

/// Join `path` below `base`, refusing any existing component that is a
/// symlink. The final component must exist.
fn plain_target(base: &Path, path: &str) -> Option<PathBuf> {
    let components = path_components(path)?;
    let mut current = base.to_path_buf();
    for component in components {
        current.push(component);
        let metadata = fs::symlink_metadata(&current).ok()?;
        if metadata.file_type().is_symlink() {
            return None;
        }
    }
    Some(current)
}

// ---------------------------------------------------------------------------
// Small bounded file helpers
// ---------------------------------------------------------------------------

fn read_capped(path: &Path, cap: usize) -> Option<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > cap as u64 {
        return None;
    }
    let data = fs::read(path).ok()?;
    (data.len() <= cap).then_some(data)
}

fn read_text(path: &Path, cap: usize) -> Option<String> {
    String::from_utf8(read_capped(path, cap)?).ok()
}

fn read_metadata_text(path: &Path) -> Option<String> {
    read_text(path, 4096).map(|text| text.trim().to_string())
}

/// Directory entries sorted for a deterministic walk and capped.
fn sorted_entries(path: &Path, cap: usize) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(path) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    paths.truncate(cap);
    paths
}

fn is_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

/// Whether metadata describes an overlayfs whiteout: a regular marker file or
/// a 0/0 character device.
fn is_whiteout_metadata(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_file() || is_device_whiteout(metadata)
}

/// Whether metadata is a 0/0 character device, overlayfs's whiteout of an
/// ordinary path.
fn is_device_whiteout(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        metadata.file_type().is_char_device() && metadata.rdev() == 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

fn entry_name(path: &Path) -> Option<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
}

fn string_values(value: Option<&Json>, cap: usize) -> Vec<String> {
    value
        .and_then(Json::as_array)
        .map(|values| {
            values
                .iter()
                .take(cap)
                .filter_map(Json::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Repositories
// ---------------------------------------------------------------------------

/// The `repositories.json` map: repository name, then tag, then image id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Repositories {
    repos: BTreeMap<String, BTreeMap<String, String>>,
}

impl Repositories {
    /// Parse `repositories.json`. Both the wrapped
    /// (`{"Repositories": ...}`) and plain forms are accepted.
    pub fn parse(bytes: &[u8]) -> Option<Repositories> {
        let json = parse_json_bytes(bytes)?;
        let map = json.get("Repositories").unwrap_or(&json);
        let fields = map.as_object()?;
        let mut repos = BTreeMap::new();
        for (repository, tags) in fields {
            let Some(tags) = tags.as_object() else {
                continue;
            };
            let mut map = BTreeMap::new();
            for (tag, id) in tags {
                if let Some(id) = id.as_str() {
                    map.insert(tag.clone(), id.to_string());
                }
            }
            if !map.is_empty() {
                repos.insert(repository.clone(), map);
            }
        }
        Some(Repositories { repos })
    }

    /// Add another file's entries, later values winning.
    pub fn merge(&mut self, other: Repositories) {
        for (repository, tags) in other.repos {
            self.repos.entry(repository).or_default().extend(tags);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.repos.is_empty()
    }

    /// Repository name to tag to image id.
    pub fn repos(&self) -> &BTreeMap<String, BTreeMap<String, String>> {
        &self.repos
    }

    /// Every image id the file references, normalized.
    pub fn image_ids(&self) -> BTreeSet<String> {
        self.repos
            .values()
            .flat_map(|tags| tags.values())
            .map(|id| normalize_image_id(id))
            .collect()
    }

    /// Tags of one image as `repository:tag`, sorted.
    pub fn tags_for(&self, image_id: &str) -> Vec<String> {
        let wanted = normalize_image_id(image_id);
        let mut tags = Vec::new();
        for (repository, tag_map) in &self.repos {
            for (tag, id) in tag_map {
                if normalize_image_id(id) == wanted {
                    tags.push(format!("{repository}:{tag}"));
                }
            }
        }
        tags
    }

    /// Resolve `name`, `name:tag` or a full image id to an image id.
    pub fn resolve(&self, reference: &str) -> Option<String> {
        let reference = reference.trim();
        if reference.is_empty() {
            return None;
        }
        let (repository, tag) = split_reference(reference);
        if let Some(id) = self.repos.get(repository).and_then(|tags| tags.get(tag)) {
            return Some(normalize_image_id(id));
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Overlay2 storage
// ---------------------------------------------------------------------------

/// One overlay2 layer directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayLayer {
    /// The directory name, the overlay2 layer id.
    pub id: String,
    /// `<id>/diff`, the layer's filesystem changes.
    pub diff: PathBuf,
    /// `<id>/work`, when present.
    pub work: Option<PathBuf>,
    /// `<id>/merged`, when the layer is mounted.
    pub merged: Option<PathBuf>,
    /// The short name in `l/`, from `<id>/link`.
    pub link: Option<String>,
}

/// The overlay2 storage directory: layer directories and the `l/` link map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overlay2 {
    root: PathBuf,
    layers: BTreeMap<String, OverlayLayer>,
    links: BTreeMap<String, String>,
}

impl Overlay2 {
    /// Scan an overlay2 directory. A missing or unreadable directory yields an
    /// empty map.
    pub fn open(root: impl AsRef<Path>) -> Overlay2 {
        let root = root.as_ref().to_path_buf();
        let mut layers = BTreeMap::new();
        for path in sorted_entries(&root, MAX_STORAGE_LAYERS) {
            let Some(id) = entry_name(&path) else {
                continue;
            };
            if id == "l" || id.starts_with('.') || !is_directory(&path) {
                continue;
            }
            let diff = path.join("diff");
            if !is_directory(&diff) {
                continue;
            }
            let work = is_directory(&path.join("work")).then(|| path.join("work"));
            let merged = is_directory(&path.join("merged")).then(|| path.join("merged"));
            let link = read_metadata_text(&path.join("link")).filter(|link| !link.is_empty());
            layers.insert(
                id.clone(),
                OverlayLayer {
                    id,
                    diff,
                    work,
                    merged,
                    link,
                },
            );
        }

        let mut links = BTreeMap::new();
        for path in sorted_entries(&root.join("l"), MAX_STORAGE_LAYERS) {
            let Some(link) = entry_name(&path) else {
                continue;
            };
            let target = match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_symlink() => fs::read_link(&path)
                    .ok()
                    .map(|target| target.to_string_lossy().into_owned()),
                _ => read_text(&path, 4096),
            };
            let Some(id) = target.as_deref().and_then(link_layer_id) else {
                continue;
            };
            links.insert(link, id);
        }

        Overlay2 {
            root,
            layers,
            links,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Layer id to its directory layout.
    pub fn layers(&self) -> &BTreeMap<String, OverlayLayer> {
        &self.layers
    }

    pub fn layer(&self, id: &str) -> Option<&OverlayLayer> {
        self.layers.get(id)
    }

    /// The `l/` map: short link name to layer id.
    pub fn links(&self) -> &BTreeMap<String, String> {
        &self.links
    }

    pub fn link_target(&self, link: &str) -> Option<&str> {
        self.links.get(link).map(String::as_str)
    }
}

/// The layer id a `l/` target such as `../<id>/diff` names.
fn link_layer_id(target: &str) -> Option<String> {
    use std::path::Component;
    let target = target.trim().trim_end_matches('/');
    let target = target.strip_suffix("/diff").unwrap_or(target);
    let mut components = Path::new(target).components();
    let id = match components.next()? {
        Component::ParentDir => match components.next()? {
            Component::Normal(name) => name,
            _ => return None,
        },
        Component::Normal(name) => name,
        _ => return None,
    };
    if components.next().is_some() {
        return None;
    }
    let id = id.to_str()?;
    (!id.is_empty() && id != "." && id != "..").then(|| id.to_string())
}

// ---------------------------------------------------------------------------
// layerdb
// ---------------------------------------------------------------------------

/// One `image/overlay2/layerdb/<alg>/<chain-id>` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayerDbEntry {
    /// `<alg>:<directory name>`, the chain id.
    pub chain_id: String,
    /// `cache-id`, naming the overlay2 layer directory.
    pub cache_id: Option<String>,
    /// `diff`, the layer's diff id.
    pub diff_id: Option<String>,
    /// `parent`, the chain id below this layer.
    pub parent: Option<String>,
    /// `size` in bytes.
    pub size: Option<u64>,
}

fn scan_layerdb(base: &Path) -> Vec<LayerDbEntry> {
    let mut entries = Vec::new();
    for algorithm in sorted_entries(base, 16) {
        if !is_directory(&algorithm) {
            continue;
        }
        let Some(algorithm_name) = entry_name(&algorithm) else {
            continue;
        };
        for directory in sorted_entries(&algorithm, MAX_STORAGE_LAYERS) {
            if entries.len() >= MAX_STORAGE_LAYERS {
                break;
            }
            if !is_directory(&directory) {
                continue;
            }
            let Some(name) = entry_name(&directory) else {
                continue;
            };
            let cache_id =
                read_metadata_text(&directory.join("cache-id")).filter(|value| !value.is_empty());
            let diff_id = read_metadata_text(&directory.join("diff"))
                .and_then(|value| normalize_digest(&value));
            let parent = read_metadata_text(&directory.join("parent"))
                .and_then(|value| normalize_digest(&value));
            let size = read_metadata_text(&directory.join("size"))
                .and_then(|value| value.parse::<u64>().ok());
            entries.push(LayerDbEntry {
                chain_id: normalize_image_id(&format!("{algorithm_name}:{name}")),
                cache_id,
                diff_id,
                parent,
                size,
            });
        }
    }
    entries.sort_by(|left, right| left.chain_id.cmp(&right.chain_id));
    entries
}

/// The chain ids Docker derives from an ordered list of diff ids.
fn chain_ids(diff_ids: &[String]) -> Vec<String> {
    let mut chain = String::new();
    let mut ids = Vec::with_capacity(diff_ids.len());
    for diff in diff_ids {
        chain = if chain.is_empty() {
            diff.clone()
        } else {
            let mut hasher = Sha256::new();
            hasher.update(chain.as_bytes());
            hasher.update(b" ");
            hasher.update(diff.as_bytes());
            format!("sha256:{}", hex_lower(&hasher.finalize()))
        };
        ids.push(chain.clone());
    }
    ids
}

// ---------------------------------------------------------------------------
// Image config
// ---------------------------------------------------------------------------

/// The parts of an image config JSON this module reads.
#[derive(Clone, Debug, Default)]
struct ImageConfig {
    diff_ids: Vec<String>,
    created: Option<String>,
}

fn parse_image_config(bytes: &[u8]) -> Option<ImageConfig> {
    let json = parse_json_bytes(bytes)?;
    let diff_ids = json
        .get("rootfs")
        .and_then(|rootfs| rootfs.get("diff_ids"))
        .map(|ids| string_values(Some(ids), MAX_STACK_LAYERS))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|id| normalize_digest(&id))
        .collect();
    Some(ImageConfig {
        diff_ids,
        created: json
            .get("created")
            .and_then(Json::as_str)
            .map(str::to_string),
    })
}

// ---------------------------------------------------------------------------
// Layer view: the common interface of a directory layer and a tar layer
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lookup {
    Missing,
    File,
    Dir,
    Symlink,
    Other,
}

trait LayerView {
    fn lookup(&self, path: &str) -> Lookup;
    fn read(&self, path: &str) -> Option<Vec<u8>>;
    fn whiteout(&self, parent: &str, name: &str) -> bool;
    fn opaque(&self, directory: &str) -> bool;
}

impl<T: LayerView + ?Sized> LayerView for &T {
    fn lookup(&self, path: &str) -> Lookup {
        (**self).lookup(path)
    }

    fn read(&self, path: &str) -> Option<Vec<u8>> {
        (**self).read(path)
    }

    fn whiteout(&self, parent: &str, name: &str) -> bool {
        (**self).whiteout(parent, name)
    }

    fn opaque(&self, directory: &str) -> bool {
        (**self).opaque(directory)
    }
}

/// Whether a non-directory ancestor in this layer shadows everything below it.
fn ancestor_blocks<L: LayerView>(layer: &L, target: &str) -> bool {
    let components: Vec<&str> = target.split('/').collect();
    for count in 1..components.len() {
        let prefix = components[..count].join("/");
        match layer.lookup(&prefix) {
            Lookup::File | Lookup::Symlink | Lookup::Other => return true,
            Lookup::Dir | Lookup::Missing => {}
        }
    }
    false
}

/// Whether a whiteout or an opaque directory in this layer hides `target`
/// from the layers below.
fn path_hidden<L: LayerView>(layer: &L, target: &str) -> bool {
    let components: Vec<&str> = target.split('/').collect();
    if layer.opaque("") {
        return true;
    }
    for count in 1..=components.len() {
        let parent = components[..count - 1].join("/");
        if layer.whiteout(&parent, components[count - 1]) {
            return true;
        }
        if count < components.len() {
            let directory = components[..count].join("/");
            if layer.opaque(&directory) {
                return true;
            }
        }
    }
    false
}

/// Read `target` through a stack ordered base first, the way overlayfs
/// merges it: the topmost layer holding the path wins, whiteouts and opaque
/// directories hide everything below them.
fn read_through<L: LayerView>(layers: &[L], target: &str) -> Option<Vec<u8>> {
    for layer in layers {
        if ancestor_blocks(layer, target) {
            return None;
        }
        match layer.lookup(target) {
            Lookup::File => return layer.read(target),
            Lookup::Missing => {}
            Lookup::Dir | Lookup::Symlink | Lookup::Other => return None,
        }
        if path_hidden(layer, target) {
            return None;
        }
    }
    None
}

/// One overlay2 diff directory seen as a layer.
struct DirLayer<'a> {
    diff: &'a Path,
}

impl LayerView for DirLayer<'_> {
    fn lookup(&self, path: &str) -> Lookup {
        let Some(components) = path_components(path) else {
            return Lookup::Missing;
        };
        let last = components.len() - 1;
        let mut current = self.diff.to_path_buf();
        for (index, component) in components.iter().enumerate() {
            current.push(component);
            let Ok(metadata) = fs::symlink_metadata(&current) else {
                return Lookup::Missing;
            };
            let kind = metadata.file_type();
            if kind.is_symlink() {
                return Lookup::Symlink;
            }
            if is_device_whiteout(&metadata) {
                return Lookup::Other;
            }
            if kind.is_dir() {
                if index == last {
                    return Lookup::Dir;
                }
            } else if kind.is_file() {
                return if index == last {
                    Lookup::File
                } else {
                    Lookup::Other
                };
            } else {
                return Lookup::Other;
            }
        }
        Lookup::Missing
    }

    fn read(&self, path: &str) -> Option<Vec<u8>> {
        let target = plain_target(self.diff, path)?;
        let metadata = fs::symlink_metadata(&target).ok()?;
        if !metadata.file_type().is_file() || metadata.len() > MAX_FILE_BYTES as u64 {
            return None;
        }
        let data = fs::read(&target).ok()?;
        (data.len() <= MAX_FILE_BYTES).then_some(data)
    }

    fn whiteout(&self, parent: &str, name: &str) -> bool {
        let marker = join_path(parent, &format!(".wh.{name}"));
        let Some(target) = plain_target(self.diff, &marker) else {
            return false;
        };
        fs::symlink_metadata(target).is_ok_and(|metadata| is_whiteout_metadata(&metadata))
    }

    fn opaque(&self, directory: &str) -> bool {
        let marker = join_path(directory, ".wh..wh..opq");
        let Some(target) = plain_target(self.diff, &marker) else {
            return false;
        };
        fs::symlink_metadata(target).is_ok_and(|metadata| is_whiteout_metadata(&metadata))
    }
}

/// One member of a tar layer, or a hard link to another member.
#[derive(Clone)]
enum TarNode {
    Entry(ArchiveEntry),
    /// A directory implied by a member below it, with no entry of its own.
    Dir,
    HardLink(String),
}

/// One `layer.tar` seen as a layer.
struct TarLayer {
    /// `None` when the member was not a readable tar; such a layer hides
    /// everything below it rather than leaking lower content.
    archive: Option<TarArchive>,
    files: BTreeMap<String, TarNode>,
    /// Fully qualified paths hidden by `.wh.` members or 0/0 char devices.
    whiteouts: BTreeSet<String>,
    /// Directories marked opaque by `.wh..wh..opq`.
    opaque_dirs: BTreeSet<String>,
    /// Entries past [`MAX_LAYER_ENTRIES`] were dropped; the layer is then
    /// treated as opaque at its root so nothing lower leaks through.
    truncated: bool,
}

impl TarLayer {
    fn from_archive(archive: TarArchive) -> TarLayer {
        let mut files = BTreeMap::new();
        let mut implied_dirs = BTreeSet::new();
        let mut whiteouts = BTreeSet::new();
        let mut opaque_dirs = BTreeSet::new();
        let mut truncated = false;
        for entry in archive.entries() {
            let Some(path) = normalize_layer_path(&entry.path) else {
                continue;
            };
            let components: Vec<&str> = path.split('/').collect();
            for count in 1..components.len() {
                if implied_dirs.len() >= MAX_LAYER_ENTRIES {
                    truncated = true;
                    break;
                }
                implied_dirs.insert(components[..count].join("/"));
            }
            let Some(name) = components.last() else {
                continue;
            };
            let parent = components[..components.len() - 1].join("/");
            if *name == ".wh..wh..opq" {
                if opaque_dirs.len() < MAX_LAYER_ENTRIES {
                    opaque_dirs.insert(parent);
                } else {
                    truncated = true;
                }
                continue;
            }
            if let Some(hidden) = name.strip_prefix(".wh.") {
                if whiteouts.len() < MAX_LAYER_ENTRIES {
                    whiteouts.insert(join_path(&parent, hidden));
                } else {
                    truncated = true;
                }
                continue;
            }
            if matches!(entry.kind, EntryKind::CharDevice { major: 0, minor: 0 }) {
                if whiteouts.len() < MAX_LAYER_ENTRIES {
                    whiteouts.insert(path.clone());
                } else {
                    truncated = true;
                }
                continue;
            }
            if files.len() >= MAX_LAYER_ENTRIES {
                truncated = true;
                continue;
            }
            let node = match entry.kind {
                EntryKind::HardLink => entry
                    .link_target
                    .as_deref()
                    .and_then(normalize_layer_path)
                    .map(TarNode::HardLink)
                    .unwrap_or_else(|| TarNode::Entry(entry.clone())),
                _ => TarNode::Entry(entry.clone()),
            };
            files.insert(path, node);
        }
        for directory in implied_dirs {
            if files.len() >= MAX_LAYER_ENTRIES {
                truncated = true;
                break;
            }
            files.entry(directory).or_insert(TarNode::Dir);
        }
        TarLayer {
            archive: Some(archive),
            files,
            whiteouts,
            opaque_dirs,
            truncated,
        }
    }

    fn broken() -> TarLayer {
        TarLayer {
            archive: None,
            files: BTreeMap::new(),
            whiteouts: BTreeSet::new(),
            opaque_dirs: BTreeSet::new(),
            truncated: false,
        }
    }

    fn is_broken(&self) -> bool {
        self.archive.is_none()
    }

    /// Follow hard links within this layer to the entry holding the data.
    fn resolve_entry(&self, path: &str) -> Option<&ArchiveEntry> {
        let mut current = normalize_layer_path(path)?;
        for _ in 0..MAX_LINK_DEPTH {
            match self.files.get(&current) {
                Some(TarNode::Entry(entry)) => return entry.is_file().then_some(entry),
                Some(TarNode::Dir) => return None,
                Some(TarNode::HardLink(target)) => current = target.clone(),
                None => return None,
            }
        }
        None
    }
}

impl LayerView for TarLayer {
    fn lookup(&self, path: &str) -> Lookup {
        if self.is_broken() {
            return Lookup::Missing;
        }
        let Some(mut current) = normalize_layer_path(path) else {
            return Lookup::Missing;
        };
        for _ in 0..MAX_LINK_DEPTH {
            match self.files.get(&current) {
                Some(TarNode::Entry(entry)) => {
                    return match entry.kind {
                        EntryKind::File => Lookup::File,
                        EntryKind::Directory => Lookup::Dir,
                        EntryKind::Symlink => Lookup::Symlink,
                        EntryKind::HardLink => Lookup::Other,
                        _ => Lookup::Other,
                    };
                }
                Some(TarNode::Dir) => return Lookup::Dir,
                Some(TarNode::HardLink(target)) => current = target.clone(),
                None => return Lookup::Missing,
            }
        }
        Lookup::Other
    }

    fn read(&self, path: &str) -> Option<Vec<u8>> {
        let archive = self.archive.as_ref()?;
        let entry = self.resolve_entry(path)?;
        let data = archive.read_all(entry)?;
        (data.len() <= MAX_FILE_BYTES).then_some(data)
    }

    fn whiteout(&self, parent: &str, name: &str) -> bool {
        self.whiteouts.contains(&join_path(parent, name))
    }

    fn opaque(&self, directory: &str) -> bool {
        if directory.is_empty() && (self.is_broken() || self.truncated) {
            return true;
        }
        self.opaque_dirs.contains(directory)
    }
}

// ---------------------------------------------------------------------------
// Layers of an image
// ---------------------------------------------------------------------------

/// One layer in an image's stack.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layer {
    /// The diff id from the image config.
    pub diff_id: String,
    /// The chain id, derived from the diff ids when not stored.
    pub chain_id: Option<String>,
    /// The overlay2 layer directory name, from layerdb.
    pub cache_id: Option<String>,
    /// The layer's size in bytes, from layerdb.
    pub size: Option<u64>,
    /// The overlay2 `diff` directory, when it is on disk.
    pub path: Option<PathBuf>,
}

fn diff_to_cache(layerdb: &[LayerDbEntry]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for entry in layerdb {
        if let (Some(diff), Some(cache)) = (&entry.diff_id, &entry.cache_id) {
            map.entry(diff.clone()).or_insert_with(|| cache.clone());
        }
    }
    map
}

fn directory_layers(
    configs: &BTreeMap<String, ImageConfig>,
    layerdb: &[LayerDbEntry],
    overlay: Option<&Overlay2>,
    image_id: &str,
) -> Vec<Layer> {
    let Some(config) = configs.get(image_id) else {
        return Vec::new();
    };
    let chains = chain_ids(&config.diff_ids);
    let by_diff = diff_to_cache(layerdb);
    let mut layers = Vec::new();
    for (index, diff) in config.diff_ids.iter().take(MAX_STACK_LAYERS).enumerate() {
        let chain = chains.get(index).cloned();
        let entry = chain
            .as_ref()
            .and_then(|chain| layerdb.iter().find(|entry| &entry.chain_id == chain))
            .or_else(|| {
                layerdb
                    .iter()
                    .find(|entry| entry.diff_id.as_deref() == Some(diff.as_str()))
            });
        let cache_id = entry
            .and_then(|entry| entry.cache_id.clone())
            .or_else(|| by_diff.get(diff).cloned());
        let size = entry.and_then(|entry| entry.size);
        let path = cache_id
            .as_ref()
            .and_then(|id| overlay?.layer(id))
            .map(|layer| layer.diff.clone());
        layers.push(Layer {
            diff_id: diff.clone(),
            chain_id: chain,
            cache_id,
            size,
            path,
        });
    }
    layers
}

// ---------------------------------------------------------------------------
// Container config
// ---------------------------------------------------------------------------

/// One mount of a container.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mount {
    pub destination: String,
    pub source: String,
    /// `bind`, `volume`, `tmpfs` and so on.
    pub kind: String,
    pub mode: String,
    pub rw: bool,
}

/// The container fields this module reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// The container name, without Docker's leading `/`.
    pub name: String,
    /// The resolved image id.
    pub image: String,
    /// The creation time as stored, RFC 3339.
    pub created: String,
    /// The resolved command: `Path` and `Args`, or entrypoint and cmd.
    pub command: Vec<String>,
    /// Environment entries as `NAME=value`.
    pub env: Vec<String>,
    pub mounts: Vec<Mount>,
}

/// The summary of a container's `hostconfig.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostConfig {
    pub network_mode: String,
    pub binds: Vec<String>,
    /// Port bindings as `container -> host`.
    pub port_bindings: Vec<String>,
    pub privileged: bool,
    pub auto_remove: bool,
    pub restart_policy: String,
}

/// One container of a Docker root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    pub config: Config,
    pub host_config: HostConfig,
}

fn parse_mounts(json: &Json) -> Vec<Mount> {
    let mut mounts: BTreeMap<String, Mount> = BTreeMap::new();

    let config_mounts = json.get("Config").and_then(|config| config.get("Mounts"));
    for mount in config_mounts.and_then(Json::as_array).unwrap_or(&[]) {
        let Some(destination) = mount.get("Destination").and_then(Json::as_str) else {
            continue;
        };
        if mounts.len() >= MAX_MOUNTS {
            break;
        }
        mounts.insert(
            destination.to_string(),
            Mount {
                destination: destination.to_string(),
                source: mount
                    .get("Source")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string(),
                kind: mount
                    .get("Type")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string(),
                mode: mount
                    .get("Mode")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string(),
                rw: mount.get("RW").and_then(Json::as_bool).unwrap_or(true),
            },
        );
    }

    // MountPoints is an object keyed by destination and is the authoritative
    // record in config.v2.json.
    if let Some(points) = json.get("MountPoints").and_then(Json::as_object) {
        for (destination, mount) in points {
            if mounts.len() >= MAX_MOUNTS {
                break;
            }
            mounts.insert(
                destination.clone(),
                Mount {
                    destination: destination.clone(),
                    source: mount
                        .get("Source")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .to_string(),
                    kind: mount
                        .get("Type")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .to_string(),
                    mode: mount
                        .get("Mode")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .to_string(),
                    rw: mount.get("RW").and_then(Json::as_bool).unwrap_or(true),
                },
            );
        }
    }

    mounts.into_values().collect()
}

fn parse_container(id: &str, bytes: &[u8]) -> Option<Container> {
    let json = parse_json_bytes(bytes)?;
    let config = json.get("Config");
    let name = json
        .get("Name")
        .and_then(Json::as_str)
        .unwrap_or("")
        .trim_start_matches('/')
        .to_string();
    let image = json
        .get("Image")
        .and_then(Json::as_str)
        .or_else(|| {
            config
                .and_then(|config| config.get("Image"))
                .and_then(Json::as_str)
        })
        .unwrap_or("")
        .to_string();
    let created = json
        .get("Created")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let mut command = Vec::new();
    if let Some(path) = json.get("Path").and_then(Json::as_str)
        && !path.is_empty()
    {
        command.push(path.to_string());
        command.extend(string_values(json.get("Args"), MAX_ENV_ENTRIES));
    }
    if command.is_empty() {
        command.extend(string_values(
            config.and_then(|config| config.get("Entrypoint")),
            MAX_ENV_ENTRIES,
        ));
        command.extend(string_values(
            config.and_then(|config| config.get("Cmd")),
            MAX_ENV_ENTRIES,
        ));
    }
    let env = string_values(config.and_then(|config| config.get("Env")), MAX_ENV_ENTRIES);
    Some(Container {
        id: id.to_string(),
        config: Config {
            name,
            image,
            created,
            command,
            env,
            mounts: parse_mounts(&json),
        },
        host_config: HostConfig::default(),
    })
}

fn parse_host_config(bytes: &[u8]) -> Option<HostConfig> {
    let json = parse_json_bytes(bytes)?;
    let mut port_bindings = Vec::new();
    if let Some(bindings) = json.get("PortBindings").and_then(Json::as_object) {
        'outer: for (container, hosts) in bindings {
            for host in hosts.as_array().unwrap_or(&[]) {
                if port_bindings.len() >= MAX_MOUNTS {
                    break 'outer;
                }
                let address = host.get("HostIp").and_then(Json::as_str).unwrap_or("");
                let port = host.get("HostPort").and_then(Json::as_str).unwrap_or("");
                port_bindings.push(format!("{container} -> {address}:{port}"));
            }
        }
    }
    Some(HostConfig {
        network_mode: json
            .get("NetworkMode")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string(),
        binds: string_values(json.get("Binds"), MAX_MOUNTS),
        port_bindings,
        privileged: json
            .get("Privileged")
            .and_then(Json::as_bool)
            .unwrap_or(false),
        auto_remove: json
            .get("AutoRemove")
            .and_then(Json::as_bool)
            .unwrap_or(false),
        restart_policy: json
            .get("RestartPolicy")
            .and_then(|policy| policy.get("Name"))
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

fn scan_containers(directory: &Path) -> Vec<Container> {
    let mut containers = Vec::new();
    for path in sorted_entries(directory, MAX_CONTAINERS) {
        if containers.len() >= MAX_CONTAINERS {
            break;
        }
        if !is_directory(&path) {
            continue;
        }
        let Some(id) = entry_name(&path) else {
            continue;
        };
        let Some(bytes) = read_capped(&path.join("config.v2.json"), MAX_JSON_BYTES) else {
            continue;
        };
        let Some(mut container) = parse_container(&id, &bytes) else {
            continue;
        };
        if let Some(host) = read_capped(&path.join("hostconfig.json"), MAX_JSON_BYTES) {
            container.host_config = parse_host_config(&host).unwrap_or_default();
        }
        containers.push(container);
    }
    containers
}

// ---------------------------------------------------------------------------
// Images and the Docker root
// ---------------------------------------------------------------------------

/// One image of a Docker root or image tar.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Image {
    /// The image id, `sha256:<hex>`.
    pub id: String,
    /// `repository:tag` names pointing at it.
    pub tags: Vec<String>,
    /// Creation time from the image config.
    pub created: Option<String>,
    /// Sum of the layer sizes when every layer has one.
    pub size: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootKind {
    Directory,
    ImageTar,
}

/// An image of a `docker save` tar with its parsed layers.
struct TarImage {
    id: String,
    tags: Vec<String>,
    config: ImageConfig,
    layers: Vec<TarLayer>,
}

/// An opened Docker data root or `docker save` image tar.
pub struct DockerRoot {
    kind: RootKind,
    path: Option<PathBuf>,
    overlay: Option<Overlay2>,
    repositories: Repositories,
    layerdb: Vec<LayerDbEntry>,
    images: Vec<Image>,
    containers: Vec<Container>,
    image_configs: BTreeMap<String, ImageConfig>,
    tar_images: Vec<TarImage>,
}

impl fmt::Debug for DockerRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DockerRoot")
            .field("kind", &self.kind)
            .field("path", &self.path)
            .field("images", &self.images.len())
            .field("containers", &self.containers.len())
            .field("layerdb", &self.layerdb.len())
            .field("tar_images", &self.tar_images.len())
            .finish()
    }
}

impl DockerRoot {
    /// Open a Docker data root, an overlay2 directory or a `docker save`
    /// image tar file.
    pub fn open(path: impl AsRef<Path>) -> Result<DockerRoot, DockerError> {
        let path = path.as_ref();
        let metadata = fs::metadata(path)?;
        if metadata.is_file() {
            if metadata.len() > MAX_TAR_BYTES {
                return Err(DockerError::TooLarge("image tar"));
            }
            let bytes = fs::read(path)?;
            return DockerRoot::open_tar(&bytes);
        }
        if !metadata.is_dir() {
            return Err(DockerError::NotARoot);
        }
        DockerRoot::open_directory(path)
    }

    /// Open an in-memory image tar: a `docker save` archive or an OCI image
    /// layout.
    pub fn open_tar(bytes: &[u8]) -> Result<DockerRoot, DockerError> {
        if bytes.len() as u64 > MAX_TAR_BYTES {
            return Err(DockerError::TooLarge("image tar"));
        }
        let archive = TarArchive::parse(bytes).map_err(DockerError::Archive)?;
        if archive.by_path("manifest.json").is_none() {
            let tar_images = oci_images(&archive);
            return if tar_images.is_empty() {
                Err(DockerError::NotARoot)
            } else {
                Ok(tar_root(tar_images))
            };
        }
        let manifest_bytes = read_member(&archive, "manifest.json", MAX_JSON_BYTES)
            .ok_or(DockerError::Json("manifest.json"))?;
        let manifest =
            parse_json_bytes(&manifest_bytes).ok_or(DockerError::Json("manifest.json"))?;
        let manifest = manifest
            .as_array()
            .ok_or(DockerError::Json("manifest.json"))?;

        let mut tar_images = Vec::new();
        for item in manifest.iter().take(MAX_IMAGES) {
            let Some(config_name) = item.get("Config").and_then(Json::as_str) else {
                continue;
            };
            let Some(config_path) = normalize_layer_path(config_name) else {
                continue;
            };
            let Some(config_bytes) = read_member(&archive, &config_path, MAX_JSON_BYTES) else {
                continue;
            };
            let Some(config) = parse_image_config(&config_bytes) else {
                continue;
            };
            let id = config_image_id(&config_path);
            let mut tags = Vec::new();
            if let Some(repositories) = item.get("Repositories").and_then(Json::as_object) {
                for (repository, tag_map) in repositories {
                    for (tag, _) in tag_map.as_object().unwrap_or(&[]) {
                        tags.push(format!("{repository}:{tag}"));
                    }
                }
            }
            tags.sort();
            tags.dedup();

            let mut layers = Vec::new();
            let layer_paths = item.get("Layers").and_then(Json::as_array).unwrap_or(&[]);
            for layer in layer_paths.iter().take(MAX_STACK_LAYERS) {
                let parsed = layer
                    .as_str()
                    .and_then(normalize_layer_path)
                    .and_then(|name| archive.by_path(&name))
                    .and_then(|entry| archive.read_all(entry))
                    .and_then(|data| TarArchive::parse(&data).ok())
                    .map(TarLayer::from_archive);
                layers.push(parsed.unwrap_or_else(TarLayer::broken));
            }
            tar_images.push(TarImage {
                id,
                tags,
                config,
                layers,
            });
        }
        if tar_images.is_empty() {
            return Err(DockerError::NotARoot);
        }
        Ok(tar_root(tar_images))
    }

    fn open_directory(path: &Path) -> Result<DockerRoot, DockerError> {
        let overlay_path = if path.join("overlay2").is_dir() {
            Some(path.join("overlay2"))
        } else if looks_like_overlay2(path) {
            Some(path.to_path_buf())
        } else if path.join("image").is_dir()
            || path.join("containers").is_dir()
            || path.join("repositories.json").is_file()
        {
            None
        } else {
            return Err(DockerError::NotARoot);
        };
        let overlay = overlay_path.as_deref().map(Overlay2::open);

        let mut image_dirs = vec![path.join("image/overlay2")];
        let mut container_dirs = vec![path.join("containers")];
        if overlay_path.as_deref() == Some(path)
            && let Some(parent) = path.parent()
        {
            image_dirs.push(parent.join("image/overlay2"));
            container_dirs.push(parent.join("containers"));
        }

        let mut repositories = Repositories::default();
        let mut repository_paths = vec![path.join("repositories.json")];
        repository_paths.extend(
            image_dirs
                .iter()
                .map(|directory| directory.join("repositories.json")),
        );
        for repository_path in repository_paths {
            if let Some(bytes) = read_capped(&repository_path, MAX_JSON_BYTES)
                && let Some(parsed) = Repositories::parse(&bytes)
            {
                repositories.merge(parsed);
            }
        }

        let layerdb = image_dirs
            .iter()
            .find(|directory| directory.join("layerdb").is_dir())
            .map(|directory| scan_layerdb(&directory.join("layerdb")))
            .unwrap_or_default();
        let image_configs = image_dirs
            .iter()
            .find(|directory| directory.join("imagedb/content").is_dir())
            .map(|directory| scan_imagedb(&directory.join("imagedb/content")))
            .unwrap_or_default();

        let mut containers = Vec::new();
        for directory in container_dirs {
            containers.extend(scan_containers(&directory));
            if containers.len() >= MAX_CONTAINERS {
                containers.truncate(MAX_CONTAINERS);
                break;
            }
        }

        let mut images: BTreeMap<String, Image> = BTreeMap::new();
        for (id, config) in &image_configs {
            images.insert(
                id.clone(),
                Image {
                    id: id.clone(),
                    tags: repositories.tags_for(id),
                    created: config.created.clone(),
                    size: None,
                },
            );
        }
        for id in repositories.image_ids() {
            let image = images.entry(id.clone()).or_insert_with(|| Image {
                id: id.clone(),
                tags: repositories.tags_for(&id),
                created: None,
                size: None,
            });
            if image.tags.is_empty() {
                image.tags = repositories.tags_for(&id);
            }
        }
        for image in images.values_mut() {
            let layers = directory_layers(&image_configs, &layerdb, overlay.as_ref(), &image.id);
            if !layers.is_empty() && layers.iter().all(|layer| layer.size.is_some()) {
                image.size = Some(
                    layers
                        .iter()
                        .filter_map(|layer| layer.size)
                        .fold(0u64, u64::saturating_add),
                );
            }
        }
        let mut images: Vec<Image> = images.into_values().collect();
        images.truncate(MAX_IMAGES);

        Ok(DockerRoot {
            kind: RootKind::Directory,
            path: Some(path.to_path_buf()),
            overlay,
            repositories,
            layerdb,
            images,
            containers,
            image_configs,
            tar_images: Vec::new(),
        })
    }

    /// The data root this was opened from, when it was a directory.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The overlay2 storage, when the root has one.
    pub fn overlay2(&self) -> Option<&Overlay2> {
        self.overlay.as_ref()
    }

    pub fn repositories(&self) -> &Repositories {
        &self.repositories
    }

    /// The layerdb metadata entries, sorted by chain id.
    pub fn layerdb(&self) -> &[LayerDbEntry] {
        &self.layerdb
    }

    pub fn images(&self) -> &[Image] {
        &self.images
    }

    pub fn containers(&self) -> &[Container] {
        &self.containers
    }

    fn resolve_image_id(&self, reference: &str) -> Option<String> {
        let reference = reference.trim();
        if reference.is_empty() {
            return None;
        }
        self.images
            .iter()
            .find(|image| image_matches(image, reference))
            .map(|image| image.id.clone())
            .or_else(|| self.repositories.resolve(reference))
    }

    /// The ordered layer stack of an image, base first, addressed by id, tag
    /// or short id. Unknown images yield an empty list.
    pub fn layers(&self, image: &str) -> Vec<Layer> {
        let Some(id) = self.resolve_image_id(image) else {
            return Vec::new();
        };
        match self.kind {
            RootKind::Directory => directory_layers(
                &self.image_configs,
                &self.layerdb,
                self.overlay.as_ref(),
                &id,
            ),
            RootKind::ImageTar => {
                let Some(image) = self.tar_images.iter().find(|image| image.id == id) else {
                    return Vec::new();
                };
                let chains = chain_ids(&image.config.diff_ids);
                image
                    .layers
                    .iter()
                    .enumerate()
                    .take(MAX_STACK_LAYERS)
                    .map(|(index, _)| Layer {
                        diff_id: image
                            .config
                            .diff_ids
                            .get(index)
                            .cloned()
                            .unwrap_or_default(),
                        chain_id: chains.get(index).cloned(),
                        cache_id: None,
                        size: None,
                        path: None,
                    })
                    .collect()
            }
        }
    }

    /// Read one file through an image's layer stack, upper layers winning.
    ///
    /// Returns `None` for an unknown image, an absolute or `..` path, a path
    /// that is a directory, symlink or whiteout, or a file over
    /// [`MAX_FILE_BYTES`].
    pub fn read_file(&self, image: &str, path: &str) -> Option<Vec<u8>> {
        let target = normalize_lookup_path(path)?;
        if target
            .split('/')
            .any(|component| component.starts_with(".wh."))
        {
            return None;
        }
        let id = self.resolve_image_id(image)?;
        match self.kind {
            RootKind::Directory => {
                let overlay = self.overlay.as_ref()?;
                let layers =
                    directory_layers(&self.image_configs, &self.layerdb, Some(overlay), &id);
                let mut views = Vec::with_capacity(layers.len());
                for layer in layers.iter().rev() {
                    // An unresolvable layer must hide the layers below it:
                    // reading past it could return a file the image replaced.
                    let stored = layer
                        .cache_id
                        .as_deref()
                        .and_then(|cache_id| overlay.layer(cache_id))?;
                    views.push(DirLayer { diff: &stored.diff });
                }
                read_through(&views, &target)
            }
            RootKind::ImageTar => {
                let image = self.tar_images.iter().find(|image| image.id == id)?;
                let views: Vec<&TarLayer> = image.layers.iter().rev().collect();
                read_through(&views, &target)
            }
        }
    }
}

/// Whether an image reference names an image: exact id, short id or tag.
fn image_matches(image: &Image, reference: &str) -> bool {
    if image.id == reference {
        return true;
    }
    let bare = image.id.strip_prefix("sha256:").unwrap_or(&image.id);
    let reference_hex = reference.strip_prefix("sha256:").unwrap_or(reference);
    if reference_hex.len() >= 4
        && reference_hex.len() <= bare.len()
        && is_hex(reference_hex)
        && bare.starts_with(reference_hex)
    {
        return true;
    }
    let (repository, tag) = split_reference(reference);
    image.tags.iter().any(|candidate| {
        candidate
            .rsplit_once(':')
            .is_some_and(|(name, label)| name == repository && label == tag)
    })
}

fn looks_like_overlay2(path: &Path) -> bool {
    if path.join("l").is_dir() {
        return true;
    }
    sorted_entries(path, 16)
        .iter()
        .any(|entry| entry.join("diff").is_dir())
}

fn scan_imagedb(content: &Path) -> BTreeMap<String, ImageConfig> {
    let mut configs = BTreeMap::new();
    for algorithm in sorted_entries(content, 16) {
        if !is_directory(&algorithm) {
            continue;
        }
        let Some(algorithm_name) = entry_name(&algorithm) else {
            continue;
        };
        for entry in sorted_entries(&algorithm, MAX_IMAGES) {
            if configs.len() >= MAX_IMAGES {
                break;
            }
            let Some(name) = entry_name(&entry) else {
                continue;
            };
            let Some(bytes) = read_capped(&entry, MAX_JSON_BYTES) else {
                continue;
            };
            if let Some(config) = parse_image_config(&bytes) {
                configs.insert(
                    normalize_image_id(&format!("{algorithm_name}:{name}")),
                    config,
                );
            }
        }
    }
    configs
}

/// The image id of a `docker save` config member such as `<hex>.json`.
fn config_image_id(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.strip_suffix(".json").unwrap_or(name);
    if is_hex(stem) {
        format!("sha256:{}", stem.to_ascii_lowercase())
    } else {
        stem.to_string()
    }
}

/// Assemble a root over the images found in an image tar.
fn tar_root(tar_images: Vec<TarImage>) -> DockerRoot {
    let mut images: BTreeMap<String, Image> = BTreeMap::new();
    for image in &tar_images {
        let listed = images.entry(image.id.clone()).or_insert_with(|| Image {
            id: image.id.clone(),
            tags: Vec::new(),
            created: image.config.created.clone(),
            size: None,
        });
        listed.tags.extend(image.tags.iter().cloned());
        listed.tags.sort();
        listed.tags.dedup();
        if listed.created.is_none() {
            listed.created = image.config.created.clone();
        }
    }
    DockerRoot {
        kind: RootKind::ImageTar,
        path: None,
        overlay: None,
        repositories: Repositories::default(),
        layerdb: Vec::new(),
        images: images.into_values().collect(),
        containers: Vec::new(),
        image_configs: BTreeMap::new(),
        tar_images,
    }
}

/// Read one archive member, checking its declared size against `cap` before
/// copying it.
fn read_member(archive: &TarArchive, path: &str, cap: usize) -> Option<Vec<u8>> {
    let entry = archive.by_path(path)?;
    if entry.size > cap as u64 {
        return None;
    }
    let data = archive.read_all(entry)?;
    (data.len() <= cap).then_some(data)
}

/// The member path of an OCI blob, `blobs/<algorithm>/<hex>`.
fn oci_blob_path(digest: &str) -> Option<String> {
    let (algorithm, hex) = digest.split_once(':')?;
    if !is_hex(hex) || algorithm.is_empty() {
        return None;
    }
    normalize_layer_path(&format!(
        "blobs/{}/{}",
        algorithm.to_ascii_lowercase(),
        hex.to_ascii_lowercase()
    ))
}

/// Give a bare OCI reference name its `:latest` tag.
fn normalize_tag(name: &str) -> String {
    let (repository, tag) = split_reference(name.trim());
    format!("{repository}:{tag}")
}

/// Decompress an OCI layer blob when it carries a gzip or zstd header.
fn decompress_oci_layer(data: Vec<u8>) -> Option<Vec<u8>> {
    let compressed =
        data.starts_with(&[0x1f, 0x8b, 0x08]) || data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]);
    if compressed {
        crate::compress::decompress_auto(&data, MAX_FILE_BYTES).ok()
    } else {
        Some(data)
    }
}

/// Images of an OCI image layout tar (`oci-layout`, `index.json`, blobs).
fn oci_images(archive: &TarArchive) -> Vec<TarImage> {
    let Some(index_bytes) = read_member(archive, "index.json", MAX_JSON_BYTES) else {
        return Vec::new();
    };
    let Some(index) = parse_json_bytes(&index_bytes) else {
        return Vec::new();
    };
    let mut images = Vec::new();
    for descriptor in index
        .get("manifests")
        .and_then(Json::as_array)
        .unwrap_or(&[])
    {
        if images.len() >= MAX_IMAGES {
            break;
        }
        let Some(manifest_digest) = descriptor.get("digest").and_then(Json::as_str) else {
            continue;
        };
        let Some(manifest_path) = oci_blob_path(manifest_digest) else {
            continue;
        };
        let Some(manifest_bytes) = read_member(archive, &manifest_path, MAX_JSON_BYTES) else {
            continue;
        };
        let Some(manifest) = parse_json_bytes(&manifest_bytes) else {
            continue;
        };
        let Some(config_digest) = manifest
            .get("config")
            .and_then(|config| config.get("digest"))
            .and_then(Json::as_str)
        else {
            continue;
        };
        let Some(config_path) = oci_blob_path(config_digest) else {
            continue;
        };
        let Some(config_bytes) = read_member(archive, &config_path, MAX_JSON_BYTES) else {
            continue;
        };
        let Some(config) = parse_image_config(&config_bytes) else {
            continue;
        };
        let id = normalize_image_id(config_digest);
        let tags = descriptor
            .get("annotations")
            .and_then(|annotations| annotations.get("org.opencontainers.image.ref.name"))
            .and_then(Json::as_str)
            .map(|name| vec![normalize_tag(name)])
            .unwrap_or_default();

        let mut layers = Vec::new();
        for layer in manifest
            .get("layers")
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .take(MAX_STACK_LAYERS)
        {
            let parsed = layer
                .get("digest")
                .and_then(Json::as_str)
                .and_then(oci_blob_path)
                .and_then(|path| read_member(archive, &path, MAX_TAR_BYTES as usize))
                .and_then(decompress_oci_layer)
                .and_then(|data| TarArchive::parse(&data).ok())
                .map(TarLayer::from_archive);
            layers.push(parsed.unwrap_or_else(TarLayer::broken));
        }
        images.push(TarImage {
            id,
            tags,
            config,
            layers,
        });
    }
    images
}
