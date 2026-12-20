//! Threat-intelligence indicator parsing and matching.
//!
//! An indicator is one observable a feed reports as malicious: a file hash,
//! a domain, a URL, an address, an email address, a file path, a registry
//! key, a mutex, a user agent or the name of a YARA rule.
//! [`IndicatorKind`] names the kinds, [`Indicator`] is the normalized
//! record and [`IndicatorSet`] holds a deduplicated collection.
//!
//! # Importers
//!
//! [`IndicatorSet`] reads five formats:
//!
//! | Method | Format |
//! | --- | --- |
//! | [`IndicatorSet::parse_stix_json`] | STIX 2.1 JSON bundle or indicator objects |
//! | [`IndicatorSet::parse_misp_json`] | MISP JSON attributes |
//! | [`IndicatorSet::parse_openioc_xml`] | OpenIOC 1.1 XML (`IndicatorItem`) |
//! | [`IndicatorSet::parse_text`] | plain text, one indicator per line |
//! | [`IndicatorSet::from_files`] | any of the above, detected per file |
//!
//! A text line may carry a `type:` prefix (`domain: ...`, `sha256: ...`);
//! without one the kind is inferred from the value shape by
//! [`detect_kind`]. STIX patterns are read from their
//! `object:property = 'value'` comparisons, so
//! `[file:hashes.'SHA-256' = '...']`, `[domain-name:value = '...']`,
//! `[ipv4-addr:value = '...']` and `[url:value = '...']` become indicators,
//! in compound patterns as well. OpenIOC values take their kind from the
//! `Context search` path and their text from `Content`.
//!
//! # Defanging and normalization
//!
//! Feeds often defang observables so they cannot be clicked:
//! `example[.]com`, `hxxp://...`, `user[at]example[.]com`. [`refang`]
//! restores them, [`defang`] reverses that for display, and every importer
//! refangs before storing. Values are normalized when added: hashes to
//! lowercase hex of the right length, domains and URLs to lowercase,
//! addresses through [`std::net`] to their canonical form, and the domain
//! part of an email address to lowercase. Indicators with the same kind and
//! normalized value are stored once.
//!
//! # Matching
//!
//! [`IndicatorSet::match_bytes`] hashes the bytes (MD5, SHA-1, SHA-256) and
//! searches them for the textual indicators; [`IndicatorSet::match_path`]
//! compares file paths and registry keys, with `/` and `\` treated alike;
//! [`IndicatorSet::match_event`] searches named timeline fields. Each
//! result is an [`IocHit`] naming the indicator, where it matched and at
//! which byte offset, and the set keeps them for [`IndicatorSet::hits`].
//!
//! # Bounds
//!
//! Indicators ([`MAX_INDICATORS`]), one pattern or value
//! ([`MAX_PATTERN_BYTES`]), input text ([`MAX_INPUT_BYTES`]) and hits
//! ([`MAX_HITS`], and [`MAX_OCCURRENCES_PER_INDICATOR`] per indicator) are
//! capped, and JSON/XML nesting is bounded, so a hostile bundle, attribute
//! file or IOC document yields a typed [`IocError`] or is skipped, never a
//! panic.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::Path;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Most indicators one [`IndicatorSet`] holds; further ones are skipped.
pub const MAX_INDICATORS: usize = 100_000;
/// Longest indicator value, STIX pattern or single parsed string.
pub const MAX_PATTERN_BYTES: usize = 16 * 1024;
/// Longest input document one importer accepts.
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
/// Most hits one [`IndicatorSet`] keeps; matching stops at the cap.
pub const MAX_HITS: usize = 10_000;
/// Most hits one indicator contributes per matching call.
pub const MAX_OCCURRENCES_PER_INDICATOR: usize = 64;

const MAX_SOURCE_BYTES: usize = 512;
const MAX_DESCRIPTION_BYTES: usize = 4096;
const MAX_JSON_DEPTH: usize = 64;
const MAX_JSON_NODES: usize = 1_000_000;
const MAX_XML_DEPTH: usize = 64;
const MAX_PATTERN_INDICATORS: usize = 256;
const MAX_PATTERN_COMPARISONS: usize = 1024;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why an indicator document could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IocError {
    /// An input exceeds a parser cap.
    TooLarge { what: &'static str, limit: usize },
    /// A JSON document is malformed.
    Json { offset: usize, message: String },
    /// An XML document is malformed.
    Xml { offset: usize, message: String },
    /// A file could not be read.
    Io { path: String, message: String },
}

impl fmt::Display for IocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IocError::TooLarge { what, limit } => {
                write!(f, "{what} exceeds the limit of {limit} bytes")
            }
            IocError::Json { offset, message } => {
                write!(f, "JSON error at byte {offset}: {message}")
            }
            IocError::Xml { offset, message } => {
                write!(f, "XML error at byte {offset}: {message}")
            }
            IocError::Io { path, message } => write!(f, "{path}: {message}"),
        }
    }
}

impl std::error::Error for IocError {}

// ---------------------------------------------------------------------------
// Indicator model
// ---------------------------------------------------------------------------

/// The kind of observable an indicator names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IndicatorKind {
    /// MD5 file hash, 32 hex digits.
    Md5,
    /// SHA-1 file hash, 40 hex digits.
    Sha1,
    /// SHA-256 file hash, 64 hex digits.
    Sha256,
    /// DNS domain name.
    Domain,
    /// URL.
    Url,
    /// IPv4 address.
    Ipv4,
    /// IPv6 address.
    Ipv6,
    /// Email address.
    Email,
    /// File path.
    FilePath,
    /// Windows registry key.
    RegistryKey,
    /// Mutex name.
    Mutex,
    /// HTTP user agent.
    UserAgent,
    /// YARA rule, by name only.
    YaraRule,
}

impl IndicatorKind {
    /// Every kind, in declaration order.
    pub const ALL: [IndicatorKind; 13] = [
        IndicatorKind::Md5,
        IndicatorKind::Sha1,
        IndicatorKind::Sha256,
        IndicatorKind::Domain,
        IndicatorKind::Url,
        IndicatorKind::Ipv4,
        IndicatorKind::Ipv6,
        IndicatorKind::Email,
        IndicatorKind::FilePath,
        IndicatorKind::RegistryKey,
        IndicatorKind::Mutex,
        IndicatorKind::UserAgent,
        IndicatorKind::YaraRule,
    ];

    /// The lowercase name used in text prefixes and JSONL.
    pub fn as_str(self) -> &'static str {
        match self {
            IndicatorKind::Md5 => "md5",
            IndicatorKind::Sha1 => "sha1",
            IndicatorKind::Sha256 => "sha256",
            IndicatorKind::Domain => "domain",
            IndicatorKind::Url => "url",
            IndicatorKind::Ipv4 => "ipv4",
            IndicatorKind::Ipv6 => "ipv6",
            IndicatorKind::Email => "email",
            IndicatorKind::FilePath => "file_path",
            IndicatorKind::RegistryKey => "registry_key",
            IndicatorKind::Mutex => "mutex",
            IndicatorKind::UserAgent => "user_agent",
            IndicatorKind::YaraRule => "yara_rule",
        }
    }

    /// Parse a kind name or one of its common aliases, case-insensitively.
    pub fn parse(text: &str) -> Option<IndicatorKind> {
        match text.trim().to_ascii_lowercase().as_str() {
            "md5" | "md-5" => Some(IndicatorKind::Md5),
            "sha1" | "sha-1" => Some(IndicatorKind::Sha1),
            "sha256" | "sha-256" => Some(IndicatorKind::Sha256),
            "domain" | "domain-name" | "hostname" | "host" => Some(IndicatorKind::Domain),
            "url" | "uri" | "link" => Some(IndicatorKind::Url),
            "ipv4" | "ip4" | "ip" | "ip-src" | "ip-dst" => Some(IndicatorKind::Ipv4),
            "ipv6" | "ip6" => Some(IndicatorKind::Ipv6),
            "email" | "email-src" | "email-dst" => Some(IndicatorKind::Email),
            "file_path" | "file-path" | "filepath" | "filename" | "file" | "path" => {
                Some(IndicatorKind::FilePath)
            }
            "registry_key" | "registry-key" | "registrykey" | "registry" | "regkey" => {
                Some(IndicatorKind::RegistryKey)
            }
            "mutex" => Some(IndicatorKind::Mutex),
            "user_agent" | "user-agent" | "useragent" | "ua" => Some(IndicatorKind::UserAgent),
            "yara_rule" | "yara-rule" | "yara" | "yararule" => Some(IndicatorKind::YaraRule),
            _ => None,
        }
    }

    /// Whether this kind is a file hash.
    pub fn is_hash(self) -> bool {
        matches!(
            self,
            IndicatorKind::Md5 | IndicatorKind::Sha1 | IndicatorKind::Sha256
        )
    }

    fn for_hex_length(length: usize) -> Option<IndicatorKind> {
        match length {
            32 => Some(IndicatorKind::Md5),
            40 => Some(IndicatorKind::Sha1),
            64 => Some(IndicatorKind::Sha256),
            _ => None,
        }
    }
}

/// One normalized threat-intelligence indicator.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Indicator {
    /// What the value is.
    pub kind: IndicatorKind,
    /// The normalized value, refanged and canonicalized.
    pub value: String,
    /// Where it came from: an importer name or a feed label.
    pub source: String,
    /// Free text from the feed, such as a STIX name or MISP comment.
    pub description: String,
}

impl Indicator {
    /// The value in defanged form, safe to show or paste.
    pub fn defanged(&self) -> String {
        defang(&self.value)
    }
}

/// One match of an indicator against data, a path or an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IocHit {
    /// The indicator that matched.
    pub indicator: Indicator,
    /// Where it matched: a hash algorithm, `bytes`, `path` or
    /// `event:<field>`.
    pub r#where: String,
    /// Byte offset of the match in the searched data; 0 for hash matches.
    pub offset: usize,
}

// ---------------------------------------------------------------------------
// Defanging
// ---------------------------------------------------------------------------

/// `(pattern, replacement)` pairs restored by [`refang`], longest first per
/// overlapping form.
const REFANG: &[(&str, &str)] = &[
    ("[://]", "://"),
    ("[:]", ":"),
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
    ("[dot]", "."),
    ("(dot)", "."),
    ("{dot}", "."),
    ("[at]", "@"),
    ("(@)", "@"),
    ("{@}", "@"),
    ("[@]", "@"),
    ("[slash]", "/"),
    ("[backslash]", "\\"),
    ("hxxps", "https"),
    ("hxxp", "http"),
];

/// Restore a defanged string: `example[.]com` becomes `example.com`,
/// `hxxp[:]//` becomes `http://`, `user[at]host` becomes `user@host`.
///
/// Unknown text is copied unchanged, and the function never panics on any
/// input.
pub fn refang(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let mut matched = None;
        for (pattern, replacement) in REFANG {
            if starts_ignore_ascii_case(rest, pattern) {
                matched = Some((pattern.len(), *replacement));
                break;
            }
        }
        if let Some((length, replacement)) = matched {
            out.push_str(replacement);
            rest = &rest[length..];
        } else {
            let character = rest.chars().next().unwrap_or('\0');
            out.push(character);
            rest = &rest[character.len_utf8()..];
        }
    }
    out
}

/// Defang a string for display: `http` becomes `hxxp`, `://` becomes
/// `[://]`, `.` becomes `[.]` and `@` becomes `[at]`.
pub fn defang(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut rest = text;
    while !rest.is_empty() {
        if starts_ignore_ascii_case(rest, "https") {
            out.push_str("hxxps");
            rest = &rest[5..];
        } else if starts_ignore_ascii_case(rest, "http") {
            out.push_str("hxxp");
            rest = &rest[4..];
        } else if rest.starts_with("://") {
            out.push_str("[://]");
            rest = &rest[3..];
        } else {
            let character = rest.chars().next().unwrap_or('\0');
            match character {
                '.' => out.push_str("[.]"),
                '@' => out.push_str("[at]"),
                other => out.push(other),
            }
            rest = &rest[character.len_utf8()..];
        }
    }
    out
}

fn starts_ignore_ascii_case(text: &str, pattern: &str) -> bool {
    text.as_bytes()
        .get(..pattern.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(pattern.as_bytes()))
}

// ---------------------------------------------------------------------------
// Normalization and kind detection
// ---------------------------------------------------------------------------

fn normalize(kind: IndicatorKind, raw: &str) -> Option<String> {
    let refanged = refang(raw);
    let value = refanged
        .trim()
        .trim_matches(|character| character == '"' || character == '\'')
        .trim();
    if value.is_empty() || value.len() > MAX_PATTERN_BYTES {
        return None;
    }
    match kind {
        IndicatorKind::Md5 => normalize_hash(value, 32),
        IndicatorKind::Sha1 => normalize_hash(value, 40),
        IndicatorKind::Sha256 => normalize_hash(value, 64),
        IndicatorKind::Domain => normalize_domain(value),
        IndicatorKind::Url => normalize_url(value),
        IndicatorKind::Ipv4 => value
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .map(|ip| ip.to_string()),
        IndicatorKind::Ipv6 => value
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| ip.to_string()),
        IndicatorKind::Email => normalize_email(value),
        IndicatorKind::FilePath | IndicatorKind::RegistryKey | IndicatorKind::Mutex => {
            Some(value.to_string())
        }
        IndicatorKind::UserAgent => {
            let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.is_empty() {
                None
            } else {
                Some(collapsed)
            }
        }
        IndicatorKind::YaraRule => yara_rule_name(value),
    }
}

fn normalize_hash(value: &str, length: usize) -> Option<String> {
    let lowered = value.trim().to_ascii_lowercase();
    let hash = lowered.strip_prefix("0x").unwrap_or(lowered.as_str());
    if hash.len() != length || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(hash.to_string())
}

fn normalize_domain(value: &str) -> Option<String> {
    let mut domain = value.trim_end_matches('.').to_ascii_lowercase();
    if let Some(stripped) = domain.strip_prefix("*.") {
        domain = stripped.to_string();
    }
    if domain.is_empty() || domain.len() > 253 {
        return None;
    }
    if domain
        .chars()
        .any(|character| character.is_whitespace() || matches!(character, '/' | '\\' | '@' | ':'))
    {
        return None;
    }
    if !domain.contains('.') {
        return None;
    }
    if !domain.split('.').all(valid_domain_label) {
        return None;
    }
    Some(domain)
}

fn valid_domain_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|character| {
            character.is_alphanumeric()
                || character == '-'
                || character == '_'
                || !character.is_ascii()
        })
}

fn normalize_url(value: &str) -> Option<String> {
    if value.chars().any(char::is_whitespace) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

fn normalize_email(value: &str) -> Option<String> {
    if value.chars().any(char::is_whitespace) {
        return None;
    }
    let (local, domain) = value.rsplit_once('@')?;
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    Some(format!("{local}@{}", domain.to_ascii_lowercase()))
}

fn yara_rule_name(value: &str) -> Option<String> {
    for line in value.lines() {
        if let Some(rest) = line.trim().strip_prefix("rule ") {
            let name: String = rest
                .trim_start()
                .chars()
                .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    let first = value.lines().next()?.trim();
    let name: String = first
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

/// An address typed as IPv4 but written as IPv6 is stored as IPv6.
fn coerce_kind(kind: IndicatorKind, value: &str) -> IndicatorKind {
    if kind == IndicatorKind::Ipv4 {
        let refanged = refang(value);
        let text = refanged
            .trim()
            .trim_matches(|character| character == '[' || character == ']');
        if text.contains(':') && text.parse::<std::net::Ipv6Addr>().is_ok() {
            return IndicatorKind::Ipv6;
        }
    }
    kind
}

/// Infer the kind of an unprefixed value from its shape, or `None`.
///
/// URLs are recognized by their scheme, hashes by hex length, email
/// addresses by `@`, addresses by parsing, registry keys and file paths by
/// their roots and separators, and domains by their dotted labels.
pub fn detect_kind(raw: &str) -> Option<IndicatorKind> {
    let refanged = refang(raw);
    let value = refanged
        .trim()
        .trim_matches(|character| character == '"' || character == '\'')
        .trim();
    if value.is_empty() || value.len() > MAX_PATTERN_BYTES {
        return None;
    }
    let lowered = value.to_ascii_lowercase();
    if lowered.starts_with("http://")
        || lowered.starts_with("https://")
        || lowered.starts_with("ftp://")
        || lowered.starts_with("ftps://")
    {
        return Some(IndicatorKind::Url);
    }
    if (value.len() == 32 || value.len() == 40 || value.len() == 64)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return IndicatorKind::for_hex_length(value.len());
    }
    if value.contains('@')
        && !value.starts_with('@')
        && value
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain.contains('.'))
    {
        return Some(IndicatorKind::Email);
    }
    if value.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(IndicatorKind::Ipv4);
    }
    if value.contains(':') {
        let unbracketed = value.trim_start_matches('[').trim_end_matches(']');
        if unbracketed.parse::<std::net::Ipv6Addr>().is_ok() {
            return Some(IndicatorKind::Ipv6);
        }
    }
    if is_registry_key(value) {
        return Some(IndicatorKind::RegistryKey);
    }
    if is_file_path(value) {
        return Some(IndicatorKind::FilePath);
    }
    if is_domain(value) {
        return Some(IndicatorKind::Domain);
    }
    None
}

fn is_registry_key(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    if ["HKEY_", "HKLM", "HKCU", "HKCR", "HKU", "HKCC"]
        .iter()
        .any(|root| upper.starts_with(root))
    {
        return true;
    }
    upper.contains("\\REGISTRY\\")
        || upper.starts_with("SOFTWARE\\")
        || upper.starts_with("SYSTEM\\")
        || upper.starts_with("CONTROLSET")
}

fn is_file_path(value: &str) -> bool {
    if value.starts_with('/')
        || value.starts_with('\\')
        || value.starts_with("~/")
        || value.starts_with("./")
        || value.starts_with("../")
    {
        return true;
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    value.contains('\\') && !is_registry_key(value)
}

fn is_domain(value: &str) -> bool {
    if value.len() > 253
        || value.chars().any(|character| character.is_whitespace())
        || value.contains('/')
        || value.contains('\\')
        || value.contains(':')
        || value.contains('@')
    {
        return false;
    }
    let trimmed = value.trim_end_matches('.');
    if !trimmed.contains('.') {
        return false;
    }
    trimmed.split('.').all(valid_domain_label)
}

// ---------------------------------------------------------------------------
// Indicator set
// ---------------------------------------------------------------------------

/// A deduplicated collection of indicators and the hits found against it.
#[derive(Clone, Debug, Default)]
pub struct IndicatorSet {
    indicators: Vec<Indicator>,
    seen: HashSet<(IndicatorKind, String)>,
    hits: Vec<IocHit>,
}

impl IndicatorSet {
    /// An empty set.
    pub fn new() -> IndicatorSet {
        IndicatorSet::default()
    }

    /// Add one indicator, refanging and normalizing its value.
    ///
    /// Returns whether it was stored: invalid values, duplicates and
    /// indicators past [`MAX_INDICATORS`] are dropped.
    pub fn add(
        &mut self,
        kind: IndicatorKind,
        value: &str,
        source: &str,
        description: &str,
    ) -> bool {
        if self.indicators.len() >= MAX_INDICATORS {
            return false;
        }
        let kind = coerce_kind(kind, value);
        let Some(value) = normalize(kind, value) else {
            return false;
        };
        if !self.seen.insert((kind, value.clone())) {
            return false;
        }
        self.indicators.push(Indicator {
            kind,
            value,
            source: cap_text(source, MAX_SOURCE_BYTES),
            description: cap_text(description, MAX_DESCRIPTION_BYTES),
        });
        true
    }

    /// Add a ready-made indicator; its value is normalized like
    /// [`IndicatorSet::add`].
    pub fn push(&mut self, indicator: Indicator) -> bool {
        self.add(
            indicator.kind,
            &indicator.value,
            &indicator.source,
            &indicator.description,
        )
    }

    /// Number of stored indicators.
    pub fn len(&self) -> usize {
        self.indicators.len()
    }

    /// Whether the set holds no indicators.
    pub fn is_empty(&self) -> bool {
        self.indicators.is_empty()
    }

    /// Every stored indicator, in insertion order.
    pub fn indicators(&self) -> &[Indicator] {
        &self.indicators
    }

    /// Every hit recorded by matching so far.
    pub fn hits(&self) -> &[IocHit] {
        &self.hits
    }

    // -- Importers ----------------------------------------------------------

    /// Parse a STIX 2.1 JSON bundle, indicator object or array of objects.
    ///
    /// Returns how many indicators were added. Malformed JSON is an
    /// [`IocError::Json`]; objects that are not indicators, unsupported
    /// pattern properties and values that fail normalization are skipped.
    pub fn parse_stix_json(&mut self, text: &str) -> Result<usize, IocError> {
        let root = parse_json_document(text)?;
        let mut added = 0;
        match &root {
            Json::Object(_) => {
                if let Some(objects) = root.get("objects").and_then(Json::as_array) {
                    for object in objects {
                        added += self.add_stix_object(object);
                    }
                } else {
                    added += self.add_stix_object(&root);
                }
            }
            Json::Array(objects) => {
                for object in objects {
                    added += self.add_stix_object(object);
                }
            }
            _ => {
                return Err(IocError::Json {
                    offset: 0,
                    message: "expected a STIX object, array or bundle".to_string(),
                });
            }
        }
        Ok(added)
    }

    fn add_stix_object(&mut self, object: &Json) -> usize {
        if object.as_object().is_none() {
            return 0;
        }
        match object.get("type").and_then(Json::as_str) {
            Some("indicator" | "observed-data") | None => {}
            Some(_) => return 0,
        }
        let name = object.get("name").and_then(Json::as_str).unwrap_or("");
        let description = object
            .get("description")
            .and_then(Json::as_str)
            .unwrap_or("");
        let description = match (name.is_empty(), description.is_empty()) {
            (false, false) => format!("{name}: {description}"),
            (false, true) => name.to_string(),
            _ => description.to_string(),
        };
        let pattern_type = object
            .get("pattern_type")
            .and_then(Json::as_str)
            .unwrap_or("stix");
        let pattern = object.get("pattern").and_then(Json::as_str).unwrap_or("");
        if pattern.is_empty() {
            return 0;
        }
        if pattern_type.eq_ignore_ascii_case("yara") {
            let rule = yara_rule_name(pattern).or_else(|| {
                if name.is_empty() {
                    None
                } else {
                    Some(name.to_string())
                }
            });
            return match rule {
                Some(rule) if self.add(IndicatorKind::YaraRule, &rule, "stix", &description) => 1,
                _ => 0,
            };
        }
        if pattern.len() > MAX_PATTERN_BYTES {
            return 0;
        }
        let mut added = 0;
        for (kind, value) in stix_pattern_indicators(pattern) {
            if self.add(kind, &value, "stix", &description) {
                added += 1;
            }
        }
        added
    }

    /// Parse MISP JSON: an event, an attribute list or a bare attribute
    /// array.
    ///
    /// Every object with a string `type` and `value` counts as an attribute,
    /// wherever it sits in the document. Returns how many indicators were
    /// added; malformed JSON is an [`IocError::Json`].
    pub fn parse_misp_json(&mut self, text: &str) -> Result<usize, IocError> {
        let root = parse_json_document(text)?;
        let mut added = 0;
        let mut nodes = 0;
        self.walk_misp(&root, 0, &mut nodes, &mut added);
        Ok(added)
    }

    fn walk_misp(&mut self, value: &Json, depth: usize, nodes: &mut usize, added: &mut usize) {
        if depth > MAX_JSON_DEPTH || *nodes > MAX_JSON_NODES {
            return;
        }
        *nodes += 1;
        match value {
            Json::Object(fields) => {
                let attribute_type = fields
                    .iter()
                    .find(|(name, _)| name == "type")
                    .and_then(|(_, value)| value.as_str());
                let attribute_value = fields
                    .iter()
                    .find(|(name, _)| name == "value")
                    .map(|(_, value)| value);
                if let (Some(kind_type), Some(attribute_value)) = (attribute_type, attribute_value)
                {
                    let comment = fields
                        .iter()
                        .find(|(name, _)| name == "comment")
                        .and_then(|(_, value)| value.as_str())
                        .unwrap_or("");
                    let category = fields
                        .iter()
                        .find(|(name, _)| name == "category")
                        .and_then(|(_, value)| value.as_str())
                        .unwrap_or("");
                    let description = if comment.is_empty() {
                        category
                    } else {
                        comment
                    };
                    match attribute_value {
                        Json::String(text) => {
                            self.add_misp_attribute(kind_type, text, description, added)
                        }
                        Json::Array(values) => {
                            for text in values.iter().filter_map(Json::as_str) {
                                self.add_misp_attribute(kind_type, text, description, added);
                            }
                        }
                        _ => {}
                    }
                }
                for (_, child) in fields {
                    self.walk_misp(child, depth + 1, nodes, added);
                }
            }
            Json::Array(items) => {
                for child in items {
                    self.walk_misp(child, depth + 1, nodes, added);
                }
            }
            _ => {}
        }
    }

    fn add_misp_attribute(
        &mut self,
        attribute_type: &str,
        value: &str,
        description: &str,
        added: &mut usize,
    ) {
        let types: Vec<&str> = attribute_type.split('|').collect();
        let values: Vec<&str> = value.split('|').collect();
        if types.len() > 1 && types.len() == values.len() {
            for (part_type, part_value) in types.iter().zip(values) {
                self.add_misp_value(part_type, part_value, description, added);
            }
            return;
        }
        self.add_misp_value(attribute_type, value, description, added);
    }

    fn add_misp_value(
        &mut self,
        attribute_type: &str,
        value: &str,
        description: &str,
        added: &mut usize,
    ) {
        let Some(kind) = misp_kind(attribute_type, value) else {
            return;
        };
        if self.add(kind, value, "misp", description) {
            *added += 1;
        }
    }

    /// Parse an OpenIOC 1.1 XML document.
    ///
    /// Each `IndicatorItem` contributes the value of its `Content` element,
    /// typed from its `Context search` path. Returns how many indicators
    /// were added; malformed XML is an [`IocError::Xml`].
    pub fn parse_openioc_xml(&mut self, text: &str) -> Result<usize, IocError> {
        if text.len() > MAX_INPUT_BYTES {
            return Err(IocError::TooLarge {
                what: "XML input",
                limit: MAX_INPUT_BYTES,
            });
        }
        let bytes = text.as_bytes();
        let mut pos = 0;
        let mut stack: Vec<String> = Vec::new();
        let mut search: Option<String> = None;
        let mut capture: Option<String> = None;
        let mut content: Option<String> = None;
        let mut in_item = false;
        let mut added = 0;
        while pos < bytes.len() {
            if bytes[pos] != b'<' {
                let end = find_bytes(bytes, b"<", pos).unwrap_or(bytes.len());
                if let Some(content) = capture.as_mut() {
                    let chunk = decode_xml(&text[pos..end]);
                    append_capped(content, &chunk, MAX_PATTERN_BYTES);
                }
                pos = end;
                continue;
            }
            let rest = &bytes[pos..];
            if rest.starts_with(b"<!--") {
                let end = find_bytes(bytes, b"-->", pos + 4)
                    .ok_or_else(|| xml_error(pos, "unterminated comment"))?;
                pos = end + 3;
            } else if rest.starts_with(b"<![CDATA[") {
                let start = pos + 9;
                let end = find_bytes(bytes, b"]]>", start)
                    .ok_or_else(|| xml_error(pos, "unterminated CDATA section"))?;
                if let Some(content) = capture.as_mut() {
                    append_capped(content, &text[start..end], MAX_PATTERN_BYTES);
                }
                pos = end + 3;
            } else if rest.starts_with(b"<?") {
                let end = find_bytes(bytes, b"?>", pos + 2)
                    .ok_or_else(|| xml_error(pos, "unterminated processing instruction"))?;
                pos = end + 2;
            } else if rest.starts_with(b"<!") {
                let mut index = pos + 2;
                let mut brackets = 0usize;
                while index < bytes.len() {
                    match bytes[index] {
                        b'[' => brackets += 1,
                        b']' => brackets = brackets.saturating_sub(1),
                        b'>' if brackets == 0 => {
                            index += 1;
                            break;
                        }
                        _ => {}
                    }
                    index += 1;
                }
                if index > bytes.len()
                    || !bytes.get(..index).is_some_and(|head| head.ends_with(b">"))
                {
                    return Err(xml_error(pos, "unterminated declaration"));
                }
                pos = index;
            } else if rest.starts_with(b"</") {
                let name_start = pos + 2;
                let name_end = name_start + xml_name_len(&bytes[name_start..]);
                if name_end >= bytes.len() {
                    return Err(xml_error(pos, "unterminated end tag"));
                }
                let name = &text[name_start..name_end];
                let close = find_bytes(bytes, b">", name_end)
                    .ok_or_else(|| xml_error(pos, "unterminated end tag"))?;
                pos = close + 1;
                let Some(open) = stack.pop() else {
                    return Err(xml_error(name_start, "end tag without a start tag"));
                };
                if open != name {
                    return Err(xml_error(
                        name_start,
                        &format!("mismatched end tag `{name}` for `{open}`"),
                    ));
                }
                match local_name(name) {
                    "Content" => content = capture.take(),
                    "IndicatorItem" if in_item => {
                        in_item = false;
                        let content = take_content(&mut content);
                        if let Some(content) = content {
                            let kind = search
                                .as_deref()
                                .and_then(openioc_kind)
                                .or_else(|| detect_kind(&content));
                            if let Some(kind) = kind {
                                let description = search.as_deref().unwrap_or("");
                                if self.add(kind, &content, "openioc", description) {
                                    added += 1;
                                }
                            }
                        }
                        search = None;
                    }
                    _ => {}
                }
            } else {
                let name_start = pos + 1;
                let name_end = name_start + xml_name_len(&bytes[name_start..]);
                if name_end == name_start {
                    return Err(xml_error(pos, "empty tag name"));
                }
                let name = &text[name_start..name_end];
                let mut index = name_end;
                let mut attributes: Vec<(String, String)> = Vec::new();
                let self_closing;
                loop {
                    while bytes
                        .get(index)
                        .is_some_and(|byte| byte.is_ascii_whitespace())
                    {
                        index += 1;
                    }
                    match bytes.get(index) {
                        Some(b'>') => {
                            self_closing = false;
                            index += 1;
                            break;
                        }
                        Some(b'/') if bytes.get(index + 1) == Some(&b'>') => {
                            self_closing = true;
                            index += 2;
                            break;
                        }
                        Some(_) => {
                            let attribute_start = index;
                            while bytes.get(index).is_some_and(|byte| {
                                !matches!(byte, b'=' | b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')
                            }) {
                                index += 1;
                            }
                            let attribute_name = text
                                .get(attribute_start..index)
                                .unwrap_or_default()
                                .to_string();
                            while bytes
                                .get(index)
                                .is_some_and(|byte| byte.is_ascii_whitespace())
                            {
                                index += 1;
                            }
                            if bytes.get(index) == Some(&b'=') {
                                index += 1;
                                while bytes
                                    .get(index)
                                    .is_some_and(|byte| byte.is_ascii_whitespace())
                                {
                                    index += 1;
                                }
                                let value;
                                match bytes.get(index).copied() {
                                    Some(quote @ (b'"' | b'\'')) => {
                                        index += 1;
                                        let value_start = index;
                                        while bytes.get(index) != Some(&quote) {
                                            if index >= bytes.len() {
                                                return Err(xml_error(
                                                    attribute_start,
                                                    "unterminated attribute value",
                                                ));
                                            }
                                            index += 1;
                                        }
                                        value = decode_xml(
                                            text.get(value_start..index).unwrap_or_default(),
                                        );
                                        index += 1;
                                    }
                                    _ => {
                                        let value_start = index;
                                        while bytes.get(index).is_some_and(|byte| {
                                            !matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'>')
                                        }) {
                                            index += 1;
                                        }
                                        value = decode_xml(
                                            text.get(value_start..index).unwrap_or_default(),
                                        );
                                    }
                                }
                                if !attribute_name.is_empty() {
                                    attributes.push((attribute_name, value));
                                }
                            } else if !attribute_name.is_empty() {
                                attributes.push((attribute_name, String::new()));
                            }
                            if index == attribute_start {
                                // A stray delimiter such as `/` with no name:
                                // advance so the tag loop always progresses.
                                index += 1;
                            }
                        }
                        None => return Err(xml_error(pos, "unterminated start tag")),
                    }
                }
                pos = index;
                let local = local_name(name);
                if !self_closing {
                    stack.push(name.to_string());
                    if stack.len() > MAX_XML_DEPTH {
                        return Err(xml_error(pos, "XML nested too deeply"));
                    }
                }
                match local {
                    "IndicatorItem" => {
                        if !self_closing {
                            in_item = true;
                            search = None;
                            content = None;
                        }
                    }
                    "Context" => {
                        if in_item {
                            search = attributes
                                .iter()
                                .find(|(attribute, _)| attribute.eq_ignore_ascii_case("search"))
                                .map(|(_, value)| value.clone());
                        }
                    }
                    "Content" if in_item && !self_closing => {
                        capture = Some(String::new());
                    }
                    _ => {}
                }
            }
        }
        if !stack.is_empty() {
            return Err(xml_error(bytes.len(), "unclosed element"));
        }
        Ok(added)
    }

    /// Parse a plain text list, one indicator per line.
    ///
    /// A line may carry a `type:` prefix (`domain: example.com`); otherwise
    /// [`detect_kind`] infers the kind. Empty lines and lines starting with
    /// `#`, `;` or `//` are comments. Returns how many indicators were
    /// added.
    pub fn parse_text(&mut self, text: &str) -> usize {
        let text = clip_text(text, MAX_INPUT_BYTES);
        let mut added = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with(';')
                || line.starts_with("//")
            {
                continue;
            }
            let (kind, value) = match line.split_once(':') {
                Some((prefix, rest))
                    if IndicatorKind::parse(prefix).is_some() && !rest.trim().is_empty() =>
                {
                    (IndicatorKind::parse(prefix), rest.trim())
                }
                _ => (detect_kind(line), line),
            };
            let Some(kind) = kind else {
                continue;
            };
            if self.add(kind, value, "text", "") {
                added += 1;
            }
        }
        added
    }

    /// Parse one document, detecting its format from its first bytes.
    ///
    /// `<` selects OpenIOC XML, `{`/`[` selects JSON (STIX when the document
    /// mentions STIX fields, MISP otherwise) and anything else is a text
    /// list.
    pub fn parse_auto(&mut self, text: &str) -> Result<usize, IocError> {
        let trimmed = text.trim_start();
        if trimmed.starts_with('<') {
            self.parse_openioc_xml(text)
        } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if looks_like_stix(trimmed) {
                self.parse_stix_json(text)
            } else {
                self.parse_misp_json(text)
            }
        } else {
            Ok(self.parse_text(text))
        }
    }

    /// Read and parse each file, detecting its format with
    /// [`IndicatorSet::parse_auto`].
    ///
    /// The first unreadable file or malformed document ends the call with an
    /// error; the set is built from scratch, so nothing is returned then.
    pub fn from_files<P: AsRef<Path>>(paths: &[P]) -> Result<IndicatorSet, IocError> {
        let mut set = IndicatorSet::new();
        for path in paths {
            let path = path.as_ref();
            let display = path.display().to_string();
            let metadata = fs::metadata(path).map_err(|error| IocError::Io {
                path: display.clone(),
                message: error.to_string(),
            })?;
            if metadata.len() > MAX_INPUT_BYTES as u64 {
                return Err(IocError::TooLarge {
                    what: "input file",
                    limit: MAX_INPUT_BYTES,
                });
            }
            let data = fs::read(path).map_err(|error| IocError::Io {
                path: display,
                message: error.to_string(),
            })?;
            let text = String::from_utf8_lossy(&data);
            set.parse_auto(&text)?;
        }
        Ok(set)
    }

    // -- Output -------------------------------------------------------------

    /// Render every indicator as one JSON object per line, with the fields
    /// `kind`, `value`, `source` and `description`.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for indicator in &self.indicators {
            out.push_str("{\"kind\":\"");
            out.push_str(indicator.kind.as_str());
            out.push_str("\",\"value\":\"");
            out.push_str(&json_escape(&indicator.value));
            out.push_str("\",\"source\":\"");
            out.push_str(&json_escape(&indicator.source));
            out.push_str("\",\"description\":\"");
            out.push_str(&json_escape(&indicator.description));
            out.push_str("\"}\n");
        }
        out
    }

    // -- Matching -----------------------------------------------------------

    /// Match the set against raw bytes: file hashes are computed over the
    /// whole input and textual indicators are searched case-insensitively.
    ///
    /// Returns the hits of this call; they are also appended to
    /// [`IndicatorSet::hits`]. YARA rule names are not matched against
    /// bytes, since only their name is stored.
    pub fn match_bytes(&mut self, data: &[u8]) -> Vec<IocHit> {
        let room = MAX_HITS.saturating_sub(self.hits.len());
        let mut out = Vec::new();
        if room == 0 {
            return out;
        }
        let needs = |kind: IndicatorKind| self.indicators.iter().any(|item| item.kind == kind);
        let md5_hex = needs(IndicatorKind::Md5).then(|| hex_lower(&Md5::digest(data)));
        let sha1_hex = needs(IndicatorKind::Sha1).then(|| hex_lower(&Sha1::digest(data)));
        let sha256_hex = needs(IndicatorKind::Sha256).then(|| hex_lower(&Sha256::digest(data)));
        for indicator in &self.indicators {
            if out.len() >= room {
                break;
            }
            match indicator.kind {
                IndicatorKind::Md5 => {
                    if md5_hex.as_deref() == Some(indicator.value.as_str()) {
                        push_hit(&mut out, indicator, "md5", 0, room);
                    }
                }
                IndicatorKind::Sha1 => {
                    if sha1_hex.as_deref() == Some(indicator.value.as_str()) {
                        push_hit(&mut out, indicator, "sha1", 0, room);
                    }
                }
                IndicatorKind::Sha256 => {
                    if sha256_hex.as_deref() == Some(indicator.value.as_str()) {
                        push_hit(&mut out, indicator, "sha256", 0, room);
                    }
                }
                IndicatorKind::YaraRule => {}
                _ => {
                    let needle = indicator.value.as_bytes();
                    if needle.is_empty() {
                        continue;
                    }
                    let mut from = 0;
                    let mut occurrences = 0;
                    while occurrences < MAX_OCCURRENCES_PER_INDICATOR && out.len() < room {
                        let Some(position) = find_ignore_ascii_case(data, needle, from) else {
                            break;
                        };
                        if hit_boundary(indicator.kind, data, position, position + needle.len()) {
                            push_hit(&mut out, indicator, "bytes", position, room);
                            occurrences += 1;
                        }
                        from = position + 1;
                    }
                }
            }
        }
        self.record(out.clone());
        out
    }

    /// Match file paths and registry keys against a path, treating `/` and
    /// `\` alike and ignoring ASCII case.
    ///
    /// Returns the hits of this call; they are also appended to
    /// [`IndicatorSet::hits`].
    pub fn match_path(&mut self, path: &str) -> Vec<IocHit> {
        let room = MAX_HITS.saturating_sub(self.hits.len());
        let mut out = Vec::new();
        if room == 0 {
            return out;
        }
        let haystack = normalize_path_text(path);
        for indicator in &self.indicators {
            if out.len() >= room {
                break;
            }
            if !matches!(
                indicator.kind,
                IndicatorKind::FilePath | IndicatorKind::RegistryKey
            ) {
                continue;
            }
            let needle = normalize_path_text(&indicator.value);
            if needle.is_empty() {
                continue;
            }
            if let Some(offset) = find_ignore_ascii_case(haystack.as_bytes(), needle.as_bytes(), 0)
            {
                push_hit(&mut out, indicator, "path", offset, room);
            }
        }
        self.record(out.clone());
        out
    }

    /// Match against named timeline fields, such as `path`, `command_line`
    /// or `user_agent`.
    ///
    /// Each field value is searched case-insensitively; path and registry
    /// indicators also treat `/` and `\` alike, and hash indicators match
    /// anywhere in a field. At most one hit per indicator and field is
    /// recorded, with `where` set to `event:<field>`.
    ///
    /// Returns the hits of this call; they are also appended to
    /// [`IndicatorSet::hits`].
    pub fn match_event(&mut self, fields: &[(&str, &str)]) -> Vec<IocHit> {
        let room = MAX_HITS.saturating_sub(self.hits.len());
        let mut out = Vec::new();
        if room == 0 {
            return out;
        }
        for (name, value) in fields {
            if out.len() >= room {
                break;
            }
            let haystack = normalize_path_text(value);
            let location = format!("event:{name}");
            for indicator in &self.indicators {
                if out.len() >= room {
                    break;
                }
                if indicator.kind == IndicatorKind::YaraRule {
                    continue;
                }
                let needle = if matches!(
                    indicator.kind,
                    IndicatorKind::FilePath | IndicatorKind::RegistryKey
                ) {
                    normalize_path_text(&indicator.value)
                } else {
                    indicator.value.clone()
                };
                if needle.is_empty() {
                    continue;
                }
                let Some(offset) =
                    find_ignore_ascii_case(haystack.as_bytes(), needle.as_bytes(), 0)
                else {
                    continue;
                };
                if hit_boundary(
                    indicator.kind,
                    haystack.as_bytes(),
                    offset,
                    offset + needle.len(),
                ) {
                    push_hit(&mut out, indicator, &location, offset, room);
                }
            }
        }
        self.record(out.clone());
        out
    }

    fn record(&mut self, hits: Vec<IocHit>) {
        let room = MAX_HITS.saturating_sub(self.hits.len());
        self.hits.extend(hits.into_iter().take(room));
    }
}

fn take_content(capture: &mut Option<String>) -> Option<String> {
    let content = capture.take()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn openioc_kind(search: &str) -> Option<IndicatorKind> {
    let upper = search.to_ascii_uppercase();
    if upper.contains("SHA256") || upper.contains("SHA-256") {
        return Some(IndicatorKind::Sha256);
    }
    if upper.contains("SHA1") || upper.contains("SHA-1") {
        return Some(IndicatorKind::Sha1);
    }
    if upper.contains("MD5") {
        return Some(IndicatorKind::Md5);
    }
    if upper.contains("REGISTRY") {
        return Some(IndicatorKind::RegistryKey);
    }
    if upper.contains("MUTEX") {
        return Some(IndicatorKind::Mutex);
    }
    if upper.contains("USERAGENT") || upper.contains("USER-AGENT") {
        return Some(IndicatorKind::UserAgent);
    }
    if upper.contains("EMAIL") {
        return Some(IndicatorKind::Email);
    }
    if upper.contains("DNS") || upper.contains("DOMAIN") || upper.contains("HOSTNAME") {
        return Some(IndicatorKind::Domain);
    }
    if upper.contains("IPV6") || upper.contains("IP6") {
        return Some(IndicatorKind::Ipv6);
    }
    if upper.contains("IPV4") || upper.contains("IP4") || upper.contains("REMOTEIP") {
        return Some(IndicatorKind::Ipv4);
    }
    if upper.contains("URL") || upper.contains("URI") {
        return Some(IndicatorKind::Url);
    }
    if upper.contains("FILE") {
        return Some(IndicatorKind::FilePath);
    }
    None
}

fn misp_kind(attribute_type: &str, value: &str) -> Option<IndicatorKind> {
    let kind = match attribute_type.trim().to_ascii_lowercase().as_str() {
        "md5" => IndicatorKind::Md5,
        "sha1" => IndicatorKind::Sha1,
        "sha256" => IndicatorKind::Sha256,
        "domain" | "hostname" => IndicatorKind::Domain,
        "url" | "link" | "uri" => IndicatorKind::Url,
        "ip-src" | "ip-dst" | "ip" => {
            if value.contains(':') {
                IndicatorKind::Ipv6
            } else {
                IndicatorKind::Ipv4
            }
        }
        "ipv6" => IndicatorKind::Ipv6,
        "email-src" | "email-dst" | "email" => IndicatorKind::Email,
        "filename" => IndicatorKind::FilePath,
        "regkey" | "registry" => IndicatorKind::RegistryKey,
        "mutex" => IndicatorKind::Mutex,
        "user-agent" => IndicatorKind::UserAgent,
        "yara" => IndicatorKind::YaraRule,
        _ => return detect_kind(value),
    };
    Some(kind)
}

fn looks_like_stix(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    lowered.contains("\"spec_version\"")
        || lowered.contains("\"pattern\"")
        || lowered.contains("\"pattern_type\"")
        || lowered.contains("\"stix\"")
        || lowered.contains("\"type\":\"bundle\"")
        || lowered.contains("\"type\": \"bundle\"")
}

// ---------------------------------------------------------------------------
// STIX pattern expressions
// ---------------------------------------------------------------------------

fn stix_pattern_indicators(pattern: &str) -> Vec<(IndicatorKind, String)> {
    let mut out = Vec::new();
    let bytes = pattern.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() && out.len() < MAX_PATTERN_INDICATORS {
        if bytes[pos] != b'[' {
            pos += 1;
            continue;
        }
        pos += 1;
        let mut comparisons = 0;
        while pos < bytes.len() && comparisons < MAX_PATTERN_COMPARISONS {
            skip_ascii_whitespace(bytes, &mut pos);
            let Some(&byte) = bytes.get(pos) else {
                break;
            };
            if byte == b']' {
                pos += 1;
                break;
            }
            if let Some(word) = ascii_word(bytes, pos) {
                let upper = word.to_ascii_uppercase();
                if matches!(upper.as_str(), "AND" | "OR" | "NOT") {
                    pos += word.len();
                    continue;
                }
            }
            let path_start = pos;
            while pos < bytes.len() {
                match bytes[pos] {
                    b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'!' | b'<' | b'>' | b']' | b'('
                    | b')' | b',' => break,
                    quote @ (b'\'' | b'"') => {
                        pos += 1;
                        while pos < bytes.len() && bytes[pos] != quote {
                            pos += 1;
                        }
                        if pos < bytes.len() {
                            pos += 1;
                        }
                    }
                    _ => pos += 1,
                }
            }
            if pos == path_start {
                pos += 1;
                continue;
            }
            let path = &pattern[path_start..pos];
            skip_ascii_whitespace(bytes, &mut pos);
            let operator_start = pos;
            while pos < bytes.len()
                && (bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'=' || bytes[pos] == b'!')
            {
                pos += 1;
            }
            let operator = pattern[operator_start..pos].to_ascii_uppercase();
            skip_ascii_whitespace(bytes, &mut pos);
            comparisons += 1;
            match operator.as_str() {
                "EXISTS" => continue,
                "IN" | "ISSUBSET" | "ISSUPERSET" => {
                    if bytes.get(pos) == Some(&b'(') {
                        pos += 1;
                    }
                    loop {
                        skip_ascii_whitespace(bytes, &mut pos);
                        if bytes.get(pos) == Some(&b')') {
                            pos += 1;
                            break;
                        }
                        let Some(value) = stix_string(bytes, &mut pos) else {
                            break;
                        };
                        push_stix_value(&mut out, path, &value);
                        skip_ascii_whitespace(bytes, &mut pos);
                        if bytes.get(pos) == Some(&b',') {
                            pos += 1;
                        }
                    }
                }
                "!=" | ">" | "<" | ">=" | "<=" => {
                    if stix_string(bytes, &mut pos).is_none() {
                        while pos < bytes.len() && !matches!(bytes[pos], b']' | b' ') {
                            pos += 1;
                        }
                    }
                }
                _ => match stix_string(bytes, &mut pos) {
                    Some(value) => {
                        if matches!(operator.as_str(), "=" | "LIKE" | "MATCHES") {
                            push_stix_value(&mut out, path, &value);
                        }
                    }
                    None => {
                        while pos < bytes.len() && !matches!(bytes[pos], b']' | b' ' | b',') {
                            pos += 1;
                        }
                    }
                },
            }
        }
    }
    out
}

fn push_stix_value(out: &mut Vec<(IndicatorKind, String)>, path: &str, value: &str) {
    if out.len() >= MAX_PATTERN_INDICATORS {
        return;
    }
    if let Some(kind) = stix_kind(path) {
        out.push((kind, value.to_string()));
    }
}

fn stix_kind(path: &str) -> Option<IndicatorKind> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("hash") {
        if lower.contains("sha-256") || lower.contains("sha256") {
            return Some(IndicatorKind::Sha256);
        }
        if lower.contains("sha-1") || lower.contains("sha1") {
            return Some(IndicatorKind::Sha1);
        }
        if lower.contains("md5") {
            return Some(IndicatorKind::Md5);
        }
        return None;
    }
    let mut parts = lower.splitn(2, ':');
    let object = parts.next().unwrap_or("");
    let property = parts.next().unwrap_or("");
    match object {
        "domain-name" => Some(IndicatorKind::Domain),
        "ipv4-addr" => Some(IndicatorKind::Ipv4),
        "ipv6-addr" => Some(IndicatorKind::Ipv6),
        "url" => Some(IndicatorKind::Url),
        "email-addr" => Some(IndicatorKind::Email),
        "file" => {
            if property.contains("name") || property.contains("path") {
                Some(IndicatorKind::FilePath)
            } else {
                None
            }
        }
        "directory" => {
            if property.contains("path") {
                Some(IndicatorKind::FilePath)
            } else {
                None
            }
        }
        "windows-registry-key" => Some(IndicatorKind::RegistryKey),
        "mutex" => Some(IndicatorKind::Mutex),
        "user-agent" => Some(IndicatorKind::UserAgent),
        "yara" => Some(IndicatorKind::YaraRule),
        _ => None,
    }
}

fn stix_string(bytes: &[u8], pos: &mut usize) -> Option<String> {
    skip_ascii_whitespace(bytes, pos);
    let quote = *bytes.get(*pos)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let byte = bytes[*pos];
        *pos += 1;
        match byte {
            b'\\' => {
                let escaped = *bytes.get(*pos)?;
                *pos += 1;
                match escaped {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => out.push(other as char),
                }
            }
            byte if byte == quote => return Some(out),
            byte if byte < 0x80 => out.push(byte as char),
            _ => {
                *pos -= 1;
                let rest = std::str::from_utf8(bytes.get(*pos..)?).ok()?;
                let character = rest.chars().next()?;
                out.push(character);
                *pos += character.len_utf8();
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// XML helpers
// ---------------------------------------------------------------------------

fn local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

fn xml_name_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take_while(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/' | b'='))
        .count()
}

fn decode_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let after = &rest[index + 1..];
        let Some(end) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        if end > 12 {
            out.push('&');
            rest = after;
            continue;
        }
        let entity = &after[..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let decoded = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else if let Some(decimal) = entity.strip_prefix('#') {
                    decimal.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    None
                };
                match decoded {
                    Some(character) => out.push(character),
                    None => {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn xml_error(offset: usize, message: &str) -> IocError {
    IocError::Xml {
        offset,
        message: message.to_string(),
    }
}

// ---------------------------------------------------------------------------
// A small JSON reader
// ---------------------------------------------------------------------------

/// One JSON value. Scalars carry no payload beyond booleans and strings,
/// which are all the indicator importers read.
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
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> JsonParser<'a> {
        JsonParser {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
            nodes: 0,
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

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {:?}", byte as char))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_whitespace();
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nested too deeply".to_string());
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err("too many JSON values".to_string());
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => Err(format!("unexpected byte {:?}", other as char)),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self
            .bytes
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(word.as_bytes()))
        {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("expected {word:?}"))
        }
    }

    fn object(&mut self) -> Result<Json, String> {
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
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(fields));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }

    fn array(&mut self) -> Result<Json, String> {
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
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Array(values));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    self.expect(b'u')?;
                                    let second = self.hex4()?;
                                    0x10000
                                        + (((first as u32) - 0xD800) << 10)
                                        + ((second as u32).saturating_sub(0xDC00))
                                } else {
                                    0xFFFD
                                }
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                        other => return Err(format!("bad escape {:?}", other as char)),
                    }
                }
                other if other < 0x80 => out.push(other as char),
                _ => {
                    self.pos -= 1;
                    let rest = std::str::from_utf8(self.bytes.get(self.pos..).unwrap_or_default())
                        .map_err(|_| "invalid UTF-8 in string")?;
                    let character = rest.chars().next().ok_or("unterminated string")?;
                    out.push(character);
                    self.pos += character.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let end = self.pos.checked_add(4).ok_or("truncated \\u escape")?;
        let digits = self
            .bytes
            .get(self.pos..end)
            .ok_or("truncated \\u escape")?;
        let text = std::str::from_utf8(digits).map_err(|_| "bad \\u escape")?;
        let value = u16::from_str_radix(text, 16).map_err(|_| "bad \\u escape")?;
        self.pos = end;
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(
            self.peek(),
            Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        ) {
            self.pos += 1;
        }
        if self.pos == start || self.pos == start + 1 && self.bytes[start] == b'-' {
            return Err("bad number".to_string());
        }
        Ok(Json::Number)
    }
}

fn parse_json_document(text: &str) -> Result<Json, IocError> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(IocError::TooLarge {
            what: "JSON input",
            limit: MAX_INPUT_BYTES,
        });
    }
    let mut parser = JsonParser::new(text);
    let parsed = parser.value();
    let value = match parsed {
        Ok(value) => value,
        Err(message) => {
            return Err(IocError::Json {
                offset: parser.pos,
                message,
            });
        }
    };
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(IocError::Json {
            offset: parser.pos,
            message: "trailing data".to_string(),
        });
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn push_hit(
    out: &mut Vec<IocHit>,
    indicator: &Indicator,
    location: &str,
    offset: usize,
    room: usize,
) {
    if out.len() < room {
        out.push(IocHit {
            indicator: indicator.clone(),
            r#where: location.to_string(),
            offset,
        });
    }
}

fn find_ignore_ascii_case(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let mut index = from;
    while index + needle.len() <= haystack.len() {
        let candidate = &haystack[index..index + needle.len()];
        if candidate.eq_ignore_ascii_case(needle) {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > haystack.len() {
        return None;
    }
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|index| index + from)
}

fn hit_boundary(kind: IndicatorKind, haystack: &[u8], start: usize, end: usize) -> bool {
    // The character before may belong to a subdomain (`.`), the one after
    // may not extend the value into a longer label.
    let (before_extra, after_extra): (&[u8], &[u8]) = match kind {
        IndicatorKind::Ipv4 => (b".", b"."),
        IndicatorKind::Domain => (b"-_", b".-_"),
        IndicatorKind::Email => (b"._%+-", b".-_"),
        _ => return true,
    };
    let before = start.checked_sub(1).and_then(|index| haystack.get(index));
    let after = haystack.get(end);
    !before.is_some_and(|byte| is_word_byte(*byte, before_extra))
        && !after.is_some_and(|byte| is_word_byte(*byte, after_extra))
}

fn is_word_byte(byte: u8, extra: &[u8]) -> bool {
    byte.is_ascii_alphanumeric() || extra.contains(&byte)
}

fn normalize_path_text(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '/' => '\\',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    out
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out
}

fn cap_text(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn clip_text(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn append_capped(target: &mut String, text: &str, limit: usize) {
    let remaining = limit.saturating_sub(target.len());
    if remaining == 0 {
        return;
    }
    target.push_str(clip_text(text, remaining));
}

fn skip_ascii_whitespace(bytes: &[u8], pos: &mut usize) {
    while bytes
        .get(*pos)
        .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        *pos += 1;
    }
}

fn ascii_word(bytes: &[u8], pos: usize) -> Option<&str> {
    let end = bytes
        .get(pos..)?
        .iter()
        .take_while(|byte| byte.is_ascii_alphabetic())
        .count();
    if end == 0 {
        return None;
    }
    std::str::from_utf8(bytes.get(pos..pos + end)?).ok()
}
