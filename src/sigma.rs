//! Sigma-rule matching over the events extracted from evidence.
//!
//! A Sigma rule is a YAML document with metadata and a `detection` block:
//! named selections map event field names to values, and a condition
//! expression combines them with `and`, `or`, `not`, parentheses and
//! `1 of`/`all of` quantifiers over selection names or `them`. [`SigmaRule`]
//! holds one parsed rule, [`SigmaRuleSet`] loads many of them and matches
//! them against events, and [`SigmaMatch`] names the rule that fired.
//!
//! # Supported YAML
//!
//! The parser handles the subset Sigma rules use: block mappings and
//! sequences, flow sequences and mappings (`[a, b]`, `{a: b}`, so a JSON rule
//! also parses), plain, single-quoted and double-quoted scalars, literal
//! (`|`) and folded (`>`) block scalars, comments and `---` document
//! separators. Anchors, aliases, tags, complex keys and multi-line plain
//! scalars are not supported; a document that uses them is reported as
//! malformed and skipped when loading a set.
//!
//! # Matching
//!
//! Field values are matched as text. String matching is case-insensitive
//! (ASCII case folding), `*` matches any run of characters and `?` exactly
//! one, and a list of values is an OR unless the field carries `all`.
//! Supported modifiers are `contains`, `startswith`, `endswith`, `re` (the
//! crate's own regex engine, case-sensitive unless the pattern sets `(?i)`),
//! `all` and `base64` (the value is base64-encoded before matching).
//!
//! # Field resolution for EVTX records
//!
//! [`crate::evtx::EventRecord`] implements [`SigmaEvent`] by resolving:
//!
//! 1. `System` element fields through `EventRecord::field`: `EventID`,
//!    `Channel`, `Provider`, `Level`, `Task`, `Opcode`, `Keywords`,
//!    `TimeCreated`, `EventRecordID`, `Computer`, `Security` and `Version`.
//! 2. Aliases: `Provider_Name` for the provider, `ComputerName` for the
//!    computer, `RecordID` for the record id and `Timestamp` for the record
//!    header time in Unix seconds.
//! 3. `EventData` and `UserData` fields from the record XML: a
//!    `Data Name="X"` element becomes field `X`, and other leaf elements
//!    become a field named after the element (`Image`, `CommandLine`,
//!    `TargetUserName`, ...).
//!
//! Field names match case-insensitively and may contain `*`/`?` wildcards.
//! Events from other sources can implement [`SigmaEvent`] to reuse the
//! engine.
//!
//! # Hunting across artifacts
//!
//! The collectors turn parsed artifacts into [`HuntEvent`]s, the generic
//! event shape the matcher consumes: [`collect_evtx`] for EVTX records,
//! [`collect_ntfs`] for MFT entries, [`collect_registry`] for registry keys
//! and values, and [`collect_execution_artifacts`] for Shimcache and Amcache
//! marks. [`hunt`] runs the rules a [`SigmaFilter`] allows (by level range,
//! status and tags) over them, and [`summarize_hunt`] and [`hunt_jsonl`]
//! render the matches with the event each one fired on.
//!
//! # Bounds
//!
//! Every count, size and depth is capped ([`MAX_RULES`], [`MAX_MATCHES`],
//! [`MAX_HUNT_EVENTS`], [`MAX_YAML_BYTES`], [`MAX_RULE_BYTES`],
//! [`MAX_SELECTIONS`], [`MAX_FIELDS`], [`MAX_VALUES`] and private limits for
//! YAML nesting, condition depth and event fields), so hostile rules or
//! events give typed errors, skipped rules or fewer matches, never a panic or
//! unbounded work.

use std::fmt;
use std::fmt::Write as _;

use crate::evtx::EventRecord;
use crate::ntfs::{Entry, Ntfs};
use crate::regex::{Regex, RegexOptions};
use crate::registry::{ExecutionArtifact, Key, RegistryHive, Value};

/// Most rules one [`SigmaRuleSet`] holds; further rules are skipped.
pub const MAX_RULES: usize = 1024;
/// Most matches [`SigmaRuleSet::match_events`] returns.
pub const MAX_MATCHES: usize = 10_000;
/// Longest YAML input accepted by one [`SigmaRuleSet::add_yaml`] call.
pub const MAX_YAML_BYTES: usize = 16 * 1024 * 1024;
/// Longest single rule document accepted.
pub const MAX_RULE_BYTES: usize = 4 * 1024 * 1024;
/// Most selections one rule may have.
pub const MAX_SELECTIONS: usize = 256;
/// Most field matchers one selection alternative may have.
pub const MAX_FIELDS: usize = 256;
/// Most values one field may list.
pub const MAX_VALUES: usize = 64;
/// Most events one hunt examines; further events are ignored.
pub const MAX_HUNT_EVENTS: usize = 100_000;

const MAX_TAGS: usize = 64;

const MAX_YAML_DEPTH: usize = 32;
const MAX_YAML_NODES: usize = 100_000;
const MAX_SCALAR_BYTES: usize = 1 << 20;
const MAX_CONDITION_NODES: usize = 512;
const MAX_CONDITION_DEPTH: usize = 32;
const MAX_CONDITION_TOKENS: usize = 4096;
const MAX_MODIFIERS: usize = 8;
/// Most compiled value patterns one rule may hold.
const MAX_PATTERNS: usize = 1024;
const MAX_WARNINGS: usize = 1024;
const MAX_NAME_BYTES: usize = 1024;
const MAX_EVENT_FIELDS: usize = 1024;
/// Steps the wildcard matcher may take on one name pair.
const MAX_WILDCARD_STEPS: usize = 1_000_000;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a Sigma rule or rule set could not be loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigmaError {
    /// A size or count exceeds the parser's cap.
    TooLarge { what: &'static str, limit: usize },
    /// A YAML document is malformed.
    Yaml { line: usize, message: String },
    /// A rule lacks a field the model needs.
    MissingField(&'static str),
    /// A rule field has the wrong type or shape.
    BadRule { field: String, message: String },
    /// A condition expression is malformed; `position` is the token index.
    BadCondition { position: usize, message: String },
    /// A field modifier is unknown, repeated or contradictory.
    BadModifier { modifier: String, message: String },
    /// A match pattern could not be compiled.
    BadPattern { pattern: String, message: String },
}

impl fmt::Display for SigmaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SigmaError::TooLarge { what, limit } => {
                write!(f, "{what} exceeds the limit of {limit}")
            }
            SigmaError::Yaml { line, message } => {
                write!(f, "YAML error at line {line}: {message}")
            }
            SigmaError::MissingField(field) => write!(f, "rule is missing `{field}`"),
            SigmaError::BadRule { field, message } => {
                write!(f, "rule field `{field}`: {message}")
            }
            SigmaError::BadCondition { position, message } => {
                write!(f, "condition token {position}: {message}")
            }
            SigmaError::BadModifier { modifier, message } => {
                write!(f, "modifier `{modifier}`: {message}")
            }
            SigmaError::BadPattern { pattern, message } => {
                write!(f, "pattern `{pattern}`: {message}")
            }
        }
    }
}

impl std::error::Error for SigmaError {}

// ---------------------------------------------------------------------------
// Rule model
// ---------------------------------------------------------------------------

/// The severity a Sigma rule declares.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigmaLevel {
    Informational,
    Low,
    Medium,
    High,
    Critical,
    #[default]
    Unknown,
}

impl SigmaLevel {
    /// Parse a Sigma level name; unknown names become [`SigmaLevel::Unknown`].
    pub fn parse(text: &str) -> SigmaLevel {
        match text.trim().to_ascii_lowercase().as_str() {
            "informational" => SigmaLevel::Informational,
            "low" => SigmaLevel::Low,
            "medium" => SigmaLevel::Medium,
            "high" => SigmaLevel::High,
            "critical" => SigmaLevel::Critical,
            _ => SigmaLevel::Unknown,
        }
    }

    /// The name as written in a rule.
    pub fn label(self) -> &'static str {
        match self {
            SigmaLevel::Informational => "informational",
            SigmaLevel::Low => "low",
            SigmaLevel::Medium => "medium",
            SigmaLevel::High => "high",
            SigmaLevel::Critical => "critical",
            SigmaLevel::Unknown => "unknown",
        }
    }
}

/// The status a Sigma rule declares.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigmaStatus {
    Stable,
    Test,
    Experimental,
    Deprecated,
    Unsupported,
    #[default]
    Unknown,
}

impl SigmaStatus {
    /// Parse a Sigma status name; unknown names become
    /// [`SigmaStatus::Unknown`].
    pub fn parse(text: &str) -> SigmaStatus {
        match text.trim().to_ascii_lowercase().as_str() {
            "stable" => SigmaStatus::Stable,
            "test" => SigmaStatus::Test,
            "experimental" => SigmaStatus::Experimental,
            "deprecated" => SigmaStatus::Deprecated,
            "unsupported" => SigmaStatus::Unsupported,
            _ => SigmaStatus::Unknown,
        }
    }

    /// The name as written in a rule.
    pub fn label(self) -> &'static str {
        match self {
            SigmaStatus::Stable => "stable",
            SigmaStatus::Test => "test",
            SigmaStatus::Experimental => "experimental",
            SigmaStatus::Deprecated => "deprecated",
            SigmaStatus::Unsupported => "unsupported",
            SigmaStatus::Unknown => "unknown",
        }
    }
}

/// The log source a rule was written for. It is metadata: events carry no
/// log source, so matching does not filter on it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogSource {
    pub category: Option<String>,
    pub product: Option<String>,
    pub service: Option<String>,
}

/// How many selections a quantifier requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quantifier {
    /// At least this many matching selections.
    AtLeast(usize),
    /// Every matching selection.
    All,
}

/// A parsed condition expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// One selection by name.
    Selection(String),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
    Not(Box<Condition>),
    /// `N of pattern`, `all of pattern`; `them` is stored as `*`.
    Of {
        quantifier: Quantifier,
        selector: String,
    },
}

impl Condition {
    /// Evaluate against named selection results.
    pub fn evaluate(&self, selections: &[(&str, bool)]) -> bool {
        match self {
            Condition::Selection(name) => selections
                .iter()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, matched)| *matched)
                .unwrap_or(false),
            Condition::And(left, right) => left.evaluate(selections) && right.evaluate(selections),
            Condition::Or(left, right) => left.evaluate(selections) || right.evaluate(selections),
            Condition::Not(inner) => !inner.evaluate(selections),
            Condition::Of {
                quantifier,
                selector,
            } => {
                let mut candidates = 0usize;
                let mut matched = 0usize;
                for (name, value) in selections {
                    if wildcard_match(selector, name, true) {
                        candidates += 1;
                        if *value {
                            matched += 1;
                        }
                    }
                }
                match quantifier {
                    Quantifier::AtLeast(count) => matched >= *count,
                    Quantifier::All => candidates > 0 && matched == candidates,
                }
            }
        }
    }
}

/// One named selection of a detection block.
#[derive(Clone, Debug)]
pub struct NamedSelection {
    pub name: String,
    pub selection: Selection,
}

/// A selection: alternatives combined with OR, each alternative ANDing its
/// field matchers.
#[derive(Clone, Debug, Default)]
pub struct Selection {
    pub alternatives: Vec<Vec<FieldMatcher>>,
}

impl Selection {
    /// Whether any alternative matches the event fields.
    pub fn matches(&self, fields: &[(&str, &str)]) -> bool {
        self.alternatives
            .iter()
            .any(|alternative| alternative.iter().all(|matcher| matcher.matches(fields)))
    }
}

/// One field of a selection, with its modifiers applied.
#[derive(Clone, Debug)]
pub struct FieldMatcher {
    /// Field name, with `*`/`?` wildcards allowed.
    pub field: String,
    /// Whether every value must match (`|all`) instead of any.
    pub all: bool,
    values: Vec<ValueMatcher>,
}

impl FieldMatcher {
    /// Whether the field values satisfy this matcher.
    ///
    /// All event fields whose name matches [`FieldMatcher::field`] are
    /// considered; with `all` every rule value must match some event value,
    /// otherwise one is enough. A `null` rule value matches an absent field.
    pub fn matches(&self, fields: &[(&str, &str)]) -> bool {
        let mut any_field = false;
        let mut matched = vec![false; self.values.len()];
        for (name, value) in fields {
            if !wildcard_match(&self.field, name, true) {
                continue;
            }
            any_field = true;
            for (index, matcher) in self.values.iter().enumerate() {
                if !matched[index] && matcher.matches(value) {
                    matched[index] = true;
                }
            }
        }
        for (index, matcher) in self.values.iter().enumerate() {
            if matcher.is_absent() {
                matched[index] = !any_field;
            }
        }
        if self.all {
            matched.iter().all(|matched| *matched)
        } else {
            matched.iter().any(|matched| *matched)
        }
    }
}

/// A compiled value matcher.
#[derive(Clone, Debug)]
enum ValueMatcher {
    /// A compiled literal, wildcard or regular expression.
    Pattern(Regex),
    /// A `null` value: the field must be absent.
    Absent,
}

impl ValueMatcher {
    fn matches(&self, text: &str) -> bool {
        match self {
            ValueMatcher::Pattern(regex) => regex.is_match(text.as_bytes()),
            ValueMatcher::Absent => false,
        }
    }

    fn is_absent(&self) -> bool {
        matches!(self, ValueMatcher::Absent)
    }
}

/// The `detection` block: selections and the condition over them.
#[derive(Clone, Debug)]
pub struct Detection {
    pub selections: Vec<NamedSelection>,
    pub condition: Condition,
}

impl Detection {
    /// Evaluate the condition over the selections against event fields.
    pub fn matches(&self, fields: &[(&str, &str)]) -> bool {
        let results: Vec<(&str, bool)> = self
            .selections
            .iter()
            .map(|named| (named.name.as_str(), named.selection.matches(fields)))
            .collect();
        self.condition.evaluate(&results)
    }
}

/// One Sigma rule.
#[derive(Clone, Debug)]
pub struct SigmaRule {
    pub title: String,
    pub id: String,
    pub level: SigmaLevel,
    pub status: SigmaStatus,
    /// Tags such as `attack.t1059.001`, in rule order.
    pub tags: Vec<String>,
    pub logsource: LogSource,
    pub detection: Detection,
}

impl SigmaRule {
    /// Parse exactly one rule from a YAML or JSON document.
    ///
    /// # Errors
    ///
    /// [`SigmaError`] when the document is malformed, is not a rule, or
    /// exceeds a cap.
    pub fn from_yaml(input: &str) -> Result<SigmaRule, SigmaError> {
        if input.len() > MAX_RULE_BYTES {
            return Err(SigmaError::TooLarge {
                what: "rule document",
                limit: MAX_RULE_BYTES,
            });
        }
        let mut rules = Vec::new();
        for (_, raw) in split_documents(input) {
            if let Some(rule) = parse_rule_document(preprocess(&raw)?)? {
                rules.push(rule);
            }
        }
        match rules.len() {
            0 => Err(SigmaError::BadRule {
                field: "document".to_string(),
                message: "no rule found".to_string(),
            }),
            1 => Ok(rules.remove(0)),
            _ => Err(SigmaError::BadRule {
                field: "document".to_string(),
                message: "expected one rule, found several".to_string(),
            }),
        }
    }

    /// Match the rule against resolved event fields.
    pub fn matches_fields(&self, fields: &[(&str, &str)]) -> bool {
        self.detection.matches(fields)
    }

    /// Match the rule against one event.
    pub fn matches<E: SigmaEvent>(&self, event: &E) -> bool {
        let resolved = resolve_event_fields(event);
        let fields: Vec<(&str, &str)> = resolved
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        self.matches_fields(&fields)
    }
}

/// Which rules a [`hunt`] runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigmaFilter {
    /// Inclusive level range, by severity; `None` accepts every level.
    ///
    /// Either endpoint may be [`SigmaLevel::Unknown`], which leaves that side
    /// unbounded. A rule of unknown level only passes when the range is unset.
    pub levels: Option<(SigmaLevel, SigmaLevel)>,
    /// Accepted statuses; empty accepts every status.
    pub statuses: Vec<SigmaStatus>,
    /// Required tags, matched case-insensitively with `*`/`?` wildcards; a
    /// rule passes when it has at least one of them. Empty accepts every rule.
    pub tags: Vec<String>,
}

impl SigmaFilter {
    /// A filter that accepts every rule.
    pub fn new() -> SigmaFilter {
        SigmaFilter::default()
    }

    /// Accept only rules whose level lies between the two, inclusive; the
    /// order of the endpoints does not matter.
    pub fn with_levels(mut self, from: SigmaLevel, to: SigmaLevel) -> SigmaFilter {
        self.levels = Some((from, to));
        self
    }

    /// Accept only rules with one of these statuses.
    pub fn with_statuses(mut self, statuses: &[SigmaStatus]) -> SigmaFilter {
        self.statuses = statuses.to_vec();
        self
    }

    /// Accept only rules carrying at least one of these tags.
    pub fn with_tags(mut self, tags: &[&str]) -> SigmaFilter {
        self.tags = tags.iter().map(|tag| (*tag).to_string()).collect();
        self
    }

    /// Whether the rule passes every set criterion.
    pub fn allows(&self, rule: &SigmaRule) -> bool {
        if let Some((first, second)) = self.levels {
            let (low, high) = match (level_rank(first), level_rank(second)) {
                (Some(left), Some(right)) => (left.min(right), left.max(right)),
                (Some(left), None) => (left, 4),
                (None, Some(right)) => (0, right),
                (None, None) => (0, 4),
            };
            let Some(rank) = level_rank(rule.level) else {
                return false;
            };
            if rank < low || rank > high {
                return false;
            }
        }
        if !self.statuses.is_empty() && !self.statuses.contains(&rule.status) {
            return false;
        }
        if !self.tags.is_empty()
            && !rule.tags.iter().any(|tag| {
                self.tags
                    .iter()
                    .any(|pattern| wildcard_match(pattern, tag, true))
            })
        {
            return false;
        }
        true
    }
}

fn level_rank(level: SigmaLevel) -> Option<u8> {
    match level {
        SigmaLevel::Informational => Some(0),
        SigmaLevel::Low => Some(1),
        SigmaLevel::Medium => Some(2),
        SigmaLevel::High => Some(3),
        SigmaLevel::Critical => Some(4),
        SigmaLevel::Unknown => None,
    }
}

/// One rule that fired on one event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigmaMatch {
    pub rule_title: String,
    pub rule_id: String,
    pub level: SigmaLevel,
    /// Position of the matching event in the slice passed to
    /// [`SigmaRuleSet::match_events`].
    ///
    /// The public EVTX record does not expose its byte offset in the file, so
    /// this is the record's index in the input; the EVTX record id is in the
    /// event itself.
    pub record_offset: usize,
    pub event_id: Option<u32>,
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// The event interface the Sigma matcher reads.
///
/// [`EventRecord`] implements it for Windows Event Log records; other event
/// sources can implement it to reuse the rule engine.
pub trait SigmaEvent {
    /// The Windows event id, when the event has one.
    fn event_id(&self) -> Option<u32>;

    /// Visit every named field and value, in resolver order. Duplicate names
    /// are allowed: a field matcher sees all values of a name.
    fn visit_fields(&self, visit: &mut dyn FnMut(&str, &str));
}

fn resolve_event_fields<E: SigmaEvent>(event: &E) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    event.visit_fields(&mut |name, value| {
        if fields.len() < MAX_EVENT_FIELDS {
            fields.push((name.to_string(), value.to_string()));
        }
    });
    fields
}

/// `System` element names resolved through [`EventRecord::field`].
const SYSTEM_FIELDS: &[&str] = &[
    "Provider",
    "EventID",
    "Level",
    "Task",
    "Opcode",
    "Keywords",
    "TimeCreated",
    "EventRecordID",
    "Channel",
    "Computer",
    "Security",
    "Version",
];

impl SigmaEvent for EventRecord {
    fn event_id(&self) -> Option<u32> {
        self.event_id
    }

    fn visit_fields(&self, visit: &mut dyn FnMut(&str, &str)) {
        for name in SYSTEM_FIELDS {
            if let Some(value) = self.field(name) {
                visit(name, &value);
            }
        }
        if let Some(provider) = &self.provider {
            visit("Provider_Name", provider);
        }
        if let Some(computer) = &self.computer {
            visit("ComputerName", computer);
        }
        visit("RecordID", &self.record_id.to_string());
        if let Some(timestamp) = self.timestamp {
            visit("Timestamp", &timestamp.to_string());
        }
        let xml = self.xml();
        visit_xml_fields(&xml, visit);
    }
}

const MAX_XML_BYTES: usize = 8 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 64;
const MAX_XML_FIELDS: usize = 2048;
const MAX_XML_ATTRIBUTES: usize = 32;
const MAX_FIELD_TEXT: usize = 1 << 20;

struct XmlElement {
    name: String,
    attributes: Vec<(String, String)>,
    text: String,
    in_system: bool,
    has_children: bool,
}

/// Extract `EventData`/`UserData` fields from a record's XML text.
///
/// The scan is bounded by [`MAX_XML_BYTES`], [`MAX_XML_DEPTH`] and
/// [`MAX_XML_FIELDS`], and tolerates malformed markup by stopping early.
fn visit_xml_fields(xml: &str, visit: &mut dyn FnMut(&str, &str)) {
    let mut end = xml.len().min(MAX_XML_BYTES);
    while end > 0 && !xml.is_char_boundary(end) {
        end -= 1;
    }
    let xml = &xml[..end];
    let mut stack: Vec<XmlElement> = Vec::new();
    let mut emitted = 0usize;
    let mut pos = 0usize;
    while pos < xml.len() {
        let rest = &xml[pos..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            match comment.find("-->") {
                Some(index) => pos += 4 + index + 3,
                None => break,
            }
        } else if rest.starts_with("<![CDATA[") {
            match rest.find("]]>") {
                Some(index) => {
                    push_element_text(&mut stack, &rest[9..index], false);
                    pos += index + 3;
                }
                None => break,
            }
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            match rest.find('>') {
                Some(index) => pos += index + 1,
                None => break,
            }
        } else if rest.starts_with("</") {
            match rest.find('>') {
                Some(index) => {
                    emit_xml_element(&mut stack, visit, &mut emitted);
                    pos += index + 1;
                }
                None => break,
            }
        } else if rest.starts_with('<') {
            let Some(index) = tag_end(rest) else {
                break;
            };
            let tag = &rest[1..index];
            pos += index + 1;
            let self_closing = tag.trim_end().ends_with('/');
            let tag = tag.trim_end().trim_end_matches('/');
            let (name, attributes) = parse_tag(tag);
            if name.is_empty() {
                continue;
            }
            if stack.len() >= MAX_XML_DEPTH {
                break;
            }
            let in_system = stack
                .last()
                .map(|element| element.in_system)
                .unwrap_or(false)
                || name == "System";
            if let Some(parent) = stack.last_mut() {
                parent.has_children = true;
            }
            stack.push(XmlElement {
                name,
                attributes,
                text: String::new(),
                in_system,
                has_children: false,
            });
            if self_closing {
                emit_xml_element(&mut stack, visit, &mut emitted);
            }
        } else {
            let index = rest.find('<').unwrap_or(rest.len());
            push_element_text(&mut stack, &rest[..index], true);
            pos += index;
        }
        if emitted >= MAX_XML_FIELDS {
            return;
        }
    }
    while !stack.is_empty() {
        emit_xml_element(&mut stack, visit, &mut emitted);
        if emitted >= MAX_XML_FIELDS {
            break;
        }
    }
}

/// Byte index of the `>` closing a tag, ignoring `>` inside quoted values.
fn tag_end(text: &str) -> Option<usize> {
    let mut quote = 0u8;
    for (index, byte) in text.bytes().enumerate().skip(1) {
        match quote {
            0 => match byte {
                b'"' | b'\'' => quote = byte,
                b'>' => return Some(index),
                _ => {}
            },
            open => {
                if byte == open {
                    quote = 0;
                }
            }
        }
    }
    None
}

fn parse_tag(tag: &str) -> (String, Vec<(String, String)>) {
    let tag = tag.trim();
    let name_end = tag.find(char::is_whitespace).unwrap_or(tag.len());
    let name = tag[..name_end].to_string();
    let mut attributes = Vec::new();
    let bytes = tag.as_bytes();
    let mut pos = name_end;
    while pos < tag.len() && attributes.len() < MAX_XML_ATTRIBUTES {
        while pos < tag.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= tag.len() {
            break;
        }
        let start = pos;
        while pos < tag.len() && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'=' {
            pos += 1;
        }
        let attr_name = &tag[start..pos];
        while pos < tag.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let mut value = "";
        if pos < tag.len() && bytes[pos] == b'=' {
            pos += 1;
            while pos < tag.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < tag.len() && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                let quote = bytes[pos];
                pos += 1;
                let start = pos;
                while pos < tag.len() && bytes[pos] != quote {
                    pos += 1;
                }
                value = &tag[start..pos];
                if pos < tag.len() {
                    pos += 1;
                }
            } else {
                let start = pos;
                while pos < tag.len() && !bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                value = &tag[start..pos];
            }
        }
        if !attr_name.is_empty() {
            attributes.push((attr_name.to_string(), unescape_xml(value)));
        }
    }
    (name, attributes)
}

fn push_element_text(stack: &mut [XmlElement], text: &str, unescape: bool) {
    let Some(element) = stack.last_mut() else {
        return;
    };
    if element.text.len() >= MAX_FIELD_TEXT {
        return;
    }
    let room = MAX_FIELD_TEXT - element.text.len();
    let mut end = text.len().min(room);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    if unescape {
        element.text.push_str(&unescape_xml(&text[..end]));
    } else {
        element.text.push_str(&text[..end]);
    }
}

fn emit_xml_element(
    stack: &mut Vec<XmlElement>,
    visit: &mut dyn FnMut(&str, &str),
    emitted: &mut usize,
) {
    let Some(element) = stack.pop() else {
        return;
    };
    if element.in_system {
        return;
    }
    let name = local_name(&element.name);
    if name == "Data" {
        let field = element
            .attributes
            .iter()
            .find(|(attribute, _)| attribute == "Name")
            .map(|(_, value)| value.as_str())
            .unwrap_or("Data");
        visit(field, &element.text);
        *emitted += 1;
    } else if !element.has_children && !element.text.is_empty() {
        visit(name, &element.text);
        *emitted += 1;
    }
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn unescape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'&' {
            let Some(ch) = text[index..].chars().next() else {
                break;
            };
            out.push(ch);
            index += ch.len_utf8();
            continue;
        }
        let limit = (index + 13).min(bytes.len());
        match bytes[index..limit].iter().position(|byte| *byte == b';') {
            Some(offset) => {
                if let Some(decoded) = decode_entity(&text[index + 1..index + offset]) {
                    out.push(decoded);
                    index += offset + 1;
                } else {
                    out.push('&');
                    index += 1;
                }
            }
            None => {
                out.push('&');
                index += 1;
            }
        }
    }
    out
}

fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let number = entity.strip_prefix('#')?;
            let value = match number
                .strip_prefix('x')
                .or_else(|| number.strip_prefix('X'))
            {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse::<u32>().ok()?,
            };
            char::from_u32(value)
        }
    }
}

// ---------------------------------------------------------------------------
// Hunting events and collectors
// ---------------------------------------------------------------------------

/// The artifact family a [`HuntEvent`] came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HuntSource {
    Evtx,
    Ntfs,
    Registry,
    ExecutionArtifact,
}

impl HuntSource {
    /// A short name for summaries.
    pub fn label(self) -> &'static str {
        match self {
            HuntSource::Evtx => "EVTX",
            HuntSource::Ntfs => "NTFS",
            HuntSource::Registry => "Registry",
            HuntSource::ExecutionArtifact => "Execution artifact",
        }
    }

    /// The lowercase token used in JSONL.
    pub fn token(self) -> &'static str {
        match self {
            HuntSource::Evtx => "evtx",
            HuntSource::Ntfs => "ntfs",
            HuntSource::Registry => "registry",
            HuntSource::ExecutionArtifact => "execution",
        }
    }
}

/// One event in the generic shape the Sigma matcher consumes.
///
/// Rules see the stored fields in order, plus `Source` (the
/// [`HuntSource::token`]) and `Origin` (the record, path or key the event came
/// from).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HuntEvent {
    pub source: HuntSource,
    /// Where the event came from: a record id, file path or registry key.
    pub origin: String,
    pub event_id: Option<u32>,
    fields: Vec<(String, String)>,
}

impl HuntEvent {
    /// An event with no fields yet.
    pub fn new(source: HuntSource, origin: impl Into<String>) -> HuntEvent {
        HuntEvent {
            source,
            origin: origin.into(),
            event_id: None,
            fields: Vec::new(),
        }
    }

    /// Set the Windows event id.
    pub fn with_event_id(mut self, event_id: u32) -> HuntEvent {
        self.event_id = Some(event_id);
        self
    }

    /// Add one field; fields past the event-field cap are dropped.
    pub fn with_field(mut self, name: impl Into<String>, value: impl Into<String>) -> HuntEvent {
        let name = name.into();
        let value = value.into();
        if self.fields.len() < MAX_EVENT_FIELDS {
            self.fields.push((name, value));
        }
        self
    }

    /// Resolve every field of a [`SigmaEvent`] into a hunt event.
    pub fn from_sigma_event<E: SigmaEvent>(
        source: HuntSource,
        origin: impl Into<String>,
        event: &E,
    ) -> HuntEvent {
        let mut hunt = HuntEvent::new(source, origin);
        hunt.event_id = event.event_id();
        event.visit_fields(&mut |name, value| hunt.push_field(name, value));
        hunt
    }

    /// The stored fields, in collector order.
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }

    /// The first value of a field, matched case-insensitively; includes the
    /// synthetic `Source` and `Origin` fields.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.pairs()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    fn push_field(&mut self, name: &str, value: &str) {
        if self.fields.len() < MAX_EVENT_FIELDS {
            self.fields.push((name.to_string(), value.to_string()));
        }
    }

    /// Every field a rule can see, `Source` and `Origin` included.
    fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        std::iter::once(("Source", self.source.token()))
            .chain(std::iter::once(("Origin", self.origin.as_str())))
            .chain(
                self.fields
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
            )
    }
}

impl SigmaEvent for HuntEvent {
    fn event_id(&self) -> Option<u32> {
        self.event_id
    }

    fn visit_fields(&self, visit: &mut dyn FnMut(&str, &str)) {
        for (name, value) in self.pairs() {
            visit(name, value);
        }
    }
}

/// EVTX records as hunt events, one per record, with the record id as origin.
///
/// `records` is what [`crate::evtx::Evtx::records`] returns; the fields are
/// the ones the [`SigmaEvent`] resolver documents for `EventRecord`.
pub fn collect_evtx(records: &[EventRecord]) -> Vec<HuntEvent> {
    let mut events = Vec::with_capacity(records.len().min(MAX_HUNT_EVENTS));
    for record in records {
        if events.len() >= MAX_HUNT_EVENTS {
            break;
        }
        events.push(HuntEvent::from_sigma_event(
            HuntSource::Evtx,
            format!("record {}", record.record_id),
            record,
        ));
    }
    events
}

/// Every MFT entry of a parsed NTFS volume as a hunt event.
pub fn collect_ntfs(ntfs: &Ntfs) -> Vec<HuntEvent> {
    collect_ntfs_entries(&ntfs.entries())
}

/// MFT entries as hunt events, one per entry.
///
/// Fields: `Path`, `TargetFilename` (an alias of `Path`), `Name`,
/// `Extension` (when the name has one), `IsDirectory`, `Size`, `MftIndex`,
/// `Links`, `Namespace`, the four FILETIME timestamps when present
/// (`Created`, `Modified`, `MftModified`, `Accessed`) and `ObjectId` as hex.
pub fn collect_ntfs_entries(entries: &[Entry]) -> Vec<HuntEvent> {
    let mut events = Vec::with_capacity(entries.len().min(MAX_HUNT_EVENTS));
    for entry in entries {
        if events.len() >= MAX_HUNT_EVENTS {
            break;
        }
        let mut event = HuntEvent::new(HuntSource::Ntfs, entry.path.clone())
            .with_field("Path", entry.path.clone())
            .with_field("TargetFilename", entry.path.clone())
            .with_field("Name", entry.name.clone())
            .with_field("IsDirectory", bool_text(entry.is_dir))
            .with_field("Size", entry.size.to_string())
            .with_field("MftIndex", entry.mft_index.to_string())
            .with_field("Links", entry.links.to_string())
            .with_field("Namespace", entry.namespace.to_string());
        if let Some((_, extension)) = entry.name.rsplit_once('.')
            && !extension.is_empty()
        {
            event = event.with_field("Extension", extension);
        }
        for (name, value) in [
            ("Created", entry.created),
            ("Modified", entry.modified),
            ("MftModified", entry.mft_modified),
            ("Accessed", entry.accessed),
        ] {
            if let Some(filetime) = value {
                event = event.with_field(name, filetime.to_string());
            }
        }
        if let Some(object_id) = entry.object_id {
            event = event.with_field("ObjectId", hex_bytes(&object_id));
        }
        events.push(event);
    }
    events
}

/// Every key and value of a parsed registry hive as a hunt event.
pub fn collect_registry(hive: &RegistryHive) -> Vec<HuntEvent> {
    collect_registry_keys(&hive.root)
}

/// The key tree as hunt events, in pre-order (a key, its values, then its
/// subkeys).
///
/// A key event has `Path`, `Name`, `LastWritten`, `Subkeys` and `Values`. A
/// value event has the key `Path`, `TargetObject` (an alias of `Path`),
/// `ValueName`, `ValueType`, `Value` and `Details` (an alias of `Value`).
/// String and multi-string data is text, numbers are decimal, everything else
/// is hex.
pub fn collect_registry_keys(root: &Key) -> Vec<HuntEvent> {
    let mut events = Vec::new();
    let mut stack: Vec<&Key> = vec![root];
    while let Some(key) = stack.pop() {
        if events.len() >= MAX_HUNT_EVENTS {
            break;
        }
        events.push(registry_key_event(key));
        for value in &key.values {
            if events.len() >= MAX_HUNT_EVENTS {
                break;
            }
            events.push(registry_value_event(key, value));
        }
        for subkey in key.subkeys.iter().rev() {
            stack.push(subkey);
        }
    }
    events
}

fn registry_key_event(key: &Key) -> HuntEvent {
    HuntEvent::new(HuntSource::Registry, key.path.clone())
        .with_field("Path", key.path.clone())
        .with_field("Name", key.name.clone())
        .with_field("LastWritten", key.last_written.to_string())
        .with_field("Subkeys", key.subkeys.len().to_string())
        .with_field("Values", key.values.len().to_string())
}

fn registry_value_event(key: &Key, value: &Value) -> HuntEvent {
    let name = if value.name.is_empty() {
        "(default)"
    } else {
        value.name.as_str()
    };
    let text = registry_value_text(value);
    HuntEvent::new(HuntSource::Registry, format!("{}\\{name}", key.path))
        .with_field("Path", key.path.clone())
        .with_field("TargetObject", key.path.clone())
        .with_field("ValueName", name)
        .with_field("ValueType", value.value_type.label())
        .with_field("Value", text.clone())
        .with_field("Details", text)
}

fn registry_value_text(value: &Value) -> String {
    if let Some(text) = value.as_string() {
        return truncate_text(text, MAX_FIELD_TEXT);
    }
    if let Some(strings) = value.as_multi_string() {
        return truncate_text(strings.join("\n"), MAX_FIELD_TEXT);
    }
    if let Some(number) = value.as_u32() {
        return number.to_string();
    }
    if let Some(number) = value.as_u64() {
        return number.to_string();
    }
    hex_bytes(value.data())
}

/// Execution artifacts (Shimcache, Amcache, RecentFileCache) as hunt events.
///
/// Fields: `Path`, `Image` and `TargetFilename` (aliases of `Path`), `Kind`,
/// `Timestamp` (FILETIME), `Executed` and `Digest` when the source records
/// them.
pub fn collect_execution_artifacts(artifacts: &[ExecutionArtifact]) -> Vec<HuntEvent> {
    let mut events = Vec::with_capacity(artifacts.len().min(MAX_HUNT_EVENTS));
    for artifact in artifacts {
        if events.len() >= MAX_HUNT_EVENTS {
            break;
        }
        let mut event = HuntEvent::new(HuntSource::ExecutionArtifact, artifact.path.clone())
            .with_field("Path", artifact.path.clone())
            .with_field("Image", artifact.path.clone())
            .with_field("TargetFilename", artifact.path.clone())
            .with_field("Kind", artifact.kind.label());
        if let Some(timestamp) = artifact.timestamp {
            event = event.with_field("Timestamp", timestamp.to_string());
        }
        if let Some(executed) = artifact.executed {
            event = event.with_field("Executed", bool_text(executed));
        }
        if let Some(digest) = &artifact.digest {
            event = event.with_field("Digest", digest.clone());
        }
        events.push(event);
    }
    events
}

/// Every execution artifact of a registry hive as hunt events; the parse is
/// [`crate::registry::execution_artifacts`].
pub fn collect_registry_execution_artifacts(hive: &RegistryHive) -> Vec<HuntEvent> {
    collect_execution_artifacts(&crate::registry::execution_artifacts(hive))
}

fn bool_text(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let shown = bytes.len().min(MAX_FIELD_TEXT / 2);
    let mut out = String::with_capacity(shown * 2);
    for byte in &bytes[..shown] {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xF) as usize] as char);
    }
    out
}

fn truncate_text(mut text: String, limit: usize) -> String {
    if text.len() > limit {
        let mut end = limit;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Several parsed rules, the warnings from loading them, and the matcher.
#[derive(Clone, Debug, Default)]
pub struct SigmaRuleSet {
    rules: Vec<SigmaRule>,
    warnings: Vec<String>,
}

impl SigmaRuleSet {
    /// An empty rule set.
    pub fn new() -> SigmaRuleSet {
        SigmaRuleSet::default()
    }

    /// Load every rule document in `input`.
    ///
    /// Malformed documents are skipped and reported in
    /// [`SigmaRuleSet::warnings`]; this returns an error only for the
    /// input-wide cap. A set with no valid rule is still returned empty, so
    /// callers that need rules should check [`SigmaRuleSet::is_empty`].
    pub fn from_yaml(input: &str) -> Result<SigmaRuleSet, SigmaError> {
        let mut set = SigmaRuleSet::new();
        set.add_yaml(input)?;
        Ok(set)
    }

    /// Add every rule document in `input`, returning how many were added.
    ///
    /// # Errors
    ///
    /// [`SigmaError::TooLarge`] when the input is longer than
    /// [`MAX_YAML_BYTES`].
    pub fn add_yaml(&mut self, input: &str) -> Result<usize, SigmaError> {
        if input.len() > MAX_YAML_BYTES {
            return Err(SigmaError::TooLarge {
                what: "YAML input",
                limit: MAX_YAML_BYTES,
            });
        }
        let mut added = 0usize;
        for (index, (start, raw)) in split_documents(input).into_iter().enumerate() {
            if self.rules.len() >= MAX_RULES {
                self.warn(format!(
                    "rule {index} at line {start}: rule limit {MAX_RULES} reached, skipped"
                ));
                continue;
            }
            let bytes: usize = raw.iter().map(|(_, text)| text.len() + 1).sum();
            if bytes > MAX_RULE_BYTES {
                self.warn(format!(
                    "rule {index} at line {start}: document exceeds {MAX_RULE_BYTES} bytes, skipped"
                ));
                continue;
            }
            let result = preprocess(&raw)
                .map_err(SigmaError::from)
                .and_then(parse_rule_document);
            match result {
                Ok(None) => {}
                Ok(Some(rule)) => {
                    self.rules.push(rule);
                    added += 1;
                }
                Err(error) => self.warn(format!("rule {index} at line {start}: {error}")),
            }
        }
        Ok(added)
    }

    /// Add one parsed rule; returns false when the rule cap is reached.
    pub fn add_rule(&mut self, rule: SigmaRule) -> bool {
        if self.rules.len() >= MAX_RULES {
            self.warn(format!(
                "rule `{}` skipped: rule limit {MAX_RULES} reached",
                rule.title
            ));
            return false;
        }
        self.rules.push(rule);
        true
    }

    fn warn(&mut self, message: String) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(message);
        } else if self.warnings.len() == MAX_WARNINGS {
            self.warnings
                .push("further warnings suppressed".to_string());
        }
    }

    /// The loaded rules, in load order.
    pub fn rules(&self) -> &[SigmaRule] {
        &self.rules
    }

    /// Problems found while loading rules.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Number of loaded rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether no rule is loaded.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Match every rule against every event.
    ///
    /// The matches are sorted by [`SigmaMatch::record_offset`], then rule
    /// title and id, and at most [`MAX_MATCHES`] are returned.
    pub fn match_events<E: SigmaEvent>(&self, events: &[E]) -> Vec<SigmaMatch> {
        let mut matches = Vec::new();
        'events: for (record_offset, event) in events.iter().enumerate() {
            let resolved = resolve_event_fields(event);
            let fields: Vec<(&str, &str)> = resolved
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            let event_id = event.event_id();
            for rule in &self.rules {
                if matches.len() >= MAX_MATCHES {
                    break 'events;
                }
                if rule.matches_fields(&fields) {
                    matches.push(SigmaMatch {
                        rule_title: rule.title.clone(),
                        rule_id: rule.id.clone(),
                        level: rule.level,
                        record_offset,
                        event_id,
                    });
                }
            }
        }
        matches.sort_by(|left, right| {
            left.record_offset
                .cmp(&right.record_offset)
                .then_with(|| left.rule_title.cmp(&right.rule_title))
                .then_with(|| left.rule_id.cmp(&right.rule_id))
        });
        matches
    }
}

fn parse_rule_document(lines: Vec<Line<'_>>) -> Result<Option<SigmaRule>, SigmaError> {
    let document = BlockParser::new(lines).parse()?;
    if document == Yaml::Null {
        return Ok(None);
    }
    rule_from_yaml(&document).map(Some)
}

// ---------------------------------------------------------------------------
// Hunting
// ---------------------------------------------------------------------------

/// Run the rules allowed by `filter` over `events`.
///
/// At most [`MAX_HUNT_EVENTS`] events are examined and at most
/// [`MAX_MATCHES`] matches are returned, sorted by
/// [`SigmaMatch::record_offset`], then rule title and id.
pub fn hunt(events: &[HuntEvent], rules: &SigmaRuleSet, filter: &SigmaFilter) -> Vec<SigmaMatch> {
    let selected: Vec<&SigmaRule> = rules
        .rules()
        .iter()
        .filter(|rule| filter.allows(rule))
        .collect();
    let mut matches = Vec::new();
    'events: for (record_offset, event) in events.iter().take(MAX_HUNT_EVENTS).enumerate() {
        let fields: Vec<(&str, &str)> = event.pairs().collect();
        let event_id = event.event_id;
        for rule in &selected {
            if matches.len() >= MAX_MATCHES {
                break 'events;
            }
            if rule.matches_fields(&fields) {
                matches.push(SigmaMatch {
                    rule_title: rule.title.clone(),
                    rule_id: rule.id.clone(),
                    level: rule.level,
                    record_offset,
                    event_id,
                });
            }
        }
    }
    matches.sort_by(|left, right| {
        left.record_offset
            .cmp(&right.record_offset)
            .then_with(|| left.rule_title.cmp(&right.rule_title))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });
    matches
}

/// A text summary of a hunt: one header line, then one line per match with
/// the event's source and origin.
///
/// `matches` should come from hunting `events`, so that a match's
/// [`SigmaMatch::record_offset`] still names its event.
pub fn summarize_hunt(events: &[HuntEvent], matches: &[SigmaMatch]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "hunt: {} match(es) in {} event(s)",
        matches.len(),
        events.len().min(MAX_HUNT_EVENTS)
    );
    for matched in matches {
        let event = events.get(matched.record_offset);
        let source = event.map(|event| event.source.token()).unwrap_or("unknown");
        let origin = event.map(|event| event.origin.as_str()).unwrap_or("");
        let _ = write!(
            out,
            "  [{source}] {origin}: {} {} ({})",
            matched.level.label(),
            matched.rule_title,
            matched.rule_id
        );
        if let Some(event_id) = matched.event_id {
            let _ = write!(out, " event {event_id}");
        }
        out.push('\n');
    }
    out
}

/// A JSONL summary of a hunt, one object per match, with the event's source
/// and origin. `matches` should come from hunting `events`.
pub fn hunt_jsonl(events: &[HuntEvent], matches: &[SigmaMatch]) -> String {
    let mut out = String::new();
    for matched in matches {
        let event = events.get(matched.record_offset);
        let source = event.map(|event| event.source.token()).unwrap_or("unknown");
        let origin = event.map(|event| event.origin.as_str()).unwrap_or("");
        let event_id = matched
            .event_id
            .map(|event_id| event_id.to_string())
            .unwrap_or_else(|| "null".to_string());
        let _ = writeln!(
            out,
            "{{\"record_offset\":{},\"source\":{},\"origin\":{},\"event_id\":{},\"rule_title\":{},\"rule_id\":{},\"level\":{}}}",
            matched.record_offset,
            json_string(source),
            json_string(origin),
            event_id,
            json_string(&matched.rule_title),
            json_string(&matched.rule_id),
            json_string(matched.level.label()),
        );
    }
    out
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Rule construction from parsed YAML
// ---------------------------------------------------------------------------

fn rule_from_yaml(document: &Yaml) -> Result<SigmaRule, SigmaError> {
    let Yaml::Map(_) = document else {
        return Err(SigmaError::BadRule {
            field: "document".to_string(),
            message: "a rule must be a mapping".to_string(),
        });
    };
    let title = document
        .get("title")
        .and_then(Yaml::as_text)
        .filter(|title| !title.trim().is_empty())
        .ok_or(SigmaError::MissingField("title"))?;
    let id = document
        .get("id")
        .and_then(Yaml::as_text)
        .unwrap_or_default();
    let level = document
        .get("level")
        .and_then(Yaml::as_text)
        .map(|text| SigmaLevel::parse(&text))
        .unwrap_or_default();
    let status = document
        .get("status")
        .and_then(Yaml::as_text)
        .map(|text| SigmaStatus::parse(&text))
        .unwrap_or_default();
    let tags = parse_tags(document.get("tags"))?;
    let logsource = parse_logsource(document.get("logsource"))?;
    let detection_yaml = document
        .get("detection")
        .ok_or(SigmaError::MissingField("detection"))?;
    let detection = parse_detection(detection_yaml)?;
    Ok(SigmaRule {
        title,
        id,
        level,
        status,
        tags,
        logsource,
        detection,
    })
}

fn parse_tags(value: Option<&Yaml>) -> Result<Vec<String>, SigmaError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let items: Vec<&Yaml> = match value {
        Yaml::Seq(items) => items.iter().collect(),
        other => vec![other],
    };
    if items.len() > MAX_TAGS {
        return Err(SigmaError::TooLarge {
            what: "rule tags",
            limit: MAX_TAGS,
        });
    }
    let mut tags = Vec::new();
    for item in items {
        let Some(text) = item.as_text() else {
            return Err(SigmaError::BadRule {
                field: "tags".to_string(),
                message: "tags must be strings".to_string(),
            });
        };
        if !text.is_empty() && !tags.contains(&text) {
            tags.push(text);
        }
    }
    Ok(tags)
}

fn parse_logsource(value: Option<&Yaml>) -> Result<LogSource, SigmaError> {
    let Some(value) = value else {
        return Ok(LogSource::default());
    };
    let Some(entries) = value.as_map() else {
        return Err(SigmaError::BadRule {
            field: "logsource".to_string(),
            message: "must be a mapping".to_string(),
        });
    };
    let mut source = LogSource::default();
    for (key, value) in entries {
        let text = value.as_text();
        match key.as_str() {
            "category" => source.category = text,
            "product" => source.product = text,
            "service" => source.service = text,
            _ => {}
        }
    }
    Ok(source)
}

fn parse_detection(value: &Yaml) -> Result<Detection, SigmaError> {
    let Some(entries) = value.as_map() else {
        return Err(SigmaError::BadRule {
            field: "detection".to_string(),
            message: "must be a mapping".to_string(),
        });
    };
    let condition_texts = match value.get("condition") {
        Some(Yaml::Str(text)) => vec![text.clone()],
        Some(Yaml::Seq(items)) => {
            let mut texts = Vec::new();
            for item in items {
                texts.push(item.as_text().ok_or_else(|| SigmaError::BadRule {
                    field: "detection.condition".to_string(),
                    message: "condition list entries must be strings".to_string(),
                })?);
            }
            texts
        }
        Some(_) => {
            return Err(SigmaError::BadRule {
                field: "detection.condition".to_string(),
                message: "must be a string or a list of strings".to_string(),
            });
        }
        None => return Err(SigmaError::MissingField("detection.condition")),
    };
    let mut selections = Vec::new();
    let mut patterns = 0usize;
    for (name, selection) in entries {
        if name.as_str() == "condition" || name.as_str() == "timeframe" {
            continue;
        }
        if is_condition_keyword(name) {
            return Err(SigmaError::BadRule {
                field: format!("detection.{name}"),
                message: "selection name is a condition keyword".to_string(),
            });
        }
        if selections
            .iter()
            .any(|existing: &NamedSelection| existing.name.as_str() == name.as_str())
        {
            return Err(SigmaError::BadRule {
                field: format!("detection.{name}"),
                message: "duplicate selection name".to_string(),
            });
        }
        if selections.len() >= MAX_SELECTIONS {
            return Err(SigmaError::TooLarge {
                what: "detection selections",
                limit: MAX_SELECTIONS,
            });
        }
        let selection = parse_selection(name, selection)?;
        patterns += selection
            .alternatives
            .iter()
            .map(|alternative| {
                alternative
                    .iter()
                    .map(|matcher| matcher.values.len())
                    .sum::<usize>()
            })
            .sum::<usize>();
        if patterns > MAX_PATTERNS {
            return Err(SigmaError::TooLarge {
                what: "compiled match patterns",
                limit: MAX_PATTERNS,
            });
        }
        selections.push(NamedSelection {
            name: name.clone(),
            selection,
        });
    }
    if selections.is_empty() {
        return Err(SigmaError::BadRule {
            field: "detection".to_string(),
            message: "has no selections".to_string(),
        });
    }
    let mut condition: Option<Condition> = None;
    for text in &condition_texts {
        let parsed = ConditionParser::new(text).parse()?;
        condition = Some(match condition {
            None => parsed,
            Some(previous) => Condition::Or(Box::new(previous), Box::new(parsed)),
        });
    }
    let condition = condition.ok_or(SigmaError::MissingField("detection.condition"))?;
    validate_condition(&condition, &selections)?;
    Ok(Detection {
        selections,
        condition,
    })
}

fn is_condition_keyword(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "and" | "or" | "not" | "of" | "them" | "all" | "any"
    )
}

fn validate_condition(
    condition: &Condition,
    selections: &[NamedSelection],
) -> Result<(), SigmaError> {
    match condition {
        Condition::Selection(name) => {
            if !selections.iter().any(|selection| selection.name == *name) {
                return Err(SigmaError::BadCondition {
                    position: 0,
                    message: format!("unknown selection `{name}`"),
                });
            }
        }
        Condition::Of { selector, .. } => {
            if !selections
                .iter()
                .any(|selection| wildcard_match(selector, &selection.name, true))
            {
                return Err(SigmaError::BadCondition {
                    position: 0,
                    message: format!("selector `{selector}` matches no selection"),
                });
            }
        }
        Condition::And(left, right) | Condition::Or(left, right) => {
            validate_condition(left, selections)?;
            validate_condition(right, selections)?;
        }
        Condition::Not(inner) => validate_condition(inner, selections)?,
    }
    Ok(())
}

fn parse_selection(name: &str, value: &Yaml) -> Result<Selection, SigmaError> {
    let alternatives = match value {
        Yaml::Map(_) => vec![parse_selection_map(name, value)?],
        Yaml::Seq(items) => {
            let mut alternatives = Vec::new();
            for item in items {
                if alternatives.len() >= MAX_FIELDS {
                    return Err(SigmaError::TooLarge {
                        what: "selection alternatives",
                        limit: MAX_FIELDS,
                    });
                }
                match item {
                    Yaml::Map(_) => alternatives.push(parse_selection_map(name, item)?),
                    Yaml::Str(keyword) => alternatives.push(vec![FieldMatcher {
                        field: "*".to_string(),
                        all: false,
                        values: vec![compile_value(keyword, &[Modifier::Contains], name, "*")?],
                    }]),
                    _ => {
                        return Err(SigmaError::BadRule {
                            field: name.to_string(),
                            message: "selection list items must be mappings or strings".to_string(),
                        });
                    }
                }
            }
            alternatives
        }
        _ => {
            return Err(SigmaError::BadRule {
                field: name.to_string(),
                message: "a selection must be a mapping or a list".to_string(),
            });
        }
    };
    if alternatives.is_empty() {
        return Err(SigmaError::BadRule {
            field: name.to_string(),
            message: "empty selection".to_string(),
        });
    }
    Ok(Selection { alternatives })
}

fn parse_selection_map(name: &str, value: &Yaml) -> Result<Vec<FieldMatcher>, SigmaError> {
    let Some(entries) = value.as_map() else {
        return Err(SigmaError::BadRule {
            field: name.to_string(),
            message: "selection must be a mapping".to_string(),
        });
    };
    if entries.is_empty() {
        return Err(SigmaError::BadRule {
            field: name.to_string(),
            message: "empty selection mapping".to_string(),
        });
    }
    if entries.len() > MAX_FIELDS {
        return Err(SigmaError::TooLarge {
            what: "selection fields",
            limit: MAX_FIELDS,
        });
    }
    let mut matchers = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        matchers.push(parse_field_matcher(name, key, value)?);
    }
    Ok(matchers)
}

fn parse_field_matcher(
    selection: &str,
    key: &str,
    value: &Yaml,
) -> Result<FieldMatcher, SigmaError> {
    let mut parts = key.split('|');
    let field = parts.next().unwrap_or("").trim();
    if field.is_empty() {
        return Err(SigmaError::BadRule {
            field: selection.to_string(),
            message: format!("field `{key}` has no name"),
        });
    }
    if field.len() > MAX_NAME_BYTES {
        return Err(SigmaError::TooLarge {
            what: "field name",
            limit: MAX_NAME_BYTES,
        });
    }
    let mut modifiers = Vec::new();
    for text in parts {
        let text = text.trim();
        let modifier = Modifier::parse(text).ok_or_else(|| SigmaError::BadModifier {
            modifier: text.to_string(),
            message: "unknown modifier".to_string(),
        })?;
        if modifiers.contains(&modifier) {
            return Err(SigmaError::BadModifier {
                modifier: text.to_string(),
                message: "repeated modifier".to_string(),
            });
        }
        if modifiers.len() >= MAX_MODIFIERS {
            return Err(SigmaError::TooLarge {
                what: "field modifiers",
                limit: MAX_MODIFIERS,
            });
        }
        modifiers.push(modifier);
    }
    let match_modifiers: Vec<Modifier> = modifiers
        .iter()
        .copied()
        .filter(|modifier| {
            matches!(
                modifier,
                Modifier::Contains | Modifier::StartsWith | Modifier::EndsWith | Modifier::Regex
            )
        })
        .collect();
    if match_modifiers.len() > 1 {
        return Err(SigmaError::BadModifier {
            modifier: key.to_string(),
            message: "contains, startswith, endswith and re are exclusive".to_string(),
        });
    }
    let values = match value {
        Yaml::Seq(items) => items.iter().collect::<Vec<_>>(),
        other => vec![other],
    };
    if values.len() > MAX_VALUES {
        return Err(SigmaError::TooLarge {
            what: "field values",
            limit: MAX_VALUES,
        });
    }
    let mut compiled = Vec::with_capacity(values.len());
    for value in values {
        compiled.push(compile_yaml_value(value, &modifiers, selection, key)?);
    }
    Ok(FieldMatcher {
        field: field.to_string(),
        all: modifiers.contains(&Modifier::All),
        values: compiled,
    })
}

/// A field modifier from the `Field|modifier` syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Modifier {
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    All,
    Base64,
}

impl Modifier {
    fn parse(text: &str) -> Option<Modifier> {
        match text.to_ascii_lowercase().as_str() {
            "contains" => Some(Modifier::Contains),
            "startswith" => Some(Modifier::StartsWith),
            "endswith" => Some(Modifier::EndsWith),
            "re" => Some(Modifier::Regex),
            "all" => Some(Modifier::All),
            "base64" => Some(Modifier::Base64),
            _ => None,
        }
    }
}

fn compile_yaml_value(
    value: &Yaml,
    modifiers: &[Modifier],
    selection: &str,
    key: &str,
) -> Result<ValueMatcher, SigmaError> {
    let text = match value {
        Yaml::Null => return Ok(ValueMatcher::Absent),
        Yaml::Str(text) => text.clone(),
        Yaml::Int(number) => number.to_string(),
        Yaml::Bool(flag) => flag.to_string(),
        Yaml::Seq(_) => {
            return Err(SigmaError::BadRule {
                field: format!("{selection}.{key}"),
                message: "nested value lists are not supported".to_string(),
            });
        }
        Yaml::Map(_) => {
            return Err(SigmaError::BadRule {
                field: format!("{selection}.{key}"),
                message: "field values must be scalars".to_string(),
            });
        }
    };
    let text = if modifiers.contains(&Modifier::Base64) {
        if text.len() > MAX_SCALAR_BYTES {
            return Err(SigmaError::TooLarge {
                what: "field value",
                limit: MAX_SCALAR_BYTES,
            });
        }
        base64_encode(&text)
    } else {
        text
    };
    let compiled = if modifiers.contains(&Modifier::Regex) {
        Regex::new(&text)
    } else {
        let mode = if modifiers.contains(&Modifier::Contains) {
            MatchMode::Contains
        } else if modifiers.contains(&Modifier::StartsWith) {
            MatchMode::StartsWith
        } else if modifiers.contains(&Modifier::EndsWith) {
            MatchMode::EndsWith
        } else {
            MatchMode::Equals
        };
        let pattern = glob_pattern(&text, mode);
        Regex::with_options(
            &pattern,
            RegexOptions {
                case_insensitive: true,
                dot_matches_newline: true,
                multi_line: false,
            },
        )
    };
    compiled
        .map(ValueMatcher::Pattern)
        .map_err(|error| SigmaError::BadPattern {
            pattern: text,
            message: error.to_string(),
        })
}

fn compile_value(
    text: &str,
    modifiers: &[Modifier],
    selection: &str,
    key: &str,
) -> Result<ValueMatcher, SigmaError> {
    compile_yaml_value(&Yaml::Str(text.to_string()), modifiers, selection, key)
}

/// How a literal value is matched against a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MatchMode {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

/// Translate a Sigma value with `*`/`?` wildcards into a regex.
fn glob_pattern(text: &str, mode: MatchMode) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    if matches!(mode, MatchMode::Equals | MatchMode::StartsWith) {
        out.push('^');
    }
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '\\' if matches!(chars.peek(), Some('*' | '?')) => {
                let literal = chars.next().unwrap_or('\\');
                push_escaped(literal, &mut out);
            }
            other => push_escaped(other, &mut out),
        }
    }
    if matches!(mode, MatchMode::Equals | MatchMode::EndsWith) {
        out.push('$');
    }
    out
}

fn push_escaped(ch: char, out: &mut String) {
    if matches!(
        ch,
        '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
    ) {
        out.push('\\');
    }
    out.push(ch);
}

/// Standard base64 with padding.
fn base64_encode(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let third = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (first << 16) | (second << 8) | third;
        out.push(ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Case-insensitive (ASCII) glob match with a step cap.
fn wildcard_match(pattern: &str, text: &str, ignore_case: bool) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let same = |left: char, right: char| {
        if ignore_case {
            left.eq_ignore_ascii_case(&right)
        } else {
            left == right
        }
    };
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_text = 0usize;
    let mut steps = 0usize;
    while t < text.len() {
        steps += 1;
        if steps > MAX_WILDCARD_STEPS {
            return false;
        }
        if p < pattern.len() && (pattern[p] == '?' || same(pattern[p], text[t])) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            star_text = t;
        } else if let Some(star_pos) = star {
            p = star_pos + 1;
            star_text += 1;
            t = star_text;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

// ---------------------------------------------------------------------------
// Condition parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Open,
    Close,
}

struct ConditionParser<'a> {
    text: &'a str,
    tokens: Vec<Token>,
    position: usize,
    nodes: usize,
}

impl<'a> ConditionParser<'a> {
    fn new(text: &'a str) -> ConditionParser<'a> {
        ConditionParser {
            text,
            tokens: Vec::new(),
            position: 0,
            nodes: 0,
        }
    }

    fn parse(mut self) -> Result<Condition, SigmaError> {
        self.tokens = self.tokenize()?;
        let condition = self.parse_or(0)?;
        if self.position != self.tokens.len() {
            return Err(self.error("unexpected token"));
        }
        Ok(condition)
    }

    fn tokenize(&self) -> Result<Vec<Token>, SigmaError> {
        let bytes = self.text.as_bytes();
        let mut tokens = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            match bytes[pos] {
                b'(' => {
                    tokens.push(Token::Open);
                    pos += 1;
                }
                b')' => {
                    tokens.push(Token::Close);
                    pos += 1;
                }
                byte if byte.is_ascii_whitespace() => pos += 1,
                _ => {
                    let start = pos;
                    while pos < bytes.len()
                        && !bytes[pos].is_ascii_whitespace()
                        && bytes[pos] != b'('
                        && bytes[pos] != b')'
                    {
                        pos += 1;
                    }
                    let word = &self.text[start..pos];
                    if word.len() > MAX_NAME_BYTES {
                        return Err(SigmaError::TooLarge {
                            what: "condition identifier",
                            limit: MAX_NAME_BYTES,
                        });
                    }
                    tokens.push(Token::Word(word.to_string()));
                }
            }
            if tokens.len() > MAX_CONDITION_TOKENS {
                return Err(SigmaError::TooLarge {
                    what: "condition tokens",
                    limit: MAX_CONDITION_TOKENS,
                });
            }
        }
        Ok(tokens)
    }

    fn error(&self, message: impl Into<String>) -> SigmaError {
        SigmaError::BadCondition {
            position: self.position,
            message: message.into(),
        }
    }

    fn make(&mut self, condition: Condition) -> Result<Condition, SigmaError> {
        self.nodes += 1;
        if self.nodes > MAX_CONDITION_NODES {
            return Err(SigmaError::BadCondition {
                position: self.position,
                message: format!("condition is more than {MAX_CONDITION_NODES} nodes"),
            });
        }
        Ok(condition)
    }

    fn peek_word(&self, word: &str) -> bool {
        matches!(self.tokens.get(self.position), Some(Token::Word(candidate)) if candidate.eq_ignore_ascii_case(word))
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.position).cloned();
        if token.is_some() {
            self.position += 1;
        }
        token
    }

    fn parse_or(&mut self, depth: usize) -> Result<Condition, SigmaError> {
        let mut left = self.parse_and(depth)?;
        while self.peek_word("or") {
            self.position += 1;
            let right = self.parse_and(depth)?;
            left = self.make(Condition::Or(Box::new(left), Box::new(right)))?;
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Condition, SigmaError> {
        let mut left = self.parse_not(depth)?;
        while self.peek_word("and") {
            self.position += 1;
            let right = self.parse_not(depth)?;
            left = self.make(Condition::And(Box::new(left), Box::new(right)))?;
        }
        Ok(left)
    }

    fn parse_not(&mut self, depth: usize) -> Result<Condition, SigmaError> {
        if depth > MAX_CONDITION_DEPTH {
            return Err(self.error(format!(
                "condition is nested more than {MAX_CONDITION_DEPTH} levels"
            )));
        }
        if self.peek_word("not") {
            self.position += 1;
            let inner = self.parse_not(depth + 1)?;
            return self.make(Condition::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Condition, SigmaError> {
        if depth > MAX_CONDITION_DEPTH {
            return Err(self.error(format!(
                "condition is nested more than {MAX_CONDITION_DEPTH} levels"
            )));
        }
        match self.next() {
            Some(Token::Open) => {
                let inner = self.parse_or(depth + 1)?;
                match self.next() {
                    Some(Token::Close) => Ok(inner),
                    _ => Err(self.error("expected `)`")),
                }
            }
            Some(Token::Close) => Err(self.error("unexpected `)`")),
            Some(Token::Word(word)) => {
                if self.peek_word("of") {
                    self.position += 1;
                    let quantifier =
                        parse_quantifier(&word).map_err(|message| SigmaError::BadCondition {
                            position: self.position,
                            message,
                        })?;
                    let selector = match self.next() {
                        Some(Token::Word(selector)) => selector,
                        _ => return Err(self.error("expected a selection name after `of`")),
                    };
                    if selector.len() > MAX_NAME_BYTES {
                        return Err(SigmaError::TooLarge {
                            what: "condition identifier",
                            limit: MAX_NAME_BYTES,
                        });
                    }
                    let selector = if selector.eq_ignore_ascii_case("them") {
                        "*".to_string()
                    } else {
                        selector
                    };
                    return self.make(Condition::Of {
                        quantifier,
                        selector,
                    });
                }
                if is_condition_keyword(&word) {
                    return Err(self.error(format!("unexpected `{word}`")));
                }
                self.make(Condition::Selection(word))
            }
            None => Err(self.error("unexpected end of condition")),
        }
    }
}

fn parse_quantifier(word: &str) -> Result<Quantifier, String> {
    if word.eq_ignore_ascii_case("all") {
        return Ok(Quantifier::All);
    }
    if word.eq_ignore_ascii_case("any") {
        return Ok(Quantifier::AtLeast(1));
    }
    match word.parse::<usize>() {
        Ok(0) | Err(_) => Err(format!("`{word}` is not a quantifier")),
        Ok(count) if count > MAX_SELECTIONS => Err(format!(
            "quantifier {count} exceeds the {MAX_SELECTIONS} selection limit"
        )),
        Ok(count) => Ok(Quantifier::AtLeast(count)),
    }
}

// ---------------------------------------------------------------------------
// A bounded YAML subset
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Yaml {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Seq(Vec<Yaml>),
    Map(Vec<(String, Yaml)>),
}

impl Yaml {
    fn get(&self, key: &str) -> Option<&Yaml> {
        match self {
            Yaml::Map(entries) => entries
                .iter()
                .rev()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_text(&self) -> Option<String> {
        match self {
            Yaml::Str(text) => Some(text.clone()),
            Yaml::Int(value) => Some(value.to_string()),
            Yaml::Bool(value) => Some(value.to_string()),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&[(String, Yaml)]> {
        match self {
            Yaml::Map(entries) => Some(entries),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct YamlError {
    line: usize,
    message: String,
}

impl YamlError {
    fn new(line: usize, message: impl Into<String>) -> YamlError {
        YamlError {
            line,
            message: message.into(),
        }
    }
}

impl From<YamlError> for SigmaError {
    fn from(error: YamlError) -> SigmaError {
        SigmaError::Yaml {
            line: error.line,
            message: error.message,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Line<'a> {
    number: usize,
    indent: usize,
    text: &'a str,
}

impl<'a> Line<'a> {
    fn content(&self) -> &'a str {
        strip_comment(self.text).trim_end()
    }
}

/// Group the input into YAML documents, keeping each line's number.
fn split_documents(input: &str) -> Vec<(usize, Vec<(usize, &str)>)> {
    let mut documents = Vec::new();
    let mut current: Vec<(usize, &str)> = Vec::new();
    let mut start = 1usize;
    let mut ended = false;
    for (index, raw) in input.lines().enumerate() {
        let number = index + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = document_marker(line, "---") {
            if !current.is_empty() {
                documents.push((start, std::mem::take(&mut current)));
            }
            start = number;
            ended = false;
            if !rest.trim().is_empty() {
                current.push((number, rest));
            }
            continue;
        }
        if let Some(rest) = document_marker(line, "...") {
            if !current.is_empty() {
                documents.push((start, std::mem::take(&mut current)));
            }
            start = number + 1;
            ended = true;
            if !rest.trim().is_empty() {
                current.push((number, rest));
            }
            continue;
        }
        if ended {
            continue;
        }
        current.push((number, line));
    }
    if !current.is_empty() {
        documents.push((start, current));
    }
    documents
}

fn document_marker<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(marker)?;
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        Some(rest)
    } else {
        None
    }
}

fn preprocess<'a>(raw: &[(usize, &'a str)]) -> Result<Vec<Line<'a>>, YamlError> {
    let mut lines = Vec::with_capacity(raw.len());
    for &(number, text) in raw {
        if text.trim().is_empty() {
            lines.push(Line {
                number,
                indent: 0,
                text: "",
            });
            continue;
        }
        if text.starts_with('%') {
            continue; // %YAML / %TAG directives
        }
        let bytes = text.as_bytes();
        let mut indent = 0usize;
        while indent < bytes.len() {
            match bytes[indent] {
                b' ' => indent += 1,
                b'\t' => return Err(YamlError::new(number, "tab in indentation")),
                _ => break,
            }
        }
        lines.push(Line {
            number,
            indent,
            text: &text[indent..],
        });
    }
    Ok(lines)
}

/// Cut a comment: `#` at the start or after whitespace, outside quotes.
fn strip_comment(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut quote = 0u8;
    let mut escaped = false;
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if quote == b'"' {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quote = 0;
            }
        } else if quote == b'\'' {
            if byte == b'\'' {
                if bytes.get(index + 1) == Some(&b'\'') {
                    index += 1;
                } else {
                    quote = 0;
                }
            }
        } else {
            match byte {
                b'"' | b'\'' => quote = byte,
                b'#' if index == 0 || bytes[index - 1].is_ascii_whitespace() => {
                    return &text[..index];
                }
                _ => {}
            }
        }
        index += 1;
    }
    text
}

/// Split a block mapping entry at the first unquoted `:` followed by space
/// or end of line.
fn split_key(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    let mut quote = 0u8;
    let mut escaped = false;
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if quote == b'"' {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quote = 0;
            }
        } else if quote == b'\'' {
            if byte == b'\'' {
                if bytes.get(index + 1) == Some(&b'\'') {
                    index += 1;
                } else {
                    quote = 0;
                }
            }
        } else {
            match byte {
                b'"' | b'\'' => quote = byte,
                b':' if index + 1 == bytes.len() || bytes[index + 1].is_ascii_whitespace() => {
                    return Some((&text[..index], &text[index + 1..]));
                }
                _ => {}
            }
        }
        index += 1;
    }
    None
}

fn is_sequence_entry(text: &str) -> bool {
    text == "-" || text.starts_with("- ") || text.starts_with("-\t")
}

struct BlockParser<'a> {
    lines: Vec<Line<'a>>,
    index: usize,
    nodes: usize,
}

impl<'a> BlockParser<'a> {
    fn new(lines: Vec<Line<'a>>) -> BlockParser<'a> {
        BlockParser {
            lines,
            index: 0,
            nodes: 0,
        }
    }

    fn parse(mut self) -> Result<Yaml, YamlError> {
        self.skip_gap();
        if self.index >= self.lines.len() {
            return Ok(Yaml::Null);
        }
        let (indent, content) = self.current();
        let number = self.lines[self.index].number;
        if content.starts_with('{') || content.starts_with('[') {
            let joined = self.join_flow_lines();
            return FlowParser::new(&joined, number).parse_document();
        }
        if is_sequence_entry(content) {
            self.parse_sequence(indent, 0)
        } else if split_key(content).is_some() {
            self.parse_mapping(indent, 0)
        } else {
            self.index += 1;
            parse_scalar(content, number)
        }
    }

    fn current(&self) -> (usize, &'a str) {
        let line = self.lines[self.index];
        (line.indent, line.content())
    }

    fn line_number(&self) -> usize {
        self.lines
            .get(self.index)
            .or_else(|| self.lines.last())
            .map(|line| line.number)
            .unwrap_or(0)
    }

    fn error(&self, message: impl Into<String>) -> YamlError {
        YamlError::new(self.line_number(), message)
    }

    fn bump_node(&mut self) -> Result<(), YamlError> {
        self.nodes += 1;
        if self.nodes > MAX_YAML_NODES {
            return Err(self.error("document has too many values"));
        }
        Ok(())
    }

    fn skip_gap(&mut self) {
        while self.index < self.lines.len() && self.lines[self.index].content().is_empty() {
            self.index += 1;
        }
    }

    fn join_flow_lines(&self) -> String {
        let mut joined = String::new();
        for line in &self.lines[self.index..] {
            let content = line.content();
            if content.is_empty() {
                continue;
            }
            if !joined.is_empty() {
                joined.push(' ');
            }
            joined.push_str(content);
        }
        joined
    }

    fn parse_block(&mut self, indent: usize, depth: usize) -> Result<Yaml, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(self.error(format!(
                "document is nested more than {MAX_YAML_DEPTH} levels"
            )));
        }
        self.skip_gap();
        if self.index >= self.lines.len() {
            return Ok(Yaml::Null);
        }
        let (line_indent, content) = self.current();
        if line_indent < indent {
            return Ok(Yaml::Null);
        }
        if is_sequence_entry(content) {
            self.parse_sequence(indent, depth)
        } else if split_key(content).is_some() {
            self.parse_mapping(indent, depth)
        } else {
            self.index += 1;
            let number = self.lines[self.index - 1].number;
            parse_scalar(content, number)
        }
    }

    fn parse_mapping(&mut self, indent: usize, depth: usize) -> Result<Yaml, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(self.error(format!(
                "document is nested more than {MAX_YAML_DEPTH} levels"
            )));
        }
        let mut entries = Vec::new();
        loop {
            self.skip_gap();
            if self.index >= self.lines.len() {
                break;
            }
            let (line_indent, content) = self.current();
            if line_indent < indent {
                break;
            }
            if line_indent > indent {
                return Err(self.error("unexpected indentation"));
            }
            if is_sequence_entry(content) {
                break;
            }
            let Some((key_text, value_text)) = split_key(content) else {
                return Err(self.error("expected a `key: value` entry"));
            };
            let number = self.lines[self.index].number;
            let key = parse_key(key_text, number)?;
            self.index += 1;
            let value = self.parse_value(value_text, indent, number, true, depth + 1)?;
            self.bump_node()?;
            entries.push((key, value));
        }
        Ok(Yaml::Map(entries))
    }

    fn parse_sequence(&mut self, indent: usize, depth: usize) -> Result<Yaml, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(self.error(format!(
                "document is nested more than {MAX_YAML_DEPTH} levels"
            )));
        }
        let mut items = Vec::new();
        loop {
            self.skip_gap();
            if self.index >= self.lines.len() {
                break;
            }
            let (line_indent, content) = self.current();
            if line_indent != indent || !is_sequence_entry(content) {
                if line_indent > indent {
                    return Err(self.error("unexpected indentation"));
                }
                break;
            }
            let after = &content[1..];
            let trimmed = after.trim_start();
            let spaces = after.len() - trimmed.len();
            let item_indent = indent + 1 + spaces;
            let number = self.lines[self.index].number;
            if trimmed.is_empty() {
                self.index += 1;
                items.push(self.parse_value("", indent, number, false, depth + 1)?);
            } else if trimmed.starts_with('|') || trimmed.starts_with('>') {
                self.index += 1;
                items.push(self.parse_block_scalar(trimmed, indent)?);
            } else if is_sequence_entry(trimmed) || split_key(trimmed).is_some() {
                self.lines[self.index].indent = item_indent;
                self.lines[self.index].text = trimmed;
                let value = if is_sequence_entry(trimmed) {
                    self.parse_sequence(item_indent, depth + 1)?
                } else {
                    self.parse_mapping(item_indent, depth + 1)?
                };
                items.push(value);
            } else if trimmed.starts_with('[') || trimmed.starts_with('{') {
                self.index += 1;
                items.push(FlowParser::new(trimmed, number).parse_document()?);
            } else {
                self.index += 1;
                items.push(parse_scalar(trimmed, number)?);
            }
            self.bump_node()?;
        }
        Ok(Yaml::Seq(items))
    }

    fn parse_value(
        &mut self,
        text: &str,
        parent_indent: usize,
        number: usize,
        allow_sequence: bool,
        depth: usize,
    ) -> Result<Yaml, YamlError> {
        let text = text.trim_start();
        if text.is_empty() {
            self.skip_gap();
            if self.index >= self.lines.len() {
                return Ok(Yaml::Null);
            }
            let (indent, content) = self.current();
            if indent > parent_indent {
                return self.parse_block(indent, depth);
            }
            if allow_sequence && indent == parent_indent && is_sequence_entry(content) {
                return self.parse_sequence(indent, depth);
            }
            return Ok(Yaml::Null);
        }
        if text.starts_with('|') || text.starts_with('>') {
            return self.parse_block_scalar(text, parent_indent);
        }
        if text.starts_with('[') || text.starts_with('{') {
            return FlowParser::new(text, number).parse_document();
        }
        parse_scalar(text, number)
    }

    fn parse_block_scalar(
        &mut self,
        indicator: &str,
        parent_indent: usize,
    ) -> Result<Yaml, YamlError> {
        let folded = indicator.starts_with('>');
        let chomp = indicator.chars().find(|ch| *ch == '-' || *ch == '+');
        let mut gathered: Vec<Line<'a>> = Vec::new();
        while self.index < self.lines.len() {
            let line = self.lines[self.index];
            if line.text.trim().is_empty() {
                gathered.push(line);
                self.index += 1;
                continue;
            }
            if line.indent <= parent_indent {
                break;
            }
            gathered.push(line);
            self.index += 1;
        }
        let content_indent = gathered
            .iter()
            .filter(|line| !line.text.trim().is_empty())
            .map(|line| line.indent)
            .min()
            .unwrap_or(parent_indent + 1);
        let mut out = String::new();
        let mut pending_breaks = 0usize;
        let mut first = true;
        for line in &gathered {
            if line.text.trim().is_empty() {
                pending_breaks += 1;
                continue;
            }
            let extra = line.indent.saturating_sub(content_indent);
            let content = line.text.trim_end();
            if first {
                for _ in 0..pending_breaks {
                    out.push('\n');
                }
                for _ in 0..extra {
                    out.push(' ');
                }
                out.push_str(content);
                first = false;
            } else if folded {
                if pending_breaks == 0 {
                    out.push(' ');
                } else {
                    for _ in 0..pending_breaks {
                        out.push('\n');
                    }
                }
                for _ in 0..extra {
                    out.push(' ');
                }
                out.push_str(content);
            } else {
                for _ in 0..pending_breaks + 1 {
                    out.push('\n');
                }
                for _ in 0..extra {
                    out.push(' ');
                }
                out.push_str(content);
            }
            pending_breaks = 0;
        }
        for _ in 0..pending_breaks {
            out.push('\n');
        }
        match chomp {
            Some('-') => {
                while out.ends_with('\n') {
                    out.pop();
                }
            }
            Some('+') => {}
            _ => {
                while out.ends_with('\n') {
                    out.pop();
                }
                if !out.is_empty() {
                    out.push('\n');
                }
            }
        }
        if out.len() > MAX_SCALAR_BYTES {
            return Err(self.error(format!("block scalar exceeds {MAX_SCALAR_BYTES} bytes")));
        }
        self.bump_node()?;
        Ok(Yaml::Str(out))
    }
}

struct FlowParser<'a> {
    text: &'a str,
    pos: usize,
    nodes: usize,
    line: usize,
}

impl<'a> FlowParser<'a> {
    fn new(text: &'a str, line: usize) -> FlowParser<'a> {
        FlowParser {
            text,
            pos: 0,
            nodes: 0,
            line,
        }
    }

    fn parse_document(mut self) -> Result<Yaml, YamlError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos < self.text.len() {
            return Err(self.error("trailing characters after the value"));
        }
        Ok(value)
    }

    fn error(&self, message: impl Into<String>) -> YamlError {
        YamlError::new(self.line, message)
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.peek() {
            if byte.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn bump_node(&mut self) -> Result<(), YamlError> {
        self.nodes += 1;
        if self.nodes > MAX_YAML_NODES {
            return Err(self.error("document has too many values"));
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<Yaml, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(self.error(format!(
                "flow collection is nested more than {MAX_YAML_DEPTH} levels"
            )));
        }
        self.skip_ws();
        self.bump_node()?;
        match self.peek() {
            None => Err(self.error("unexpected end of input")),
            Some(b'[') => self.parse_sequence(depth),
            Some(b'{') => self.parse_mapping(depth),
            Some(b'"') => {
                let (text, used) = parse_double_quoted(&self.text[self.pos..])
                    .map_err(|message| self.error(message))?;
                self.pos += used;
                Ok(Yaml::Str(text))
            }
            Some(b'\'') => {
                let (text, used) = parse_single_quoted(&self.text[self.pos..])
                    .map_err(|message| self.error(message))?;
                self.pos += used;
                Ok(Yaml::Str(text))
            }
            Some(_) => {
                let text = self.parse_plain(false);
                parse_scalar(text, self.line)
            }
        }
    }

    fn parse_sequence(&mut self, depth: usize) -> Result<Yaml, YamlError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                None => return Err(self.error("unterminated sequence")),
                _ => {}
            }
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error("expected `,` or `]`")),
            }
        }
        Ok(Yaml::Seq(items))
    }

    fn parse_mapping(&mut self, depth: usize) -> Result<Yaml, YamlError> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                None => return Err(self.error("unterminated mapping")),
                _ => {}
            }
            let key = self.parse_key_text()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.error("expected `:` after a mapping key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            self.bump_node()?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error("expected `,` or `}`")),
            }
        }
        Ok(Yaml::Map(entries))
    }

    fn parse_key_text(&mut self) -> Result<String, YamlError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let (text, used) = parse_double_quoted(&self.text[self.pos..])
                    .map_err(|message| self.error(message))?;
                self.pos += used;
                Ok(text)
            }
            Some(b'\'') => {
                let (text, used) = parse_single_quoted(&self.text[self.pos..])
                    .map_err(|message| self.error(message))?;
                self.pos += used;
                Ok(text)
            }
            Some(b'[') | Some(b'{') => Err(self.error("complex mapping keys are not supported")),
            Some(_) => {
                let text = self.parse_plain(true);
                match parse_scalar(text, self.line)? {
                    Yaml::Str(text) => Ok(text),
                    Yaml::Int(value) => Ok(value.to_string()),
                    Yaml::Bool(value) => Ok(value.to_string()),
                    Yaml::Null => Ok("null".to_string()),
                    Yaml::Seq(_) | Yaml::Map(_) => {
                        Err(self.error("complex mapping keys are not supported"))
                    }
                }
            }
            None => Err(self.error("unexpected end of input")),
        }
    }

    /// A plain scalar up to a flow delimiter; `as_key` also stops at `:`.
    fn parse_plain(&mut self, as_key: bool) -> &'a str {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            match byte {
                b',' | b']' | b'}' => break,
                b':' if as_key => break,
                _ => self.pos += 1,
            }
        }
        self.text[start..self.pos].trim()
    }
}

fn parse_scalar(text: &str, line: usize) -> Result<Yaml, YamlError> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(Yaml::Null);
    }
    if text.starts_with('"') {
        let (value, used) =
            parse_double_quoted(text).map_err(|message| YamlError::new(line, message))?;
        if !text[used..].trim().is_empty() {
            return Err(YamlError::new(
                line,
                "trailing characters after a quoted scalar",
            ));
        }
        return Ok(Yaml::Str(value));
    }
    if text.starts_with('\'') {
        let (value, used) =
            parse_single_quoted(text).map_err(|message| YamlError::new(line, message))?;
        if !text[used..].trim().is_empty() {
            return Err(YamlError::new(
                line,
                "trailing characters after a quoted scalar",
            ));
        }
        return Ok(Yaml::Str(value));
    }
    Ok(plain_scalar(text))
}

fn plain_scalar(text: &str) -> Yaml {
    let text = text.trim();
    match text {
        "" | "null" | "Null" | "NULL" | "~" => Yaml::Null,
        "true" | "True" | "TRUE" => Yaml::Bool(true),
        "false" | "False" | "FALSE" => Yaml::Bool(false),
        _ => match text.parse::<i64>() {
            Ok(value) => Yaml::Int(value),
            Err(_) => Yaml::Str(text.to_string()),
        },
    }
}

fn parse_key(text: &str, line: usize) -> Result<String, YamlError> {
    match parse_scalar(text, line)? {
        Yaml::Str(text) => Ok(text),
        Yaml::Int(value) => Ok(value.to_string()),
        Yaml::Bool(value) => Ok(value.to_string()),
        Yaml::Null => Ok("null".to_string()),
        Yaml::Seq(_) | Yaml::Map(_) => Err(YamlError::new(
            line,
            "complex mapping keys are not supported",
        )),
    }
}

/// Parse a double-quoted scalar at the start of `text`; returns the value and
/// the bytes consumed.
fn parse_double_quoted(text: &str) -> Result<(String, usize), String> {
    let bytes = text.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err("expected a double-quoted string".to_string());
    }
    let mut out = String::new();
    let mut index = 1usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'"' {
            return Ok((out, index + 1));
        }
        if byte == b'\\' {
            index += 1;
            let Some(&escape) = bytes.get(index) else {
                return Err("unterminated escape".to_string());
            };
            match escape {
                b'n' => out.push('\n'),
                b't' => out.push('\t'),
                b'r' => out.push('\r'),
                b'0' => out.push('\0'),
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b' ' => out.push(' '),
                b'x' => {
                    let (value, used) = hex_escape(&bytes[index + 1..], 2)?;
                    out.push(value);
                    index += used;
                }
                b'u' => {
                    let (value, used) = unicode_pair_escape(&bytes[index + 1..])?;
                    out.push(value);
                    index += used;
                }
                b'U' => {
                    let (value, used) = unicode_escape(&bytes[index + 1..], 8)?;
                    out.push(value);
                    index += used;
                }
                _ => {
                    let Some(ch) = text[index..].chars().next() else {
                        return Err("unterminated escape".to_string());
                    };
                    out.push('\\');
                    out.push(ch);
                    index += ch.len_utf8() - 1;
                }
            }
            index += 1;
        } else {
            let Some(ch) = text[index..].chars().next() else {
                return Err("unterminated string".to_string());
            };
            out.push(ch);
            index += ch.len_utf8();
        }
        if out.len() > MAX_SCALAR_BYTES {
            return Err(format!("scalar exceeds {MAX_SCALAR_BYTES} bytes"));
        }
    }
    Err("unterminated double-quoted string".to_string())
}

fn hex_escape(bytes: &[u8], digits: usize) -> Result<(char, usize), String> {
    let mut value = 0u32;
    for &byte in bytes.iter().take(digits) {
        let digit = (byte as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex escape".to_string())?;
        value = value * 16 + digit;
    }
    char::from_u32(value)
        .map(|ch| (ch, digits))
        .ok_or_else(|| "invalid hex escape".to_string())
}

fn unicode_escape(bytes: &[u8], digits: usize) -> Result<(char, usize), String> {
    let mut value = 0u32;
    for &byte in bytes.iter().take(digits) {
        let digit = (byte as char)
            .to_digit(16)
            .ok_or_else(|| "invalid unicode escape".to_string())?;
        value = value * 16 + digit;
    }
    char::from_u32(value)
        .map(|ch| (ch, digits))
        .ok_or_else(|| "invalid unicode escape".to_string())
}

/// A `\uXXXX` escape, combining a UTF-16 surrogate pair when one follows.
fn unicode_pair_escape(bytes: &[u8]) -> Result<(char, usize), String> {
    let mut value = 0u32;
    for &byte in bytes.iter().take(4) {
        let digit = (byte as char)
            .to_digit(16)
            .ok_or_else(|| "invalid unicode escape".to_string())?;
        value = value * 16 + digit;
    }
    if (0xD800..=0xDBFF).contains(&value) {
        if bytes.len() >= 10 && bytes[4] == b'\\' && bytes[5] == b'u' {
            let mut low = 0u32;
            let mut valid = true;
            for &byte in bytes[6..10].iter() {
                match (byte as char).to_digit(16) {
                    Some(digit) => low = low * 16 + digit,
                    None => {
                        valid = false;
                        break;
                    }
                }
            }
            if valid && (0xDC00..=0xDFFF).contains(&low) {
                let combined = 0x10000 + ((value - 0xD800) << 10) + (low - 0xDC00);
                if let Some(ch) = char::from_u32(combined) {
                    return Ok((ch, 10));
                }
            }
        }
        return Ok(('\u{FFFD}', 4));
    }
    match char::from_u32(value) {
        Some(ch) => Ok((ch, 4)),
        None => Ok(('\u{FFFD}', 4)),
    }
}

/// Parse a single-quoted scalar at the start of `text`; returns the value and
/// the bytes consumed.
fn parse_single_quoted(text: &str) -> Result<(String, usize), String> {
    let bytes = text.as_bytes();
    if bytes.first() != Some(&b'\'') {
        return Err("expected a single-quoted string".to_string());
    }
    let mut out = String::new();
    let mut index = 1usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\'' {
            if bytes.get(index + 1) == Some(&b'\'') {
                out.push('\'');
                index += 2;
                continue;
            }
            return Ok((out, index + 1));
        }
        let Some(ch) = text[index..].chars().next() else {
            return Err("unterminated string".to_string());
        };
        out.push(ch);
        index += ch.len_utf8();
        if out.len() > MAX_SCALAR_BYTES {
            return Err(format!("scalar exceeds {MAX_SCALAR_BYTES} bytes"));
        }
    }
    Err("unterminated single-quoted string".to_string())
}
