//! Windows Scheduled Task definitions: the XML files under `System32\Tasks`
//! and what `schtasks /query /xml` prints.

use std::fmt::{self, Write as _};

use crate::plist::{XmlEvent, tokenize_xml};

/// Longest definition read; Windows writes a few KiB.
pub const MAX_TASK_BYTES: usize = 4 * 1024 * 1024;
/// Deepest nesting read; the schema needs six levels.
const MAX_DEPTH: usize = 32;
/// Real tasks have a few hundred elements with short names. Each value is
/// named by the elements above it, so both are bounded.
const MAX_ELEMENTS: usize = 10_000;
const MAX_NAME_BYTES: usize = 128;
/// Bytes searched for the root element when telling what a file is.
const HEAD_BYTES: usize = 4096;
const NAMESPACE: &str = "schemas.microsoft.com/windows/2004/02/mit/task";

/// A trigger or an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskItem {
    /// The element name, e.g. `LogonTrigger` or `Exec`.
    pub kind: String,
    pub enabled: bool,
    /// The values below it, nested ones as `Parent/Child`.
    pub settings: Vec<(String, String)>,
}

impl TaskItem {
    pub fn setting(&self, name: &str) -> Option<&str> {
        lookup(&self.settings, name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTask {
    pub uri: Option<String>,
    pub author: Option<String>,
    pub description: Option<String>,
    /// `RegistrationInfo/Date` as written.
    pub registered: Option<String>,
    pub enabled: bool,
    pub hidden: bool,
    /// The values of each principal the task can run as.
    pub principals: Vec<Vec<(String, String)>>,
    pub triggers: Vec<TaskItem>,
    pub actions: Vec<TaskItem>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaskError {
    /// The document is XML of another kind.
    NotATask,
    Xml(String),
    TooLarge,
}

impl fmt::Display for TaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TaskError::NotATask => write!(f, "not a scheduled task definition"),
            TaskError::Xml(reason) => write!(f, "bad XML: {reason}"),
            TaskError::TooLarge => write!(f, "larger than {MAX_TASK_BYTES} bytes"),
        }
    }
}

impl std::error::Error for TaskError {}

#[derive(Default)]
struct Element {
    name: String,
    text: String,
    children: Vec<Element>,
}

impl Element {
    fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|child| child.name == name)
    }

    fn value(&self, name: &str) -> Option<String> {
        let text = self.child(name)?.text.trim();
        (!text.is_empty()).then(|| text.to_string())
    }

    /// Every value below this element, named by its path from here.
    fn values(&self, prefix: &str, out: &mut Vec<(String, String)>) {
        for child in &self.children {
            let name = format!("{prefix}{}", child.name);
            if child.children.is_empty() {
                out.push((name, child.text.trim().to_string()));
            } else {
                child.values(&format!("{name}/"), out);
            }
        }
    }

    fn item(&self) -> TaskItem {
        let mut settings = Vec::new();
        self.values("", &mut settings);
        settings.retain(|(name, value)| name != "Enabled" && !value.is_empty());
        TaskItem {
            kind: self.name.clone(),
            enabled: self.value("Enabled").as_deref() != Some("false"),
            settings,
        }
    }
}

fn lookup<'a>(values: &'a [(String, String)], name: &str) -> Option<&'a str> {
    values
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// The text of a UTF-16 or UTF-8 document, unpaired or invalid units replaced.
fn decode(bytes: &[u8]) -> String {
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| unit([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [b'<', 0, ..] => utf16(bytes, u16::from_le_bytes),
        _ => {
            let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

/// Whether the start of `bytes` is that of a task definition.
pub fn is_task_xml(bytes: &[u8]) -> bool {
    let head = decode(&bytes[..bytes.len().min(HEAD_BYTES)]);
    head.contains("<Task") && head.contains(NAMESPACE)
}

/// The root element of the document.
fn tree(text: &str) -> Result<Element, TaskError> {
    let events = tokenize_xml(text).map_err(|error| TaskError::Xml(error.to_string()))?;
    let bad = |reason: &str| TaskError::Xml(reason.to_string());
    let local = |name: &str| name.rsplit(':').next().unwrap_or(name).to_string();
    let mut open = vec![Element::default()];
    let mut elements = 0;
    for event in events {
        match event {
            XmlEvent::Start { name, empty, .. } => {
                if open.len() > MAX_DEPTH {
                    return Err(bad("nested too deeply"));
                }
                elements += 1;
                if elements > MAX_ELEMENTS {
                    return Err(bad("too many elements"));
                }
                if name.len() > MAX_NAME_BYTES {
                    return Err(bad("element name too long"));
                }
                open.push(Element {
                    name: local(&name),
                    ..Element::default()
                });
                if empty {
                    close(&mut open)?;
                }
            }
            XmlEvent::End(name) => {
                if open
                    .last()
                    .is_none_or(|element| element.name != local(&name))
                {
                    return Err(bad("mismatched end tag"));
                }
                close(&mut open)?;
            }
            XmlEvent::Text(text) => {
                if let Some(element) = open.last_mut() {
                    element.text.push_str(&text);
                }
            }
        }
    }
    match (open.pop(), open.is_empty()) {
        (Some(document), true) => document
            .children
            .into_iter()
            .next()
            .ok_or_else(|| bad("no element")),
        _ => Err(bad("unclosed element")),
    }
}

/// Move the innermost open element into its parent.
fn close(open: &mut Vec<Element>) -> Result<(), TaskError> {
    let element = open.pop();
    match (element, open.last_mut()) {
        (Some(element), Some(parent)) => {
            parent.children.push(element);
            Ok(())
        }
        _ => Err(TaskError::Xml("unbalanced element".to_string())),
    }
}

impl ScheduledTask {
    /// Read a task definition.
    ///
    /// # Errors
    ///
    /// [`TaskError`] when the document is not well-formed or not a task.
    pub fn parse(bytes: &[u8]) -> Result<Self, TaskError> {
        if bytes.len() > MAX_TASK_BYTES {
            return Err(TaskError::TooLarge);
        }
        let root = tree(&decode(bytes))?;
        if root.name != "Task" {
            return Err(TaskError::NotATask);
        }
        let none = Element::default();
        let section = |name: &str| root.child(name).unwrap_or(&none);
        let info = section("RegistrationInfo");
        let settings = section("Settings");
        Ok(Self {
            uri: info.value("URI"),
            author: info.value("Author"),
            description: info.value("Description"),
            registered: info.value("Date"),
            enabled: settings.value("Enabled").as_deref() != Some("false"),
            hidden: settings.value("Hidden").as_deref() == Some("true"),
            principals: section("Principals")
                .children
                .iter()
                .map(|principal| principal.item().settings)
                .collect(),
            triggers: section("Triggers")
                .children
                .iter()
                .map(Element::item)
                .collect(),
            actions: section("Actions")
                .children
                .iter()
                .map(Element::item)
                .collect(),
        })
    }

    /// The registration time in Unix seconds; one without a zone is read as
    /// UTC.
    pub fn registered_unix(&self) -> Option<i64> {
        crate::events::parse_iso8601(self.registered.as_deref()?)
    }

    /// What each action runs.
    pub fn commands(&self) -> Vec<String> {
        self.actions
            .iter()
            .map(|action| {
                if let Some(command) = action.setting("Command") {
                    match action.setting("Arguments") {
                        Some(arguments) => format!("{command} {arguments}"),
                        None => command.to_string(),
                    }
                } else if let Some(class) = action.setting("ClassId") {
                    format!("COM {class}")
                } else {
                    action.kind.clone()
                }
            })
            .collect()
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for (label, value) in [
            ("URI", &self.uri),
            ("Author", &self.author),
            ("Description", &self.description),
            ("Registered", &self.registered),
        ] {
            if let Some(value) = value {
                let _ = writeln!(out, "{label}: {}", one_line(value));
            }
        }
        let yes_no = |flag| if flag { "yes" } else { "no" };
        let _ = writeln!(out, "Enabled: {}", yes_no(self.enabled));
        let _ = writeln!(out, "Hidden: {}", yes_no(self.hidden));
        out.push_str("Principals:\n");
        for principal in &self.principals {
            let _ = writeln!(out, "  {}", joined(principal));
        }
        for (heading, items) in [("Triggers", &self.triggers), ("Actions", &self.actions)] {
            let _ = writeln!(out, "{heading}:");
            for item in items {
                let state = if item.enabled { "" } else { " (disabled)" };
                let values = joined(&item.settings);
                let separator = if values.is_empty() { "" } else { ": " };
                let _ = writeln!(out, "  {}{state}{separator}{values}", item.kind);
            }
        }
        out
    }
}

fn joined(values: &[(String, String)]) -> String {
    values
        .iter()
        .map(|(name, value)| format!("{name}={}", one_line(value)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `text` with its control characters replaced, so a value cannot forge lines.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
