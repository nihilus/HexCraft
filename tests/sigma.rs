//! Tests for the Sigma rule engine.
//!
//! `evtx::EventRecord` has a private document field and no public
//! constructor, so the tests drive the engine through [`SigmaEvent`] with a
//! small in-memory event instead of a real EVTX record.

use hexcraft::ntfs::{Entry, TimestampSources};
use hexcraft::registry::{ExecutionArtifact, ExecutionArtifactKind, Key, RegistryType, Value};
use hexcraft::sigma::{
    HuntEvent, HuntSource, MAX_HUNT_EVENTS, MAX_MATCHES, MAX_RULES, MAX_VALUES, SigmaError,
    SigmaEvent, SigmaFilter, SigmaLevel, SigmaRule, SigmaRuleSet, SigmaStatus,
    collect_execution_artifacts, collect_ntfs_entries, collect_registry_keys, hunt, hunt_jsonl,
    summarize_hunt,
};

/// A minimal event: an optional id and named fields.
struct TestEvent {
    id: Option<u32>,
    fields: Vec<(String, String)>,
}

impl TestEvent {
    fn new(fields: &[(&str, &str)]) -> TestEvent {
        TestEvent {
            id: None,
            fields: fields
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        }
    }

    fn with_id(id: u32, fields: &[(&str, &str)]) -> TestEvent {
        let mut event = TestEvent::new(fields);
        event.id = Some(id);
        event.fields.push(("EventID".to_string(), id.to_string()));
        event
    }
}

impl SigmaEvent for TestEvent {
    fn event_id(&self) -> Option<u32> {
        self.id
    }

    fn visit_fields(&self, visit: &mut dyn FnMut(&str, &str)) {
        for (name, value) in &self.fields {
            visit(name, value);
        }
    }
}

fn parse(yaml: &str) -> SigmaRule {
    SigmaRule::from_yaml(yaml).unwrap_or_else(|error| panic!("rule should parse: {error}"))
}

fn parse_error(yaml: &str) -> SigmaError {
    match SigmaRule::from_yaml(yaml) {
        Ok(rule) => panic!("rule should not parse: {rule:?}"),
        Err(error) => error,
    }
}

// ---------------------------------------------------------------------------
// Rule model
// ---------------------------------------------------------------------------

#[test]
fn rule_metadata_and_logsource_are_parsed() {
    let rule = parse(
        r#"
title: Suspicious PowerShell
id: 11111111-2222-3333-4444-555555555555
level: high
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4688
  condition: selection
"#,
    );
    assert_eq!(rule.title, "Suspicious PowerShell");
    assert_eq!(rule.id, "11111111-2222-3333-4444-555555555555");
    assert_eq!(rule.level, SigmaLevel::High);
    assert_eq!(rule.logsource.product.as_deref(), Some("windows"));
    assert_eq!(rule.logsource.service.as_deref(), Some("security"));
    assert_eq!(rule.logsource.category, None);
}

#[test]
fn levels_parse_and_label() {
    for (text, level, label) in [
        ("informational", SigmaLevel::Informational, "informational"),
        ("LOW", SigmaLevel::Low, "low"),
        ("Medium", SigmaLevel::Medium, "medium"),
        ("high", SigmaLevel::High, "high"),
        ("critical", SigmaLevel::Critical, "critical"),
        ("something", SigmaLevel::Unknown, "unknown"),
    ] {
        assert_eq!(SigmaLevel::parse(text), level);
        assert_eq!(level.label(), label);
    }
}

#[test]
fn a_rule_needs_a_title_and_a_detection() {
    assert_eq!(
        parse_error("detection:\n  selection:\n    A: b\n  condition: selection\n"),
        SigmaError::MissingField("title")
    );
    assert_eq!(
        parse_error("title: No detection\n"),
        SigmaError::MissingField("detection")
    );
    assert_eq!(
        parse_error("title: No condition\ndetection:\n  selection:\n    A: b\n"),
        SigmaError::MissingField("detection.condition")
    );
}

// ---------------------------------------------------------------------------
// Matching and conditions
// ---------------------------------------------------------------------------

#[test]
fn selection_matches_event_fields() {
    let rule = parse(
        r#"
title: PowerShell process
detection:
  selection:
    EventID: 4688
    Image|endswith: '\powershell.exe'
  condition: selection
"#,
    );
    let hit = TestEvent::with_id(
        4688,
        &[(
            "Image",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        )],
    );
    assert!(rule.matches(&hit));
    assert!(!rule.matches(&TestEvent::with_id(
        4688,
        &[("Image", r"C:\Windows\cmd.exe")]
    )));
    assert!(!rule.matches(&TestEvent::with_id(
        4689,
        &[("Image", r"C:\powershell.exe")]
    )));
}

#[test]
fn condition_boolean_algebra() {
    let rule = parse(
        r#"
title: cmd without the installer
detection:
  selection:
    Image|endswith: '\cmd.exe'
  filter:
    CommandLine|contains: 'legit-installer'
  condition: selection and not filter
"#,
    );
    let cmd = |line: &str| {
        TestEvent::new(&[
            ("Image", r"C:\Windows\System32\cmd.exe"),
            ("CommandLine", line),
        ])
    };
    assert!(rule.matches(&cmd("/c whoami")));
    assert!(!rule.matches(&cmd("/c legit-installer.exe")));
    assert!(!rule.matches(&TestEvent::new(&[("Image", r"C:\Windows\notepad.exe")])));
}

#[test]
fn parentheses_group_conditions() {
    let rule = parse(
        r#"
title: grouped
detection:
  a:
    EventID: 1
  b:
    EventID: 2
  filter:
    User: admin
  condition: (a or b) and not filter
"#,
    );
    let event = |id: u32, user: &str| {
        let id_text = id.to_string();
        TestEvent::with_id(id, &[("EventID", id_text.as_str()), ("User", user)])
    };
    assert!(rule.matches(&event(1, "guest")));
    assert!(rule.matches(&event(2, "guest")));
    assert!(!rule.matches(&event(1, "admin")));
    assert!(!rule.matches(&event(3, "guest")));
}

#[test]
fn quantifiers_over_selection_names() {
    let rule = parse(
        r#"
title: one of the selections
detection:
  selection_a:
    EventID: 1
  selection_b:
    EventID: 2
  filter_noise:
    User: 'noise'
  condition: 1 of selection_* and not 1 of filter_*
"#,
    );
    let event = |id: u32, user: &str| {
        let id_text = id.to_string();
        TestEvent::with_id(id, &[("EventID", id_text.as_str()), ("User", user)])
    };
    assert!(rule.matches(&event(1, "guest")));
    assert!(rule.matches(&event(2, "guest")));
    assert!(!rule.matches(&event(2, "noise")));
    assert!(!rule.matches(&event(3, "guest")));
}

#[test]
fn all_of_them_requires_every_selection() {
    let rule = parse(
        r#"
title: all of them
detection:
  a:
    EventID: 1
  b:
    User: admin
  condition: all of them
"#,
    );
    assert!(rule.matches(&TestEvent::with_id(1, &[("User", "admin")])));
    assert!(!rule.matches(&TestEvent::with_id(1, &[("User", "guest")])));
    assert!(!rule.matches(&TestEvent::with_id(2, &[("User", "admin")])));
}

#[test]
fn condition_list_is_ored() {
    let rule = parse(
        r#"
title: two conditions
detection:
  a:
    EventID: 1
  b:
    EventID: 2
  condition:
    - a
    - b
"#,
    );
    assert!(rule.matches(&TestEvent::with_id(1, &[])));
    assert!(rule.matches(&TestEvent::with_id(2, &[])));
    assert!(!rule.matches(&TestEvent::with_id(3, &[])));
}

#[test]
fn condition_errors_are_typed() {
    let base = "title: bad condition\ndetection:\n  selection:\n    A: b\n";
    assert!(matches!(
        parse_error(&format!("{base}  condition: selection and\n")),
        SigmaError::BadCondition { .. }
    ));
    assert!(matches!(
        parse_error(&format!("{base}  condition: missing\n")),
        SigmaError::BadCondition { .. }
    ));
    assert!(matches!(
        parse_error(&format!("{base}  condition: 0 of them\n")),
        SigmaError::BadCondition { .. }
    ));
    assert!(matches!(
        parse_error(&format!("{base}  condition: 1 of nothing_*\n")),
        SigmaError::BadCondition { .. }
    ));
    assert!(matches!(
        parse_error(&format!("{base}  condition: (selection\n")),
        SigmaError::BadCondition { .. }
    ));
}

// ---------------------------------------------------------------------------
// Value matching and modifiers
// ---------------------------------------------------------------------------

#[test]
fn wildcards_and_lists() {
    let rule = parse(
        r#"
title: wildcards
detection:
  selection:
    Image: '*\cmd.ex?'
    CommandLine:
      - '*-enc *'
      - '*-encodedcommand *'
  condition: selection
"#,
    );
    let event = |line: &str| {
        TestEvent::new(&[
            ("Image", r"C:\WINDOWS\System32\CMD.EXE"),
            ("CommandLine", line),
        ])
    };
    assert!(rule.matches(&event("powershell -enc AAA")));
    assert!(rule.matches(&event("powershell -EncodedCommand AAA")));
    assert!(!rule.matches(&event("powershell -file a.ps1")));
    assert!(!rule.matches(&TestEvent::new(&[
        ("Image", r"C:\cmd.bat"),
        ("CommandLine", "-enc x")
    ])));
}

#[test]
fn match_modifiers() {
    let rule = parse(
        r#"
title: modifiers
detection:
  selection:
    CommandLine|contains: 'Invoke-'
    Image|startswith: 'C:\Windows'
    TargetFilename|endswith: '.dll'
    ScriptBlock|re: 'Get-[A-Z][a-z]+'
    Hashes|contains|all:
      - 'MD5='
      - 'SHA256='
    EncodedCommand|base64: 'powershell'
  condition: selection
"#,
    );
    let fields = [
        ("CommandLine", "powershell Invoke-Mimikatz"),
        ("Image", r"C:\Windows\System32\cmd.exe"),
        ("TargetFilename", r"C:\Temp\evil.dll"),
        ("ScriptBlock", "Get-Process"),
        ("Hashes", "MD5=aa SHA256=bb"),
        ("EncodedCommand", "cG93ZXJzaGVsbA=="),
    ];
    assert!(rule.matches(&TestEvent::new(&fields)));
    for index in 0..fields.len() {
        let mut changed: Vec<(&str, &str)> = fields.to_vec();
        changed[index].1 = "no match here";
        assert!(
            !rule.matches(&TestEvent::new(&changed)),
            "field {index} should matter"
        );
    }
}

#[test]
fn regex_is_case_sensitive_unless_the_pattern_says_otherwise() {
    let sensitive = parse(
        r#"
title: regex
detection:
  selection:
    ScriptBlock|re: 'Get-[A-Z]'
  condition: selection
"#,
    );
    assert!(sensitive.matches(&TestEvent::new(&[("ScriptBlock", "Get-Process")])));
    assert!(!sensitive.matches(&TestEvent::new(&[("ScriptBlock", "get-process")])));

    let insensitive = parse(
        r#"
title: regex insensitive
detection:
  selection:
    ScriptBlock|re: '(?i)get-[a-z]'
  condition: selection
"#,
    );
    assert!(insensitive.matches(&TestEvent::new(&[("ScriptBlock", "GET-Process")])));
}

#[test]
fn all_requires_every_listed_value() {
    let rule = parse(
        r#"
title: all values
detection:
  selection:
    Hashes|contains|all:
      - 'MD5='
      - 'SHA256='
  condition: selection
"#,
    );
    assert!(rule.matches(&TestEvent::new(&[("Hashes", "MD5=x SHA256=y")])));
    assert!(!rule.matches(&TestEvent::new(&[("Hashes", "MD5=x")])));
}

#[test]
fn wildcard_field_names_match_every_matching_field() {
    let rule = parse(
        r#"
title: wildcard field
detection:
  selection:
    Target*: 'C:\Temp\evil.exe'
  condition: selection
"#,
    );
    assert!(rule.matches(&TestEvent::new(&[("TargetFilename", r"C:\Temp\evil.exe")])));
    assert!(!rule.matches(&TestEvent::new(&[("Image", r"C:\Temp\evil.exe")])));
}

#[test]
fn null_matches_an_absent_field() {
    let rule = parse(
        r#"
title: absent parent
detection:
  selection:
    ParentImage: null
  condition: selection
"#,
    );
    assert!(rule.matches(&TestEvent::new(&[("Image", "a.exe")])));
    assert!(!rule.matches(&TestEvent::new(&[
        ("Image", "a.exe"),
        ("ParentImage", "b.exe")
    ])));
}

#[test]
fn keyword_selections_search_every_field() {
    let rule = parse(
        r#"
title: keywords
detection:
  keywords:
    - 'mimikatz'
    - 'sekurlsa'
  condition: keywords
"#,
    );
    assert!(rule.matches(&TestEvent::new(&[("CommandLine", "run MIMIKATZ")])));
    assert!(rule.matches(&TestEvent::new(&[(
        "ScriptBlock",
        "sekurlsa::logonpasswords"
    )])));
    assert!(!rule.matches(&TestEvent::new(&[("CommandLine", "whoami")])));
}

#[test]
fn alternative_selections_are_ored() {
    let rule = parse(
        r#"
title: alternatives
detection:
  selection:
    - Image|endswith: '\cmd.exe'
    - Image|endswith: '\powershell.exe'
  condition: selection
"#,
    );
    assert!(rule.matches(&TestEvent::new(&[("Image", r"C:\cmd.exe")])));
    assert!(rule.matches(&TestEvent::new(&[("Image", r"C:\powershell.exe")])));
    assert!(!rule.matches(&TestEvent::new(&[("Image", r"C:\notepad.exe")])));
}

#[test]
fn modifier_errors_are_typed() {
    let base = "title: bad modifier\ndetection:\n  selection:\n";
    assert!(matches!(
        parse_error(&format!(
            "{base}    A|cidr: 10.0.0.0/8\n  condition: selection\n"
        )),
        SigmaError::BadModifier { .. }
    ));
    assert!(matches!(
        parse_error(&format!(
            "{base}    A|contains|startswith: x\n  condition: selection\n"
        )),
        SigmaError::BadModifier { .. }
    ));
    assert!(matches!(
        parse_error(&format!("{base}    A|re: '('\n  condition: selection\n")),
        SigmaError::BadPattern { .. }
    ));
    assert!(matches!(
        parse_error(&format!(
            "{base}    A:\n      - [nested]\n  condition: selection\n"
        )),
        SigmaError::BadRule { .. }
    ));
}

// ---------------------------------------------------------------------------
// YAML subset
// ---------------------------------------------------------------------------

#[test]
fn yaml_subset_comments_quotes_and_block_scalars() {
    let rule = parse(
        r#"
# a leading comment
title: >-
  Folded
  title
description: |
  first line
  second line
detection:
  selection:
    EventID: [1, 2]  # a flow sequence
    Image: 'C:\Program Files\app.exe'  # single quotes keep backslashes
    User: "admin\troot"
  condition: selection
"#,
    );
    assert_eq!(rule.title, "Folded title");
    assert!(rule.matches(&TestEvent::with_id(
        1,
        &[
            ("Image", r"C:\Program Files\app.exe"),
            ("User", "admin\troot")
        ]
    )));
    assert!(!rule.matches(&TestEvent::with_id(
        3,
        &[
            ("Image", r"C:\Program Files\app.exe"),
            ("User", "admin\troot")
        ]
    )));
}

#[test]
fn json_rules_parse_as_flow_yaml() {
    let rule = parse(
        r#"{"title": "Json rule", "id": "json-1", "level": "low",
            "detection": {"selection": {"EventID": 4688}, "condition": "selection"}}"#,
    );
    assert_eq!(rule.title, "Json rule");
    assert_eq!(rule.level, SigmaLevel::Low);
    assert!(rule.matches(&TestEvent::with_id(4688, &[])));
}

#[test]
fn malformed_yaml_is_an_error() {
    assert!(matches!(
        parse_error("title: [unterminated\n"),
        SigmaError::Yaml { .. }
    ));
    assert!(matches!(
        parse_error("title: bad\ndetection:\n\tselection:\n"),
        SigmaError::Yaml { .. }
    ));
}

#[test]
fn yaml_sequences_may_share_the_key_indent() {
    let rule = parse(
        "title: shared indent\ndetection:\n  selection:\n  - Image|endswith: '\\cmd.exe'\n  - Image|endswith: '\\powershell.exe'\n  condition: selection\n",
    );
    assert!(rule.matches(&TestEvent::new(&[("Image", r"C:\Windows\cmd.exe")])));
    assert!(!rule.matches(&TestEvent::new(&[("Image", r"C:\Windows\notepad.exe")])));
}

#[test]
fn yaml_compact_mappings_and_quoted_escapes() {
    let rule = parse(
        "title: \"caf\\u00e9 # not a comment\" # a comment\nrelated:\n  - id: abc\n    type: derived\ndetection:\n  selection:\n    User: 'it''s'\n  condition: selection\n",
    );
    assert_eq!(rule.title, "café # not a comment");
    assert!(rule.matches(&TestEvent::new(&[("User", "it's")])));

    let emoji = parse(
        "title: \"\\ud83d\\ude00\"\ndetection:\n  selection:\n    A: b\n  condition: selection\n",
    );
    assert_eq!(emoji.title, "😀");

    // An unknown escape is kept as it is, whatever character follows.
    let unknown =
        parse("title: \"a\\éb\"\ndetection:\n  selection:\n    A: b\n  condition: selection\n");
    assert_eq!(unknown.title, "a\\éb");
}

#[test]
fn yaml_end_marker_closes_a_document() {
    let set = SigmaRuleSet::from_yaml(
        "title: A\ndetection:\n  selection:\n    A: b\n  condition: selection\n...\ntitle: skipped\n---\ntitle: B\ndetection:\n  selection:\n    A: b\n  condition: selection\n",
    )
    .expect("set should load");
    assert_eq!(set.len(), 2);
    assert_eq!(set.rules()[0].title, "A");
    assert_eq!(set.rules()[1].title, "B");
}

// ---------------------------------------------------------------------------
// Rule sets
// ---------------------------------------------------------------------------

const TWO_RULES: &str = r#"
title: Alpha
id: alpha-1
detection:
  selection:
    EventID: 100
  condition: selection
---
title: Beta
id: beta-1
level: medium
detection:
  selection:
    EventID: 100
  filter:
    User: admin
  condition: selection and not filter
"#;

#[test]
fn rule_set_matches_are_sorted_by_record_then_rule() {
    let set = SigmaRuleSet::from_yaml(TWO_RULES).expect("set should load");
    assert_eq!(set.len(), 2);
    assert!(set.warnings().is_empty());
    let events = [
        TestEvent::with_id(100, &[("User", "guest")]),
        TestEvent::with_id(100, &[("User", "admin")]),
        TestEvent::with_id(101, &[]),
    ];
    let matches = set.match_events(&events);
    let summary: Vec<(usize, &str)> = matches
        .iter()
        .map(|matched| (matched.record_offset, matched.rule_title.as_str()))
        .collect();
    assert_eq!(summary, vec![(0, "Alpha"), (0, "Beta"), (1, "Alpha")]);
    assert_eq!(matches[0].event_id, Some(100));
    assert_eq!(matches[0].rule_id, "alpha-1");
    assert_eq!(matches[1].level, SigmaLevel::Medium);
}

#[test]
fn malformed_rules_are_skipped_with_warnings() {
    let input = format!("title: broken\ndetection:\n  selection:\n    A: b\n---\n{TWO_RULES}");
    let set = SigmaRuleSet::from_yaml(&input).expect("set should load");
    assert_eq!(set.len(), 2);
    assert_eq!(set.warnings().len(), 1);
    assert!(set.warnings()[0].contains("condition"));
}

#[test]
fn empty_input_loads_an_empty_set() {
    let set = SigmaRuleSet::from_yaml("# only comments\n---\n").expect("set should load");
    assert!(set.is_empty());
    assert!(set.warnings().is_empty());
    assert!(set.match_events(&[] as &[TestEvent]).is_empty());
}

#[test]
fn input_cap_is_a_typed_error() {
    let huge = "x".repeat(hexcraft::sigma::MAX_YAML_BYTES + 1);
    assert!(matches!(
        SigmaRuleSet::from_yaml(&huge),
        Err(SigmaError::TooLarge { .. })
    ));
}

#[test]
fn value_cap_skips_a_rule() {
    let values: Vec<String> = (0..=MAX_VALUES).map(|value| value.to_string()).collect();
    let input = format!(
        "title: many values\ndetection:\n  selection:\n    A: [{}]\n  condition: selection\n",
        values.join(", ")
    );
    assert!(matches!(parse_error(&input), SigmaError::TooLarge { .. }));
    let set = SigmaRuleSet::from_yaml(&input).expect("set should load");
    assert!(set.is_empty());
    assert_eq!(set.warnings().len(), 1);
}

#[test]
fn deep_yaml_nesting_is_rejected_not_a_stack_overflow() {
    let deep = format!(
        "title: deep\ndetection:\n  selection:\n    A: {}{}\n  condition: selection\n",
        "[".repeat(200),
        "]".repeat(200)
    );
    assert!(matches!(parse_error(&deep), SigmaError::Yaml { .. }));
}

#[test]
fn rule_cap_limits_a_set() {
    let mut input = String::new();
    for index in 0..MAX_RULES + 3 {
        input.push_str(&format!(
            "---\ntitle: Rule {index}\ndetection:\n  selection:\n    EventID: {index}\n  condition: selection\n"
        ));
    }
    let set = SigmaRuleSet::from_yaml(&input).expect("set should load");
    assert_eq!(set.len(), MAX_RULES);
    assert!(
        set.warnings()
            .iter()
            .any(|warning| warning.contains("rule limit"))
    );
}

#[test]
fn match_cap_limits_results() {
    let set = SigmaRuleSet::from_yaml(
        "title: Match all\ndetection:\n  selection:\n    Kind: test\n  condition: selection\n",
    )
    .expect("set should load");
    let events: Vec<TestEvent> = (0..MAX_MATCHES + 50)
        .map(|_| TestEvent::new(&[("Kind", "test")]))
        .collect();
    let matches = set.match_events(&events);
    assert_eq!(matches.len(), MAX_MATCHES);
    assert_eq!(matches[0].record_offset, 0);
}

#[test]
fn hostile_values_do_not_hang_or_panic() {
    let rule = parse(
        "title: hostile\ndetection:\n  selection:\n    Blob: '*a*a*a*a*a*a*a*a*a*a*b'\n  condition: selection\n",
    );
    let blob = "a".repeat(100_000);
    assert!(!rule.matches(&TestEvent::new(&[("Blob", &blob)])));
    let long_name = "N".repeat(10_000);
    assert!(!rule.matches(&TestEvent::new(&[(&long_name, "a")])));
}

// ---------------------------------------------------------------------------
// Rule metadata, filtering and hunting
// ---------------------------------------------------------------------------

/// UTF-16LE bytes with a terminating NUL, as registry string values store them.
fn utf16z(text: &str) -> Vec<u8> {
    let mut data: Vec<u8> = text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    data.extend_from_slice(&[0, 0]);
    data
}

fn ntfs_entry(path: &str, name: &str) -> Entry {
    Entry {
        mft_index: 42,
        path: path.to_string(),
        name: name.to_string(),
        is_dir: false,
        links: 1,
        size: 1234,
        namespace: 1,
        created: Some(133_000_000_000_000_000),
        modified: Some(133_000_000_000_000_001),
        mft_modified: None,
        accessed: Some(133_000_000_000_000_002),
        timestamp_sources: TimestampSources::default(),
        object_id: Some([0xAB; 16]),
    }
}

#[test]
fn rule_status_and_tags_are_parsed() {
    let rule = parse(
        r#"
title: Tagged rule
status: experimental
tags:
  - attack.t1059.001
  - cve.2021.1234
  - attack.t1059.001
detection:
  selection:
    EventID: 1
  condition: selection
"#,
    );
    assert_eq!(rule.status, SigmaStatus::Experimental);
    assert_eq!(rule.tags, vec!["attack.t1059.001", "cve.2021.1234"]);

    let plain =
        parse("title: Plain\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n");
    assert_eq!(plain.status, SigmaStatus::Unknown);
    assert!(plain.tags.is_empty());

    for (text, status) in [
        ("stable", SigmaStatus::Stable),
        ("TEST", SigmaStatus::Test),
        ("experimental", SigmaStatus::Experimental),
        ("deprecated", SigmaStatus::Deprecated),
        ("unsupported", SigmaStatus::Unsupported),
        ("other", SigmaStatus::Unknown),
    ] {
        assert_eq!(SigmaStatus::parse(text), status);
    }
    assert_eq!(SigmaStatus::Deprecated.label(), "deprecated");
}

fn filter_rule(title: &str, level: &str, status: &str, tags: &str) -> SigmaRule {
    parse(&format!(
        "title: {title}\nlevel: {level}\nstatus: {status}\ntags: [{tags}]\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n"
    ))
}

#[test]
fn filter_by_level_status_and_tags() {
    let critical = filter_rule("Critical", "critical", "stable", "attack.t1059");
    let low = filter_rule("Low", "low", "experimental", "attack.t1003");
    let medium = filter_rule("Medium", "medium", "test", "cve.2020.1");
    let unknown = filter_rule("Unknown", "made-up", "other", "");

    let all = SigmaFilter::new();
    assert!(all.allows(&critical));
    assert!(all.allows(&unknown));

    let range = SigmaFilter::new().with_levels(SigmaLevel::Medium, SigmaLevel::Critical);
    assert!(range.allows(&critical));
    assert!(range.allows(&medium));
    assert!(!range.allows(&low));
    assert!(!range.allows(&unknown));

    let reversed = SigmaFilter::new().with_levels(SigmaLevel::Critical, SigmaLevel::Medium);
    assert!(reversed.allows(&medium));
    assert!(!reversed.allows(&low));

    let statuses = SigmaFilter::new().with_statuses(&[SigmaStatus::Stable, SigmaStatus::Test]);
    assert!(statuses.allows(&critical));
    assert!(statuses.allows(&medium));
    assert!(!statuses.allows(&low));

    let tags = SigmaFilter::new().with_tags(&["attack.*"]);
    assert!(tags.allows(&critical));
    assert!(tags.allows(&low));
    assert!(!tags.allows(&medium));

    let narrow = SigmaFilter::new()
        .with_levels(SigmaLevel::High, SigmaLevel::Critical)
        .with_statuses(&[SigmaStatus::Stable])
        .with_tags(&["attack.t1059*"]);
    assert!(narrow.allows(&critical));
    assert!(!narrow.allows(&low));
    assert!(!narrow.allows(&medium));
}

#[test]
fn hunt_events_expose_source_origin_and_fields() {
    let event = HuntEvent::from_sigma_event(
        HuntSource::Evtx,
        "record 7",
        &TestEvent::with_id(4688, &[("Image", r"C:\evil.exe")]),
    );
    assert_eq!(event.source, HuntSource::Evtx);
    assert_eq!(event.origin, "record 7");
    assert_eq!(event.event_id, Some(4688));
    assert_eq!(event.field("image"), Some(r"C:\evil.exe"));
    assert_eq!(event.field("Source"), Some("evtx"));
    assert_eq!(event.field("Origin"), Some("record 7"));
    assert_eq!(event.field("missing"), None);

    let empty = HuntEvent::new(HuntSource::Registry, "HKLM\\Run");
    assert_eq!(empty.event_id, None);
    assert!(empty.fields().is_empty());
}

#[test]
fn ntfs_entries_become_hunt_events() {
    let events = collect_ntfs_entries(&[ntfs_entry("/Windows/evil.exe", "evil.exe")]);
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.source, HuntSource::Ntfs);
    assert_eq!(event.origin, "/Windows/evil.exe");
    assert_eq!(event.field("TargetFilename"), Some("/Windows/evil.exe"));
    assert_eq!(event.field("Extension"), Some("exe"));
    assert_eq!(event.field("IsDirectory"), Some("false"));
    assert_eq!(event.field("MftIndex"), Some("42"));
    assert_eq!(event.field("Created"), Some("133000000000000000"));
    assert_eq!(event.field("MftModified"), None);
    assert_eq!(
        event.field("ObjectId"),
        Some("abababababababababababababababab")
    );

    let rule = parse(
        "title: exe files\ndetection:\n  selection:\n    TargetFilename|endswith: '.exe'\n  condition: selection\n",
    );
    assert!(rule.matches(event));
}

fn registry_tree() -> Key {
    Key {
        path: "\\ROOT".to_string(),
        name: "ROOT".to_string(),
        last_written: 10,
        values: vec![Value {
            name: String::new(),
            value_type: RegistryType::Dword,
            data: 7u32.to_le_bytes().to_vec(),
        }],
        subkeys: vec![Key {
            path: "\\ROOT\\Run".to_string(),
            name: "Run".to_string(),
            last_written: 20,
            values: vec![
                Value {
                    name: "evil".to_string(),
                    value_type: RegistryType::Sz,
                    data: utf16z(r"C:\evil.exe"),
                },
                Value {
                    name: "blob".to_string(),
                    value_type: RegistryType::Binary,
                    data: vec![0x00, 0xAB],
                },
            ],
            subkeys: Vec::new(),
        }],
    }
}

#[test]
fn registry_keys_and_values_become_hunt_events() {
    let events = collect_registry_keys(&registry_tree());
    assert_eq!(events.len(), 5);
    assert_eq!(events[0].origin, "\\ROOT");
    assert_eq!(events[0].field("Subkeys"), Some("1"));
    assert_eq!(events[0].field("Values"), Some("1"));
    assert_eq!(events[1].origin, "\\ROOT\\(default)");
    assert_eq!(events[1].field("Value"), Some("7"));
    assert_eq!(events[2].origin, "\\ROOT\\Run");
    assert_eq!(events[3].origin, "\\ROOT\\Run\\evil");
    assert_eq!(events[3].field("TargetObject"), Some("\\ROOT\\Run"));
    assert_eq!(events[3].field("Details"), Some(r"C:\evil.exe"));
    assert_eq!(events[3].field("ValueType"), Some("REG_SZ"));
    assert_eq!(events[4].field("Value"), Some("00ab"));
}

#[test]
fn execution_artifacts_become_hunt_events() {
    let artifacts = [
        ExecutionArtifact {
            kind: ExecutionArtifactKind::Shimcache,
            path: r"C:\evil.exe".to_string(),
            timestamp: Some(133_000_000_000_000_000),
            executed: Some(true),
            digest: Some("abc123".to_string()),
        },
        ExecutionArtifact {
            kind: ExecutionArtifactKind::Amcache,
            path: r"C:\other.exe".to_string(),
            timestamp: None,
            executed: None,
            digest: None,
        },
    ];
    let events = collect_execution_artifacts(&artifacts);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].source, HuntSource::ExecutionArtifact);
    assert_eq!(events[0].field("Image"), Some(r"C:\evil.exe"));
    assert_eq!(events[0].field("Kind"), Some("shimcache"));
    assert_eq!(events[0].field("Executed"), Some("true"));
    assert_eq!(events[0].field("Digest"), Some("abc123"));
    assert_eq!(events[1].field("Executed"), None);
    assert_eq!(events[1].field("Kind"), Some("amcache"));
}

fn hunt_setup() -> (Vec<HuntEvent>, SigmaRuleSet, SigmaFilter) {
    let events = vec![
        HuntEvent::new(HuntSource::Ntfs, "/Windows/evil.exe")
            .with_field("TargetFilename", "/Windows/evil.exe"),
        HuntEvent::new(HuntSource::Registry, "\\ROOT\\Run\\evil")
            .with_field("TargetObject", "\\ROOT\\Run")
            .with_field("Details", "evil.exe"),
        HuntEvent::new(HuntSource::ExecutionArtifact, r"C:\dropped.exe")
            .with_field("Image", r"C:\dropped.exe")
            .with_field("TargetFilename", r"C:\dropped.exe"),
    ];
    let rules = SigmaRuleSet::from_yaml(
        r#"
title: Executable dropped
id: rule-exe
level: high
tags: [attack.t1105]
detection:
  selection:
    TargetFilename|endswith: '.exe'
  condition: selection
---
title: Run key written
id: rule-run
level: medium
tags: [attack.t1547.001]
detection:
  selection:
    TargetObject|contains: '\Run'
  condition: selection
---
title: Low noise
id: rule-noise
level: low
tags: [attack.t1003]
detection:
  selection:
    Details|contains: 'evil'
  condition: selection
"#,
    )
    .expect("rules should load");
    assert_eq!(rules.len(), 3);
    let filter = SigmaFilter::new().with_levels(SigmaLevel::Medium, SigmaLevel::Critical);
    (events, rules, filter)
}

#[test]
fn hunt_filters_rules_and_sorts_matches() {
    let (events, rules, filter) = hunt_setup();
    let matches = hunt(&events, &rules, &filter);
    let summary: Vec<(usize, &str)> = matches
        .iter()
        .map(|matched| (matched.record_offset, matched.rule_title.as_str()))
        .collect();
    assert_eq!(
        summary,
        vec![
            (0, "Executable dropped"),
            (1, "Run key written"),
            (2, "Executable dropped"),
        ]
    );
    assert!(
        matches
            .iter()
            .all(|matched| matched.level != SigmaLevel::Low)
    );

    let all = hunt(&events, &rules, &SigmaFilter::new());
    assert_eq!(all.len(), 4);
}

#[test]
fn hunt_summaries_are_text_and_jsonl() {
    let (events, rules, filter) = hunt_setup();
    let matches = hunt(&events, &rules, &filter);

    let text = summarize_hunt(&events, &matches);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "hunt: 3 match(es) in 3 event(s)");
    assert_eq!(
        lines[1],
        "  [ntfs] /Windows/evil.exe: high Executable dropped (rule-exe)"
    );
    assert_eq!(
        lines[2],
        "  [registry] \\ROOT\\Run\\evil: medium Run key written (rule-run)"
    );

    let jsonl = hunt_jsonl(&events, &matches);
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(
        lines[1],
        r#"{"record_offset":1,"source":"registry","origin":"\\ROOT\\Run\\evil","event_id":null,"rule_title":"Run key written","rule_id":"rule-run","level":"medium"}"#
    );
    assert!(lines[2].contains(r#""source":"execution","origin":"C:\\dropped.exe""#));
}

#[test]
fn hunt_caps_events_and_matches() {
    let events: Vec<HuntEvent> = (0..MAX_HUNT_EVENTS + 10)
        .map(|index| HuntEvent::new(HuntSource::Ntfs, format!("entry {index}")))
        .collect();

    // The event cap: the last ten events are never examined.
    let late = SigmaRuleSet::from_yaml(
        "title: late\ndetection:\n  selection:\n    Origin: 'entry 100009'\n  condition: selection\n",
    )
    .expect("rule should load");
    assert!(hunt(&events, &late, &SigmaFilter::new()).is_empty());

    // The match cap.
    let everything = SigmaRuleSet::from_yaml(
        "title: everything\ndetection:\n  selection:\n    Source: ntfs\n  condition: selection\n",
    )
    .expect("rule should load");
    let matches = hunt(&events, &everything, &SigmaFilter::new());
    assert_eq!(matches.len(), MAX_MATCHES);
    assert_eq!(matches[0].record_offset, 0);
    let last = matches.last().expect("matches");
    assert_eq!(last.record_offset, MAX_MATCHES - 1);
}
