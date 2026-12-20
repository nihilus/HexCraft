//! Tests for threat-intelligence indicator parsing and matching.

use hexcraft::ioc::{
    Indicator, IndicatorKind, IndicatorSet, IocError, IocHit, MAX_OCCURRENCES_PER_INDICATOR,
    MAX_PATTERN_BYTES, defang, detect_kind, refang,
};

const SHA256_HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const MD5_HELLO: &str = "5d41402abc4b2a76b9719d911017c592";

fn has(set: &IndicatorSet, kind: IndicatorKind, value: &str) -> bool {
    set.indicators()
        .iter()
        .any(|indicator| indicator.kind == kind && indicator.value == value)
}

fn hit<'a>(hits: &'a [IocHit], kind: IndicatorKind, value: &str) -> Option<&'a IocHit> {
    hits.iter()
        .find(|hit| hit.indicator.kind == kind && hit.indicator.value == value)
}

// ---------------------------------------------------------------------------
// Kinds and values
// ---------------------------------------------------------------------------

#[test]
fn every_kind_round_trips_through_its_name() {
    for kind in IndicatorKind::ALL {
        assert_eq!(IndicatorKind::parse(kind.as_str()), Some(kind), "{kind:?}");
    }
    assert_eq!(IndicatorKind::parse("SHA-256"), Some(IndicatorKind::Sha256));
    assert_eq!(
        IndicatorKind::parse("hostname"),
        Some(IndicatorKind::Domain)
    );
    assert_eq!(
        IndicatorKind::parse("regkey"),
        Some(IndicatorKind::RegistryKey)
    );
    assert_eq!(IndicatorKind::parse("ua"), Some(IndicatorKind::UserAgent));
    assert_eq!(IndicatorKind::parse("nonsense"), None);
}

#[test]
fn refang_restores_common_defangs() {
    assert_eq!(refang("example[.]com"), "example.com");
    assert_eq!(
        refang("hxxp://evil[.]example/path"),
        "http://evil.example/path"
    );
    assert_eq!(refang("hxxps[:]//evil(.)example"), "https://evil.example");
    assert_eq!(refang("user[at]example[.]com"), "user@example.com");
    assert_eq!(refang("2001[:]db8::1"), "2001:db8::1");
    assert_eq!(refang("plain text"), "plain text");
    assert_eq!(refang(""), "");
}

#[test]
fn defang_hides_an_observable_and_round_trips() {
    assert_eq!(defang("http://example.com"), "hxxp[://]example[.]com");
    assert_eq!(defang("user@example.com"), "user[at]example[.]com");
    for value in ["https://a.example/x", "user@example.com", "10.0.0.1"] {
        assert_eq!(refang(&defang(value)), value, "{value}");
    }
}

#[test]
fn detect_kind_infers_from_shape() {
    assert_eq!(
        detect_kind("d41d8cd98f00b204e9800998ecf8427e"),
        Some(IndicatorKind::Md5)
    );
    assert_eq!(detect_kind(SHA256_HELLO), Some(IndicatorKind::Sha256));
    assert_eq!(detect_kind("example[.]com"), Some(IndicatorKind::Domain));
    assert_eq!(
        detect_kind("http://example.com/a"),
        Some(IndicatorKind::Url)
    );
    assert_eq!(detect_kind("10.0.0.1"), Some(IndicatorKind::Ipv4));
    assert_eq!(detect_kind("2001:db8::1"), Some(IndicatorKind::Ipv6));
    assert_eq!(detect_kind("user@example.com"), Some(IndicatorKind::Email));
    assert_eq!(detect_kind("/etc/passwd"), Some(IndicatorKind::FilePath));
    assert_eq!(
        detect_kind("C:\\Windows\\System32\\cmd.exe"),
        Some(IndicatorKind::FilePath)
    );
    assert_eq!(
        detect_kind("HKEY_LOCAL_MACHINE\\Software\\Run"),
        Some(IndicatorKind::RegistryKey)
    );
    assert_eq!(detect_kind("just some words"), None);
    assert_eq!(detect_kind(""), None);
}

// ---------------------------------------------------------------------------
// Text lists
// ---------------------------------------------------------------------------

#[test]
fn text_list_parses_prefixes_comments_and_deduplicates() {
    let mut set = IndicatorSet::new();
    let added = set.parse_text(
        "\
# a comment
; another comment
example.com
domain: Example.COM.
hxxp://evil[.]example/path
md5: D41D8CD98F00B204E9800998ECF8427E
10.0.0.1
not an indicator
",
    );
    assert_eq!(added, 4);
    assert_eq!(set.len(), 4);
    assert!(has(&set, IndicatorKind::Domain, "example.com"));
    assert!(has(&set, IndicatorKind::Url, "http://evil.example/path"));
    assert!(has(
        &set,
        IndicatorKind::Md5,
        "d41d8cd98f00b204e9800998ecf8427e"
    ));
    assert!(has(&set, IndicatorKind::Ipv4, "10.0.0.1"));
}

#[test]
fn text_list_skips_invalid_and_oversized_values() {
    let mut set = IndicatorSet::new();
    let long = "a".repeat(MAX_PATTERN_BYTES + 1);
    let added = set.parse_text(&format!(
        "md5: not-a-hash\nmutex: {long}\nipv4: 999.1.1.1\ndomain: no-dot\n"
    ));
    assert_eq!(added, 0);
    assert_eq!(set.len(), 0);
}

#[test]
fn text_prefix_does_not_swallow_a_url_scheme() {
    let mut set = IndicatorSet::new();
    set.parse_text("http://example.com/x\n");
    assert!(has(&set, IndicatorKind::Url, "http://example.com/x"));
}

// ---------------------------------------------------------------------------
// STIX
// ---------------------------------------------------------------------------

const STIX_BUNDLE: &str = r#"{
  "type": "bundle",
  "id": "bundle--1",
  "spec_version": "2.1",
  "objects": [
    {
      "type": "indicator",
      "id": "indicator--1",
      "name": "Hello dropper",
      "description": "known sample",
      "pattern_type": "stix",
      "pattern": "[file:hashes.'SHA-256' = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824']"
    },
    {
      "type": "indicator",
      "id": "indicator--2",
      "pattern": "[domain-name:value = 'Evil.Example']"
    },
    {
      "type": "indicator",
      "id": "indicator--3",
      "pattern": "[ipv4-addr:value = '10.0.0.5'] OR [url:value = 'http://evil.example/x']"
    },
    {
      "type": "malware",
      "id": "malware--1",
      "name": "not an indicator"
    }
  ]
}"#;

#[test]
fn stix_bundle_parses_indicator_patterns() {
    let mut set = IndicatorSet::new();
    let added = set.parse_stix_json(STIX_BUNDLE).expect("bundle parses");
    assert_eq!(added, 4);
    assert_eq!(set.len(), 4);
    assert!(has(&set, IndicatorKind::Sha256, SHA256_HELLO));
    assert!(has(&set, IndicatorKind::Domain, "evil.example"));
    assert!(has(&set, IndicatorKind::Ipv4, "10.0.0.5"));
    assert!(has(&set, IndicatorKind::Url, "http://evil.example/x"));
    let sha = set
        .indicators()
        .iter()
        .find(|indicator| indicator.kind == IndicatorKind::Sha256)
        .unwrap();
    assert_eq!(sha.source, "stix");
    assert_eq!(sha.description, "Hello dropper: known sample");
}

#[test]
fn stix_accepts_a_single_indicator_or_an_array() {
    let mut set = IndicatorSet::new();
    let single = r#"{
        "type": "indicator",
        "pattern": "[email-addr:value = 'bad@example.com']"
    }"#;
    assert_eq!(set.parse_stix_json(single).unwrap(), 1);
    let array = r#"[
        {"type": "indicator", "pattern": "[mutex:name = 'Global\\\\Evil']"},
        {"type": "indicator", "pattern": "[windows-registry-key:key = 'HKEY_CURRENT_USER\\\\Software\\\\Evil']"}
    ]"#;
    assert_eq!(set.parse_stix_json(array).unwrap(), 2);
    assert_eq!(set.len(), 3);
    assert!(has(&set, IndicatorKind::Email, "bad@example.com"));
    assert!(has(&set, IndicatorKind::Mutex, "Global\\Evil"));
    assert!(has(
        &set,
        IndicatorKind::RegistryKey,
        "HKEY_CURRENT_USER\\Software\\Evil"
    ));
}

#[test]
fn stix_skips_unsupported_paths_and_unusable_values() {
    let mut set = IndicatorSet::new();
    let document = r#"{
        "objects": [
            {"type": "indicator", "pattern": "[process:name = 'evil']"},
            {"type": "indicator", "pattern": "[file:size = 1234]"},
            {"type": "indicator", "pattern": "[domain-name:value = 'not a domain']"},
            {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = 'zz']"},
            {"type": "indicator", "pattern": "[file:hashes.'SHA-512' = 'abcd']"}
        ]
    }"#;
    assert_eq!(set.parse_stix_json(document).unwrap(), 0);
    assert_eq!(set.len(), 0);
}

#[test]
fn stix_yara_pattern_type_keeps_the_rule_name() {
    let mut set = IndicatorSet::new();
    let document = r#"{
        "type": "indicator",
        "name": "fallback",
        "pattern_type": "yara",
        "pattern": "rule Suspicious_Thing { condition: true }"
    }"#;
    assert_eq!(set.parse_stix_json(document).unwrap(), 1);
    assert!(has(&set, IndicatorKind::YaraRule, "Suspicious_Thing"));
}

#[test]
fn stix_malformed_and_deep_json_are_errors() {
    let mut set = IndicatorSet::new();
    assert!(matches!(
        set.parse_stix_json("{\"objects\": ["),
        Err(IocError::Json { .. })
    ));
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert!(matches!(
        set.parse_stix_json(&deep),
        Err(IocError::Json { .. })
    ));
    assert!(matches!(
        set.parse_stix_json("\"just a string\""),
        Err(IocError::Json { .. })
    ));
}

#[test]
fn hostile_stix_patterns_never_panic() {
    let mut set = IndicatorSet::new();
    for pattern in [
        "[",
        "[]",
        "[file:hashes.'SHA-256' = '",
        "[domain-name:value = ",
        "[domain-name:value IN ('a.example', ",
        "[domain-name:value != 'x']",
        "[domain-name:value MATCHES '^a.*$']",
        "[ipv4-addr:value = '1.2.3.4' AND",
        "[mutex:name = 'a\\",
        "[[[[[",
        "\u{1F600}[domain-name:value = 'x']",
    ] {
        let document = format!(
            "{{\"type\": \"indicator\", \"pattern\": {}}}",
            json_string(pattern)
        );
        let _ = set.parse_stix_json(&document);
    }
    // The valid comparison in the malformed compound still lands.
    assert!(has(&set, IndicatorKind::Domain, "a.example"));
}

/// A minimal JSON string encoder for building hostile documents.
fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// MISP
// ---------------------------------------------------------------------------

const MISP_EVENT: &str = r#"{
  "Event": {
    "info": "test event",
    "Attribute": [
      {"type": "md5", "category": "Payload delivery", "value": "5D41402ABC4B2A76B9719D911017C592", "comment": "dropper"},
      {"type": "domain", "value": "evil.example"},
      {"type": "ip-dst", "value": "10.0.0.7"},
      {"type": "ip-dst", "value": "2001:db8::7"},
      {"type": "url", "value": "hxxp://evil[.]example/payload"},
      {"type": "regkey", "value": "HKEY_CURRENT_USER\\Software\\Evil"},
      {"type": "mutex", "value": "Global\\EvilMutex"},
      {"type": "user-agent", "value": "EvilAgent/1.0"},
      {"type": "filename", "value": "C:\\Temp\\evil.exe"},
      {"type": "email-src", "value": "Bad@Example.com"},
      {"type": "sha512", "value": "abcd"},
      {"type": "domain|ip", "value": "combo.example|10.0.0.8"}
    ]
  }
}"#;

#[test]
fn misp_attributes_parse_from_an_event() {
    let mut set = IndicatorSet::new();
    let added = set.parse_misp_json(MISP_EVENT).expect("event parses");
    assert_eq!(added, 12);
    assert!(has(
        &set,
        IndicatorKind::Md5,
        "5d41402abc4b2a76b9719d911017c592"
    ));
    assert!(has(&set, IndicatorKind::Domain, "evil.example"));
    assert!(has(&set, IndicatorKind::Ipv4, "10.0.0.7"));
    assert!(has(&set, IndicatorKind::Ipv6, "2001:db8::7"));
    assert!(has(&set, IndicatorKind::Url, "http://evil.example/payload"));
    assert!(has(
        &set,
        IndicatorKind::RegistryKey,
        "HKEY_CURRENT_USER\\Software\\Evil"
    ));
    assert!(has(&set, IndicatorKind::Mutex, "Global\\EvilMutex"));
    assert!(has(&set, IndicatorKind::UserAgent, "EvilAgent/1.0"));
    assert!(has(&set, IndicatorKind::FilePath, "C:\\Temp\\evil.exe"));
    assert!(has(&set, IndicatorKind::Email, "Bad@example.com"));
    assert!(has(&set, IndicatorKind::Domain, "combo.example"));
    assert!(has(&set, IndicatorKind::Ipv4, "10.0.0.8"));
    let md5 = set
        .indicators()
        .iter()
        .find(|indicator| indicator.kind == IndicatorKind::Md5)
        .unwrap();
    assert_eq!(md5.description, "dropper");
    assert_eq!(md5.source, "misp");
}

#[test]
fn misp_malformed_json_is_an_error() {
    let mut set = IndicatorSet::new();
    assert!(matches!(
        set.parse_misp_json("{\"Event\": "),
        Err(IocError::Json { .. })
    ));
    assert!(matches!(
        set.parse_misp_json("[] trailing"),
        Err(IocError::Json { .. })
    ));
}

// ---------------------------------------------------------------------------
// OpenIOC
// ---------------------------------------------------------------------------

const OPENIOC: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<ioc xmlns="http://schemas.mandiant.com/2010/ioc">
  <definition id="def-1">
    <description>test ioc</description>
  </definition>
  <Indicator operator="OR" id="ind-1">
    <IndicatorItem id="1" condition="is">
      <Context document="FileItem" search="FileItem/FullPath" type="mir"/>
      <Content type="string">C:\Windows\evil.exe</Content>
    </IndicatorItem>
    <IndicatorItem id="2" condition="is">
      <Context document="FileItem" search="FileItem/Sha256sum" type="mir"/>
      <Content type="string">2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824</Content>
    </IndicatorItem>
    <IndicatorItem id="3" condition="contains">
      <Context document="Network" search="Network/DNS" type="mir"/>
      <Content type="string"><![CDATA[evil.example]]></Content>
    </IndicatorItem>
    <IndicatorItem id="4" condition="is">
      <Context document="RegistryItem" search="RegistryItem/Path" type="mir"/>
      <Content type="string">HKEY_CURRENT_USER\Software\Evil &amp; Co</Content>
    </IndicatorItem>
  </Indicator>
</ioc>
"#;

#[test]
fn openioc_reads_context_and_content() {
    let mut set = IndicatorSet::new();
    let added = set.parse_openioc_xml(OPENIOC).expect("document parses");
    assert_eq!(added, 4);
    assert!(has(&set, IndicatorKind::FilePath, "C:\\Windows\\evil.exe"));
    assert!(has(&set, IndicatorKind::Sha256, SHA256_HELLO));
    assert!(has(&set, IndicatorKind::Domain, "evil.example"));
    assert!(has(
        &set,
        IndicatorKind::RegistryKey,
        "HKEY_CURRENT_USER\\Software\\Evil & Co"
    ));
    let path = set
        .indicators()
        .iter()
        .find(|indicator| indicator.kind == IndicatorKind::FilePath)
        .unwrap();
    assert_eq!(path.description, "FileItem/FullPath");
    assert_eq!(path.source, "openioc");
}

#[test]
fn openioc_malformed_xml_is_an_error() {
    let mut set = IndicatorSet::new();
    for document in [
        "<Indicator><IndicatorItem></Indicator>",
        "<IndicatorItem><Content>x",
        "<IndicatorItem><Content><![CDATA[x</Content></IndicatorItem>",
        "</IndicatorItem>",
        "<IndicatorItem <Context/></IndicatorItem>",
        "<IndicatorItem attr=\"unterminated></IndicatorItem>",
    ] {
        assert!(
            matches!(set.parse_openioc_xml(document), Err(IocError::Xml { .. })),
            "{document:?}"
        );
    }
}

#[test]
fn hostile_openioc_input_never_panics() {
    let mut set = IndicatorSet::new();
    for document in [
        "<",
        "<!",
        "<!DOCTYPE",
        "<!--",
        "<![CDATA[",
        "<IndicatorItem",
        "<Context search=\"",
        "<Content>\u{1F600}</Content>",
        "<IndicatorItem><Context search=\"FileItem/FullPath\"/><Content/></IndicatorItem>",
        "<a><a><a><a></a></a></a></a>",
    ] {
        let _ = set.parse_openioc_xml(document);
    }
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

#[test]
fn match_bytes_finds_hashes() {
    let mut set = IndicatorSet::new();
    assert!(set.add(IndicatorKind::Sha256, SHA256_HELLO, "test", ""));
    assert!(set.add(IndicatorKind::Md5, MD5_HELLO, "test", ""));
    let hits = set.match_bytes(b"hello");
    assert_eq!(hits.len(), 2);
    let sha = hit(&hits, IndicatorKind::Sha256, SHA256_HELLO).unwrap();
    assert_eq!(sha.r#where, "sha256");
    assert_eq!(sha.offset, 0);
    let md5 = hit(&hits, IndicatorKind::Md5, MD5_HELLO).unwrap();
    assert_eq!(md5.r#where, "md5");
    assert_eq!(set.hits().len(), 2);
}

#[test]
fn match_bytes_finds_embedded_strings() {
    let mut set = IndicatorSet::new();
    assert!(set.add(IndicatorKind::Domain, "evil.example", "test", ""));
    assert!(set.add(IndicatorKind::Url, "http://other.example/x", "test", ""));

    let data = b"hello, EVIL.EXAMPLE says http://other.example/x".to_vec();
    let hits = set.match_bytes(&data);
    assert_eq!(hits.len(), 2);

    let domain = hit(&hits, IndicatorKind::Domain, "evil.example").unwrap();
    assert_eq!(domain.r#where, "bytes");
    assert_eq!(
        domain.offset,
        data.windows(12).position(|w| w == b"EVIL.EXAMPLE").unwrap()
    );

    let url = hit(&hits, IndicatorKind::Url, "http://other.example/x").unwrap();
    let needle = b"http://other.example/x";
    assert_eq!(
        url.offset,
        data.windows(needle.len())
            .position(|w| w == needle)
            .unwrap()
    );
    assert_eq!(set.hits().len(), 2);
}

#[test]
fn match_bytes_wrong_hash_does_not_hit() {
    let mut set = IndicatorSet::new();
    set.add(
        IndicatorKind::Sha256,
        "0000000000000000000000000000000000000000000000000000000000000000",
        "test",
        "",
    );
    assert!(set.match_bytes(b"hello").is_empty());
    assert!(set.hits().is_empty());
}

#[test]
fn match_bytes_respects_domain_and_address_boundaries() {
    let mut set = IndicatorSet::new();
    set.add(IndicatorKind::Domain, "evil.example", "test", "");
    set.add(IndicatorKind::Ipv4, "1.2.3.4", "test", "");
    let embedded = set.match_bytes(b"notevil.example and 11.2.3.45");
    assert!(embedded.is_empty(), "{embedded:?}");
    let separate = set.match_bytes(b" sub.evil.example / 1.2.3.4 ");
    assert_eq!(separate.len(), 2);
}

#[test]
fn match_bytes_caps_occurrences_per_indicator() {
    let mut set = IndicatorSet::new();
    set.add(IndicatorKind::Domain, "evil.example", "test", "");
    let data = "evil.example ".repeat(100);
    let hits = set.match_bytes(data.as_bytes());
    assert_eq!(hits.len(), MAX_OCCURRENCES_PER_INDICATOR);
}

#[test]
fn match_path_normalizes_separators_and_case() {
    let mut set = IndicatorSet::new();
    set.add(
        IndicatorKind::FilePath,
        "C:\\Windows\\Temp\\evil.exe",
        "test",
        "",
    );
    set.add(
        IndicatorKind::RegistryKey,
        "HKEY_LOCAL_MACHINE\\Software\\Run\\Evil",
        "test",
        "",
    );
    let hits = set.match_path("c:/windows/temp/evil.exe");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].r#where, "path");
    let registry = set.match_path("HKEY_LOCAL_MACHINE\\Software\\Run\\Evil\\Value");
    assert_eq!(registry.len(), 1);
    assert!(set.match_path("/usr/bin/clean").is_empty());
}

#[test]
fn match_event_searches_named_fields() {
    let mut set = IndicatorSet::new();
    set.add(IndicatorKind::Domain, "evil.example", "test", "");
    set.add(IndicatorKind::FilePath, "C:\\Temp\\evil.exe", "test", "");
    set.add(IndicatorKind::Sha256, SHA256_HELLO, "test", "");
    let fields = [
        ("path", "C:\\Temp\\evil.exe"),
        ("command_line", "curl http://evil.example/x"),
        ("hashes", SHA256_HELLO),
        ("user", "markus"),
    ];
    let hits = set.match_event(&fields);
    assert_eq!(hits.len(), 3);
    assert!(hits.iter().any(|hit| hit.r#where == "event:path"));
    assert!(hits.iter().any(|hit| hit.r#where == "event:command_line"));
    assert!(hits.iter().any(|hit| hit.r#where == "event:hashes"));
    assert_eq!(set.hits().len(), hits.len());
}

#[test]
fn yara_rule_names_do_not_match_bytes() {
    let mut set = IndicatorSet::new();
    set.add(IndicatorKind::YaraRule, "SomeRule", "test", "");
    assert!(set.match_bytes(b"SomeRule").is_empty());
    assert!(set.match_event(&[("rule", "SomeRule")]).is_empty());
}

// ---------------------------------------------------------------------------
// Set behavior
// ---------------------------------------------------------------------------

#[test]
fn duplicates_are_stored_once_across_importers() {
    let mut set = IndicatorSet::new();
    set.parse_text("example.com\n");
    set.parse_stix_json(r#"{"type":"indicator","pattern":"[domain-name:value = 'EXAMPLE.com']"}"#)
        .unwrap();
    set.parse_misp_json(r#"{"Attribute":[{"type":"domain","value":"example.com"}]}"#)
        .unwrap();
    assert_eq!(set.len(), 1);
}

#[test]
fn invalid_values_are_rejected() {
    let mut set = IndicatorSet::new();
    assert!(!set.add(IndicatorKind::Domain, "", "test", ""));
    assert!(!set.add(IndicatorKind::Md5, "abc", "test", ""));
    assert!(!set.add(
        IndicatorKind::Md5,
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "test",
        ""
    ));
    assert!(!set.add(IndicatorKind::Ipv4, "999.1.1.1", "test", ""));
    assert!(!set.add(IndicatorKind::Ipv6, "not::an::address", "test", ""));
    assert!(!set.add(IndicatorKind::Domain, "no-dot", "test", ""));
    assert!(set.add(IndicatorKind::Domain, "example.com", "test", ""));
    assert!(!set.add(IndicatorKind::Domain, "example.com", "test", ""));
    assert_eq!(set.len(), 1);
}

#[test]
fn push_normalizes_an_existing_indicator() {
    let mut set = IndicatorSet::new();
    let pushed = set.push(Indicator {
        kind: IndicatorKind::Domain,
        value: "EVIL.Example.".to_string(),
        source: "manual".to_string(),
        description: "from a note".to_string(),
    });
    assert!(pushed);
    assert!(has(&set, IndicatorKind::Domain, "evil.example"));
    assert!(!set.is_empty());
}

#[test]
fn to_jsonl_emits_one_escaped_object_per_indicator() {
    let mut set = IndicatorSet::new();
    set.add(
        IndicatorKind::Domain,
        "example.com",
        "feed",
        "quote \" and backslash \\ and newline\n",
    );
    set.add(IndicatorKind::Ipv4, "10.0.0.1", "feed", "");
    let jsonl = set.to_jsonl();
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        "{\"kind\":\"domain\",\"value\":\"example.com\",\"source\":\"feed\",\"description\":\"quote \\\" and backslash \\\\ and newline\\n\"}"
    );
    assert_eq!(
        lines[1],
        "{\"kind\":\"ipv4\",\"value\":\"10.0.0.1\",\"source\":\"feed\",\"description\":\"\"}"
    );
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

fn temp_path(name: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("hexcraft-ioc-{}-{name}", std::process::id()));
    path
}

#[test]
fn from_files_detects_each_format() {
    let text = temp_path("list.txt");
    let stix = temp_path("bundle.json");
    let misp = temp_path("event.json");
    let openioc = temp_path("rules.ioc");
    std::fs::write(&text, "example.com\n10.0.0.1\n").unwrap();
    std::fs::write(&stix, STIX_BUNDLE).unwrap();
    std::fs::write(&misp, MISP_EVENT).unwrap();
    std::fs::write(&openioc, OPENIOC).unwrap();
    let set = IndicatorSet::from_files(&[&text, &stix, &misp, &openioc]).expect("files parse");
    // `evil.example` appears in the STIX, MISP and OpenIOC fixtures (three
    // stored as one) and the SHA-256 in STIX and OpenIOC (two as one).
    assert_eq!(set.len(), 2 + 4 + 12 + 4 - 3);
    for path in [&text, &stix, &misp, &openioc] {
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn from_files_reports_a_missing_file() {
    let missing = temp_path("does-not-exist");
    let error = IndicatorSet::from_files(&[&missing]).unwrap_err();
    assert!(matches!(error, IocError::Io { .. }));
    assert!(error.to_string().contains("does-not-exist"));
}

#[test]
fn parse_auto_reads_text_and_rejects_broken_json() {
    let mut set = IndicatorSet::new();
    assert_eq!(set.parse_auto("example.com\n").unwrap(), 1);
    assert!(matches!(
        set.parse_auto("{\"objects\": [}"),
        Err(IocError::Json { .. })
    ));
}

// ---------------------------------------------------------------------------
// Hostile input
// ---------------------------------------------------------------------------

#[test]
fn mutated_documents_never_panic() {
    let seeds = [
        STIX_BUNDLE,
        MISP_EVENT,
        OPENIOC,
        "example.com\nmd5: d41d8cd98f00b204e9800998ecf8427e\n",
        "{\"type\":\"indicator\",\"pattern\":\"[domain-name:value = 'evil.example']\"}",
    ];
    let replacements = [
        "<",
        ">",
        "[",
        "]",
        "{",
        "}",
        "\"",
        "'",
        "\\",
        "&",
        ";",
        ":",
        "=",
        "\u{1F600}",
        "\0",
    ];
    let mut state = 0x9E37_79B9_u32;
    let mut next = move || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        state as usize
    };
    for seed in seeds {
        // Truncations at every byte, on char boundaries.
        for cut in 0..seed.len().min(128) {
            if !seed.is_char_boundary(cut) {
                continue;
            }
            let mut set = IndicatorSet::new();
            let _ = set.parse_auto(&seed[..cut]);
        }
        // Replacements, drops and insertions.
        for _ in 0..40 {
            let mut mutated = String::new();
            for character in seed.chars() {
                match next() % 8 {
                    0 => mutated.push_str(replacements[next() % replacements.len()]),
                    1 => {}
                    _ => mutated.push(character),
                }
            }
            let mut set = IndicatorSet::new();
            let _ = set.parse_openioc_xml(&mutated);
            let _ = set.parse_stix_json(&mutated);
            let _ = set.parse_misp_json(&mutated);
            let _ = set.parse_text(&mutated);
        }
    }
}
