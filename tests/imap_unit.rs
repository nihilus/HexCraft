//! IMAP parser/session unit tests relocated from the inline
//! `#[cfg(test)]` module in `src/imap.rs`. Items used here that are not
//! part of the supported API are exposed with `#[doc(hidden)] pub` only.

use hexcraft::imap::{
    ImapError, MAX_MESSAGE_BYTES, MAX_OR_CRITERIA, SearchQuery, Session, decode_mailbox_name,
    encode_mailbox_name, extract_bracket_u32, last_token, parse_count, parse_literal_len,
    parse_uid_in_fetch, quoted_or_bare, search_criteria, validate_credential, validate_mailbox,
};

use std::io::Cursor;

fn session_over(data: &[u8]) -> Session<Cursor<Vec<u8>>> {
    Session::new(Cursor::new(data.to_vec()))
}

#[test]
fn literal_len_parses_fetch_announcements_only() {
    assert_eq!(
        parse_literal_len("* 1 FETCH (UID 101 BODY[] {526}"),
        Some(526)
    );
    assert_eq!(
        parse_literal_len("* 1 FETCH (BODY[HEADER.FIELDS (SUBJECT)] {12}"),
        Some(12)
    );
    assert_eq!(parse_literal_len("* OK [UIDVALIDITY 4242] ready"), None);
    assert_eq!(parse_literal_len("a1 OK {not-a-number}"), None);
    assert_eq!(parse_literal_len("* {999999999999}"), None);
    assert_eq!(parse_literal_len("plain text {5}"), None);
    assert_eq!(parse_literal_len("* 1 FETCH (UID 1 BODY[] {0}"), Some(0));
}

#[test]
fn counts_and_uids_parse() {
    assert_eq!(parse_count("* 12 EXISTS", "EXISTS"), Some(12));
    assert_eq!(parse_count("* 0 RECENT", "RECENT"), Some(0));
    assert_eq!(parse_count("* OK ready", "EXISTS"), None);
    assert_eq!(
        parse_uid_in_fetch("* 3 FETCH (UID 101 BODY[] {4}"),
        Some(101)
    );
    assert_eq!(parse_uid_in_fetch("* 3 FETCH (BODY[] {4}"), None);
    assert_eq!(
        extract_bracket_u32("* OK [UIDVALIDITY 4242] UIDs valid", "UIDVALIDITY"),
        Some(4242)
    );
}

#[test]
fn list_mailbox_is_the_last_token() {
    assert_eq!(
        last_token(r#"* LIST (\HasNoChildren) "/" INBOX"#).as_deref(),
        Some("INBOX")
    );
    assert_eq!(
        last_token(r#"* LIST (\HasNoChildren) "/" "Sent Items""#).as_deref(),
        Some("Sent Items")
    );
    assert_eq!(
        last_token(r#"* LIST () "." Archive.2024"#).as_deref(),
        Some("Archive.2024")
    );
    assert_eq!(
        last_token(r#"* LIST (\HasNoChildren) "/" "a\"b""#).as_deref(),
        Some("a\"b")
    );
    assert_eq!(
        last_token(r#"* LIST (\HasNoChildren) "/" "a\\b""#).as_deref(),
        Some(r"a\b")
    );
    assert_eq!(
        last_token(r#"* LIST (\HasNoChildren) "/" "&ZeVnLIqe-""#).as_deref(),
        Some("&ZeVnLIqe-")
    );
}

#[test]
fn modified_utf7_mailbox_names_round_trip() {
    // RFC 3501 §5.1.3 example.
    assert_eq!(
        encode_mailbox_name("~peter/mail/台北/日本語"),
        "~peter/mail/&U,BTFw-/&ZeVnLIqe-"
    );
    assert_eq!(
        decode_mailbox_name("~peter/mail/&U,BTFw-/&ZeVnLIqe-"),
        "~peter/mail/台北/日本語"
    );
    assert_eq!(encode_mailbox_name("Entwürfe"), "Entw&APw-rfe");
    assert_eq!(decode_mailbox_name("Entw&APw-rfe"), "Entwürfe");
    assert_eq!(encode_mailbox_name("A&B"), "A&-B");
    assert_eq!(decode_mailbox_name("A&-B"), "A&B");
    assert_eq!(encode_mailbox_name("INBOX"), "INBOX");
    // Surrogate pairs survive the round trip.
    let emoji = "🙂 box";
    assert_eq!(encode_mailbox_name(emoji), "&2D3eQg- box");
    assert_eq!(decode_mailbox_name("&2D3eQg- box"), emoji);
    // Invalid shifted runs stay literal instead of vanishing.
    assert_eq!(decode_mailbox_name("a&!!-b"), "a&!!-b");
    assert_eq!(decode_mailbox_name("a&B-b"), "a&B-b");
    assert_eq!(decode_mailbox_name("no shift here"), "no shift here");
}

#[test]
fn greeting_requires_star_ok() {
    let mut ok = session_over(b"* OK Mock IMAP4rev1 ready\r\n");
    assert!(ok.greeting().is_ok());
    let mut garbage = session_over(b"GARBAGE NOT-IMAP banner\r\n");
    match garbage.greeting() {
        Err(ImapError::BadGreeting(_)) => {}
        other => panic!("expected BadGreeting, got {other:?}"),
    }
    let mut empty = session_over(b"");
    match empty.greeting() {
        Err(ImapError::Truncated(_)) => {}
        other => panic!("expected Truncated, got {other:?}"),
    }
}

#[test]
fn tagged_and_untagged_split_with_a_literal() {
    let body = b"Subject: hi\r\n\r\nbody\r\n";
    let mut wire: Vec<u8> = Vec::new();
    wire.extend_from_slice(b"* 1 EXISTS\r\n");
    wire.extend_from_slice(format!("* 1 FETCH (UID 101 BODY[] {{{}}}\r\n", body.len()).as_bytes());
    wire.extend_from_slice(body);
    wire.extend_from_slice(b")\r\n");
    wire.extend_from_slice(b"a1 OK FETCH completed\r\n");
    let mut session = session_over(&wire);
    let result = session.read_until_tagged("a1").expect("one FETCH reply");
    assert_eq!(result.untagged.len(), 2);
    assert_eq!(result.literal.as_deref(), Some(&body[..]));
    assert!(result.literal_prefix.contains("UID 101"));
    assert_eq!(result.tagged_text, "FETCH completed");
}

#[test]
fn fetch_close_paren_on_own_line_after_literal() {
    // Servers that place a CRLF between the literal and the closing
    // paren leave `)` alone on its line; it terminates the FETCH.
    let mut wire: Vec<u8> = Vec::new();
    wire.extend_from_slice(b"* 1 FETCH (UID 101 BODY[] {5}\r\nhello\r\n)\r\n");
    wire.extend_from_slice(b"a1 OK FETCH completed\r\n");
    let mut session = session_over(&wire);
    let result = session.read_until_tagged("a1").expect("one FETCH reply");
    assert_eq!(result.literal.as_deref(), Some(&b"hello"[..]));
    assert!(result.literal_prefix.contains("UID 101"));
    assert_eq!(result.tagged_text, "FETCH completed");

    // A `)` with no open FETCH is still a protocol error.
    let mut stray = session_over(b")\r\na1 OK done\r\n");
    match stray.read_until_tagged("a1") {
        Err(ImapError::Protocol(_)) => {}
        other => panic!("expected Protocol, got {other:?}"),
    }
    // EOF while the close paren is still owed is a typed truncation.
    let mut truncated = session_over(b"* 1 FETCH (UID 101 BODY[] {5}\r\nhello\r\n");
    match truncated.read_until_tagged("a1") {
        Err(ImapError::Truncated(_)) => {}
        other => panic!("expected Truncated, got {other:?}"),
    }
}

#[test]
fn refusal_continuation_and_garbage_are_typed_errors() {
    let mut refuse = session_over(b"a1 NO LOGIN failed\r\n");
    match refuse.read_until_tagged("a1") {
        Err(ImapError::CommandRejected { status, .. }) => assert_eq!(status, "NO"),
        other => panic!("expected CommandRejected, got {other:?}"),
    }
    let mut continuation = session_over(b"+ ready for authentication data\r\n");
    match continuation.read_until_tagged("a1") {
        Err(ImapError::Protocol(_)) => {}
        other => panic!("expected Protocol, got {other:?}"),
    }
    let mut garbage = session_over(b"not an imap response\r\n");
    match garbage.read_until_tagged("a1") {
        Err(ImapError::Protocol(_)) => {}
        other => panic!("expected Protocol, got {other:?}"),
    }
}

#[test]
fn truncated_and_oversized_literals_error_without_panicking() {
    let mut truncated = session_over(b"* 1 FETCH (UID 1 BODY[] {100}\r\nshort");
    match truncated.read_until_tagged("a1") {
        Err(ImapError::Truncated(_)) => {}
        other => panic!("expected Truncated, got {other:?}"),
    }
    let mut oversized = session_over(
        format!("* 1 FETCH (UID 1 BODY[] {{{}}}\r\n", MAX_MESSAGE_BYTES + 1).as_bytes(),
    );
    match oversized.read_until_tagged("a1") {
        Err(ImapError::TooLarge { what, .. }) => assert_eq!(what, "literal"),
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

#[test]
fn search_criteria_escape_and_reject_injection() {
    assert_eq!(search_criteria(&SearchQuery::All).unwrap(), "ALL");
    assert_eq!(
        search_criteria(&SearchQuery::Since("01-Jan-2024")).unwrap(),
        "SINCE 01-Jan-2024"
    );
    assert_eq!(
        search_criteria(&SearchQuery::From("alice@example.com")).unwrap(),
        "FROM \"alice@example.com\""
    );
    assert_eq!(
        search_criteria(&SearchQuery::Subject("say \"hi\" \\now")).unwrap(),
        "SUBJECT \"say \\\"hi\\\" \\\\now\""
    );
    for bad in ["x\r\nSTORE 1 +FLAGS (\\Seen)", "x\nEXPUNGE", ""] {
        assert!(
            matches!(
                search_criteria(&SearchQuery::From(bad)),
                Err(ImapError::InvalidInput(_))
            ),
            "{bad:?} must be refused"
        );
    }
    assert!(matches!(
        search_criteria(&SearchQuery::Since("2024-Jan-01")),
        Err(ImapError::InvalidInput(_))
    ));
    assert!(matches!(
        search_criteria(&SearchQuery::Since("01-Jan-2024\r\nALL")),
        Err(ImapError::InvalidInput(_))
    ));
}

#[test]
fn search_criteria_date_range_forms_and_validation() {
    // Single keys, IMAP-faithful: SINCE is inclusive of its day, BEFORE
    // is exclusive of its day, ON is exactly its day (RFC 3501 §6.4.4;
    // the server compares INTERNALDATE calendar days).
    assert_eq!(
        search_criteria(&SearchQuery::Before("01-Feb-2024")).unwrap(),
        "BEFORE 01-Feb-2024"
    );
    assert_eq!(
        search_criteria(&SearchQuery::On("29-Feb-2024")).unwrap(),
        "ON 29-Feb-2024"
    );
    // The range form joins the bounds with the implicit AND (a space),
    // SINCE first.
    assert_eq!(
        search_criteria(&SearchQuery::DateRange {
            since: Some("01-Jan-2024"),
            before: Some("01-Feb-2024"),
        })
        .unwrap(),
        "SINCE 01-Jan-2024 BEFORE 01-Feb-2024"
    );
    assert_eq!(
        search_criteria(&SearchQuery::DateRange {
            since: Some("01-Jan-2024"),
            before: None,
        })
        .unwrap(),
        "SINCE 01-Jan-2024"
    );
    assert_eq!(
        search_criteria(&SearchQuery::DateRange {
            since: None,
            before: Some("01-Feb-2024"),
        })
        .unwrap(),
        "BEFORE 01-Feb-2024"
    );
    // Month names are case-insensitive on the wire.
    assert_eq!(
        search_criteria(&SearchQuery::On("01-jan-2024")).unwrap(),
        "ON 01-jan-2024"
    );
    // An empty range is refused locally rather than sent as a bare
    // `UID SEARCH `.
    assert!(matches!(
        search_criteria(&SearchQuery::DateRange {
            since: None,
            before: None,
        }),
        Err(ImapError::InvalidInput(_))
    ));
    // Impossible or malformed days never reach the wire, in any form.
    for bad in [
        "29-Feb-2023", // 2023 is not a leap year
        "31-Apr-2024",
        "00-Jan-2024",
        "32-Jan-2024",
        "01-Foo-2024",
        "1-Jan-2024",
        "01-Jan-24",
        "2024-01-01",
        "01-Jan-2024\r\nALL",
        "",
    ] {
        for query in [
            SearchQuery::Since(bad),
            SearchQuery::Before(bad),
            SearchQuery::On(bad),
            SearchQuery::DateRange {
                since: Some(bad),
                before: None,
            },
            SearchQuery::DateRange {
                since: None,
                before: Some(bad),
            },
        ] {
            assert!(
                matches!(search_criteria(&query), Err(ImapError::InvalidInput(_))),
                "{query:?} with {bad:?} must be refused"
            );
        }
    }
}

#[test]
fn search_criteria_text_keys_header_and_or() {
    // Every text key encodes exactly like FROM/SUBJECT: quoted, escaped.
    for (query, expected) in [
        (SearchQuery::To("bob@example.com"), "TO \"bob@example.com\""),
        (
            SearchQuery::Cc("carol@example.com"),
            "CC \"carol@example.com\"",
        ),
        (
            SearchQuery::Bcc("dave@example.com"),
            "BCC \"dave@example.com\"",
        ),
        (SearchQuery::Body("hello fixture"), "BODY \"hello fixture\""),
        (SearchQuery::Text("fixture"), "TEXT \"fixture\""),
    ] {
        assert_eq!(search_criteria(&query).unwrap(), expected, "{query:?}");
    }
    assert_eq!(
        search_criteria(&SearchQuery::Body("say \"hi\" \\now")).unwrap(),
        "BODY \"say \\\"hi\\\" \\\\now\""
    );
    // HEADER carries a bare field name and a quoted text.
    assert_eq!(
        search_criteria(&SearchQuery::Header("X-Custom-Tag", "v1")).unwrap(),
        "HEADER X-Custom-Tag \"v1\""
    );
    // A field name that is not a plain printable token is refused, as is
    // a bad text, before anything reaches the wire.
    for bad_field in [
        "",
        "X Custom",
        "X:Custom",
        "X\"Custom",
        "X\r\nSTORE 1",
        "X[0]",
    ] {
        assert!(
            matches!(
                search_criteria(&SearchQuery::Header(bad_field, "v")),
                Err(ImapError::InvalidInput(_))
            ),
            "{bad_field:?} must be refused"
        );
    }
    assert!(matches!(
        search_criteria(&SearchQuery::Header(&"X".repeat(257), "v")),
        Err(ImapError::InvalidInput(_))
    ));
    for bad_text in ["x\r\nSTORE 1 +FLAGS (\\Seen)", ""] {
        for query in [
            SearchQuery::To(bad_text),
            SearchQuery::Cc(bad_text),
            SearchQuery::Bcc(bad_text),
            SearchQuery::Body(bad_text),
            SearchQuery::Text(bad_text),
            SearchQuery::Header("X-Tag", bad_text),
        ] {
            assert!(
                matches!(search_criteria(&query), Err(ImapError::InvalidInput(_))),
                "{query:?} must be refused"
            );
        }
    }
    // OR folds pairwise with parentheses; one entry needs no wrapper.
    assert_eq!(
        search_criteria(&SearchQuery::Or(&[SearchQuery::From("alice")])).unwrap(),
        "FROM \"alice\""
    );
    assert_eq!(
        search_criteria(&SearchQuery::Or(&[
            SearchQuery::From("alice"),
            SearchQuery::To("bob"),
        ]))
        .unwrap(),
        "OR (FROM \"alice\") (TO \"bob\")"
    );
    assert_eq!(
        search_criteria(&SearchQuery::Or(&[
            SearchQuery::From("alice"),
            SearchQuery::To("bob"),
            SearchQuery::Subject("hi"),
        ]))
        .unwrap(),
        "OR (OR (FROM \"alice\") (TO \"bob\")) (SUBJECT \"hi\")"
    );
    // A nested OR and a date range compose through the same builder.
    assert_eq!(
        search_criteria(&SearchQuery::Or(&[
            SearchQuery::DateRange {
                since: Some("01-Jan-2024"),
                before: Some("01-Feb-2024"),
            },
            SearchQuery::Header("X-Tag", "v"),
        ]))
        .unwrap(),
        "OR (SINCE 01-Jan-2024 BEFORE 01-Feb-2024) (HEADER X-Tag \"v\")"
    );
    // Empty and over-cap disjunctions are refused locally.
    assert!(matches!(
        search_criteria(&SearchQuery::Or(&[])),
        Err(ImapError::InvalidInput(_))
    ));
    let too_many = vec![SearchQuery::All; MAX_OR_CRITERIA + 1];
    assert!(matches!(
        search_criteria(&SearchQuery::Or(&too_many)),
        Err(ImapError::InvalidInput(_))
    ));
    // An invalid member refuses the whole OR.
    assert!(matches!(
        search_criteria(&SearchQuery::Or(&[
            SearchQuery::All,
            SearchQuery::Body("x\r\nEXPUNGE"),
        ])),
        Err(ImapError::InvalidInput(_))
    ));
}

#[test]
fn credentials_and_mailboxes_reject_crlf() {
    assert!(validate_credential("user", "user name").is_ok());
    assert!(matches!(
        validate_credential("us\rer", "user name"),
        Err(ImapError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_credential("", "password"),
        Err(ImapError::InvalidInput(_))
    ));
    assert!(validate_mailbox("INBOX").is_ok());
    assert!(validate_mailbox("INBOX\r\nSELECT x").is_err());
    assert_eq!(quoted_or_bare("INBOX"), "INBOX");
    assert_eq!(quoted_or_bare("Sent Items"), "\"Sent Items\"");
    assert_eq!(quoted_or_bare("a\"b"), "\"a\\\"b\"");
}

/// The parser over truncated and random garbage: errors or nonsense
/// out, never a panic (the prototype's corpus, kept as a unit test).
#[test]
fn parser_survives_garbage() {
    let corpus: Vec<Vec<u8>> = vec![
        b"* 1 FETCH (BODY[] {100}\r\nshort".to_vec(),
        b"GARBAGE NOT IMAP\r\n".to_vec(),
        b"* OK hi\r\n* {99999999999999999999}\r\n".to_vec(),
        b"* 1 FETCH (BODY[] {99999999}\r\nx".to_vec(),
        b"\x00\xff\xfe random \x80\x81\r\n".to_vec(),
        Vec::new(),
        b"* SEARCH abc 999999999999999999999999999\r\n".to_vec(),
        b"* 18446744073709551616 EXISTS\r\n".to_vec(),
        b"a1 OK done\r\n".to_vec(),
        b"* 1 FETCH (UID 1 BODY[] {5}\r\nhello\r\n* 2 FETCH (UID 2 BODY[] {5}\r\nworld\r\n"
            .to_vec(),
    ];
    for data in &corpus {
        let mut session = session_over(data);
        let _ = session.greeting();
        let mut session = session_over(data);
        let _ = session.read_until_tagged("a1");
        let _ = parse_count("* 1 EXISTS", "EXISTS");
        let _ = parse_literal_len(&String::from_utf8_lossy(data));
    }
    // Deterministic pseudo-random garbage, no panic allowed.
    let mut state: u64 = 0x1234_5678_9abc_def0;
    let mut next_byte = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u8
    };
    for _ in 0..2000 {
        let length = (next_byte() as usize) % 300;
        let data: Vec<u8> = (0..length).map(|_| next_byte()).collect();
        let mut session = session_over(&data);
        let _ = session.greeting();
        let mut session = session_over(&data);
        let _ = session.read_until_tagged("a1");
    }
}
