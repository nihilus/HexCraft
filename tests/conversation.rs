//! Tests for the conversation-view reports (plain text and HTML).

use hexcraft::conversation::{
    ConversationMessage, ConversationThread, MAX_CONVERSATION_MESSAGES, render_html, render_text,
    thread_from_instagram, threads_from_ios_messages,
};
use hexcraft::mobile::{InstagramConversation, IosMessages};

fn sample_thread() -> ConversationThread {
    ConversationThread {
        title: "Alice\nChat".into(),
        participants: vec!["Alice".into(), "Bob".into()],
        messages: vec![
            ConversationMessage {
                timestamp_unix: Some(0),
                sender: "Alice".into(),
                outgoing: false,
                text: "line one\nline two\r\nline three\tend".into(),
                attachments: vec!["photo.jpg".into(), "note.txt".into()],
                reactions: vec!["Bob: \u{2764}".into()],
            },
            ConversationMessage {
                timestamp_unix: None,
                sender: "me".into(),
                outgoing: true,
                text: "Hi".into(),
                attachments: Vec::new(),
                reactions: Vec::new(),
            },
        ],
    }
}

#[test]
fn render_text_formats_thread_messages_and_extras() {
    let text = render_text(&[sample_thread()]);
    let expected = "Conversation: Alice Chat\n\
                    Participants: Alice, Bob\n\
                    Messages: 2\n\
                    [1970-01-01 00:00:00 UTC] Alice: line one line two  line three end\n\
                    \x20   attachment: photo.jpg\n\
                    \x20   attachment: note.txt\n\
                    \x20   reaction: Bob: \u{2764}\n\
                    [-] me: Hi\n\
                    \n";
    assert_eq!(text, expected);
    // Each message stays on its single header line; only attachments and
    // reactions introduce indented lines.
    assert_eq!(text.matches("\n[").count(), 2);
}

#[test]
fn render_text_uses_formatted_nonzero_timestamp() {
    let thread = ConversationThread {
        title: "Alice".into(),
        participants: Vec::new(),
        messages: vec![ConversationMessage {
            timestamp_unix: Some(1_705_314_780),
            sender: "Alice".into(),
            outgoing: false,
            text: "later".into(),
            attachments: Vec::new(),
            reactions: Vec::new(),
        }],
    };
    let text = render_text(&[thread]);
    assert_eq!(
        text,
        "Conversation: Alice\n\
         Messages: 1\n\
         [2024-01-15 10:33:00 UTC] Alice: later\n\
         \n"
    );
    assert!(!text.contains("Participants:"));
}

#[test]
fn render_text_empty_threads_is_empty() {
    assert_eq!(render_text(&[]), "");
}

#[test]
fn render_html_escapes_all_source_text_and_classes_messages() {
    let malicious = "<script>alert(\"x\")</script> & 'q'";
    let escaped = "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;q&#39;";
    let thread = ConversationThread {
        title: malicious.into(),
        participants: vec!["Alice".into(), "Bob".into()],
        messages: vec![
            ConversationMessage {
                timestamp_unix: Some(0),
                sender: malicious.into(),
                outgoing: false,
                text: malicious.into(),
                attachments: vec!["a&b.jpg".into()],
                reactions: vec!["Bob <3".into()],
            },
            ConversationMessage {
                timestamp_unix: None,
                sender: "me".into(),
                outgoing: true,
                text: "Outgoing message".into(),
                attachments: Vec::new(),
                reactions: Vec::new(),
            },
        ],
    };

    let html = render_html(&[thread]);
    assert!(html.starts_with("<!DOCTYPE html>\n"));
    assert!(html.ends_with("</body>\n</html>\n"));
    assert!(html.contains("<html lang=\"en\">"));
    assert!(html.contains("<title>Conversation view</title>"));
    assert!(html.contains("<section class=\"thread\">"));
    assert!(html.contains("<p class=\"participants\">Participants: Alice, Bob</p>"));
    assert!(html.contains("<p class=\"participants\">2 message(s)</p>"));

    assert!(!html.contains(malicious));
    assert!(!html.contains("<script>"));
    assert_eq!(html.matches(escaped).count(), 3);
    assert!(html.contains(&format!("<h2>{escaped}</h2>")));
    assert!(html.contains(&format!(
        "<div class=\"meta\">{escaped} &middot; 1970-01-01 00:00:00 UTC</div>"
    )));
    assert!(html.contains(&format!("<div class=\"body\">{escaped}</div>")));
    assert!(html.contains("<div class=\"extra\">Attachments: a&amp;b.jpg</div>"));
    assert!(html.contains("<div class=\"extra\">Reactions: Bob &lt;3</div>"));

    assert_eq!(html.matches("<div class=\"msg in\">").count(), 1);
    assert_eq!(html.matches("<div class=\"msg out\">").count(), 1);
    let incoming = html
        .find("<div class=\"msg in\">")
        .expect("incoming bubble");
    let outgoing = html
        .find("<div class=\"msg out\">")
        .expect("outgoing bubble");
    assert!(incoming < outgoing);
    assert!(html.contains("<div class=\"meta\">me &middot; -</div>"));
    assert!(html.contains("<div class=\"body\">Outgoing message</div>"));
}

#[test]
fn render_html_empty_threads_is_still_complete_document() {
    let html = render_html(&[]);
    assert!(html.starts_with("<!DOCTYPE html>\n"));
    assert!(html.ends_with("</body>\n</html>\n"));
    assert!(html.contains("<h1>Conversation view</h1>"));
    assert!(!html.contains("<section class=\"thread\">"));
}

const INSTAGRAM_SHARD: &str = r#"{
  "participants": [{"name": "Alice"}, {"name": "Bob"}],
  "title": "Alice",
  "thread_path": "inbox/alice_1",
  "messages": [
    {"sender_name": "Alice", "timestamp_ms": 1705314780000, "content": "Hi Bob"},
    {"sender_name": "Bob", "timestamp_ms": 1705314720000,
     "photos": [{"uri": "your_instagram_activity/messages/inbox/alice_1/photos/a.jpg"}],
     "reactions": [{"reaction": "\u2764", "actor": "Alice"}]}
  ]
}"#;

#[test]
fn thread_from_instagram_builds_ordered_thread_with_extras() {
    let conversation =
        InstagramConversation::parse(INSTAGRAM_SHARD.as_bytes()).expect("instagram shard parses");
    let thread = thread_from_instagram(&conversation);

    assert_eq!(thread.title, "Alice");
    assert_eq!(thread.participants, vec!["Alice", "Bob"]);
    assert_eq!(thread.messages.len(), 2);

    let photo = &thread.messages[0];
    assert_eq!(photo.timestamp_unix, Some(1_705_314_720));
    assert_eq!(photo.sender, "Bob");
    assert!(!photo.outgoing);
    assert_eq!(
        photo.text,
        "[photo] your_instagram_activity/messages/inbox/alice_1/photos/a.jpg"
    );
    assert_eq!(
        photo.attachments,
        vec!["photo: your_instagram_activity/messages/inbox/alice_1/photos/a.jpg"]
    );
    assert_eq!(photo.reactions, vec!["Alice: \u{2764}"]);

    let text = &thread.messages[1];
    assert_eq!(text.timestamp_unix, Some(1_705_314_780));
    assert_eq!(text.sender, "Alice");
    assert!(!text.outgoing);
    assert_eq!(text.text, "Hi Bob");
    assert!(text.attachments.is_empty());
    assert!(text.reactions.is_empty());

    let rendered = render_text(&[thread]);
    assert!(rendered.contains("Conversation: Alice\n"));
    assert!(rendered.contains("Participants: Alice, Bob\n"));
    assert!(rendered.contains("Messages: 2\n"));
    assert!(rendered.contains(
        "[2024-01-15 10:32:00 UTC] Bob: [photo] your_instagram_activity/messages/inbox/alice_1/photos/a.jpg\n"
    ));
    assert!(rendered.contains(
        "    attachment: photo: your_instagram_activity/messages/inbox/alice_1/photos/a.jpg\n"
    ));
    assert!(rendered.contains("    reaction: Alice: \u{2764}\n"));
    assert!(rendered.contains("[2024-01-15 10:33:00 UTC] Alice: Hi Bob\n"));
}

#[test]
fn threads_from_ios_messages_empty_input_is_empty() {
    assert!(threads_from_ios_messages(&IosMessages::default()).is_empty());
    assert_eq!(MAX_CONVERSATION_MESSAGES, 20_000);
}

#[test]
fn render_text_replaces_all_control_characters() {
    let thread = ConversationThread {
        title: "T\u{1b}[2J\u{0}".into(),
        participants: vec!["P\u{7}".into()],
        messages: vec![ConversationMessage {
            timestamp_unix: Some(0),
            sender: "S\u{1b}".into(),
            outgoing: false,
            text: "a\nb\r\nc\td\u{8}e\u{c}f\u{7f}g\u{85}h".into(),
            attachments: vec!["x\u{1b}y".into()],
            reactions: vec!["r\u{3}s".into()],
        }],
    };
    let text = render_text(&[thread]);
    assert!(
        !text.chars().any(|ch| ch.is_control() && ch != '\n'),
        "{text:?}"
    );
    assert!(text.contains("Conversation: T [2J \n"), "{text:?}");
    assert!(text.contains("Participants: P \n"), "{text:?}");
    assert!(
        text.contains("[1970-01-01 00:00:00 UTC] S : a b  c d e f g h\n"),
        "{text:?}"
    );
    assert!(text.contains("    attachment: x y\n"), "{text:?}");
    assert!(text.contains("    reaction: r s\n"), "{text:?}");
}

#[test]
fn render_html_replaces_non_whitespace_control_characters() {
    let thread = ConversationThread {
        title: "T\u{1b}[31m\u{0}".into(),
        participants: vec!["P\u{7}".into()],
        messages: vec![ConversationMessage {
            timestamp_unix: Some(0),
            sender: "S\u{1b}".into(),
            outgoing: false,
            text: "line1\nline2\tend\u{1b}\u{7f}\u{85}".into(),
            attachments: vec!["x\u{1b}y".into()],
            reactions: vec!["r\u{3}s".into()],
        }],
    };
    let html = render_html(&[thread]);
    assert!(
        !html
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')),
        "{html:?}"
    );
    assert!(html.contains("<h2>T [31m </h2>"), "{html}");
    assert!(html.contains("<p class=\"participants\">Participants: P </p>"));
    assert!(html.contains("<div class=\"meta\">S  &middot; 1970-01-01 00:00:00 UTC</div>"));
    assert!(html.contains("<div class=\"body\">line1\nline2\tend   </div>"));
    assert!(html.contains("<div class=\"extra\">Attachments: x y</div>"));
    assert!(html.contains("<div class=\"extra\">Reactions: r s</div>"));
}
