//! Conversation-view reports for parsed mobile chat data.
//!
//! Turns the readers in [`crate::mobile`] into an ordered, readable thread:
//! [`threads_from_ios_messages`] groups `sms.db` messages by counterpart,
//! [`thread_from_instagram`] wraps an Instagram export conversation, and
//! [`render_text`] / [`render_html`] render threads as a report. The HTML
//! output is one self-contained document with every source string escaped.

use crate::inspector::format_unix_time;
use crate::mobile::{InstagramConversation, IosMessages};

/// Most messages one thread includes in a conversation view.
pub const MAX_CONVERSATION_MESSAGES: usize = 20_000;

/// One message in a rendered conversation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConversationMessage {
    /// Unix seconds, when the source carried a date.
    pub timestamp_unix: Option<i64>,
    /// Display name of the sender; `"me"` when the device owner sent it.
    pub sender: String,
    /// Whether the device owner sent the message.
    pub outgoing: bool,
    /// Message text; empty when the message carried none.
    pub text: String,
    /// Attachment names or references, in source order.
    pub attachments: Vec<String>,
    /// Reaction summaries, in source order.
    pub reactions: Vec<String>,
}

/// One conversation thread.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConversationThread {
    /// Thread title (the counterpart for `sms.db`, the export title for
    /// Instagram).
    pub title: String,
    /// Participant names, in source order.
    pub participants: Vec<String>,
    /// Messages in date order, at most [`MAX_CONVERSATION_MESSAGES`].
    pub messages: Vec<ConversationMessage>,
}

/// Group `sms.db` messages into one thread per counterpart, sorted by
/// counterpart name; each thread's messages are in date order.
pub fn threads_from_ios_messages(messages: &IosMessages) -> Vec<ConversationThread> {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<String, Vec<ConversationMessage>> = BTreeMap::new();
    for message in messages.messages() {
        let counterpart = message.counterpart();
        let attachments = message
            .attachments
            .iter()
            .map(|attachment| {
                attachment
                    .transfer_name
                    .clone()
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| attachment.filename.clone())
            })
            .collect();
        groups
            .entry(counterpart.clone())
            .or_default()
            .push(ConversationMessage {
                timestamp_unix: message.date_unix,
                sender: if message.is_from_me {
                    "me".to_string()
                } else {
                    counterpart
                },
                outgoing: message.is_from_me,
                text: message.text.clone().unwrap_or_default(),
                attachments,
                reactions: Vec::new(),
            });
    }
    groups
        .into_iter()
        .map(|(counterpart, mut messages)| {
            messages.sort_by_key(|message| message.timestamp_unix.unwrap_or(i64::MAX));
            messages.truncate(MAX_CONVERSATION_MESSAGES);
            ConversationThread {
                participants: vec![counterpart.clone()],
                title: counterpart,
                messages,
            }
        })
        .collect()
}

/// Wrap an Instagram export conversation as one thread.
pub fn thread_from_instagram(conversation: &InstagramConversation) -> ConversationThread {
    let title = conversation
        .title
        .clone()
        .filter(|title| !title.is_empty())
        .or_else(|| {
            conversation
                .thread_path
                .clone()
                .filter(|path| !path.is_empty())
        })
        .unwrap_or_else(|| "Instagram conversation".to_string());
    let mut messages: Vec<ConversationMessage> = conversation
        .messages
        .iter()
        .map(|message| ConversationMessage {
            timestamp_unix: message.date_unix,
            sender: message.sender(),
            outgoing: false,
            text: message.body_text(),
            attachments: message
                .attachment_refs()
                .into_iter()
                .map(|(kind, uri)| format!("{kind}: {uri}"))
                .collect(),
            reactions: message
                .reactions
                .iter()
                .map(|reaction| {
                    format!(
                        "{}: {}",
                        reaction.actor.as_deref().unwrap_or("someone"),
                        reaction.reaction.as_deref().unwrap_or("?")
                    )
                })
                .collect(),
        })
        .collect();
    messages.sort_by_key(|message| message.timestamp_unix.unwrap_or(i64::MAX));
    messages.truncate(MAX_CONVERSATION_MESSAGES);
    ConversationThread {
        title,
        participants: conversation.participants.clone(),
        messages,
    }
}

/// Render threads as a plain-text conversation view.
pub fn render_text(threads: &[ConversationThread]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for thread in threads {
        let _ = writeln!(out, "Conversation: {}", one_line(&thread.title));
        if !thread.participants.is_empty() {
            let names: Vec<String> = thread
                .participants
                .iter()
                .map(|name| one_line(name))
                .collect();
            let _ = writeln!(out, "Participants: {}", names.join(", "));
        }
        let _ = writeln!(out, "Messages: {}", thread.messages.len());
        for message in &thread.messages {
            let stamp = message
                .timestamp_unix
                .map(format_unix_time)
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "[{stamp}] {}: {}",
                one_line(&message.sender),
                one_line(&message.text)
            );
            for attachment in &message.attachments {
                let _ = writeln!(out, "    attachment: {}", one_line(attachment));
            }
            for reaction in &message.reactions {
                let _ = writeln!(out, "    reaction: {}", one_line(reaction));
            }
        }
        out.push('\n');
    }
    out
}

/// Render threads as one self-contained HTML conversation-view document.
pub fn render_html(threads: &[ConversationThread]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    out.push_str(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>Conversation view</title>\n<style>\n\
         body{font:14px/1.45 system-ui,sans-serif;margin:1.5rem;background:#f5f5f7;color:#1d1d1f}\n\
         h1{font-size:1.3rem}h2{font-size:1.1rem;margin-top:2rem}\n\
         .participants{color:#555;margin:.25rem 0 1rem}\n\
         .msg{max-width:70%;padding:.4rem .7rem;margin:.35rem 0;border-radius:12px;background:#fff;border:1px solid #ddd}\n\
         .msg.out{margin-left:auto;background:#dbeafe;border-color:#93c5fd}\n\
         .meta{font-size:.78rem;color:#666}.body{white-space:pre-wrap;overflow-wrap:anywhere}\n\
         .extra{font-size:.8rem;color:#444;margin-top:.2rem}\n\
         </style>\n</head>\n<body>\n<h1>Conversation view</h1>\n",
    );
    for thread in threads {
        let _ = writeln!(out, "<section class=\"thread\">");
        let _ = writeln!(out, "<h2>{}</h2>", escape_html(&thread.title));
        if !thread.participants.is_empty() {
            let names: Vec<String> = thread
                .participants
                .iter()
                .map(|name| escape_html(name))
                .collect();
            let _ = writeln!(
                out,
                "<p class=\"participants\">Participants: {}</p>",
                names.join(", ")
            );
        }
        let _ = writeln!(
            out,
            "<p class=\"participants\">{} message(s)</p>",
            thread.messages.len()
        );
        for message in &thread.messages {
            let class = if message.outgoing {
                "msg out"
            } else {
                "msg in"
            };
            let stamp = message
                .timestamp_unix
                .map(format_unix_time)
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(out, "<div class=\"{class}\">");
            let _ = writeln!(
                out,
                "<div class=\"meta\">{} &middot; {}</div>",
                escape_html(&message.sender),
                escape_html(&stamp)
            );
            let _ = writeln!(
                out,
                "<div class=\"body\">{}</div>",
                escape_html(&message.text)
            );
            if !message.attachments.is_empty() {
                let items: Vec<String> = message
                    .attachments
                    .iter()
                    .map(|attachment| escape_html(attachment))
                    .collect();
                let _ = writeln!(
                    out,
                    "<div class=\"extra\">Attachments: {}</div>",
                    items.join(", ")
                );
            }
            if !message.reactions.is_empty() {
                let items: Vec<String> = message
                    .reactions
                    .iter()
                    .map(|reaction| escape_html(reaction))
                    .collect();
                let _ = writeln!(
                    out,
                    "<div class=\"extra\">Reactions: {}</div>",
                    items.join(", ")
                );
            }
            out.push_str("</div>\n");
        }
        out.push_str("</section>\n");
    }
    out.push_str("</body>\n</html>\n");
    out
}

/// Replace control characters with spaces so one text report line cannot
/// be broken or rewritten by terminal control sequences.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

/// Escape text for HTML element content and attribute values, replacing
/// control characters that are not HTML whitespace so the document remains
/// well-formed.
fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\t' | '\n' | '\r' => out.push(ch),
            ch if ch.is_control() => out.push(' '),
            other => out.push(other),
        }
    }
    out
}
