//! Raw RFC 5322 mail, as IMAP hands it over, turned into the app's model the same way
//! `gmail.rs` turns Gmail's JSON into it.
//!
//! Security notes:
//! - Every byte here came from a stranger. Nothing panics, bodies are capped and file
//!   names are made safe before anything else sees them.
//! - HTML only ever goes to `html` (shown in the locked-down web view) or through the
//!   converters to text and blocks. Nothing is fetched.

use std::borrow::Cow;
use std::collections::HashMap;

use crate::contain::contained;
use base64::Engine as _;
use mail_parser::{
    AddressList, Charset, Encoding, Mailbox, MessageParser, MessagePart, PartKind, TextList,
};

use crate::mail::{
    self, Attachment, Draft, MAX_BODY_CHARS, Message, Person, ReplyTo, clean_header, is_address,
    is_message_id, paragraphs, safe_file_name, split_quote, unsubscribe_link,
};

type Parsed<'a> = mail_parser::Message<'a>;

/// Larger HTML bodies stay in the native reader only, as with Gmail.
pub(crate) const MAX_HTML_BYTES: usize = 2 * 1024 * 1024;
/// The most that images embedded in a message (`cid:` links) may add to its HTML, counted
/// per link as written: a link repeated a thousand times costs a thousand copies.
pub(crate) const INLINE_IMAGE_BUDGET: usize = 4 * 1024 * 1024;
const SNIPPET_CHARS: usize = 200;
/// A list row needs the first and the latest few, not a whole long chain.
const MAX_REFERENCES: usize = 200;

/// The headers a thread and its list row are built from.
pub struct Headers {
    /// In angle brackets; empty when missing or malformed.
    pub message_id: String,
    pub in_reply_to: Option<String>,
    /// Oldest first, each in angle brackets.
    pub references: Vec<String>,
    pub from: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub subject: String,
    pub timestamp_ms: i64,
    /// The topmost Authentication-Results, the receiving server's (`mail::dmarc_domain`).
    pub authentication: String,
}

/// One whole message. `message_key` is the backend's id for it, carried by its attachments.
pub fn message(raw: &[u8], message_key: &str) -> Option<Message> {
    contained(|| read_message(raw, message_key)).flatten()
}

fn read_message(raw: &[u8], message_key: &str) -> Option<Message> {
    let parsed = parse(raw)?;
    let from = from_of(&parsed);
    let to = people_of(parsed.all_to());
    let cc = people_of(parsed.all_cc());
    let body = Body::of(&parsed);
    let blocks = body.blocks();
    let mut html = body.html();
    // Images embedded in the message itself are inlined as data URLs, so the original
    // view can show them without any network access.
    if let Some(html) = html.as_mut()
        && let Some(inlined) = inline_images(html, &parsed)
    {
        *html = inlined;
    }
    Some(Message {
        sender: sender_of(&from),
        address: from.address.clone(),
        from,
        others: to.iter().chain(&cc).map(|p| p.address.clone()).collect(),
        to,
        cc,
        reply_to: people_of(parsed.reply_to()).into_iter().next(),
        attachments: attachments(&parsed, message_key),
        unsubscribe: parsed
            .headers()
            .get("List-Unsubscribe")
            .and_then(|header| std::str::from_utf8(header.raw_value()).ok())
            .and_then(unsubscribe_link),
        message_id: message_id(&parsed),
        // HTML is read through the blocks: the text converter marks up bold and links.
        snippet: match &body.plain {
            Some(text) => preview(text),
            None => preview(&blocks_text(&blocks)),
        },
        timestamp_ms: timestamp_ms(&parsed),
        blocks,
        html,
        // Any server can write this header, and these servers are not known to put their
        // own above it (see `authentication`).
        auth: crate::authentication::Auth::Unknown,
    })
}

/// The decoded bytes of one attachment, by the id `message` gave it.
pub fn attachment(raw: &[u8], attachment_id: &str) -> Option<Vec<u8>> {
    contained(|| read_attachment(raw, attachment_id)).flatten()
}

fn read_attachment(raw: &[u8], attachment_id: &str) -> Option<Vec<u8>> {
    if attachment_id.is_empty()
        || attachment_id.len() > 9
        || !attachment_id.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let index: usize = attachment_id.parse().ok()?;
    let parsed = parse(raw)?;
    let part = parsed.root().parts().nth(index)?;
    is_attachment(&part).then(|| part.decoded().into_owned())
}

/// A saved draft, ready for editing.
pub fn draft(raw: &[u8], draft_id: &str, message_key: &str, thread_id: &str) -> Option<Draft> {
    contained(|| read_draft(raw, draft_id, message_key, thread_id)).flatten()
}

fn read_draft(raw: &[u8], draft_id: &str, message_key: &str, thread_id: &str) -> Option<Draft> {
    let parsed = parse(raw)?;
    let body = Body::of(&parsed);
    let (text, quoted) = split_quote(&body.text());
    let in_reply_to = ids(parsed.in_reply_to()).into_iter().next();
    Some(Draft {
        id: draft_id.to_string(),
        to: address_text(parsed.all_to()),
        cc: address_text(parsed.all_cc()),
        bcc: address_text(parsed.all_bcc()),
        attachments: attachments(&parsed, message_key),
        subject: parsed.subject().map(clean_header).unwrap_or_default(),
        body: text,
        quoted,
        html: body.html(),
        reply: in_reply_to.map(|message_id| ReplyTo {
            thread_id: thread_id.to_string(),
            message_id,
        }),
    })
}

/// Reads a header block alone (what `BODY.PEEK[HEADER.FIELDS (...)]` returns).
pub fn headers(raw_header_bytes: &[u8]) -> Option<Headers> {
    contained(|| read_headers(raw_header_bytes)).flatten()
}

fn read_headers(raw_header_bytes: &[u8]) -> Option<Headers> {
    let parsed = MessageParser::default().parse_headers(raw_header_bytes)?;
    if parsed.headers().is_empty() {
        return None;
    }
    let mut references = ids(parsed.references());
    if references.len() > MAX_REFERENCES {
        // The first names the thread's root; the last are the closest.
        let tail = references.split_off(references.len() - (MAX_REFERENCES - 1));
        references.truncate(1);
        references.extend(tail);
    }
    Some(Headers {
        message_id: message_id(&parsed),
        in_reply_to: ids(parsed.in_reply_to()).into_iter().next(),
        references,
        from: from_of(&parsed),
        to: people_of(parsed.all_to()),
        cc: people_of(parsed.all_cc()),
        subject: parsed.subject().map(mail::shown_header).unwrap_or_default(),
        timestamp_ms: timestamp_ms(&parsed),
        // The first in the block, the topmost: `get` would give the last one, which the
        // sender could have written.
        authentication: parsed
            .headers()
            .all("Authentication-Results")
            .next()
            .map(|header| {
                String::from_utf8_lossy(header.raw_value())
                    .trim()
                    .to_string()
            })
            .unwrap_or_default(),
    })
}

/// A short preview from the start of a message, which may be cut off anywhere.
pub fn snippet(partial_raw: &[u8]) -> String {
    contained(|| read_snippet(partial_raw)).unwrap_or_default()
}

fn read_snippet(partial_raw: &[u8]) -> String {
    let Some(parsed) = parse(partial_raw) else {
        return String::new();
    };
    // A part cut off by the end of the input still counts, wherever the body lists put it:
    // the first plain text, else the first HTML.
    let mut html = None;
    for part in parsed.root().parts() {
        if is_attachment(&part) {
            continue;
        }
        let Some(text) = cut_text(&part) else {
            continue;
        };
        if matches!(part.kind(), PartKind::Html) {
            html.get_or_insert(text);
        } else if part.content_type().is_none() || part.is_content_type("text", "plain") {
            return preview(&text);
        }
    }
    html.map(|html| {
        // A tag cut in half would show as text.
        let html = prefix(&html, MAX_HTML_BYTES);
        let html = match html.rfind('<') {
            Some(at) if !html.get(at..).unwrap_or_default().contains('>') => {
                html.get(..at).unwrap_or_default()
            }
            _ => html,
        };
        preview(&blocks_text(&crate::rich::from_html(html)))
    })
    .unwrap_or_default()
}

/// A text part's text, which the end of the input may have cut anywhere.
fn cut_text(part: &MessagePart) -> Option<String> {
    let text = match part.encoding() {
        Encoding::QuotedPrintable if part.is_text() => {
            // An escape cut in half would show as text.
            let raw = part.raw_body();
            let end = raw
                .iter()
                .rposition(|&b| b == b'=')
                .filter(|&at| raw.len() - at < 3)
                .unwrap_or(raw.len());
            let bytes = Encoding::QuotedPrintable.decode(raw.get(..end)?);
            charset_of(part).decode(&bytes).into_owned()
        }
        _ => part.text()?.into_owned(),
    };
    // A character cut in half at the end.
    Some(text.trim_end_matches('\u{fffd}').to_string())
}

fn charset_of(part: &MessagePart) -> Charset {
    part.content_type()
        .and_then(|ct| ct.attribute("charset"))
        .and_then(|label| Charset::from_label(label.as_bytes()))
        .unwrap_or_default()
}

// ------------------------------------------------------------------ parsing

fn parse(raw: &[u8]) -> Option<Parsed<'_>> {
    MessageParser::default().parse(raw)
}

/// Message-IDs in a header, each in angle brackets; malformed ones are dropped.
fn ids(list: Option<TextList>) -> Vec<String> {
    list.iter()
        .flat_map(|list| list.iter())
        .map(|id| id.trim().trim_start_matches('<').trim_end_matches('>'))
        .filter(|id| !id.is_empty())
        .map(|id| format!("<{id}>"))
        .filter(|id| is_message_id(id))
        .collect()
}

fn message_id(parsed: &Parsed) -> String {
    let list = parsed
        .headers()
        .value("Message-ID")
        .and_then(|value| value.as_text_list());
    ids(list).into_iter().next().unwrap_or_default()
}

fn timestamp_ms(parsed: &Parsed) -> i64 {
    parsed
        .date()
        .filter(|date| date.is_valid())
        .map(|date| date.to_timestamp().saturating_mul(1000))
        .unwrap_or(0)
}

fn person_of(mailbox: Mailbox) -> Person {
    let address = mailbox.address().map(clean_header).unwrap_or_default();
    let name = mailbox
        .name()
        .map(|name| mail::shown_header(name.trim_matches('"').trim()))
        .unwrap_or_default();
    let name = if name == address { String::new() } else { name };
    Person { name, address }
}

/// Everyone in some address headers who has a valid address, groups opened.
fn people_of<'a>(lists: impl IntoIterator<Item = AddressList<'a>>) -> Vec<Person> {
    lists
        .into_iter()
        .flat_map(|list| list.mailboxes())
        .map(person_of)
        .filter(|p| is_address(&p.address))
        .collect()
}

/// The sender as written, even when its address is not one the app could answer.
fn from_of(parsed: &Parsed) -> Person {
    parsed
        .from()
        .and_then(|from| from.first())
        .map(person_of)
        .unwrap_or_default()
}

/// What `mail::sender_name` gives for a From header.
fn sender_of(from: &Person) -> String {
    match from.label() {
        "" => "Unknown sender".to_string(),
        label => label.to_string(),
    }
}

/// An address list as the composer's fields take it. A name that could split the list
/// or break the address is left out.
fn address_text<'a>(lists: impl IntoIterator<Item = AddressList<'a>>) -> String {
    people_of(lists)
        .into_iter()
        .map(|p| {
            if p.name.is_empty() || p.name.contains([',', ';', '<', '>', '"']) {
                p.address
            } else {
                format!("{} <{}>", p.name, p.address)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// At most `max` bytes of `text`, cut at a character boundary.
pub(crate) fn prefix(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

/// A message's first plain text and first HTML, each decoded once.
struct Body<'a> {
    plain: Option<Cow<'a, str>>,
    /// Never more than a few bytes past `MAX_HTML_BYTES`: a larger body is only read
    /// as far as the reader goes.
    html: Option<Cow<'a, str>>,
}

impl<'a> Body<'a> {
    fn of(parsed: &'a Parsed) -> Self {
        let plain = parsed
            .text_body()
            .find(|part| matches!(part.kind(), PartKind::Text))
            .and_then(|part| part.text());
        // A character is at most 4 bytes, so a prefix this long is past the limit exactly
        // when the whole body is.
        let html = parsed
            .html_body()
            .find(|part| matches!(part.kind(), PartKind::Html))
            .and_then(|part| part.text_prefix_bytes(MAX_HTML_BYTES + 4));
        Body { plain, html }
    }

    /// The HTML, unless it is too large for the web view.
    fn html(&self) -> Option<String> {
        self.html
            .as_deref()
            .filter(|html| html.len() <= MAX_HTML_BYTES)
            .map(str::to_string)
    }

    fn html_head(&self) -> Option<&str> {
        self.html
            .as_deref()
            .map(|html| prefix(html, MAX_HTML_BYTES))
    }

    /// Prefers the plain-text alternative; otherwise converts HTML to text.
    fn text(&self) -> String {
        match (&self.plain, self.html_head()) {
            (Some(text), _) => text.to_string(),
            (None, Some(html)) => crate::rich::text_of_html(html),
            (None, None) => String::new(),
        }
    }

    /// The message as styled blocks: the HTML alternative when it has one (it carries
    /// the formatting), otherwise the plain text.
    fn blocks(&self) -> Vec<crate::rich::Block> {
        if let Some(html) = self.html_head() {
            let blocks = crate::rich::from_html(html);
            if !blocks.is_empty() {
                return blocks;
            }
        }
        crate::rich::from_text(paragraphs(&self.text()))
    }
}

fn blocks_text(blocks: &[crate::rich::Block]) -> String {
    blocks
        .iter()
        .map(|block| block.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

/// About 200 characters of text on one line, without invisible padding.
fn preview(text: &str) -> String {
    let start: String = text.chars().take(MAX_BODY_CHARS).collect();
    start
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|&c| {
            !c.is_control() && !mail::hides_text(c) && !matches!(c, '\u{200c}' | '\u{34f}')
        })
        .take(SNIPPET_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

// ------------------------------------------------------------------ attachments

/// A real attachment has a file name. Images embedded in the body (inline, with a
/// Content-ID) are left out, as `gmail.rs` decides.
fn is_attachment(part: &MessagePart) -> bool {
    if part.is_multipart() {
        return false;
    }
    if part
        .attachment_name()
        .is_none_or(|name| name.trim().is_empty())
    {
        return false;
    }
    let inline = part
        .content_disposition()
        .is_some_and(|d| d.ctype().eq_ignore_ascii_case("inline"));
    !(inline && part.content_id().is_some())
}

/// A part's content type, when it looks like one; else one guessed from the file name.
fn mime_of(part: &MessagePart, name: &str) -> String {
    let declared = part.content_type().map(|ct| {
        let subtype = ct.subtype().unwrap_or_default();
        format!("{}/{subtype}", ct.ctype()).to_ascii_lowercase()
    });
    match declared {
        Some(mime)
            if mime.len() < 100
                && !mime.ends_with('/')
                && mime
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "/.+-".contains(c)) =>
        {
            mime
        }
        _ => mail::mime_for(name).to_string(),
    }
}

/// One entry per attachment. Its id is the part's place among the message's own parts
/// (those of a forwarded message not counted), which saved drafts and queued mail keep.
fn attachments(parsed: &Parsed, message_key: &str) -> Vec<Attachment> {
    parsed
        .root()
        .parts()
        .enumerate()
        .filter(|(_, part)| is_attachment(part))
        .map(|(index, part)| {
            let name = safe_file_name(part.attachment_name().unwrap_or_default());
            Attachment {
                message_id: message_key.to_string(),
                attachment_id: index.to_string(),
                mime: mime_of(&part, &name),
                name,
                size: part.decoded_len() as u64,
            }
        })
        .collect()
}

/// `html` with its `cid:` image links replaced by the images among the message's parts.
fn inline_images(html: &str, parsed: &Parsed) -> Option<String> {
    let mut images: HashMap<String, (String, MessagePart)> = HashMap::new();
    for part in parsed.root().parts() {
        if !matches!(part.kind(), PartKind::Binary | PartKind::InlineBinary) {
            continue;
        }
        let Some(cid) = part.content_id().and_then(content_id) else {
            continue;
        };
        let mime = mime_of(&part, "");
        if is_inline_image(&mime) {
            images.entry(cid).or_insert((mime, part));
        }
    }
    inline_cid_images(html, &images, |_, (mime, part), room| {
        // Measured before it is decoded, so an image that cannot fit costs nothing.
        if base64_len(part.decoded_len()) > room {
            return None;
        }
        Some(Embedded {
            mime: mime.clone(),
            bytes: part.decoded(),
        })
    })
}

/// A Content-ID header's value without its angle brackets, when there is one.
pub(crate) fn content_id(header: &str) -> Option<String> {
    Some(header.trim().trim_matches(['<', '>']).to_string()).filter(|cid| !cid.is_empty())
}

/// Image types a web view shows from a data URL.
pub(crate) fn is_inline_image(mime: &str) -> bool {
    matches!(
        mime,
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    )
}

/// An image embedded in a message, for a `cid:` link.
pub(crate) struct Embedded<'a> {
    pub mime: String,
    pub bytes: Cow<'a, [u8]>,
}

/// `html` with each `cid:` link whose whole id names one of `images` replaced by that image
/// as a data URL, or `None` when nothing was replaced. `load` is asked at most once per
/// image, with the room left (in data URL bytes, so it can refuse before fetching what
/// could not fit). The copies together add at most `INLINE_IMAGE_BUDGET` bytes; links past
/// that are left as they are.
pub(crate) fn inline_cid_images<'a, T>(
    html: &str,
    images: &'a HashMap<String, T>,
    mut load: impl FnMut(&'a str, &'a T, usize) -> Option<Embedded<'a>>,
) -> Option<String> {
    const SCHEME: &[u8] = b"cid:";
    if images.is_empty() {
        return None;
    }
    let bytes = html.as_bytes();
    let mut urls: HashMap<&str, Option<String>> = HashMap::new();
    let mut out = String::new();
    let mut copied = 0;
    let mut room = INLINE_IMAGE_BUDGET;
    let mut at = 0;
    while let Some(found) = bytes[at..]
        .windows(SCHEME.len())
        .position(|w| w.eq_ignore_ascii_case(SCHEME))
    {
        let link = at + found;
        let start = link + SCHEME.len();
        let end = html[start..]
            .find(ends_cid)
            .map_or(html.len(), |len| start + len);
        at = start;
        if link > 0 && bytes[link - 1].is_ascii_alphanumeric() {
            continue;
        }
        let Some((cid, image)) = images.get_key_value(&html[start..end]) else {
            continue;
        };
        let url = urls.entry(cid.as_str()).or_insert_with(|| {
            load(cid, image, room).map(|image| {
                format!(
                    "data:{};base64,{}",
                    image.mime,
                    base64::engine::general_purpose::STANDARD.encode(&image.bytes)
                )
            })
        });
        let Some(left) = url.as_ref().and_then(|url| room.checked_sub(url.len())) else {
            // Too large for what is left: not kept, as no later link can take it either.
            *url = None;
            continue;
        };
        room = left;
        out.push_str(&html[copied..link]);
        out.push_str(url.as_deref().unwrap_or_default());
        copied = end;
        at = end;
    }
    if copied == 0 {
        return None;
    }
    out.push_str(&html[copied..]);
    Some(out)
}

/// How long `bytes` bytes are in a data URL (base64, with its prefix).
pub(crate) fn base64_len(bytes: usize) -> usize {
    bytes.div_ceil(3).saturating_mul(4) + "data:image/webp;base64,".len()
}

/// Where a `cid:` link's id ends: at what ends an attribute value, a tag or a CSS `url()`.
fn ends_cid(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '\\' | '&')
}

#[cfg(test)]
mod corpus;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_topmost_authentication_results_is_kept() {
        let raw = b"Authentication-Results: mx.google.com; dmarc=pass header.from=shop.com\r\nAuthentication-Results: evil.example; dmarc=pass header.from=bank.com\r\nFrom: Shop <hi@shop.com>\r\nSubject: Hi\r\n\r\n";
        let headers = headers(raw).unwrap();
        assert_eq!(
            headers.authentication,
            "mx.google.com; dmarc=pass header.from=shop.com"
        );
        assert_eq!(
            crate::mail::dmarc_domain(&headers.authentication, &headers.from.address),
            Some("shop.com".into())
        );
    }

    fn crlf(text: &str) -> Vec<u8> {
        text.replace('\n', "\r\n").into_bytes()
    }

    /// The size of the GCD worker threads GPUI's background executor runs on.
    const SMALL_STACK: usize = 512 * 1024;

    /// An HTML-only message the reader hides (it is all quoted), nested `depth` deep.
    fn hostile_nesting(depth: usize) -> Vec<u8> {
        format!(
            "From: a@example.com\r\nSubject: deep\r\nContent-Type: text/html\r\n\r\n\
             <table><tr><td><div class=\"gmail_quote\">{}x",
            "<div>".repeat(depth)
        )
        .into_bytes()
    }

    fn read_on_a_small_stack(raw: Vec<u8>) -> Message {
        std::thread::Builder::new()
            .stack_size(SMALL_STACK)
            .spawn(move || message(&raw, "1"))
            .unwrap()
            .join()
            .expect("reading the message overflowed its stack")
            .unwrap()
    }

    #[test]
    fn deeply_nested_html_only_mail_is_read_on_a_small_stack() {
        let read = read_on_a_small_stack(hostile_nesting(1_900));
        assert_eq!(read.blocks[0].text, "x");
    }

    #[test]
    fn nesting_past_what_any_mail_needs_is_cut_rather_than_parsed() {
        // The audit's message: parsing it whole takes the parser hours.
        read_on_a_small_stack(hostile_nesting(300_000));
    }

    fn html_message(html: &str) -> Message {
        let raw =
            format!("From: a@example.com\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}");
        message(raw.as_bytes(), "1").unwrap()
    }

    #[test]
    fn html_at_the_size_limit_goes_to_the_web_view() {
        let html = format!("{}é", "a".repeat(MAX_HTML_BYTES - 2));
        assert_eq!(
            html_message(&html).html.map(|h| h.len()),
            Some(MAX_HTML_BYTES)
        );
    }

    #[test]
    fn html_a_character_past_the_size_limit_stays_in_the_native_reader() {
        let html = format!("{}€", "a".repeat(MAX_HTML_BYTES));
        let read = html_message(&html);
        assert!(read.html.is_none() && !read.blocks.is_empty());
    }

    #[test]
    fn multiparts_nested_past_the_parsers_limit_are_cut_rather_than_opened() {
        let mut raw = String::from("From: a@example.com\r\n");
        for level in 0..100_000 {
            raw += &format!(
                "Content-Type: multipart/mixed; boundary=\"d{level}\"\r\n\r\n--d{level}\r\n"
            );
        }
        raw += "Content-Type: text/plain\r\n\r\nx\r\n";
        let read = read_on_a_small_stack(raw.into_bytes());
        assert!(read.blocks.is_empty() && read.attachments.is_empty());
    }

    #[test]
    fn a_huge_subject_and_name_are_capped_and_cleaned() {
        let raw = format!(
            "From: \"{}\u{202E}x\" <a@example.com>\r\nSubject: {}\u{2066}\r\n\r\n",
            "n".repeat(5_000),
            "s ".repeat(100_000)
        );
        let headers = headers(raw.as_bytes()).unwrap();
        assert!(headers.subject.chars().count() <= 1_000);
        assert!(headers.from.name.chars().count() <= 1_000);
        assert!(!headers.subject.contains('\u{2066}') && !headers.from.name.contains('\u{202E}'));
    }

    #[test]
    fn plain_text_message() {
        let raw = crlf(
            "From: \"Ana Lima\" <ana@example.com>\n\
             To: Luan <luan@example.com>, bob@example.com, not-an-address\n\
             Cc: Cy <cy@example.org>\n\
             Reply-To: lists@example.com\n\
             Subject: Trip\n\
             Date: Tue, 14 Nov 2023 22:13:20 +0000\n\
             Message-ID: <abc.123@example.com>\n\
             List-Unsubscribe: <mailto:leave@example.com>, <https://example.com/u?x=1>\n\
             \n\
             Hi there,\n\
             \n\
             See   you\tsoon.\n\
             \n\
             On Mon, Nov 13 Luan wrote:\n\
             > earlier\n",
        );
        let m = message(&raw, "42").unwrap();
        assert_eq!(m.from.name, "Ana Lima");
        assert_eq!(
            (m.address.as_str(), m.sender.as_str()),
            ("ana@example.com", "Ana Lima")
        );
        assert_eq!(m.to.len(), 2);
        assert_eq!(m.to[0].name, "Luan");
        assert_eq!(
            m.to[1],
            Person {
                name: String::new(),
                address: "bob@example.com".into()
            }
        );
        assert_eq!(
            m.others,
            ["luan@example.com", "bob@example.com", "cy@example.org"]
        );
        assert_eq!(m.reply_to.unwrap().address, "lists@example.com");
        assert_eq!(m.message_id, "<abc.123@example.com>");
        assert_eq!(m.timestamp_ms, 1_700_000_000_000);
        assert_eq!(m.unsubscribe.as_deref(), Some("https://example.com/u?x=1"));
        assert!(m.snippet.starts_with("Hi there, See you soon. On Mon"));
        assert!(m.html.is_none() && m.attachments.is_empty());
        let texts: Vec<&str> = m.blocks.iter().map(|b| b.text.as_str()).collect();
        assert!(texts.iter().any(|t| t.contains("See   you")));
        assert!(!texts.iter().any(|t| t.contains("earlier")));
    }

    #[test]
    fn multipart_alternative_prefers_html_blocks_and_plain_snippet() {
        let raw = crlf(
            "From: ana@example.com\n\
             Subject: Alt\n\
             MIME-Version: 1.0\n\
             Content-Type: multipart/alternative; boundary=\"b1\"\n\
             \n\
             --b1\n\
             Content-Type: text/plain; charset=utf-8\n\
             \n\
             Plain version\n\
             --b1\n\
             Content-Type: text/html; charset=utf-8\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             PHA+PGI+Qm9sZDwvYj4gdmVyc2lvbjwvcD4=\n\
             --b1--\n",
        );
        let m = message(&raw, "7").unwrap();
        assert_eq!(m.sender, "ana@example.com");
        assert_eq!(m.snippet, "Plain version");
        assert_eq!(m.html.as_deref(), Some("<p><b>Bold</b> version</p>"));
        assert_eq!(
            m.blocks.first().map(|b| b.text.as_str()),
            Some("Bold version")
        );
        assert!(m.blocks[0].spans.iter().any(|s| s.bold));
        assert_eq!(m.timestamp_ms, 0);
        assert!(m.message_id.is_empty());
    }

    const MIXED: &str = "From: ana@example.com\n\
         Subject: Files\n\
         Content-Type: multipart/mixed; boundary=\"mix\"\n\
         \n\
         --mix\n\
         Content-Type: text/html; charset=utf-8\n\
         \n\
         <p>Logo: <img src=\"cid:logo1\"></p>\n\
         --mix\n\
         Content-Type: image/png\n\
         Content-ID: <logo1>\n\
         Content-Disposition: inline; filename=\"logo.png\"\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         iVBORw0K\n\
         --mix\n\
         Content-Type: application/pdf; name=\"x.pdf\"\n\
         Content-Disposition: attachment; filename=\"../../Plan Q4.pdf\"\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         JVBERi0xLjQKaGVsbG8=\n\
         --mix--\n";

    fn png(len: usize) -> HashMap<String, Vec<u8>> {
        HashMap::from([("a".to_string(), vec![7u8; len])])
    }

    fn inline(html: &str, images: &HashMap<String, Vec<u8>>) -> Option<String> {
        inline_cid_images(html, images, |_, bytes, _| {
            Some(Embedded {
                mime: "image/png".into(),
                bytes: Cow::Borrowed(bytes),
            })
        })
    }

    #[test]
    fn one_image_named_400_000_times_stays_within_the_budget() {
        let html = "<img src=cid:a>".repeat(400_000);
        let inlined = inline(&html, &png(10 * 1024)).unwrap();
        assert!(inlined.len() <= html.len() + INLINE_IMAGE_BUDGET);
        let copies = inlined.matches("data:image/png;base64,").count();
        // As many as fit, and the rest left as links.
        assert!(copies > 200, "{copies}");
        assert_eq!(copies + inlined.matches("cid:a").count(), 400_000);
    }

    #[test]
    fn an_image_asked_for_many_times_is_loaded_once() {
        let images = png(16);
        let mut loads = 0;
        let html = "<img src=\"cid:a\"><img src='cid:a'>".repeat(50);
        let inlined = inline_cid_images(&html, &images, |_, bytes, _| {
            loads += 1;
            Some(Embedded {
                mime: "image/png".into(),
                bytes: Cow::Borrowed(bytes),
            })
        })
        .unwrap();
        assert_eq!(loads, 1);
        assert!(!inlined.contains("cid:"));
    }

    #[test]
    fn only_a_link_to_the_whole_id_is_replaced() {
        let html = "<img src=\"cid:ab\"><img src=\"cid:a\"> acid:a url(cid:a) CID:a";
        let inlined = inline(html, &png(3)).unwrap();
        assert!(inlined.contains("src=\"cid:ab\""));
        assert!(inlined.contains("acid:a"));
        assert_eq!(inlined.matches("data:image/png;base64,BwcH").count(), 3);
        assert_eq!(inline("<img src=\"cid:b\">", &png(3)), None);
    }

    #[test]
    fn an_image_that_cannot_fit_is_never_loaded() {
        let half = INLINE_IMAGE_BUDGET / 2;
        let images: HashMap<String, usize> =
            [("a".to_string(), half), ("b".to_string(), half)].into();
        let mut loaded = Vec::new();
        let html = "<img src=cid:a><img src=cid:b>";
        let inlined = inline_cid_images(html, &images, |cid, size, room| {
            // What a loader that knows the size first does: refuse what cannot fit.
            if base64_len(*size) > room {
                return None;
            }
            loaded.push(cid.to_string());
            Some(Embedded {
                mime: "image/png".into(),
                bytes: vec![0; *size].into(),
            })
        })
        .unwrap();
        assert_eq!(loaded, ["a"]);
        assert!(inlined.ends_with("<img src=cid:b>"));
    }

    #[test]
    fn an_image_larger_than_the_budget_is_left_as_a_link() {
        let html = "<img src=\"cid:a\">";
        assert_eq!(inline(html, &png(INLINE_IMAGE_BUDGET)), None);
    }

    #[test]
    fn mixed_message_lists_real_attachments_and_inlines_images() {
        let raw = crlf(MIXED);
        let m = message(&raw, "uid-9").unwrap();
        assert_eq!(m.attachments.len(), 1);
        let a = &m.attachments[0];
        assert_eq!(a.message_id, "uid-9");
        assert_eq!(a.name, "_.._Plan Q4.pdf");
        assert_eq!((a.mime.as_str(), a.size), ("application/pdf", 14));
        assert_eq!(
            attachment(&raw, &a.attachment_id).as_deref(),
            Some(&b"%PDF-1.4\nhello"[..])
        );
        // The inline image is not an attachment, and is drawn from the message itself.
        let html = m.html.unwrap();
        assert!(html.contains("data:image/png;base64,iVBORw0K") && !html.contains("cid:"));
        let logo = m.attachments[0].attachment_id.parse::<usize>().unwrap() - 1;
        assert_eq!(attachment(&raw, &logo.to_string()), None);
        // Ids that are not a plain index of an attachment part get nothing.
        for id in ["", "0", "1", "-2", "+2", " 2", "99", "99999999999999", "2a"] {
            assert_eq!(attachment(&raw, id), None, "{id:?}");
        }
    }

    #[test]
    fn one_image_linked_many_times_does_not_multiply_the_html() {
        let image = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 100_000]);
        let raw = crlf(&format!(
            "From: ana@example.com\n\
             Content-Type: multipart/related; boundary=\"rel\"\n\
             \n\
             --rel\n\
             Content-Type: text/html; charset=utf-8\n\
             \n\
             <p>{}</p>\n\
             --rel\n\
             Content-Type: image/png\n\
             Content-ID: <a>\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             {image}\n\
             --rel--\n",
            "<img src=\"cid:a\">".repeat(200)
        ));
        let html = message(&raw, "uid-1").unwrap().html.unwrap();
        assert!(
            html.len() <= MAX_HTML_BYTES + INLINE_IMAGE_BUDGET,
            "{} bytes",
            html.len()
        );
    }

    #[test]
    fn encoded_words_are_decoded() {
        let raw = crlf(
            "From: =?UTF-8?B?TWlyYSBLb3ZhxI0=?= <mira@example.com>\n\
             To: =?utf-8?Q?Jos=C3=A9_P=C3=A9rez?= <jose@example.com>\n\
             Subject: =?UTF-8?Q?Caf=C3=A9_?= =?UTF-8?B?4piV?=\n\
             \n\
             x\n",
        );
        let m = message(&raw, "1").unwrap();
        assert_eq!(m.sender, "Mira Kovač");
        assert_eq!(m.to[0].name, "José Pérez");
        assert_eq!(headers(&raw).unwrap().subject, "Café ☕");
    }

    #[test]
    fn draft_with_bcc_and_reply() {
        let raw = crlf(
            "From: me@example.com\n\
             To: \"Doe, Jane\" <jane@example.com>, Bo <bo@example.com>\n\
             Bcc: secret@example.com\n\
             Subject: Re: Plan\n\
             In-Reply-To: <orig.1@example.com>\n\
             \n\
             Sounds good.\n\
             \n\
             On Tue, Nov 18 Jane wrote:\n\
             > the plan\n",
        );
        let d = draft(&raw, "d1", "uid-3", "t9").unwrap();
        assert_eq!(d.id, "d1");
        assert_eq!(d.to, "jane@example.com, Bo <bo@example.com>");
        assert_eq!((d.cc.as_str(), d.bcc.as_str()), ("", "secret@example.com"));
        assert_eq!(d.subject, "Re: Plan");
        assert_eq!(d.body, "Sounds good.");
        assert!(d.quoted.unwrap().contains("> the plan"));
        let reply = d.reply.unwrap();
        assert_eq!(
            (reply.thread_id.as_str(), reply.message_id.as_str()),
            ("t9", "<orig.1@example.com>")
        );
        assert!(mail::addresses(&d.to).is_ok());

        let bad = crlf("To: a@example.com\nIn-Reply-To: not an id\n\nhi\n");
        assert!(draft(&bad, "d2", "k", "t").unwrap().reply.is_none());
    }

    #[test]
    fn header_block_with_folded_references() {
        let raw = crlf(
            "Message-ID: <m3@example.com>\n\
             In-Reply-To: <m2@example.com>\n\
             References: <m1@example.com>\n\
             \t<m2@example.com>\n \
             <bad id@x>\n\
             From: Ana <ana@example.com>\n\
             To: luan@example.com\n\
             Subject: Long\n\
             \tsubject\n\
             Date: Tue, 14 Nov 2023 23:13:20 +0100\n\
             \n",
        );
        let h = headers(&raw).unwrap();
        assert_eq!(h.message_id, "<m3@example.com>");
        assert_eq!(h.in_reply_to.as_deref(), Some("<m2@example.com>"));
        assert!(h.references.starts_with(&[
            "<m1@example.com>".to_string(),
            "<m2@example.com>".to_string()
        ]));
        assert!(h.references.iter().all(|r| is_message_id(r)));
        assert_eq!((h.from.name.as_str(), h.to.len()), ("Ana", 1));
        assert_eq!(h.subject, "Long subject");
        assert_eq!(h.timestamp_ms, 1_700_000_000_000);
    }

    #[test]
    fn snippet_from_a_cut_off_message() {
        let raw = crlf(
            "From: a@example.com\n\
             Content-Type: multipart/alternative; boundary=\"zz\"\n\
             \n\
             --zz\n\
             Content-Type: text/plain; charset=utf-8\n\
             Content-Transfer-Encoding: quoted-printable\n\
             \n\
             Hello =E2=80=94 this is the start of a long\n\
             message that goes on and o",
        );
        assert_eq!(
            snippet(&raw),
            "Hello — this is the start of a long message that goes on and o"
        );
        // Cut inside a base64 HTML part, nested in a mixed message.
        let html = crlf(
            "Content-Type: multipart/mixed; boundary=\"a\"\n\
             \n\
             --a\n\
             Content-Type: multipart/alternative; boundary=\"b\"\n\
             \n\
             --b\n\
             Content-Type: text/html; charset=utf-8\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             PHA+PGI+Qm9sZDwvYj4gdmVyc2lvbjwvcD4=\n\
             PHA+PGI+QW5vdGhlcjwvYj4",
        );
        assert_eq!(snippet(&html), "Bold version Another");
        // Cut inside the headers: nothing to show.
        assert_eq!(snippet(b"From: a@example.com\r\nSubj"), "");
        let long = format!("Subject: x\r\n\r\n{}", "word ".repeat(500));
        assert_eq!(snippet(long.as_bytes()).chars().count(), SNIPPET_CHARS - 1);
    }

    #[test]
    fn malformed_input_never_panics() {
        let garbage: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let samples: Vec<&[u8]> = vec![
            b"",
            b"\r\n\r\n",
            b"no headers here at all",
            &garbage,
            b"Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n--\r\n--",
            b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: message/rfc822\r\n\r\n--x",
            b"From: =?UTF-8?B?////?= <\x00@\xff>\r\nDate: 99 Foo 99999 99:99:99\r\n\r\n\xff\xfe",
        ];
        for raw in samples {
            if let Some(m) = message(raw, "k") {
                assert!(m.snippet.chars().count() <= SNIPPET_CHARS);
                assert!(m.timestamp_ms >= 0);
            }
            let _ = draft(raw, "d", "k", "t");
            let _ = headers(raw);
            for id in ["0", "1", "2", "3"] {
                let _ = attachment(raw, id);
            }
            assert!(snippet(raw).chars().count() <= SNIPPET_CHARS);
        }
        assert!(message(b"", "k").is_none() && headers(b"").is_none());
        assert_eq!(snippet(b""), "");
        assert!(attachment(b"", "0").is_none());
    }

    #[test]
    fn hostile_html_and_headers_are_read_without_a_panic() {
        let images: HashMap<String, ()> = [("x".to_string(), ())].into();
        let load = |_: &str, _: &(), _: usize| {
            Some(Embedded {
                mime: "image/png".into(),
                bytes: Cow::Borrowed(b"a".as_slice()),
            })
        };
        for html in crate::hostile::strings(0xc1d, 20_000) {
            inline_cid_images(&html, &images, load);
            let raw = format!("Subject: {html}\r\nContent-Type: text/html\r\n\r\n{html}");
            read_headers(raw.as_bytes());
            read_snippet(raw.as_bytes());
        }
        for html in crate::hostile::with_each_awkward("<img src=\"{c}cid:x{c}\">cid:{c}x") {
            inline_cid_images(&html, &images, load);
        }
    }
}
