//! Everything `mime` reads from a corpus of hard messages, pinned whole: a parser change
//! shows up here as a diff to review, never as a quiet change in what the reader shows.

use std::fmt::Write as _;

use super::*;

/// The text with each line ending in CRLF, as mail arrives.
fn crlf(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 16);
    for &b in text {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

/// The header block alone, blank line included, as `BODY.PEEK[HEADER.FIELDS (...)]` gives it.
fn header_block(raw: &[u8]) -> &[u8] {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw, |at| &raw[..at + 4])
}

/// At most 240 characters of `text`, as a Rust string literal, with the full length when cut.
fn short(text: &str) -> String {
    let count = text.chars().count();
    if count <= 240 {
        return format!("{text:?}");
    }
    let start: String = text.chars().take(240).collect();
    format!("{start:?}… ({count} chars)")
}

fn person(p: &Person) -> String {
    format!("{} <{}>", short(&p.name), short(&p.address))
}

fn people(list: &[Person]) -> String {
    let shown: Vec<String> = list.iter().take(4).map(person).collect();
    match list.len() {
        0..=4 => format!("[{}]", shown.join(", ")),
        n => format!("[{}, … ({n} in all)]", shown.join(", ")),
    }
}

fn bytes(data: &[u8]) -> String {
    let start: String = data.iter().take(12).map(|b| format!("{b:02x}")).collect();
    format!("{} bytes {start}", data.len())
}

fn dump_message(out: &mut String, raw: &[u8]) {
    let Some(m) = message(raw, "k") else {
        out.push_str("message: none\n");
        return;
    };
    let _ = writeln!(out, "from: {}", person(&m.from));
    let _ = writeln!(out, "sender: {}", short(&m.sender));
    let _ = writeln!(out, "to: {}", people(&m.to));
    let _ = writeln!(out, "cc: {}", people(&m.cc));
    let _ = writeln!(out, "reply_to: {:?}", m.reply_to.as_ref().map(person));
    let _ = writeln!(out, "others: {}", m.others.len());
    let _ = writeln!(out, "message_id: {}", short(&m.message_id));
    let _ = writeln!(out, "timestamp_ms: {}", m.timestamp_ms);
    let _ = writeln!(out, "unsubscribe: {:?}", m.unsubscribe);
    let _ = writeln!(out, "snippet: {}", short(&m.snippet));
    match &m.html {
        Some(html) => {
            let _ = writeln!(out, "html: {}", short(html));
        }
        None => out.push_str("html: none\n"),
    }
    let _ = writeln!(out, "blocks: {}", m.blocks.len());
    for block in m.blocks.iter().take(8) {
        let marks: Vec<&str> = block
            .spans
            .iter()
            .flat_map(|s| {
                [
                    s.bold.then_some("bold"),
                    s.italic.then_some("italic"),
                    s.code.then_some("code"),
                    s.link.is_some().then_some("link"),
                ]
            })
            .flatten()
            .collect();
        let _ = writeln!(
            out,
            "  {:?} q{} {} {marks:?}",
            block.kind,
            block.quote,
            short(&block.text)
        );
    }
    for a in &m.attachments {
        let content = attachment(raw, &a.attachment_id);
        let _ = writeln!(
            out,
            "attachment {} {} {} {} {:?}",
            a.attachment_id,
            short(&a.name),
            a.mime,
            a.size,
            content.as_deref().map(bytes)
        );
    }
}

fn dump_headers(out: &mut String, raw: &[u8]) {
    let Some(h) = headers(header_block(raw)) else {
        out.push_str("headers: none\n");
        return;
    };
    let _ = writeln!(out, "headers.message_id: {}", short(&h.message_id));
    let _ = writeln!(out, "headers.in_reply_to: {:?}", h.in_reply_to);
    let _ = writeln!(
        out,
        "headers.references: {} {:?} {:?}",
        h.references.len(),
        h.references.first(),
        h.references.last()
    );
    let _ = writeln!(out, "headers.from: {}", person(&h.from));
    let _ = writeln!(out, "headers.to: {}", people(&h.to));
    let _ = writeln!(out, "headers.subject: {}", short(&h.subject));
    let _ = writeln!(out, "headers.timestamp_ms: {}", h.timestamp_ms);
}

fn dump_draft(out: &mut String, raw: &[u8]) {
    let Some(d) = draft(raw, "d", "k", "t") else {
        out.push_str("draft: none\n");
        return;
    };
    let _ = writeln!(out, "draft.to: {}", short(&d.to));
    let _ = writeln!(out, "draft.cc: {}", short(&d.cc));
    let _ = writeln!(out, "draft.bcc: {}", short(&d.bcc));
    let _ = writeln!(out, "draft.subject: {}", short(&d.subject));
    let _ = writeln!(out, "draft.body: {}", short(&d.body));
    let _ = writeln!(out, "draft.quoted: {:?}", d.quoted.as_deref().map(short));
    let _ = writeln!(out, "draft.html: {}", d.html.is_some());
    let _ = writeln!(
        out,
        "draft.reply: {:?}",
        d.reply.map(|r| (r.thread_id, r.message_id))
    );
    let _ = writeln!(out, "draft.attachments: {}", d.attachments.len());
}

/// Everything this module reads from `raw` (already CRLF).
fn dump(raw: &[u8]) -> String {
    let mut out = String::new();
    dump_message(&mut out, raw);
    dump_headers(&mut out, raw);
    dump_draft(&mut out, raw);
    let _ = writeln!(out, "snippet(): {}", short(&snippet(raw)));
    out
}

macro_rules! pinned {
    ($name:ident, $raw:expr, $expected:expr) => {
        #[test]
        fn $name() {
            let raw = crlf(&$raw);
            assert_eq!(dump(&raw), $expected);
        }
    };
}

// ------------------------------------------------------------------ the corpus

const ALTERNATIVE: &[u8] = b"From: \"Ana Lima\" <ana@example.com>\n\
To: luan@example.com\n\
Subject: Dinner\n\
Date: Tue, 14 Nov 2023 22:13:20 +0000\n\
Message-ID: <alt.1@example.com>\n\
MIME-Version: 1.0\n\
Content-Type: multipart/alternative; boundary=\"alt\"\n\
\n\
This is a multi-part message in MIME format.\n\
--alt\n\
Content-Type: text/plain; charset=utf-8\n\
Content-Transfer-Encoding: 7bit\n\
\n\
Dinner at *8*? Menu: https://example.com/menu\n\
\n\
Ana\n\
--alt\n\
Content-Type: text/html; charset=utf-8\n\
Content-Transfer-Encoding: 7bit\n\
\n\
<html><body><p>Dinner at <b>8</b>? <a href=\"https://example.com/menu\">Menu</a> &amp; wine</p><p>Ana</p></body></html>\n\
--alt--\n\
\n\
Epilogue nobody reads.\n";

pinned!(
    multipart_alternative,
    ALTERNATIVE,
    r##"from: "Ana Lima" <"ana@example.com">
sender: "Ana Lima"
to: ["" <"luan@example.com">]
cc: []
reply_to: None
others: 1
message_id: "<alt.1@example.com>"
timestamp_ms: 1700000000000
unsubscribe: None
snippet: "Dinner at *8*? Menu: https://example.com/menu Ana"
html: "<html><body><p>Dinner at <b>8</b>? <a href=\"https://example.com/menu\">Menu</a> &amp; wine</p><p>Ana</p></body></html>"
blocks: 2
  Paragraph q0 "Dinner at 8? Menu & wine" ["bold", "link"]
  Paragraph q0 "Ana" []
headers.message_id: "<alt.1@example.com>"
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "Ana Lima" <"ana@example.com">
headers.to: ["" <"luan@example.com">]
headers.subject: "Dinner"
headers.timestamp_ms: 1700000000000
draft.to: "luan@example.com"
draft.cc: ""
draft.bcc: ""
draft.subject: "Dinner"
draft.body: "Dinner at *8*? Menu: https://example.com/menu\n\nAna"
draft.quoted: None
draft.html: true
draft.reply: None
draft.attachments: 0
snippet(): "Dinner at *8*? Menu: https://example.com/menu Ana"
"##
);

const RELATED: &[u8] = b"From: News <news@example.com>\n\
To: you@example.com\n\
Subject: Newsletter\n\
Content-Type: multipart/mixed; boundary=\"m\"\n\
\n\
--m\n\
Content-Type: multipart/related; boundary=\"r\"; type=\"multipart/alternative\"\n\
\n\
--r\n\
Content-Type: multipart/alternative; boundary=\"a\"\n\
\n\
--a\n\
Content-Type: text/plain; charset=us-ascii\n\
\n\
Plain newsletter.\n\
--a\n\
Content-Type: text/html; charset=us-ascii\n\
\n\
<p>Hello <img src=\"cid:logo@x\" alt=\"Logo\"></p><div style=\"background:url(cid:bg@x)\">Body</div><img src=\"cid:missing@x\"><img src=\"cid:vector@x\">\n\
--a--\n\
--r\n\
Content-Type: image/png\n\
Content-ID: <logo@x>\n\
Content-Transfer-Encoding: base64\n\
\n\
iVBORw0KGgo=\n\
--r\n\
Content-Type: image/gif; name=\"bg.gif\"\n\
Content-ID: <bg@x>\n\
Content-Disposition: inline; filename=\"bg.gif\"\n\
Content-Transfer-Encoding: base64\n\
\n\
R0lGODlhAQABAAAAACw=\n\
--r\n\
Content-Type: image/svg+xml\n\
Content-ID: <vector@x>\n\
\n\
<svg/>\n\
--r--\n\
--m\n\
Content-Type: application/pdf; name=\"report.pdf\"\n\
Content-Disposition: attachment; filename=\"report.pdf\"\n\
Content-Transfer-Encoding: base64\n\
\n\
JVBERi0xLjQK\n\
--m--\n";

pinned!(
    nested_related_with_cid_images,
    RELATED,
    r##"from: "News" <"news@example.com">
sender: "News"
to: ["" <"you@example.com">]
cc: []
reply_to: None
others: 1
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Plain newsletter."
html: "<p>Hello <img src=\"data:image/png;base64,iVBORw0KGgo=\" alt=\"Logo\"></p><div style=\"background:url(data:image/gif;base64,R0lGODlhAQABAAAAACw=)\">Body</div><img src=\"cid:missing@x\"><img src=\"cid:vector@x\">"
blocks: 2
  Paragraph q0 "Hello" []
  Paragraph q0 "Body" []
attachment 8 "report.pdf" application/pdf 9 Some("9 bytes 255044462d312e340a")
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "News" <"news@example.com">
headers.to: ["" <"you@example.com">]
headers.subject: "Newsletter"
headers.timestamp_ms: 0
draft.to: "you@example.com"
draft.cc: ""
draft.bcc: ""
draft.subject: "Newsletter"
draft.body: "Plain newsletter."
draft.quoted: None
draft.html: true
draft.reply: None
draft.attachments: 1
snippet(): "Plain newsletter."
"##
);

const RFC2231_NAMES: &[u8] = b"From: a@example.com\n\
Subject: Files\n\
Content-Type: multipart/mixed; boundary=\"f\"\n\
\n\
--f\n\
Content-Type: text/plain\n\
\n\
See attached.\n\
--f\n\
Content-Type: application/pdf\n\
Content-Disposition: attachment; filename*=UTF-8''%E2%98%95%20plan%20v2.pdf\n\
Content-Transfer-Encoding: base64\n\
\n\
JVBERi0xLjQK\n\
--f\n\
Content-Type: text/plain; name*0*=utf-8''%E2%98; name*1*=%95.txt\n\
Content-Disposition: attachment\n\
\n\
coffee\n\
--f\n\
Content-Type: application/octet-stream\n\
Content-Disposition: attachment;\n\
\x20filename*0=\"a very long name that the sender \";\n\
\x20filename*1=\"split into sections.bin\"\n\
\n\
xyz\n\
--f\n\
Content-Type: application/pdf\n\
Content-Disposition: attachment; filename*=iso-8859-1'fr'r%E9sum%E9.pdf\n\
\n\
%PDF\n\
--f\n\
Content-Type: application/msword; name=\"=?UTF-8?B?w5xiZXJzaWNodC5kb2M=?=\"\n\
Content-Disposition: attachment; filename=\"=?UTF-8?B?w5xiZXJzaWNodC5kb2M=?=\"\n\
\n\
doc\n\
--f\n\
Content-Type: text/plain\n\
Content-Disposition: attachment; filename*=utf-8''O'Brien.txt\n\
\n\
irish\n\
--f\n\
Content-Type: application/pdf\n\
Content-Disposition: attachment; filename=\n\
\x20\"folded.pdf\"\n\
\n\
%PDF\n\
--f\n\
Content-Type: application/x-msdownload\n\
Content-Disposition: attachment; filename*=utf-8''invoice%E2%80%AEfdp.exe\n\
\n\
MZ\n\
--f--\n";

pinned!(
    rfc2231_file_names,
    RFC2231_NAMES,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "See attached."
html: none
blocks: 1
  Paragraph q0 "See attached." []
attachment 2 "☕ plan v2.pdf" application/pdf 9 Some("9 bytes 255044462d312e340a")
attachment 3 "☕.txt" text/plain 6 Some("6 bytes 636f66666565")
attachment 4 "a very long name that the sender split into sections.bin" application/octet-stream 3 Some("3 bytes 78797a")
attachment 5 "résumé.pdf" application/pdf 4 Some("4 bytes 25504446")
attachment 6 "Übersicht.doc" application/msword 3 Some("3 bytes 646f63")
attachment 7 "O'Brien.txt" text/plain 5 Some("5 bytes 6972697368")
attachment 8 "folded.pdf" application/pdf 4 Some("4 bytes 25504446")
attachment 9 "invoicefdp.exe" application/x-msdownload 2 Some("2 bytes 4d5a")
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Files"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Files"
draft.body: "See attached."
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 8
snippet(): "See attached."
"##
);

const ENCODED_WORDS: &[u8] = b"From: =?UTF-8?Q?Andr=C3=A9?= \"Mc, Coy\" <andre@example.com>\n\
To: =?ISO-8859-1?Q?Fran=E7ois?= <francois@example.com>, =?utf-8?B?5byg5LiJ?= <zhang@example.com>\n\
Cc: \"=?UTF-8?B?TWlyYQ==?=\" <mira@example.com>\n\
Subject: =?UTF-8?Q?Caf=C3=A9?= =?ISO-8859-1?Q?_cr=E8me?= and =?UTF-8?B?4piV?=\n\
\n\
x\n";

pinned!(
    encoded_words_in_names_and_subject,
    ENCODED_WORDS,
    r##"from: "AndréMc, Coy" <"andre@example.com">
sender: "AndréMc, Coy"
to: ["François" <"francois@example.com">, "张三" <"zhang@example.com">]
cc: ["Mira" <"mira@example.com">]
reply_to: None
others: 3
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "x"
html: none
blocks: 1
  Paragraph q0 "x" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "AndréMc, Coy" <"andre@example.com">
headers.to: ["François" <"francois@example.com">, "张三" <"zhang@example.com">]
headers.subject: "Café crème and ☕"
headers.timestamp_ms: 0
draft.to: "François <francois@example.com>, 张三 <zhang@example.com>"
draft.cc: "Mira <mira@example.com>"
draft.bcc: ""
draft.subject: "Café crème and ☕"
draft.body: "x"
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "x"
"##
);

const ENCODED_SPLIT: &[u8] = b"From: =?UTF-8?Q?J=C3=BC?=   =?UTF-8?Q?rgen?= <j@example.com>\n\
To: =?UTF-8?Q?=E2=98?= =?UTF-8?Q?=95?= <coffee@example.com>\n\
Subject: Re: =?UTF-8?Q?=E2=98?= =?UTF-8?Q?=95?= time\n\
\n\
x\n";

pinned!(
    adjacent_encoded_words_split_a_character,
    ENCODED_SPLIT,
    r##"from: "Jürgen" <"j@example.com">
sender: "Jürgen"
to: ["☕" <"coffee@example.com">]
cc: []
reply_to: None
others: 1
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "x"
html: none
blocks: 1
  Paragraph q0 "x" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "Jürgen" <"j@example.com">
headers.to: ["☕" <"coffee@example.com">]
headers.subject: "Re: ☕ time"
headers.timestamp_ms: 0
draft.to: "☕ <coffee@example.com>"
draft.cc: ""
draft.bcc: ""
draft.subject: "Re: ☕ time"
draft.body: "x"
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "x"
"##
);

const ENCODED_GLUED: &[u8] = b"From: \"Doe, Jane\"=?UTF-8?Q?_Jr?= <jane@example.com>\n\
Subject: Fwd:=?UTF-8?Q?Gr=C3=BC=C3=9Fe?=aus Wien\n\
\n\
x\n";

pinned!(
    encoded_words_glued_to_plain_text,
    ENCODED_GLUED,
    r##"from: "Doe, Jane Jr" <"jane@example.com">
sender: "Doe, Jane Jr"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "x"
html: none
blocks: 1
  Paragraph q0 "x" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "Doe, Jane Jr" <"jane@example.com">
headers.to: []
headers.subject: "Fwd:Grüßeaus Wien"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Fwd:Grüßeaus Wien"
draft.body: "x"
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "x"
"##
);

const QP_PLAIN: &[u8] = b"From: a@example.com\n\
Subject: QP\n\
Content-Type: text/plain; charset=utf-8\n\
Content-Transfer-Encoding: quoted-printable\n\
\n\
This line is long and has a soft=\n\
\x20break, an equals =3D sign, a bad =3 escape, a == pair and =E2=82=AC.   =\n\
Trailing spaces   \n\
Last line=\n";

pinned!(
    quoted_printable_soft_breaks_and_bad_escapes,
    QP_PLAIN,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "This line is long and has a soft break, an equals = sign, a bad =3 escape, a == pair and €. Trailing spaces Last line"
html: none
blocks: 1
  Paragraph q0 "This line is long and has a soft break, an equals = sign, a bad =3 escape, a == pair and €.   Trailing spaces\nLast line" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "QP"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "QP"
draft.body: "This line is long and has a soft break, an equals = sign, a bad =3 escape, a == pair and €.   Trailing spaces\nLast line"
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "This line is long and has a soft break, an equals = sign, a bad =3 escape, a == pair and €. Trailing spaces Last line"
"##
);

const QP_ALTERNATIVE: &[u8] = b"From: a@example.com\n\
Subject: QP alt\n\
Content-Type: multipart/alternative; boundary=\"q\"\n\
\n\
--q\n\
Content-Type: text/plain; charset=iso-8859-1\n\
Content-Transfer-Encoding: quoted-printable\n\
\n\
Ol=E1, tudo bem? Soft break at the end=\n\
--q\n\
Content-Type: text/html; charset=utf-8\n\
Content-Transfer-Encoding: quoted-printable\n\
\n\
<p style=3D\"color:red\">Ol=C3=A1, tudo bem?</p>=\n\
--q--\n";

pinned!(
    quoted_printable_soft_break_before_a_delimiter,
    QP_ALTERNATIVE,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Olá, tudo bem? Soft break at the end"
html: "<p style=\"color:red\">Olá, tudo bem?</p>"
blocks: 1
  Paragraph q0 "Olá, tudo bem?" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "QP alt"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "QP alt"
draft.body: "Olá, tudo bem? Soft break at the end"
draft.quoted: None
draft.html: true
draft.reply: None
draft.attachments: 0
snippet(): "Olá, tudo bem? Soft break at the end"
"##
);

const BASE64_JUNK: &[u8] = b"From: a@example.com\n\
Subject: Base64\n\
Content-Type: multipart/mixed; boundary=\"b\"\n\
\n\
--b\n\
Content-Type: text/plain; charset=utf-8\n\
Content-Transfer-Encoding: base64\n\
\n\
SGVsbG8g!d29y*bGQsIHRo aXMgaXMg\n\
YmFzZTY0IHdpdGgg4piV\n\
--b\n\
Content-Type: application/octet-stream; name=\"data.bin\"\n\
Content-Transfer-Encoding: base64\n\
\n\
AAEC AwQF\n\
BgcI=CQoL\n\
--b\n\
Content-Type: application/octet-stream; name=\"short.bin\"\n\
Content-Transfer-Encoding: base64\n\
\n\
SGVsbG8gd29ybGQ\n\
--b--\n";

pinned!(
    base64_with_junk_and_bad_padding,
    BASE64_JUNK,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Hello world, this is base64 with ☕"
html: none
blocks: 1
  Paragraph q0 "Hello world, this is base64 with ☕" []
attachment 2 "data.bin" application/octet-stream 12 Some("12 bytes 000102030405060708090a0b")
attachment 3 "short.bin" application/octet-stream 11 Some("11 bytes 48656c6c6f20776f726c64")
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Base64"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Base64"
draft.body: "Hello world, this is base64 with ☕"
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 2
snippet(): "Hello world, this is base64 with ☕"
"##
);

const BOUNDARY_MID_LINE: &[u8] = b"From: a@example.com\n\
Subject: Mid-line\n\
Content-Type: multipart/mixed; boundary=\"sep\"\n\
\n\
--sep\n\
Content-Type: text/plain\n\
\n\
First part mentions --sep in the middle of a line.\n\
--sep\n\
Content-Type: text/plain; name=\"notes.txt\"\n\
Content-Disposition: attachment; filename=\"notes.txt\"\n\
\n\
Second part, never closed.\n";

pinned!(
    boundary_in_the_middle_of_a_line_and_no_close,
    BOUNDARY_MID_LINE,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "First part mentions --sep in the middle of a line."
html: none
blocks: 1
  Paragraph q0 "First part mentions --sep in the middle of a line." []
attachment 2 "notes.txt" text/plain 28 Some("28 bytes 5365636f6e6420706172742c")
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Mid-line"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Mid-line"
draft.body: "First part mentions --sep in the middle of a line."
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 1
snippet(): "First part mentions --sep in the middle of a line."
"##
);

const BOUNDARY_UNUSED: &[u8] = b"From: a@example.com\n\
Subject: Unused\n\
Content-Type: multipart/alternative; boundary=\"nothere\"\n\
\n\
Just some text and no parts.\n";

pinned!(
    multipart_without_any_delimiter,
    BOUNDARY_UNUSED,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: ""
html: none
blocks: 0
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Unused"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Unused"
draft.body: ""
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): ""
"##
);

const BOUNDARY_GLUED: &[u8] = b"From: a@example.com\n\
Subject: Glued\n\
Content-Type: multipart/mixed; boundary=\"b5\"\n\
\n\
--b5Content-Type: text/plain\n\
\n\
Glued.\n\
--b5--\n";

pinned!(
    first_delimiter_with_text_after_it,
    BOUNDARY_GLUED,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Glued."
html: none
blocks: 1
  Paragraph q0 "Glued." []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Glued"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Glued"
draft.body: "Glued."
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "Glued."
"##
);

const INNER_UNCLOSED: &[u8] = b"From: a@example.com\n\
Subject: Unclosed\n\
Content-Type: multipart/mixed; boundary=\"outer\"\n\
\n\
--outer\n\
Content-Type: multipart/alternative; boundary=\"inner\"\n\
\n\
--inner\n\
Content-Type: text/plain\n\
\n\
Inner text.\n\
--outer\n\
Content-Type: application/pdf; name=\"late.pdf\"\n\
Content-Transfer-Encoding: base64\n\
\n\
JVBERi0xLjQK\n\
--outer--\n";

pinned!(
    inner_multipart_closed_by_the_outer_delimiter,
    INNER_UNCLOSED,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Inner text."
html: none
blocks: 1
  Paragraph q0 "Inner text." []
attachment 3 "late.pdf" application/pdf 9 Some("9 bytes 255044462d312e340a")
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Unclosed"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Unclosed"
draft.body: "Inner text."
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 1
snippet(): "Inner text."
"##
);

const NO_CONTENT_TYPE: &[u8] = b"From: a@example.com\n\
Subject: No type\n\
\n\
Ol\xc3\xa1 \xe2\x82\xac5 and no Content-Type, eight-bit UTF-8.\n";

pinned!(
    message_without_content_type,
    NO_CONTENT_TYPE,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Olá €5 and no Content-Type, eight-bit UTF-8."
html: none
blocks: 1
  Paragraph q0 "Olá €5 and no Content-Type, eight-bit UTF-8." []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "No type"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "No type"
draft.body: "Olá €5 and no Content-Type, eight-bit UTF-8."
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "Olá €5 and no Content-Type, eight-bit UTF-8."
"##
);

const PART_WITHOUT_TYPE: &[u8] = b"From: a@example.com\n\
Subject: Part without type\n\
Content-Type: multipart/mixed; boundary=\"p\"\n\
\n\
--p\n\
\n\
A part with no headers at all.\n\
--p\n\
Content-Type: text/html\n\
\n\
<p>Then <i>HTML</i>.</p>\n\
--p--\n";

pinned!(
    part_without_content_type,
    PART_WITHOUT_TYPE,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "A part with no headers at all."
html: "<p>Then <i>HTML</i>.</p>"
blocks: 1
  Paragraph q0 "Then HTML." ["italic"]
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Part without type"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Part without type"
draft.body: "A part with no headers at all."
draft.quoted: None
draft.html: true
draft.reply: None
draft.attachments: 0
snippet(): "A part with no headers at all."
"##
);

const LATIN1: &[u8] = b"From: a@example.com\n\
Subject: Latin-1\n\
Content-Type: multipart/alternative; boundary=\"l\"\n\
\n\
--l\n\
Content-Type: text/plain; charset=iso-8859-1\n\
Content-Transfer-Encoding: 8bit\n\
\n\
Caf\xe9 cr\xe8me\n\
--l\n\
Content-Type: text/html; charset=windows-1252\n\
Content-Transfer-Encoding: 8bit\n\
\n\
<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1252\"></head><body><p>Caf\xe9 \x93cr\xe8me\x94</p></body></html>\n\
--l--\n";

pinned!(
    eight_bit_latin1_bodies,
    LATIN1,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Café crème"
html: "<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1252\"></head><body><p>Café “crème”</p></body></html>"
blocks: 1
  Paragraph q0 "Café “crème”" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Latin-1"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Latin-1"
draft.body: "Café crème"
draft.quoted: None
draft.html: true
draft.reply: None
draft.attachments: 0
snippet(): "Café crème"
"##
);

const GROUPS: &[u8] = b"From: \"Smith, John\" <john@example.com>\n\
To: Team: alice@example.com, \"Doe, Jane\" <jane@example.com>;, solo@example.com\n\
Cc: undisclosed-recipients:;\n\
Bcc: \"john smith\"@example.com, <\"a\\\"b\"@example.com>, Bo <bo@example.com> (the boss)\n\
Reply-To: Friends:;\n\
Subject: Groups\n\
\n\
x\n";

pinned!(
    groups_and_quoted_names_with_commas,
    GROUPS,
    r##"from: "Smith, John" <"john@example.com">
sender: "Smith, John"
to: ["" <"alice@example.com">, "Doe, Jane" <"jane@example.com">, "" <"solo@example.com">]
cc: []
reply_to: None
others: 3
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "x"
html: none
blocks: 1
  Paragraph q0 "x" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "Smith, John" <"john@example.com">
headers.to: ["" <"alice@example.com">, "Doe, Jane" <"jane@example.com">, "" <"solo@example.com">]
headers.subject: "Groups"
headers.timestamp_ms: 0
draft.to: "alice@example.com, jane@example.com, solo@example.com"
draft.cc: ""
draft.bcc: "Bo (the boss) <bo@example.com>"
draft.subject: "Groups"
draft.body: "x"
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "x"
"##
);

const FORWARDED: &[u8] = b"From: a@example.com\n\
Subject: Fwd: Old\n\
Content-Type: multipart/mixed; boundary=\"fw\"\n\
\n\
--fw\n\
Content-Type: text/plain\n\
\n\
See below.\n\
--fw\n\
Content-Type: message/rfc822; name=\"original.eml\"\n\
Content-Disposition: attachment; filename=\"original.eml\"\n\
\n\
From: old@example.com\n\
Subject: Old\n\
Content-Type: multipart/mixed; boundary=\"inner\"\n\
\n\
--inner\n\
Content-Type: text/plain\n\
\n\
Old text\n\
--inner\n\
Content-Type: application/zip; name=\"inner.zip\"\n\
Content-Disposition: attachment; filename=\"inner.zip\"\n\
\n\
PK\n\
--inner--\n\
--fw\n\
Content-Type: application/pdf; name=\"after.pdf\"\n\
Content-Disposition: attachment; filename=\"after.pdf\"\n\
\n\
%PDF\n\
--fw--\n";

pinned!(
    forwarded_message_before_an_attachment,
    FORWARDED,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "See below."
html: none
blocks: 1
  Paragraph q0 "See below." []
attachment 2 "original.eml" message/rfc822 263 Some("263 bytes 46726f6d3a206f6c64406578")
attachment 3 "after.pdf" application/pdf 4 Some("4 bytes 25504446")
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Fwd: Old"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Fwd: Old"
draft.body: "See below."
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 2
snippet(): "See below."
"##
);

const HEADER_QUIRKS: &[u8] = b"Fr om: spoof@evil.example\n\
From: Real <real@example.com>\n\
Subject:\n\
Date: Tue, 14 Nov 2023 22:13:20 Z\n\
Message-ID:  <quirk.1@example.com> (comment)\n\
In-Reply-To: <a@example.com> <b@example.com>\n\
List-Unsubscribe: <mailto:leave@example.com?subject=leave>,\n\
\x20<https://example.com/unsubscribe?u=1&\n\
\x20t=2>\n\
\n\
Body\n";

pinned!(
    header_quirks,
    HEADER_QUIRKS,
    r##"from: "Real" <"real@example.com">
sender: "Real"
to: []
cc: []
reply_to: None
others: 0
message_id: "<quirk.1@example.com>"
timestamp_ms: 1700000000000
unsubscribe: Some("https://example.com/unsubscribe?u=1&t=2")
snippet: "Body"
html: none
blocks: 1
  Paragraph q0 "Body" []
headers.message_id: "<quirk.1@example.com>"
headers.in_reply_to: Some("<a@example.com>")
headers.references: 0 None None
headers.from: "Real" <"real@example.com">
headers.to: []
headers.subject: ""
headers.timestamp_ms: 1700000000000
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: ""
draft.body: "Body"
draft.quoted: None
draft.html: false
draft.reply: Some(("t", "<a@example.com>"))
draft.attachments: 0
snippet(): "Body"
"##
);

const BIDI: &[u8] = b"From: \"Bank \xe2\x81\xa6Support\xe2\x81\xa9\" <help@example.com>\n\
Subject: Invoice \xe2\x80\xaegnp.exe \xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d\xe2\x80\x8f!\n\
Content-Type: multipart/mixed; boundary=\"d\"\n\
\n\
--d\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
Pay \xe2\x80\xae0001$\xe2\x80\xac now \xe2\x80\x8bplease.\n\
--d\n\
Content-Type: application/octet-stream\n\
Content-Disposition: attachment; filename=\"photo\xe2\x80\xaegpj.exe\"\n\
\n\
MZ\n\
--d--\n";

pinned!(
    bidi_controls_in_headers_body_and_names,
    BIDI,
    r##"from: "Bank Support" <"help@example.com">
sender: "Bank Support"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Pay 0001$ now please."
html: none
blocks: 1
  Paragraph q0 "Pay 0001$ now please." []
attachment 2 "photogpj.exe" application/octet-stream 2 Some("2 bytes 4d5a")
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "Bank Support" <"help@example.com">
headers.to: []
headers.subject: "Invoice gnp.exe שלום\u{200f}!"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Invoice \u{202e}gnp.exe שלום\u{200f}!"
draft.body: "Pay \u{202e}0001$\u{202c} now \u{200b}please."
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 1
snippet(): "Pay 0001$ now please."
"##
);

const CUT_QUOTED_PRINTABLE: &[u8] = b"From: a@example.com\n\
Content-Type: text/plain; charset=utf-8\n\
Content-Transfer-Encoding: quoted-printable\n\
\n\
Caf=C3=A9 and a cut escape =E2=8";

pinned!(
    snippet_of_quoted_printable_cut_in_an_escape,
    CUT_QUOTED_PRINTABLE,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Café and a cut escape �=8"
html: none
blocks: 1
  Paragraph q0 "Café and a cut escape �=8" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: ""
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: ""
draft.body: "Café and a cut escape �=8"
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "Café and a cut escape"
"##
);

const CUT_BASE64_HTML: &[u8] = b"From: a@example.com\n\
Content-Type: multipart/alternative; boundary=\"c\"\n\
\n\
--c\n\
Content-Type: text/html; charset=utf-8\n\
Content-Transfer-Encoding: base64\n\
\n\
PHA+Q2Fmw6kgPGI+Ym9sZDwvYj4gPGEgaHJlZj0iaHR0cHM6Ly9leGFtcGxlLmNvbS";

pinned!(
    snippet_of_html_cut_inside_base64,
    CUT_BASE64_HTML,
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "Café bold"
html: "<p>Café <b>bold</b> <a href=\"https://example.com"
blocks: 1
  Paragraph q0 "Café bold" ["bold"]
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: ""
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: ""
draft.body: "Café bold"
draft.quoted: None
draft.html: true
draft.reply: None
draft.attachments: 0
snippet(): "Café bold"
"##
);

fn deep_nesting() -> Vec<u8> {
    let depth = 100;
    let mut raw = b"From: a@example.com\nSubject: Deep\n".to_vec();
    for level in 0..depth {
        raw.extend(
            format!("Content-Type: multipart/mixed; boundary=\"d{level}\"\n\n--d{level}\n").bytes(),
        );
    }
    raw.extend(b"Content-Type: text/plain\n\nAt the bottom.\n");
    raw.extend(
        format!(
            "--d{}\nContent-Type: application/pdf; name=\"deep.pdf\"\n\n%PDF\n",
            depth - 1
        )
        .bytes(),
    );
    for level in (0..depth).rev() {
        raw.extend(format!("--d{level}--\n").bytes());
    }
    raw
}

pinned!(
    multipart_nested_a_hundred_deep,
    deep_nesting(),
    r##"from: "" <"a@example.com">
sender: "a@example.com"
to: []
cc: []
reply_to: None
others: 0
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: ""
html: none
blocks: 0
headers.message_id: ""
headers.in_reply_to: None
headers.references: 0 None None
headers.from: "" <"a@example.com">
headers.to: []
headers.subject: "Deep"
headers.timestamp_ms: 0
draft.to: ""
draft.cc: ""
draft.bcc: ""
draft.subject: "Deep"
draft.body: ""
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): ""
"##
);

fn huge_headers() -> Vec<u8> {
    let to: Vec<String> = (0..3_000).map(|n| format!("p{n}@example.com")).collect();
    let references: Vec<String> = (0..500).map(|n| format!("<r{n}@example.com>")).collect();
    format!(
        "From: \"{}\" <a@example.com>\nTo: {}\nReferences: {}\nSubject: {}\nX-Long: {}\n\nbody\n",
        "N".repeat(3_000),
        to.join(", "),
        references.join("\n "),
        "word ".repeat(20_000),
        "x".repeat(200_000),
    )
    .into_bytes()
}

pinned!(
    huge_headers_are_capped,
    huge_headers(),
    r##"from: "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN"… (1000 chars) <"a@example.com">
sender: "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN"… (1000 chars)
to: ["" <"p0@example.com">, "" <"p1@example.com">, "" <"p2@example.com">, "" <"p3@example.com">, … (3000 in all)]
cc: []
reply_to: None
others: 3000
message_id: ""
timestamp_ms: 0
unsubscribe: None
snippet: "body"
html: none
blocks: 1
  Paragraph q0 "body" []
headers.message_id: ""
headers.in_reply_to: None
headers.references: 200 Some("<r0@example.com>") Some("<r499@example.com>")
headers.from: "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN"… (1000 chars) <"a@example.com">
headers.to: ["" <"p0@example.com">, "" <"p1@example.com">, "" <"p2@example.com">, "" <"p3@example.com">, … (3000 in all)]
headers.subject: "word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word "… (1000 chars)
headers.timestamp_ms: 0
draft.to: "p0@example.com, p1@example.com, p2@example.com, p3@example.com, p4@example.com, p5@example.com, p6@example.com, p7@example.com, p8@example.com, p9@example.com, p10@example.com, p11@example.com, p12@example.com, p13@example.com, p14@example."… (55888 chars)
draft.cc: ""
draft.bcc: ""
draft.subject: "word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word "… (99999 chars)
draft.body: "body"
draft.quoted: None
draft.html: false
draft.reply: None
draft.attachments: 0
snippet(): "body"
"##
);
