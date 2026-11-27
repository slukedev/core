//! Hostile text for tests of the code that reads mail: markup, CSS and link pieces mixed with
//! characters that are more than one byte long, many of them whitespace to `char`.

/// Characters a byte-at-a-time scanner trips on: whitespace that is not ASCII (U+00A0,
/// U+3000, U+2028, U+0085), an emoji, a zero-width joiner, combining marks and a lone
/// combining mark, a right-to-left mark and a full-width bracket.
pub const AWKWARD: &[&str] = &[
    "\u{a0}",
    "\u{3000}",
    "\u{2028}",
    "\u{85}",
    "\u{1f600}",
    "\u{1f468}\u{200d}\u{1f469}",
    "e\u{301}",
    "\u{301}",
    "\u{200f}",
    "\u{ff08}",
];

const PIECES: &[&str] = &[
    "<",
    ">",
    "</",
    "/>",
    "=",
    "\"",
    "'",
    "(",
    ")",
    " ",
    "\t",
    "\n",
    "&",
    "&amp;",
    "-",
    ";",
    ":",
    "<a href=",
    "<img src=",
    "<style>",
    "</style>",
    "<STYLE ",
    "<link",
    "<LINK/",
    "<image",
    "<svg>",
    " style=",
    " background=",
    " srcset=",
    " title=",
    "url(",
    "URL(",
    "http",
    "https://",
    "http://",
    "t.example/",
    "cid:",
    "mailto:",
    "<!--",
    "-->",
    "<td",
    "<p>",
    "<h1>",
    "<port>",
    "&#38;",
    "=s",
    "%",
    "%e2",
    "?",
    "#",
    "x",
];

/// `count` strings, the same ones for the same `seed`.
pub fn strings(seed: u64, count: usize) -> impl Iterator<Item = String> {
    let mut state = seed | 1;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    (0..count).map(move |_| {
        let length = next() % 40;
        (0..length)
            .map(|_| {
                let pick = next();
                match pick % 4 {
                    0 => AWKWARD[(pick >> 8) as usize % AWKWARD.len()].to_string(),
                    1 => char::from_u32((pick >> 8) as u32 % 0x11_0000)
                        .unwrap_or('\u{fffd}')
                        .to_string(),
                    _ => PIECES[(pick >> 8) as usize % PIECES.len()].to_string(),
                }
            })
            .collect()
    })
}

/// `template` with `{c}` replaced by each awkward character in turn.
pub fn with_each_awkward(template: &str) -> impl Iterator<Item = String> + '_ {
    AWKWARD.iter().map(move |c| template.replace("{c}", c))
}
