//! `singularity-page-tools` — Reader mode, collections, notes, reading list,
//! PDF annotations, safe markdown/diff tools, and `browser://` internal pages.

pub mod internal_pages;
pub mod page_tools;

use std::fmt;

/// Zero-allocation `Display` wrapper that streams HTML-escaped text directly into a formatter.
pub(crate) struct HtmlEscaped<'a>(pub(crate) &'a str);

impl fmt::Display for HtmlEscaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.0.as_bytes();
        let mut last = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            let esc = match b {
                b'&' => "&amp;",
                b'<' => "&lt;",
                b'>' => "&gt;",
                b'"' => "&quot;",
                b'\'' => "&#39;",
                _ => continue,
            };
            if i > last {
                f.write_str(&self.0[last..i])?;
            }
            f.write_str(esc)?;
            last = i + 1;
        }
        if last < bytes.len() {
            f.write_str(&self.0[last..])?;
        }
        Ok(())
    }
}

/// Appends HTML-escaped text (`&`, `<`, `>`, `"`, `'`) into `out` in a single slice-copying pass.
pub(crate) fn html_escape_into(out: &mut String, input: &str) {
    let bytes = input.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            _ => continue,
        };
        if i > last {
            out.push_str(&input[last..i]);
        }
        out.push_str(esc);
        last = i + 1;
    }
    if last < bytes.len() {
        out.push_str(&input[last..]);
    }
}

/// Strictly escapes HTML special characters to prevent XSS in text and attribute contexts.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    html_escape_into(&mut out, input);
    out
}

/// ASCII case-insensitive prefix test without heap allocation.
#[inline]
pub(crate) fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}
