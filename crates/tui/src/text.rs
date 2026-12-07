//! The only way text reaches a ratatui widget in this crate (CWE-150).
//!
//! Every [`Span`] is built here and every string passes through `pkgw_sanitize` first, including
//! our own literals (a no-op for them). Views never call `Span::raw`/`Line::from(String)` with
//! data, so an untrusted string cannot reach a terminal cell unescaped.

use pkgw_model::{NativePath, Untrusted};
use pkgw_sanitize::sanitize_str;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

pub fn s(t: &str) -> Span<'static> {
    Span::raw(sanitize_str(t).into_owned())
}

pub fn st(t: &str, style: Style) -> Span<'static> {
    Span::styled(sanitize_str(t).into_owned(), style)
}

pub fn line(t: &str) -> Line<'static> {
    Line::from(s(t))
}

pub fn line_st(t: &str, style: Style) -> Line<'static> {
    Line::from(st(t, style))
}

/// Render an untrusted string to sanitized text (for composing with our own text).
pub fn u(x: &Untrusted<String>) -> String {
    x.render().into_owned()
}

/// Render a path to sanitized text.
pub fn p(x: &NativePath) -> String {
    x.render().into_owned()
}

/// Truncate to `n` characters with an ellipsis (after sanitizing, so escapes are counted).
pub fn trunc(t: &str, n: usize) -> String {
    let t = sanitize_str(t);
    if t.chars().count() <= n {
        t.into_owned()
    } else {
        let mut o: String = t.chars().take(n.saturating_sub(1)).collect();
        o.push('~');
        o
    }
}

/// Truncate to `n` characters keeping the END (the distinctive part of a path), marking the cut
/// with a leading `~`. Sanitizes first, like [`trunc`].
pub fn trunc_tail(t: &str, n: usize) -> String {
    let t = sanitize_str(t);
    let count = t.chars().count();
    if count <= n {
        t.into_owned()
    } else if n == 0 {
        String::new()
    } else {
        let mut o = String::from("~");
        o.extend(t.chars().skip(count - (n - 1)));
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trunc_tail_keeps_the_end() {
        assert_eq!(trunc_tail("abcdef", 6), "abcdef");
        assert_eq!(trunc_tail("abcdef", 4), "~def");
        assert_eq!(trunc_tail("abcdef", 0), "");
    }
}
