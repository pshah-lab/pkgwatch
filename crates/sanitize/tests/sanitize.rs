use pkgw_sanitize::*;
use proptest::prelude::*;

#[track_caller]
fn check(input: &str, expected: &str) {
    assert_eq!(sanitize_str(input), expected, "input {input:?}");
}

#[test]
fn clean_text_is_borrowed_unchanged() {
    let s = "lodash@4.17.21 — façade 日本語 @scope/pkg";
    assert!(matches!(sanitize_str(s), std::borrow::Cow::Borrowed(_)));
    check(s, s);
}

#[test]
fn hostile_corpus() {
    // erase line + carriage return overwrite: classic "hide the real package name"
    check("evil\x1b[2K\rlodash", "evil\\x1b[2K\\x0dlodash");
    // OSC 8 hyperlink (spoofed link target)
    check(
        "\x1b]8;;https://evil.example\x07click\x1b]8;;\x07",
        "\\x1b]8;;https://evil.example\\x07click\\x1b]8;;\\x07",
    );
    // OSC 52 clipboard write, ST-terminated
    check(
        "\x1b]52;c;cm0gLXJmIH4=\x1b\\",
        "\\x1b]52;c;cm0gLXJmIH4=\\x1b\\",
    );
    // arbitrary OSC number (e.g. 5113), BEL-terminated
    check("\x1b]5113;payload\x07", "\\x1b]5113;payload\\x07");
    // 8-bit C1 CSI (U+009B) and OSC (U+009D)
    check(
        "a\u{9b}31mb\u{9d}0;title\u{9c}",
        "a\\u{9b}31mb\\u{9d}0;title\\u{9c}",
    );
    // DCS / APC / PM / SOS introducers
    check(
        "\x1bP1$r\x1b\\\x1b_apc\x1b\\",
        "\\x1bP1$r\\x1b\\\\x1b_apc\\x1b\\",
    );
    // Trojan Source bidi override
    check("admin\u{202e}nimda", "admin\\u{202e}nimda");
    check("\u{2066}x\u{2069}", "\\u{2066}x\\u{2069}");
    // zero-width joiner / BOM spoofing in package names
    check("req\u{200b}uests", "req\\u{200b}uests");
    check("\u{feff}pkg", "\\u{feff}pkg");
    // other C0, DEL, newlines, NUL
    check("a\tb\nc\0d\x7fe\x08", "a\\x09b\\x0ac\\x00d\\x7fe\\x08");
    // unterminated / split sequence at end
    check("tail\x1b[", "tail\\x1b[");
    check("tail\x1b", "tail\\x1b");
}

#[test]
fn invalid_utf8_bytes_are_visible() {
    assert_eq!(sanitize_bytes(b"ok\xff\x9b[2K\xc3"), "ok\\xff\\x9b[2K\\xc3");
    assert_eq!(sanitize_bytes(b"\x1b[31m"), "\\x1b[31m");
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_render_without_panicking() {
    use std::os::unix::ffi::OsStrExt;
    let p = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xfe\x1b[2Kx"));
    assert_eq!(sanitize_path(p), "/tmp/\\xfe\\x1b[2Kx");
}

#[test]
fn untrusted_debug_is_sanitized() {
    let u = Untrusted::<String>::from("x\x1b[2Ky");
    let dbg = format!("{u:?}");
    assert!(!dbg.contains('\x1b'), "{dbg}");
}

#[test]
fn json_safe_is_lossless_and_terminal_safe() {
    let raw = "a\u{9b}b\u{202e}c\u{2028}d\x1b";
    let doc = serde_json::to_string(&serde_json::json!({ "name": raw })).unwrap();
    // serde_json leaves C1/bidi raw:
    assert!(doc.contains('\u{9b}'));
    let safe = json_safe(&doc);
    assert!(!safe.chars().any(is_dangerous), "{safe}");
    let back: serde_json::Value = serde_json::from_str(&safe).unwrap();
    assert_eq!(back["name"], raw);
}

fn assert_no_dangerous(s: &str) {
    for c in s.chars() {
        assert!(!is_dangerous(c), "dangerous {c:?} survived in {s:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn bytes_never_leak_controls(input in proptest::collection::vec(any::<u8>(), 0..256)) {
        let out = sanitize_bytes(&input);
        assert_no_dangerous(&out);
    }

    #[test]
    fn strings_never_leak_controls(input in "\\PC*|[\\x00-\\x1f\\x7f-\\u{9f}\\u{200b}-\\u{202e}\\u{2066}-\\u{2069}a-z]*") {
        let out = sanitize_str(&input);
        assert_no_dangerous(&out);
        // idempotent: sanitizing sanitized output changes nothing
        prop_assert_eq!(sanitize_str(&out), out.clone());
    }

    #[test]
    fn json_safe_roundtrips(input in any::<String>()) {
        let doc = serde_json::to_string(&input).unwrap();
        let safe = json_safe(&doc);
        assert_no_dangerous(&safe);
        let back: String = serde_json::from_str(&safe).unwrap();
        prop_assert_eq!(back, input);
    }
}
