//! Position-preserving comment stripping.
//!
//! Comments are replaced by spaces (newlines are kept) so byte offsets, line
//! and column numbers of the stripped text match the original. String
//! literals are preserved because algorithm names usually live in strings;
//! Python docstrings (string statements) count as documentation and are blanked.
//!
//! Handled literal forms: Rust raw strings (`r"…"`, `r#"…"#`, `br"…"`) and
//! nested block comments, C++ raw strings (`R"d(…)d"`), C# verbatim strings
//! (`@"…"` with `""`), JavaScript/TypeScript regular-expression literals and
//! triple-quoted strings with escaped quotes.

use super::lang::Language;

#[derive(Debug, Clone, Copy)]
struct Syntax {
    line: &'static [&'static str],
    block: Option<(&'static str, &'static str)>,
    /// `#` (or other line markers) only start a comment at line start or after whitespace.
    line_needs_ws: bool,
    single_quote_strings: bool,
    backtick_strings: bool,
    triple_quotes: bool,
    /// Backslash escapes inside triple-quoted strings.
    triple_escapes: bool,
    rust_lifetimes: bool,
    /// Rust raw strings and nested block comments.
    rust_raw: bool,
    /// C++ raw string literals `R"delim(...)delim"`.
    cpp_raw: bool,
    /// C# verbatim strings `@"..."` where `""` is a quote.
    cs_verbatim: bool,
    /// JavaScript / TypeScript regular-expression literals.
    js_regex: bool,
    /// Python: string statements (docstrings) are blanked like comments.
    docstrings: bool,
}

const fn syn(line: &'static [&'static str], block: Option<(&'static str, &'static str)>) -> Syntax {
    Syntax {
        line,
        block,
        line_needs_ws: false,
        single_quote_strings: true,
        backtick_strings: false,
        triple_quotes: false,
        triple_escapes: false,
        rust_lifetimes: false,
        rust_raw: false,
        cpp_raw: false,
        cs_verbatim: false,
        js_regex: false,
        docstrings: false,
    }
}

fn syntax(lang: Language) -> Option<Syntax> {
    use Language::*;
    let c_block = Some(("/*", "*/"));
    Some(match lang {
        C | Cpp | ObjC | Java | Kotlin | Scala | Groovy | CSharp | Swift | Dart | Solidity => {
            let mut s = syn(&["//"], c_block);
            s.triple_quotes =
                matches!(lang, Kotlin | Scala | Groovy | Swift | Java | Dart | CSharp);
            s.triple_escapes = matches!(lang, Groovy | Swift | Java | Dart);
            s.cpp_raw = matches!(lang, C | Cpp | ObjC);
            s.cs_verbatim = lang == CSharp;
            s
        }
        Go => {
            let mut s = syn(&["//"], c_block);
            s.backtick_strings = true;
            s
        }
        JavaScript | TypeScript => {
            let mut s = syn(&["//"], c_block);
            s.backtick_strings = true;
            s.js_regex = true;
            s
        }
        Rust => {
            let mut s = syn(&["//"], c_block);
            s.rust_lifetimes = true;
            s.rust_raw = true;
            s
        }
        Php => syn(&["//", "#"], c_block),
        Python => {
            let mut s = syn(&["#"], None);
            s.triple_quotes = true;
            s.triple_escapes = true;
            s.docstrings = true;
            s
        }
        Ruby | Elixir => syn(&["#"], None),
        Shell | Dockerfile | Yaml | Toml | Conf => {
            let mut s = syn(&["#"], None);
            s.line_needs_ws = true;
            s
        }
        Properties | Ini => {
            let mut s = syn(&["#", ";"], None);
            s.line_needs_ws = true;
            s.single_quote_strings = false;
            s
        }
        PowerShell => {
            let mut s = syn(&["#"], Some(("<#", "#>")));
            s.line_needs_ws = true;
            s
        }
        Terraform => syn(&["#", "//"], c_block),
        // Bicep: `//` and `/* */` comments, strings in single quotes, `'''` multi-line strings.
        Bicep => {
            let mut s = syn(&["//"], c_block);
            s.triple_quotes = true;
            s
        }
        Xml => syn(&[], Some(("<!--", "-->"))),
        Json => return None,
    })
}

/// Returns `text` with comments blanked out.
pub fn strip_comments(lang: Language, text: &str) -> String {
    let Some(s) = syntax(lang) else {
        return text.to_string();
    };
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let n = b.len();
    let mut i = 0;

    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' && *c != b'\r' {
                *c = b' ';
            }
        }
    };
    let starts = |i: usize, pat: &str| b[i..].starts_with(pat.as_bytes());

    while i < n {
        let c = b[i];
        // block comments
        if let Some((open, close)) = s.block
            && starts(i, open)
        {
            let end = if s.rust_raw {
                nested_block_end(b, i, open, close)
            } else {
                find(b, i + open.len(), close).map_or(n, |e| e + close.len())
            };
            blank(&mut out, i, end);
            i = end;
            continue;
        }
        // line comments
        if let Some(marker) = s.line.iter().find(|m| starts(i, m)) {
            let ws_ok = !s.line_needs_ws || i == 0 || b[i - 1].is_ascii_whitespace();
            // `#!` shebang and `#` inside words (e.g. URL fragments) are not comments in shells
            if ws_ok {
                let end = memchr(b, i, b'\n').unwrap_or(n);
                blank(&mut out, i, end);
                i = end;
                continue;
            }
            i += marker.len();
            continue;
        }
        // strings
        if s.triple_quotes && (starts(i, "\"\"\"") || starts(i, "'''")) {
            let end = skip_triple(b, i + 3, &b[i..i + 3], s.triple_escapes);
            if s.docstrings {
                let start = i - python_prefix_len(b, i);
                if is_statement_start(&out, start) {
                    blank(&mut out, start, end);
                }
            }
            i = end;
            continue;
        }
        if s.rust_raw
            && let Some(end) = rust_raw_string(b, i)
        {
            i = end;
            continue;
        }
        if s.cpp_raw
            && let Some(end) = cpp_raw_string(b, i)
        {
            i = end;
            continue;
        }
        if s.cs_verbatim
            && let Some(end) = cs_verbatim_string(b, i)
        {
            i = end;
            continue;
        }
        if s.js_regex
            && c == b'/'
            && regex_allowed(&out, i)
            && let Some(end) = skip_regex(b, i + 1)
        {
            i = end;
            continue;
        }
        match c {
            b'"' => {
                i = skip_string(b, i + 1, b'"', true);
                continue;
            }
            b'\'' if s.rust_lifetimes => {
                // char literal: 'x' or '\n' or '\u{..}'; otherwise a lifetime
                if i + 2 < n && b[i + 1] == b'\\' {
                    i = skip_string(b, i + 1, b'\'', true);
                } else if let Some(len) = utf8_char_len(b, i + 1) {
                    if i + 1 + len < n && b[i + 1 + len] == b'\'' {
                        i += len + 2;
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
                continue;
            }
            b'\'' if s.single_quote_strings => {
                i = skip_string(b, i + 1, b'\'', true);
                continue;
            }
            b'`' if s.backtick_strings => {
                i = skip_string(b, i + 1, b'`', lang != Language::Go);
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    // Only ASCII spaces were written over comment bytes, but a multi-byte
    // character may have been partially overwritten at a boundary; recover safely.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// End of a (possibly nested) block comment starting at `i`.
fn nested_block_end(b: &[u8], i: usize, open: &str, close: &str) -> usize {
    let (o, c) = (open.as_bytes(), close.as_bytes());
    let mut depth = 0usize;
    let mut j = i;
    while j < b.len() {
        if b[j..].starts_with(o) {
            depth += 1;
            j += o.len();
        } else if b[j..].starts_with(c) {
            depth -= 1;
            j += c.len();
            if depth == 0 {
                return j;
            }
        } else {
            j += 1;
        }
    }
    b.len()
}

/// Skips a triple-quoted string body starting after the opening quotes.
fn skip_triple(b: &[u8], mut i: usize, quote: &[u8], escapes: bool) -> usize {
    while i < b.len() {
        if escapes && b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i..].starts_with(quote) {
            return i + quote.len();
        }
        i += 1;
    }
    b.len()
}

/// Length of a Python string prefix (`r`, `b`, `f`, `rb` ...) right before `i`.
fn python_prefix_len(b: &[u8], i: usize) -> usize {
    let mut k = 0;
    while k < 2 && i > k && matches!(b[i - k - 1].to_ascii_lowercase(), b'r' | b'b' | b'u' | b'f') {
        k += 1;
    }
    if i > k && is_ident(b[i - k - 1]) {
        0
    } else {
        k
    }
}

/// The previous non-whitespace byte of the already processed text, and
/// whether a newline lies between it and `i`.
fn previous_significant(out: &[u8], i: usize) -> (Option<(usize, u8)>, bool) {
    let mut newline = false;
    let mut j = i;
    while j > 0 {
        j -= 1;
        let c = out[j];
        if c == b'\n' {
            newline = true;
        } else if !c.is_ascii_whitespace() {
            return (Some((j, c)), newline);
        }
    }
    (None, true)
}

/// A Python string that starts a statement (a docstring or a bare string):
/// the first token on its line, not continuing an expression.
fn is_statement_start(out: &[u8], i: usize) -> bool {
    match previous_significant(out, i) {
        (None, _) => true,
        (Some(_), false) => false,
        (Some((_, c)), true) => !b"=([{,+-*/%\\|&<>!~^@".contains(&c),
    }
}

/// Rust raw string `r"..."`, `r#"..."#`, `br"..."` starting at `i`.
fn rust_raw_string(b: &[u8], i: usize) -> Option<usize> {
    let mut j = i;
    if b[j] == b'b' {
        j += 1;
    }
    if b.get(j) != Some(&b'r') || (i > 0 && is_ident(b[i - 1])) {
        return None;
    }
    j += 1;
    let hashes = b[j..].iter().take_while(|&&c| c == b'#').count();
    j += hashes;
    if b.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    while j < b.len() {
        if b[j] == b'"'
            && b[j + 1..]
                .iter()
                .take(hashes)
                .filter(|&&c| c == b'#')
                .count()
                == hashes
        {
            return Some(j + 1 + hashes);
        }
        j += 1;
    }
    Some(b.len())
}

/// C++ raw string `R"delim(...)delim"` (also `u8R`, `uR`, `UR`, `LR`) at `i`.
fn cpp_raw_string(b: &[u8], i: usize) -> Option<usize> {
    if b[i] != b'R' || b.get(i + 1) != Some(&b'"') {
        return None;
    }
    let prefix_ok = |k: usize| k == 0 || !is_ident(b[k - 1]);
    let ok = prefix_ok(i)
        || (i >= 1 && matches!(b[i - 1], b'u' | b'U' | b'L') && prefix_ok(i - 1))
        || (i >= 2 && &b[i - 2..i] == b"u8" && prefix_ok(i - 2));
    if !ok {
        return None;
    }
    let start = i + 2;
    let open = b[start..].iter().take(17).position(|&c| c == b'(')? + start;
    let delim = &b[start..open];
    if delim
        .iter()
        .any(|c| c.is_ascii_whitespace() || matches!(c, b'\\' | b')' | b'"'))
    {
        return None;
    }
    let mut close = Vec::with_capacity(delim.len() + 2);
    close.push(b')');
    close.extend_from_slice(delim);
    close.push(b'"');
    let mut j = open + 1;
    while j < b.len() {
        if b[j..].starts_with(&close) {
            return Some(j + close.len());
        }
        j += 1;
    }
    Some(b.len())
}

/// C# verbatim string `@"..."` / `$@"..."` / `@$"..."` at `i` (`""` is a quote).
fn cs_verbatim_string(b: &[u8], i: usize) -> Option<usize> {
    let body = if b[i..].starts_with(b"@\"") {
        i + 2
    } else if b[i..].starts_with(b"$@\"") || b[i..].starts_with(b"@$\"") {
        i + 3
    } else {
        return None;
    };
    let mut j = body;
    while j < b.len() {
        if b[j] == b'"' {
            if b.get(j + 1) == Some(&b'"') {
                j += 2;
                continue;
            }
            return Some(j + 1);
        }
        j += 1;
    }
    Some(b.len())
}

/// Whether a `/` at `i` starts a regular expression rather than a division.
fn regex_allowed(out: &[u8], i: usize) -> bool {
    let (prev, _) = previous_significant(out, i);
    let Some((p, c)) = prev else {
        return true;
    };
    if b"(,=:[!&|?{};+-*%~^<>".contains(&c) {
        return true;
    }
    if is_ident(c) {
        let mut s = p + 1;
        while s > 0 && is_ident(out[s - 1]) {
            s -= 1;
        }
        return matches!(
            &out[s..=p],
            b"return"
                | b"typeof"
                | b"case"
                | b"do"
                | b"else"
                | b"in"
                | b"of"
                | b"new"
                | b"delete"
                | b"void"
                | b"throw"
                | b"yield"
                | b"await"
        );
    }
    false
}

/// Skips a regular-expression literal body (after the opening `/`) and its
/// flags. `None` when the line ends first (then it was a division).
fn skip_regex(b: &[u8], mut i: usize) -> Option<usize> {
    let mut class = false;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'\n' => return None,
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => {
                i += 1;
                while i < b.len() && b[i].is_ascii_alphabetic() {
                    i += 1;
                }
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Skips a string literal starting after its opening quote. Strings stop at an
/// unescaped closing quote; unterminated single-line strings stop at the line end.
fn skip_string(b: &[u8], mut i: usize, quote: u8, escapes: bool) -> usize {
    let multiline = quote == b'`';
    while i < b.len() {
        let c = b[i];
        if escapes && c == b'\\' {
            i += 2;
            continue;
        }
        if c == quote {
            return i + 1;
        }
        if c == b'\n' && !multiline {
            return i;
        }
        i += 1;
    }
    b.len()
}

fn utf8_char_len(b: &[u8], i: usize) -> Option<usize> {
    let c = *b.get(i)?;
    Some(match c {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    })
}

fn memchr(b: &[u8], from: usize, c: u8) -> Option<usize> {
    b[from..].iter().position(|&x| x == c).map(|p| p + from)
}

fn find(b: &[u8], from: usize, pat: &str) -> Option<usize> {
    let p = pat.as_bytes();
    if from >= b.len() || p.is_empty() {
        return None;
    }
    b[from..]
        .windows(p.len())
        .position(|w| w == p)
        .map(|x| x + from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_c_comments_preserving_positions() {
        let src = "a = rsa(); // RSA here\n/* multi\nline RSA */ b = \"// not a comment\";";
        let out = strip_comments(Language::Java, src);
        assert_eq!(out.len(), src.len());
        assert!(out.contains("a = rsa();"));
        assert!(!out.contains("RSA here"));
        assert!(!out.contains("line RSA"));
        assert!(out.contains("\"// not a comment\""));
        assert_eq!(out.matches('\n').count(), src.matches('\n').count());
    }

    #[test]
    fn python_hash_and_strings() {
        let src = "x = '#not comment' # comment RSA\nkey = rsa.generate_private_key()";
        let out = strip_comments(Language::Python, src);
        assert!(out.contains("'#not comment'"));
        assert!(!out.contains("comment RSA"));
        assert!(out.contains("rsa.generate_private_key()"));
    }

    #[test]
    fn rust_lifetimes_do_not_open_strings() {
        let src = "fn f<'a>(x: &'a str) { let c = 'x'; } // RSA\nlet k = Rsa::generate(2048);";
        let out = strip_comments(Language::Rust, src);
        assert!(!out.contains("RSA"));
        assert!(out.contains("Rsa::generate(2048)"));
    }

    #[test]
    fn shell_hash_inside_word_is_not_comment() {
        let src = "curl http://x/#frag # trailing\nopenssl genrsa 2048";
        let out = strip_comments(Language::Shell, src);
        assert!(out.contains("http://x/#frag"));
        assert!(!out.contains("trailing"));
        assert!(out.contains("openssl genrsa 2048"));
    }

    #[test]
    fn go_raw_strings_and_utf8() {
        let src = "s := `raw \\ // still raw`\n// yorum: şifre ğüç\nx := 1";
        let out = strip_comments(Language::Go, src);
        assert!(out.contains("// still raw"));
        assert!(!out.contains("yorum"));
        assert!(out.contains("x := 1"));
        assert_eq!(out.len(), src.len());
    }

    #[test]
    fn unterminated_constructs_do_not_panic() {
        for lang in super::super::lang::ALL {
            for src in [
                "\"unterminated /* block 'x",
                "'",
                "/*",
                "r#\"never closed",
                "R\"x(open",
                "@\"open",
                "x = /open",
                "\"\"\"",
                "b",
                "R",
                "@",
                "/* /* nested",
            ] {
                let out = strip_comments(*lang, src);
                assert_eq!(out.len(), src.len(), "{lang:?} {src:?}");
            }
        }
    }

    #[test]
    fn rust_raw_strings_and_nested_comments() {
        let src = r####"let a = r#"say "hi" // not a comment"#; /* outer /* inner */ RSA */ let k = Rsa::generate(2048);
let b = br"\"; // RSA
let c = r#type;"####;
        let out = strip_comments(Language::Rust, src);
        assert!(out.contains("// not a comment"));
        assert!(!out.contains("RSA"), "{out}");
        assert!(out.contains("Rsa::generate(2048)"));
        assert!(out.contains("let c = r#type;"));
        assert_eq!(out.len(), src.len());
    }

    #[test]
    fn cpp_raw_and_csharp_verbatim_strings() {
        let src = r#"auto s = R"pem(-----BEGIN " // x)pem"; // RSA
int k = 1;"#;
        let out = strip_comments(Language::Cpp, src);
        assert!(out.contains(r#"-----BEGIN " // x"#));
        assert!(!out.contains("RSA"));
        let src = r#"var p = @"C:\keys\"; // RSA
var q = @"say ""hi"" // no"; // DSA
var r = 1;"#;
        let out = strip_comments(Language::CSharp, src);
        assert!(!out.contains("RSA"), "{out}");
        assert!(!out.contains("DSA"), "{out}");
        assert!(out.contains("// no"));
        assert!(out.contains("var r = 1;"));
    }

    #[test]
    fn javascript_regex_literals() {
        let src = r#"const re = /["'\/]+/g; // RSA
const half = total / 2; const s = 'ECDSA';"#;
        let out = strip_comments(Language::JavaScript, src);
        assert!(!out.contains("RSA"), "{out}");
        assert!(out.contains("'ECDSA'"));
        let src = r#"if (x) return /ab'c/.test(y); // DSA
const k = createSign('RSA-SHA1');"#;
        let out = strip_comments(Language::JavaScript, src);
        assert!(!out.contains("DSA\n"), "{out}");
        assert!(out.contains("createSign('RSA-SHA1')"));
    }

    #[test]
    fn python_docstrings_are_documentation() {
        let src = r#"def f():
    """Generates RSA.generate(1024) keys \""" still doc."""
    pem = """
-----BEGIN-----
"""
    k = RSA.generate(2048)
"#;
        let out = strip_comments(Language::Python, src);
        assert!(!out.contains("1024"), "{out}");
        assert!(!out.contains("still doc"), "{out}");
        assert!(
            out.contains("-----BEGIN-----"),
            "assigned string kept: {out}"
        );
        assert!(out.contains("RSA.generate(2048)"));
        assert_eq!(out.len(), src.len());
        let src = "call(\n    \"\"\"RSA arg\"\"\",\n)\nr'''raw RSA doc'''\n";
        let out = strip_comments(Language::Python, src);
        assert!(out.contains("RSA arg"));
        assert!(!out.contains("raw RSA doc"));
    }
}
