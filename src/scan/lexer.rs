//! Position-preserving comment stripping.
//!
//! Comments are replaced by spaces (newlines are kept) so byte offsets, line
//! and column numbers of the stripped text match the original. String
//! literals are preserved because algorithm names usually live in strings.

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
    rust_lifetimes: bool,
}

const fn syn(line: &'static [&'static str], block: Option<(&'static str, &'static str)>) -> Syntax {
    Syntax {
        line,
        block,
        line_needs_ws: false,
        single_quote_strings: true,
        backtick_strings: false,
        triple_quotes: false,
        rust_lifetimes: false,
    }
}

fn syntax(lang: Language) -> Option<Syntax> {
    use Language::*;
    let c_block = Some(("/*", "*/"));
    Some(match lang {
        C | Cpp | ObjC | Java | Kotlin | Scala | Groovy | CSharp | Swift | Dart => {
            let mut s = syn(&["//"], c_block);
            s.triple_quotes = matches!(lang, Kotlin | Scala | Groovy | Swift | Java | Dart);
            s
        }
        Go | JavaScript | TypeScript => {
            let mut s = syn(&["//"], c_block);
            s.backtick_strings = true;
            s
        }
        Rust => {
            let mut s = syn(&["//"], c_block);
            s.rust_lifetimes = true;
            s
        }
        Php => syn(&["//", "#"], c_block),
        Python => {
            let mut s = syn(&["#"], None);
            s.triple_quotes = true;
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
        if let Some((open, close)) = s.block {
            if starts(i, open) {
                let end = find(b, i + open.len(), close).map_or(n, |e| e + close.len());
                blank(&mut out, i, end);
                i = end;
                continue;
            }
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
            let q = &text[i..i + 3];
            let end = find(b, i + 3, q).map_or(n, |e| e + 3);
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
            let _ = strip_comments(*lang, "\"unterminated /* block 'x");
            let _ = strip_comments(*lang, "'");
            let _ = strip_comments(*lang, "/*");
        }
    }
}
