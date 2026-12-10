//! Minimal localisation support (English and Turkish).
//!
//! UI strings live in `locales/<lang>.toml` (nested tables are flattened to
//! dotted keys). Knowledge-base and rule texts use [`LText`], which accepts
//! either a plain string or a `{ en = "...", tr = "..." }` table.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Tr,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Tr => "tr",
        }
    }

    /// Picks a language from the environment (`PQTOOLS_LANG`, then `LANG`).
    pub fn from_env() -> Lang {
        for var in ["PQTOOLS_LANG", "LC_ALL", "LANG"] {
            if let Ok(v) = std::env::var(var)
                && let Ok(l) = v.parse()
            {
                return l;
            }
        }
        Lang::En
    }
}

impl fmt::Display for Lang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl FromStr for Lang {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim().to_ascii_lowercase();
        if s.starts_with("tr") {
            Ok(Lang::Tr)
        } else if s.starts_with("en") || s == "c" || s == "posix" {
            Ok(Lang::En)
        } else {
            Err(format!("unsupported language '{s}' (use 'en' or 'tr')"))
        }
    }
}

/// Upper-cases text with the language's casing rules (Turkish i → İ, ı → I).
pub fn upper(lang: Lang, s: &str) -> String {
    match lang {
        Lang::Tr => s.replace('i', "İ").replace('ı', "I").to_uppercase(),
        Lang::En => s.to_uppercase(),
    }
}

/// Upper-cases the first letter (`kritik` → `Kritik`, `ışık` → `Işık`).
pub fn capitalize(lang: Lang, s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => upper(lang, &f.to_string()) + c.as_str(),
        None => String::new(),
    }
}

/// A possibly-localised text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LText {
    Plain(String),
    Map(BTreeMap<String, String>),
}

impl Default for LText {
    fn default() -> Self {
        LText::Plain(String::new())
    }
}

impl LText {
    pub fn get(&self, lang: Lang) -> &str {
        match self {
            LText::Plain(s) => s,
            LText::Map(m) => m
                .get(lang.code())
                .or_else(|| m.get("en"))
                .or_else(|| m.values().next())
                .map(String::as_str)
                .unwrap_or(""),
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            LText::Plain(s) => s.is_empty(),
            LText::Map(m) => m.values().all(|v| v.is_empty()),
        }
    }
}

static EN_SRC: &str = include_str!("../locales/en.toml");
static TR_SRC: &str = include_str!("../locales/tr.toml");

static CATALOGS: LazyLock<HashMap<Lang, HashMap<String, String>>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    m.insert(Lang::En, load_catalog(EN_SRC));
    m.insert(Lang::Tr, load_catalog(TR_SRC));
    m
});

fn load_catalog(src: &str) -> HashMap<String, String> {
    let value: toml::Table = toml::from_str(src).expect("embedded locale file must be valid TOML");
    let mut out = HashMap::new();
    flatten("", &toml::Value::Table(value), &mut out);
    out
}

fn flatten(prefix: &str, v: &toml::Value, out: &mut HashMap<String, String>) {
    match v {
        toml::Value::Table(t) => {
            for (k, v) in t {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&key, v, out);
            }
        }
        toml::Value::String(s) => {
            out.insert(prefix.to_string(), s.clone());
        }
        other => {
            out.insert(prefix.to_string(), other.to_string());
        }
    }
}

/// Looks up a UI string. Falls back to English, then to the key itself.
pub fn t(lang: Lang, key: &str) -> String {
    lookup(lang, key).unwrap_or_else(|| key.to_string())
}

/// Looks up a UI string without falling back to the key.
pub fn lookup(lang: Lang, key: &str) -> Option<String> {
    CATALOGS
        .get(&lang)
        .and_then(|c| c.get(key))
        .or_else(|| CATALOGS.get(&Lang::En).and_then(|c| c.get(key)))
        .cloned()
}

/// Looks up a UI string and substitutes `{name}` placeholders.
pub fn tf(lang: Lang, key: &str, args: &[(&str, &str)]) -> String {
    format_template(&t(lang, key), args)
}

/// Substitutes `{name}` placeholders in a template.
pub fn format_template(template: &str, args: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (k, v) in args {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogs_load_and_have_same_keys() {
        let en = CATALOGS.get(&Lang::En).unwrap();
        let tr = CATALOGS.get(&Lang::Tr).unwrap();
        assert!(!en.is_empty());
        let mut missing: Vec<_> = en.keys().filter(|k| !tr.contains_key(*k)).collect();
        missing.sort();
        assert!(missing.is_empty(), "keys missing in tr.toml: {missing:?}");
        let mut extra: Vec<_> = tr.keys().filter(|k| !en.contains_key(*k)).collect();
        extra.sort();
        assert!(extra.is_empty(), "keys only in tr.toml: {extra:?}");
    }

    #[test]
    fn ltext_fallbacks() {
        let mut m = BTreeMap::new();
        m.insert("en".to_string(), "Hello".to_string());
        let t = LText::Map(m);
        assert_eq!(t.get(Lang::Tr), "Hello");
        assert_eq!(LText::Plain("x".into()).get(Lang::Tr), "x");
    }

    #[test]
    fn lang_parse() {
        assert_eq!("tr_TR.UTF-8".parse::<Lang>().unwrap(), Lang::Tr);
        assert_eq!("en_US".parse::<Lang>().unwrap(), Lang::En);
        assert!("de".parse::<Lang>().is_err());
    }

    #[test]
    fn template_substitution() {
        assert_eq!(
            format_template("{a} and {b}", &[("a", "1"), ("b", "2")]),
            "1 and 2"
        );
    }
}
