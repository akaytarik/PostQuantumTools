//! Dated regulatory / standards / threat-landscape events (`kb/landscape.toml`).

use crate::i18n::LText;
use serde::Deserialize;
use std::sync::LazyLock;

static SRC: &str = include_str!("../../kb/landscape.toml");

#[derive(Debug, Clone, Deserialize)]
pub struct Event {
    pub date: String,
    pub kind: String,
    pub title: LText,
    pub body: LText,
    #[serde(default)]
    pub impact: LText,
    pub source: String,
}

#[derive(Deserialize)]
struct File {
    event: Vec<Event>,
}

static EVENTS: LazyLock<Vec<Event>> = LazyLock::new(|| {
    let mut f: File = toml::from_str(SRC).expect("embedded kb/landscape.toml must be valid");
    f.event.sort_by(|a, b| b.date.cmp(&a.date));
    f.event
});

/// All events, newest first.
pub fn events() -> &'static [Event] {
    &EVENTS
}

#[cfg(test)]
mod tests {
    #[test]
    fn landscape_loads_sorted() {
        let ev = super::events();
        assert!(ev.len() >= 5);
        assert!(ev.windows(2).all(|w| w[0].date >= w[1].date));
        assert!(ev.iter().all(|e| e.source.starts_with("https://")));
    }
}
