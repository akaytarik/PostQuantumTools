//! Code ownership: routes every finding to the team that has to act on it.
//!
//! The scan reads the repository's CODEOWNERS file from the places GitHub and
//! GitLab look for it and records the owners of each finding's file in the
//! finding's `owners` context. The summary then counts the open work per
//! owner, the migration plan names the owners of each work item, and
//! `--owner` narrows a scan, report, merge or plan to one team's findings, so
//! that in a monorepo every team can gate its own pipeline on its own debt.
//!
//! Patterns are matched the way each platform matches them. GitHub uses
//! gitignore syntax without negation or character ranges: a pattern without
//! a slash matches at any depth, one with a leading or inner slash is relative
//! to the repository root, `dir/*` matches the files directly in `dir`, and
//! the last matching line wins. GitLab treats every pattern that does not
//! start with `/` as matching at any depth, matches a pattern without a
//! trailing slash as a file path, and supports sections: each section is
//! matched on its own (lines without owners take the section's default
//! owners) and the owners of every matching section apply.

use crate::model::{Finding, OwnerLoad, ScanReport, Severity};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Where GitHub (`.github/`, root, `docs/`) and GitLab (root, `docs/`,
/// `.gitlab/`) look for the file; the first one found is used.
pub const LOCATIONS: &[&str] = &[
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".gitlab/CODEOWNERS",
];

/// Finding context key holding the owners, separated by spaces.
pub const CONTEXT_KEY: &str = "owners";

/// The `--owner` value that selects findings in files nobody owns.
pub const NONE: &str = "none";

/// GitHub rejects CODEOWNERS files above 3 MB; larger files are not read.
const MAX_SIZE: u64 = 3 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    GitHub,
    GitLab,
}

#[derive(Debug)]
struct Entry {
    re: Regex,
    owners: Vec<String>,
}

#[derive(Debug)]
struct Section {
    name: String,
    entries: Vec<Entry>,
}

/// A parsed CODEOWNERS file.
#[derive(Debug)]
pub struct CodeOwners {
    /// The file the rules were read from.
    pub file: PathBuf,
    pub flavor: Flavor,
    sections: Vec<Section>,
}

impl CodeOwners {
    /// Parses a CODEOWNERS file. Lines that cannot be read as a rule are
    /// skipped, as GitHub and GitLab skip them.
    pub fn parse(src: &str, flavor: Flavor, file: PathBuf) -> Self {
        let mut sections = vec![Section {
            name: String::new(),
            entries: Vec::new(),
        }];
        let mut defaults: Vec<String> = Vec::new();
        let mut cur = 0;
        for raw in src.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if flavor == Flavor::GitLab
                && let Some((name, owners)) = section_header(line)
            {
                // A header's default owners apply to the lines below it;
                // sections with the same name (any case) are one section.
                defaults = owners;
                cur = match sections
                    .iter()
                    .position(|s| s.name.eq_ignore_ascii_case(&name))
                {
                    Some(i) => i,
                    None => {
                        sections.push(Section {
                            name,
                            entries: Vec::new(),
                        });
                        sections.len() - 1
                    }
                };
                continue;
            }
            let (pattern, mut owners) = split_line(line);
            let Some(re) = (match flavor {
                Flavor::GitHub => github_regex(&pattern),
                Flavor::GitLab => gitlab_regex(&pattern),
            }) else {
                continue;
            };
            let exclusion = flavor == Flavor::GitLab && pattern.starts_with('!');
            if exclusion {
                owners.clear();
            } else if owners.is_empty() && flavor == Flavor::GitLab {
                owners = defaults.clone();
            }
            sections[cur].entries.push(Entry { re, owners });
        }
        sections.retain(|s| !s.entries.is_empty());
        CodeOwners {
            file,
            flavor,
            sections,
        }
    }

    /// Owners of a path relative to the repository root (`/`-separated), in
    /// the order the file names them; empty when no rule assigns one.
    pub fn owners_of(&self, path: &str) -> Vec<String> {
        let path = path.replace('\\', "/");
        let path = path.trim_start_matches("./").trim_start_matches('/');
        let mut out: Vec<String> = Vec::new();
        for s in &self.sections {
            if let Some(e) = s.entries.iter().rev().find(|e| e.re.is_match(path)) {
                for o in &e.owners {
                    if !out.iter().any(|x| x.eq_ignore_ascii_case(o)) {
                        out.push(o.clone());
                    }
                }
            }
        }
        out
    }

    /// Number of rules read.
    pub fn rules(&self) -> usize {
        self.sections.iter().map(|s| s.entries.len()).sum()
    }
}

/// `[Section]`, `^[Optional section]` or `[Section][2]`, followed by the
/// section's default owners.
fn section_header(line: &str) -> Option<(String, Vec<String>)> {
    let rest = line.strip_prefix('^').unwrap_or(line);
    let rest = rest.strip_prefix('[')?;
    let end = rest.find(']')?;
    let name = rest[..end].trim().to_string();
    if name.is_empty() {
        return None;
    }
    let mut rest = &rest[end + 1..];
    // Required approvals: `[Section][2]`.
    if let Some(r) = rest.strip_prefix('[')
        && let Some(e) = r.find(']')
        && r[..e].chars().all(|c| c.is_ascii_digit())
    {
        rest = &r[e + 1..];
    }
    // `[abc].txt` is a pattern, not a header.
    if !(rest.is_empty() || rest.starts_with(char::is_whitespace)) {
        return None;
    }
    let owners = owner_tokens(rest);
    Some((name, owners))
}

/// Splits a rule into its pattern (with `\ ` and `\#` unescaped) and owners.
fn split_line(line: &str) -> (String, Vec<String>) {
    let mut pattern = String::new();
    let mut chars = line.char_indices().peekable();
    let mut rest_at = line.len();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some(&(_, n)) if n.is_whitespace() || n == '#' => {
                    pattern.push(n);
                    chars.next();
                }
                _ => pattern.push('\\'),
            },
            c if c.is_whitespace() => {
                rest_at = i;
                break;
            }
            c => pattern.push(c),
        }
    }
    (pattern, owner_tokens(&line[rest_at..]))
}

/// Owner tokens up to an inline `#` comment.
fn owner_tokens(s: &str) -> Vec<String> {
    s.split_whitespace()
        .take_while(|t| !t.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// One path segment of a glob: `*` and `?` stay within the segment.
/// GitLab (Ruby `fnmatch` with extended globs) also has `[...]` classes and
/// `{a,b}` alternatives; GitHub supports neither and reads them literally.
fn glob_segment(seg: &str, flavor: Flavor) -> String {
    let mut o = String::new();
    let chars: Vec<char> = seg.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                while i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 1;
                }
                o.push_str("[^/]*");
            }
            '?' => o.push_str("[^/]"),
            '\\' if i + 1 < chars.len() => {
                i += 1;
                o.push_str(&regex::escape(&chars[i].to_string()));
            }
            '[' if flavor == Flavor::GitLab => {
                match chars[i + 1..].iter().position(|&c| c == ']') {
                    Some(len) if len > 0 => {
                        let raw: String = chars[i + 1..i + 1 + len].iter().collect();
                        let (neg, body) = match raw.strip_prefix(['!', '^']) {
                            Some(b) => (true, b.to_string()),
                            None => (false, raw),
                        };
                        if neg && body.is_empty() {
                            o.push_str(r"\[");
                        } else {
                            let body: String = body
                                .chars()
                                .map(|c| match c {
                                    '\\' | '[' | ']' | '^' | '/' => format!("\\{c}"),
                                    c => c.to_string(),
                                })
                                .collect();
                            o.push('[');
                            if neg {
                                o.push_str("^/");
                            }
                            o.push_str(&body);
                            o.push(']');
                            i += len + 1;
                        }
                    }
                    _ => o.push_str(r"\["),
                }
            }
            '{' if flavor == Flavor::GitLab => {
                match chars[i + 1..].iter().position(|&c| c == '}') {
                    Some(len) => {
                        let body: String = chars[i + 1..i + 1 + len].iter().collect();
                        let alts: Vec<String> = body
                            .split(',')
                            .map(|a| glob_segment(a, Flavor::GitHub))
                            .collect();
                        o.push_str(&format!("(?:{})", alts.join("|")));
                        i += len + 1;
                    }
                    None => o.push_str(r"\{"),
                }
            }
            c => o.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    o
}

/// Joins glob segments; `**` matches any number of directories.
fn glob_path(segs: &[&str], flavor: Flavor) -> String {
    let mut re = String::new();
    for (i, seg) in segs.iter().enumerate() {
        let last = i + 1 == segs.len();
        if *seg == "**" {
            re.push_str(if last { ".*" } else { "(?:.*/)?" });
            continue;
        }
        re.push_str(&glob_segment(seg, flavor));
        if !last {
            re.push('/');
        }
    }
    re
}

/// GitHub (gitignore) matching of a path relative to the repository root.
fn github_regex(pattern: &str) -> Option<Regex> {
    // Negation is not supported: GitHub skips such lines.
    if pattern.starts_with('!') {
        return None;
    }
    let dir_only = pattern.len() > 1 && pattern.ends_with('/');
    let p = pattern.trim_end_matches('/');
    let anchored = p.contains('/');
    let p = p.trim_start_matches('/');
    if p.is_empty() {
        return None;
    }
    let segs: Vec<&str> = p.split('/').collect();
    let mut re = String::from("^");
    if !anchored {
        re.push_str("(?:.*/)?");
    }
    re.push_str(&glob_path(&segs, Flavor::GitHub));
    let last = segs[segs.len() - 1];
    if last == "**" {
        // `dir/**`: everything inside.
    } else if dir_only {
        re.push_str("/.*");
    } else if last == "*" && anchored {
        // `docs/*` and `/*`: direct files in that directory, not deeper.
    } else {
        // A file, or a directory and everything in it.
        re.push_str("(?:/.*)?");
    }
    re.push('$');
    Regex::new(&re).ok()
}

fn expand_gitlab_braces(pattern: &str, limit: usize) -> Vec<String> {
    let mut out = vec![pattern.to_string()];
    loop {
        let mut expanded = false;
        let mut next = Vec::new();
        for pat in out {
            if let Some((start, end)) = find_slash_brace(&pat)
                && next.len() < limit
            {
                let pre = &pat[..start];
                let suf = &pat[end + 1..];
                for alt in pat[start + 1..end].split(',') {
                    if next.len() >= limit {
                        break;
                    }
                    next.push(format!("{pre}{alt}{suf}"));
                }
                expanded = true;
            } else {
                next.push(pat);
            }
        }
        out = next;
        if !expanded || out.len() >= limit {
            break;
        }
    }
    out
}

fn find_slash_brace(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'{'
            && let Some(rel) = bytes[i + 1..].iter().position(|&b| b == b'}')
        {
            let end = i + 1 + rel;
            if s[i + 1..end].contains('/') {
                return Some((i, end));
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    None
}

/// GitLab matching: relative patterns match at any depth (`/**/pattern`), a
/// trailing slash means everything in the directory, `*` alone means every
/// file, and anything else is matched as a file path.
fn gitlab_regex(pattern: &str) -> Option<Regex> {
    let pattern = pattern.strip_prefix('!').unwrap_or(pattern);
    if pattern.is_empty() {
        return None;
    }
    if pattern == "*" {
        return Regex::new("^.*$").ok();
    }
    let branches = expand_gitlab_braces(pattern, 32);
    let parts: Vec<String> = branches
        .into_iter()
        .map(|pat| {
            let mut p = if pat.starts_with('/') {
                pat
            } else {
                format!("/**/{pat}")
            };
            if p.ends_with('/') {
                p.push_str("**");
            }
            let p = p.trim_start_matches('/');
            let segs: Vec<&str> = p.split('/').collect();
            glob_path(&segs, Flavor::GitLab)
        })
        .collect();
    if parts.len() == 1 {
        Regex::new(&format!("^{}$", parts[0])).ok()
    } else {
        Regex::new(&format!("^(?:{})$", parts.join("|"))).ok()
    }
}

/// The CODEOWNERS file governing `target`, and the target's path relative
/// to the directory holding that file (`""` or `services/payments/`), to
/// prefix walked paths with.
///
/// The search starts at the scanned directory and goes up to the repository
/// root (the closest directory with `.git`); the first directory with a
/// CODEOWNERS file in one of the [`LOCATIONS`] wins. A scanned sub-directory
/// thus uses the repository's file, and a project with its own file nested
/// in a larger tree (an example app, a vendored service) uses its own.
pub fn discover(target: &Path) -> Option<(CodeOwners, String)> {
    let abs = std::fs::canonicalize(target).ok()?;
    let start = if abs.is_file() {
        abs.parent()?.to_path_buf()
    } else {
        abs
    };
    let in_repo = start.ancestors().any(|dir| dir.join(".git").exists());
    let mut found = None;
    for dir in start.ancestors() {
        if let Some((file, rel)) = LOCATIONS
            .iter()
            .map(|l| (dir.join(l), *l))
            .find(|(p, _)| p.is_file())
        {
            found = Some((dir.to_path_buf(), file, rel));
            break;
        }
        if !in_repo || dir.join(".git").exists() {
            break;
        }
    }
    let (root, file, rel) = found?;
    if file.metadata().ok()?.len() > MAX_SIZE {
        return None;
    }
    let src = std::fs::read_to_string(&file).ok()?;
    let flavor = if rel.starts_with(".gitlab/") {
        Flavor::GitLab
    } else if rel.starts_with(".github/") {
        Flavor::GitHub
    } else if root.join(".gitlab-ci.yml").is_file() && !root.join(".github").is_dir() {
        Flavor::GitLab
    } else if src.lines().any(|l| section_header(l.trim()).is_some()) {
        // Only GitLab has sections.
        Flavor::GitLab
    } else {
        Flavor::GitHub
    };
    let co = CodeOwners::parse(&src, flavor, file);
    let prefix = start
        .strip_prefix(&root)
        .ok()?
        .to_string_lossy()
        .replace('\\', "/");
    let prefix = if prefix.is_empty() {
        prefix
    } else {
        format!("{prefix}/")
    };
    Some((co, prefix))
}

/// The owners recorded on a finding.
pub fn of(f: &Finding) -> Vec<&str> {
    f.context
        .get(CONTEXT_KEY)
        .map(|v| v.split_whitespace().collect())
        .unwrap_or_default()
}

fn norm_owner(s: &str) -> String {
    s.trim().trim_start_matches('@').to_ascii_lowercase()
}

/// Is the finding owned by one of `wanted` (`none` selects unowned files)?
/// Owners compare case-insensitively, with or without the leading `@`.
pub fn owned_by(f: &Finding, wanted: &[String]) -> bool {
    let owners = of(f);
    wanted.iter().any(|w| {
        let w = norm_owner(w);
        if w == NONE {
            owners.is_empty()
        } else {
            owners.iter().any(|o| norm_owner(o) == w)
        }
    })
}

/// Keeps only the findings owned by one of `wanted`; returns how many were
/// left out. The summary has to be recomputed afterwards.
pub fn retain(report: &mut ScanReport, wanted: &[String]) -> usize {
    if wanted.is_empty() {
        return 0;
    }
    let norm_wanted: Vec<String> = wanted.iter().map(|w| norm_owner(w)).collect();
    let want_none = norm_wanted.iter().any(|w| w == NONE);
    let before = report.findings.len();
    report.findings.retain(|f| {
        let owners = of(f);
        if owners.is_empty() {
            want_none
        } else {
            owners.iter().any(|o| {
                let n = norm_owner(o);
                norm_wanted.iter().any(|w| w == &n)
            })
        }
    });
    let referenced: std::collections::HashSet<String> = report
        .findings
        .iter()
        .flat_map(|f| f.asset.iter().chain(f.location.endpoint.iter()))
        .cloned()
        .collect();
    report.endpoints.retain(|e| {
        let hp = format!("{}:{}", e.host, e.port);
        let bracket_hp = (e.host.contains(':') && !e.host.starts_with('['))
            .then(|| format!("[{}]:{}", e.host, e.port));
        referenced.contains(&e.id)
            || referenced.contains(&hp)
            || bracket_hp.as_ref().is_some_and(|k| referenced.contains(k))
    });
    before - report.findings.len()
}

/// Open work per owner: active findings that need action, counted once for
/// every owner of their file. Empty when no finding has an owner (no
/// CODEOWNERS file, or none of its rules covers a finding). Owners with the
/// most critical and high findings come first; unowned files come last.
pub fn loads<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Vec<OwnerLoad> {
    let mut by: BTreeMap<String, OwnerLoad> = BTreeMap::new();
    let mut any_owner = false;
    for f in findings {
        if f.is_suppressed() || !f.status.needs_action() {
            continue;
        }
        let owners = of(f);
        any_owner |= !owners.is_empty();
        let keys: Vec<String> = if owners.is_empty() {
            vec![String::new()]
        } else {
            owners.iter().map(|s| s.to_string()).collect()
        };
        for k in keys {
            let l = by.entry(k.clone()).or_insert_with(|| OwnerLoad {
                owner: k,
                ..Default::default()
            });
            l.findings += 1;
            match f.severity {
                Severity::Critical => l.critical += 1,
                Severity::High => l.high += 1,
                _ => {}
            }
            if f.hndl {
                l.hndl += 1;
            }
            if crate::fix::is_fixable(&f.rule_id) {
                l.auto_fix += 1;
            }
            if let Some(d) = &f.deadline
                && l.next_deadline.as_ref().is_none_or(|n| d < n)
            {
                l.next_deadline = Some(d.clone());
            }
        }
    }
    if !any_owner {
        return Vec::new();
    }
    let mut v: Vec<OwnerLoad> = by.into_values().collect();
    v.sort_by(|a, b| {
        a.owner
            .is_empty()
            .cmp(&b.owner.is_empty())
            .then((b.critical + b.high).cmp(&(a.critical + a.high)))
            .then(b.findings.cmp(&a.findings))
            .then(a.owner.cmp(&b.owner))
    });
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gh(src: &str) -> CodeOwners {
        CodeOwners::parse(src, Flavor::GitHub, PathBuf::from("CODEOWNERS"))
    }

    fn gl(src: &str) -> CodeOwners {
        CodeOwners::parse(src, Flavor::GitLab, PathBuf::from("CODEOWNERS"))
    }

    fn who(co: &CodeOwners, path: &str) -> String {
        co.owners_of(path).join(" ")
    }

    /// The examples of GitHub's CODEOWNERS documentation.
    #[test]
    fn github_documented_examples() {
        let co = gh(r"
# These owners will be the default owners for everything in the repo.
*       @global-owner1 @global-owner2
*.js    @js-owner #This is an inline comment.
*.go docs@example.com
*.txt @octo-org/octocats
/build/logs/ @doctocat
docs/* docs@example.com
apps/ @octocat
/docs/ @doctocat
/scripts/ @doctocat @octocat
**/logs @octocat
/apps/ @octocat
/apps/github @doctocat
/config/
");
        assert_eq!(who(&co, "README.md"), "@global-owner1 @global-owner2");
        assert_eq!(who(&co, "web/app.js"), "@js-owner");
        assert_eq!(who(&co, "main.go"), "docs@example.com");
        assert_eq!(who(&co, "build/logs/x/y.log"), "@octocat"); // `**/logs` comes later
        assert_eq!(who(&co, "notes.txt"), "@octo-org/octocats");
        // `docs/*` would only reach files directly in docs, `/docs/` reaches all.
        assert_eq!(who(&co, "docs/getting-started.md"), "@doctocat");
        assert_eq!(who(&co, "scripts/deploy.sh"), "@doctocat @octocat");
        assert_eq!(who(&co, "deeply/nested/logs/a.txt"), "@octocat");
        assert_eq!(who(&co, "apps/web/main.rs"), "@octocat");
        assert_eq!(who(&co, "apps/github/main.rs"), "@doctocat");
        // A rule without owners leaves the files unowned.
        assert_eq!(who(&co, "config/app.yaml"), "");
        // Anchored patterns do not match deeper down.
        assert_eq!(
            who(&co, "src/config/app.yaml"),
            "@global-owner1 @global-owner2"
        );
    }

    #[test]
    fn github_star_slash_matches_direct_children_only() {
        let co = gh("docs/* @docs\n");
        assert_eq!(who(&co, "docs/getting-started.md"), "@docs");
        assert_eq!(who(&co, "docs/build-app/troubleshooting.md"), "");
        // An inner slash anchors the pattern at the root.
        assert_eq!(who(&co, "src/docs/a.md"), "");
        let co = gh("apps/ @apps\n/src/**/crypto/ @crypto\nlib/*.c @c\n");
        assert_eq!(who(&co, "deep/apps/x"), "@apps");
        assert_eq!(who(&co, "apps"), ""); // a file named apps is not the directory
        assert_eq!(who(&co, "src/crypto/a.rs"), "@crypto");
        assert_eq!(who(&co, "src/a/b/crypto/k.rs"), "@crypto");
        assert_eq!(who(&co, "lib/x.c"), "@c");
        assert_eq!(who(&co, "lib/sub/x.c"), "");
    }

    #[test]
    fn github_skips_negation_and_reads_brackets_literally() {
        let co = gh("* @all\n!secret.txt @nobody\n[abc].txt @lit\nMy\\ Docs/ @space\n");
        assert_eq!(who(&co, "secret.txt"), "@all");
        assert_eq!(who(&co, "a.txt"), "@all");
        assert_eq!(who(&co, "[abc].txt"), "@lit");
        assert_eq!(who(&co, "My Docs/readme.md"), "@space");
    }

    #[test]
    fn gitlab_sections_defaults_and_relative_paths() {
        let co = gl(r"
# Default section
* @default
internal/README.md @internal-docs

[Documentation] @docs-team
docs/
/README.md @readme-owner

^[Database][2] @database-team
db/migrations/ @dba
/config/database.yml

[DOCUMENTATION] @tech-writers
*.adoc
");
        // Relative patterns match at any depth (GitLab prefixes `/**/`).
        assert_eq!(
            who(&co, "docs/internal/README.md"),
            "@internal-docs @docs-team"
        );
        assert_eq!(who(&co, "README.md"), "@default @readme-owner");
        assert_eq!(who(&co, "src/db/migrations/001.sql"), "@default @dba");
        assert_eq!(who(&co, "config/database.yml"), "@default @database-team");
        // Same-named sections are one section (the later line wins there),
        // and each header's default owners apply to the lines below it.
        assert_eq!(who(&co, "guide.adoc"), "@default @tech-writers");
        assert_eq!(who(&co, "docs/guide.adoc"), "@default @tech-writers");
        assert_eq!(who(&co, "docs/index.md"), "@default @docs-team");
        assert_eq!(co.rules(), 7);
    }

    #[test]
    fn gitlab_globs_and_exclusions() {
        let co = gl("*.{rb,py} @scripts\n/lib/[a-c]*.go @abc\n/build/ @ci\n!/build/keep.txt\n");
        assert_eq!(who(&co, "app/x.rb"), "@scripts");
        assert_eq!(who(&co, "tool.py"), "@scripts");
        assert_eq!(who(&co, "lib/b2.go"), "@abc");
        assert_eq!(who(&co, "lib/z.go"), "");
        assert_eq!(who(&co, "build/out/a"), "@ci");
        assert_eq!(who(&co, "build/keep.txt"), "");
        // Without a trailing slash GitLab matches a file path only.
        assert!(section_header("[abc].txt @x").is_none());
        assert_eq!(
            section_header("^[Docs][2] @a @b # note"),
            Some(("Docs".to_string(), vec!["@a".to_string(), "@b".to_string()]))
        );
        let co = gl("/config @cfg\n");
        assert_eq!(who(&co, "config"), "@cfg");
        assert_eq!(who(&co, "config/app.yml"), "");
    }

    #[test]
    fn discovery_finds_the_file_and_the_path_inside_the_repository() {
        let dir = std::env::temp_dir().join(format!("pqtools-owners-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join(".github")).unwrap();
        std::fs::create_dir_all(dir.join("services/pay")).unwrap();
        std::fs::write(
            dir.join(".github/CODEOWNERS"),
            "* @acme/platform\n/services/pay/ @acme/payments\n",
        )
        .unwrap();
        std::fs::write(dir.join("services/pay/tls.go"), "package pay\n").unwrap();

        let (co, prefix) = discover(&dir).unwrap();
        assert_eq!(co.flavor, Flavor::GitHub);
        assert_eq!(prefix, "");
        assert_eq!(co.owners_of("services/pay/tls.go"), vec!["@acme/payments"]);

        // Scanning a sub-directory: paths are resolved from the repository root.
        let (co, prefix) = discover(&dir.join("services/pay")).unwrap();
        assert_eq!(prefix, "services/pay/");
        assert_eq!(
            co.owners_of(&format!("{prefix}tls.go")),
            vec!["@acme/payments"]
        );
        // A single file.
        let (_, prefix) = discover(&dir.join("services/pay/tls.go")).unwrap();
        assert_eq!(prefix, "services/pay/");

        // A nested project with its own file uses it, relative to itself.
        std::fs::create_dir_all(dir.join("examples/app/src")).unwrap();
        std::fs::write(dir.join("examples/app/CODEOWNERS"), "/src/ @app\n").unwrap();
        let (co, prefix) = discover(&dir.join("examples/app/src")).unwrap();
        assert_eq!(prefix, "src/");
        assert_eq!(co.owners_of("src/main.go"), vec!["@app"]);
        // Nothing above the repository root is read.
        std::fs::remove_file(dir.join(".github/CODEOWNERS")).unwrap();
        assert!(discover(&dir.join("services/pay")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn loads_and_filters_per_owner() {
        use crate::model::QuantumStatus;
        use crate::model::{AlgorithmRef, Category, Confidence, Location, Operation, Primitive};
        let mk = |owners: &str, sev: Severity, hndl: bool| {
            let mut f = Finding {
                id: String::new(),
                rule_id: "generic.rsa".into(),
                category: Category::Code,
                title: String::new(),
                algorithm: AlgorithmRef::default(),
                primitive: Primitive::Pke,
                operation: Operation::Usage,
                status: QuantumStatus::Vulnerable,
                severity: sev,
                score: 60,
                confidence: Confidence::High,
                hndl,
                location: Location::file("a.go", 1, 1),
                context: Default::default(),
                tags: vec![],
                deadline: Some("2030-12-31".into()),
                replacement: None,
                remediation: None,
                asset: None,
                suppressed: None,
            };
            if !owners.is_empty() {
                f.context.insert(CONTEXT_KEY.into(), owners.into());
            }
            f
        };
        let mut r = ScanReport::new();
        r.findings = vec![
            mk("@acme/pay", Severity::High, true),
            mk("@acme/pay @acme/sec", Severity::Critical, false),
            mk("@acme/web", Severity::Medium, false),
            mk("", Severity::High, false),
        ];
        let l = loads(&r.findings);
        let names: Vec<&str> = l.iter().map(|x| x.owner.as_str()).collect();
        assert_eq!(names, vec!["@acme/pay", "@acme/sec", "@acme/web", ""]);
        assert_eq!(
            (l[0].findings, l[0].critical, l[0].high, l[0].hndl),
            (2, 1, 1, 1)
        );

        assert!(owned_by(&r.findings[1], &["ACME/SEC".into()]));
        assert_eq!(retain(&mut r, &["@acme/pay".into(), NONE.into()]), 1);
        assert_eq!(r.findings.len(), 3);
        // Without any owner there is no table.
        let plain = vec![mk("", Severity::High, false)];
        assert!(loads(&plain).is_empty());
    }

    #[test]
    fn handles_gitlab_braces_across_slashes_and_anchored_wildcards() {
        let gh = CodeOwners::parse(
            "/docs/* @docs\n",
            Flavor::GitHub,
            PathBuf::from("CODEOWNERS"),
        );
        assert_eq!(gh.owners_of("docs/intro.md"), vec!["@docs"]);
        assert!(gh.owners_of("nested/docs/intro.md").is_empty());

        let gl = CodeOwners::parse(
            "{apps/web,services/api}/**/*.go @backend\n",
            Flavor::GitLab,
            PathBuf::from(".gitlab/CODEOWNERS"),
        );
        assert_eq!(gl.owners_of("apps/web/tls.go"), vec!["@backend"]);
        assert_eq!(gl.owners_of("services/api/v1/tls.go"), vec!["@backend"]);
    }
}
