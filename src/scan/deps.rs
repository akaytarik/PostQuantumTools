//! Dependency manifests: crypto libraries and runtime/toolchain versions.

use super::finding::{Draft, finish};
use super::source::{LineIndex, snippet};
use super::{FileCtx, FileOutput};
use crate::i18n::Lang;
use crate::kb::kb;
use crate::kb::libraries::{self, Library};
use crate::model::{Category, Confidence, LibraryAsset, Location, Operation, QuantumStatus};
use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone)]
pub struct Dep {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: Option<String>,
    pub line: usize,
    pub dev: bool,
}

#[derive(Debug, Clone)]
pub struct RuntimeVer {
    pub id: &'static str,
    pub version: String,
    pub line: usize,
}

#[derive(Default)]
pub struct Manifest {
    pub deps: Vec<Dep>,
    pub runtimes: Vec<RuntimeVer>,
}

/// Is this a manifest we understand?
pub fn is_manifest(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "package.json"
            | "pyproject.toml"
            | "pipfile"
            | "setup.cfg"
            | "go.mod"
            | "cargo.toml"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "gemfile"
            | "composer.json"
            | "package.swift"
            | "mix.exs"
            | "packages.config"
            | "directory.packages.props"
            | "global.json"
            | ".nvmrc"
            | ".node-version"
            | ".tool-versions"
            | "rust-toolchain.toml"
            | "dockerfile"
            | "containerfile"
    ) || (n.starts_with("requirements") && n.ends_with(".txt"))
        || n.ends_with(".csproj")
        || n.ends_with(".fsproj")
        || n.ends_with(".vbproj")
        || n.starts_with("dockerfile.")
        || n.ends_with(".dockerfile")
}

fn line_of(text: &str, idx: &LineIndex, needle_pos: usize) -> usize {
    let _ = text;
    idx.position(needle_pos).0
}

fn find_line(text: &str, idx: &LineIndex, needle: &str) -> usize {
    text.find(needle).map(|p| idx.position(p).0).unwrap_or(1)
}

static REQ_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(?:==|>=|~=|<=|>|<|!=)\s*([0-9][^\s;,#]*))?").unwrap()
});
static PEP508: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(?:==|>=|~=|<=|>|<)\s*([0-9][^"',;\s]*))?"#).unwrap()
});
static GO_REQ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+(v[0-9][^\s]*)")
        .unwrap()
});
static GO_VER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(go|toolchain)\s+(?:go)?([0-9][0-9.]*)").unwrap());
static POM_DEP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<dependency>\s*.*?<groupId>\s*([^<\s]+)\s*</groupId>\s*<artifactId>\s*([^<\s]+)\s*</artifactId>(?:\s*<version>\s*([^<\s]+)\s*</version>)?").unwrap()
});
static POM_JAVA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<(?:maven\.compiler\.release|maven\.compiler\.source|maven\.compiler\.target|java\.version|release)>\s*(?:1\.)?([0-9]+)\s*<").unwrap()
});
static POM_PROP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<([\w.-]+)>([^<]+)</[\w.-]+>").unwrap());
static GRADLE_DEP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["']([\w.-]+):([\w.-]+):([\w.${}-]+)["']"#).unwrap());
static GRADLE_JAVA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:JavaVersion\.VERSION_(?:1_)?([0-9]+)|JavaLanguageVersion\.of\(\s*([0-9]+)\s*\)|(?:source|target)Compatibility\s*=\s*['"]?(?:1\.)?([0-9]+)|jvmToolchain\(\s*([0-9]+)\s*\))"#).unwrap()
});
static CSPROJ_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<Package(?:Reference|Version)\s+Include\s*=\s*"([^"]+)"(?:\s+Version\s*=\s*"([^"]+)")?|<package\s+id\s*=\s*"([^"]+)"\s+version\s*=\s*"([^"]+)""#).unwrap()
});
static CSPROJ_TFM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<TargetFrameworks?>\s*([^<]+)</TargetFrameworks?>").unwrap());
static GEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"][~><=\s]*([0-9][^'"]*)['"])?"#)
        .unwrap()
});
static SWIFT_PKG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\.package\(\s*(?:name:\s*"[^"]*",\s*)?url:\s*"[^"]*/([^/"]+?)(?:\.git)?"\s*,\s*(?:from:|exact:|\.upToNextMajor\(from:)?\s*"?([0-9][^"]*)?"#).unwrap()
});
static MIX_DEP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\{\s*:([a-z0-9_]+)\s*,\s*"[~><=\s]*([0-9][^"]*)""#).unwrap());
static DOCKER_FROM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?mi)^[ \t]*FROM\s+(?:--platform=\S+\s+)?(?:[\w.-]+(?::\d+)?/)*?(?:library/)?(golang|node|eclipse-temurin|openjdk|amazoncorretto|maven|gradle|mcr\.microsoft\.com/dotnet/(?:sdk|aspnet|runtime))(?::([0-9][\w.-]*))?").unwrap()
});
static DOCKER_OPENSSL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bopenssl[=-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)").unwrap());

/// Parses a manifest into dependencies and runtime versions.
pub fn parse(name: &str, text: &str) -> Manifest {
    let n = name.to_ascii_lowercase();
    let idx = LineIndex::new(text);
    let mut m = Manifest::default();
    let dep = |m: &mut Manifest,
               eco: &'static str,
               name: &str,
               ver: Option<&str>,
               line: usize,
               dev: bool| {
        m.deps.push(Dep {
            ecosystem: eco,
            name: name.to_string(),
            version: ver.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
            line,
            dev,
        });
    };
    match n.as_str() {
        "package.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                for (section, dev) in [
                    ("dependencies", false),
                    ("devDependencies", true),
                    ("optionalDependencies", false),
                    ("peerDependencies", false),
                ] {
                    if let Some(obj) = v.get(section).and_then(|d| d.as_object()) {
                        for (k, ver) in obj {
                            let line = find_line(text, &idx, &format!("\"{k}\""));
                            dep(&mut m, "npm", k, ver.as_str(), line, dev);
                        }
                    }
                }
                if let Some(node) = v.pointer("/engines/node").and_then(|x| x.as_str()) {
                    m.runtimes.push(RuntimeVer {
                        id: "node",
                        version: node.to_string(),
                        line: find_line(text, &idx, "\"node\""),
                    });
                }
            }
        }
        ".nvmrc" | ".node-version" => {
            let v = text.trim().trim_start_matches('v');
            if v.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                m.runtimes.push(RuntimeVer {
                    id: "node",
                    version: v.to_string(),
                    line: 1,
                });
            }
        }
        ".tool-versions" => {
            for (i, l) in text.lines().enumerate() {
                let mut it = l.split_whitespace();
                let (Some(tool), Some(ver)) = (it.next(), it.next()) else {
                    continue;
                };
                let id = match tool {
                    "golang" | "go" => "go",
                    "nodejs" | "node" => "node",
                    "java" => "java",
                    "dotnet" | "dotnet-core" => "dotnet",
                    _ => continue,
                };
                let ver = ver.trim_start_matches(|c: char| !c.is_ascii_digit());
                m.runtimes.push(RuntimeVer {
                    id,
                    version: ver.to_string(),
                    line: i + 1,
                });
            }
        }
        "pyproject.toml" | "pipfile" | "setup.cfg" => {
            for c in PEP508.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                dep(
                    &mut m,
                    "pypi",
                    &c[1],
                    c.get(2).map(|x| x.as_str()),
                    line,
                    false,
                );
            }
            // Poetry / Pipfile tables: name = "version"
            for c in Regex::new(
                r#"(?m)^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(?:"[\^~>=<\s]*([0-9][^"]*)"|\{)"#,
            )
            .unwrap()
            .captures_iter(text)
            {
                if libraries::find("pypi", &c[1]).is_some() {
                    let line = line_of(text, &idx, c.get(0).unwrap().start());
                    dep(
                        &mut m,
                        "pypi",
                        &c[1],
                        c.get(2).map(|x| x.as_str()),
                        line,
                        false,
                    );
                }
            }
        }
        "go.mod" => {
            for c in GO_REQ.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                dep(&mut m, "go", &c[1], Some(&c[2]), line, false);
            }
            let mut go: Option<RuntimeVer> = None;
            for c in GO_VER.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                let v = RuntimeVer {
                    id: "go",
                    version: c[2].to_string(),
                    line,
                };
                // `toolchain` overrides `go` when newer.
                if go
                    .as_ref()
                    .is_none_or(|g| libraries::version_lt(&g.version, &v.version) == Some(true))
                {
                    go = Some(v);
                }
            }
            m.runtimes.extend(go);
        }
        "cargo.toml" => {
            if let Ok(t) = toml::from_str::<toml::Table>(text) {
                for (section, dev) in [
                    ("dependencies", false),
                    ("dev-dependencies", true),
                    ("build-dependencies", true),
                ] {
                    let tables = std::iter::once(t.get(section))
                        .chain(t.get("workspace").and_then(|w| w.get(section)).map(Some));
                    for tab in tables.flatten() {
                        let Some(tab) = tab.as_table() else { continue };
                        for (k, v) in tab {
                            let ver = match v {
                                toml::Value::String(s) => Some(s.as_str()),
                                toml::Value::Table(tt) => {
                                    tt.get("version").and_then(|x| x.as_str())
                                }
                                _ => None,
                            };
                            let pkg = match v {
                                toml::Value::Table(tt) => {
                                    tt.get("package").and_then(|x| x.as_str()).unwrap_or(k)
                                }
                                _ => k,
                            };
                            let line = text
                                .find(&format!("\n{k}"))
                                .map(|p| idx.position(p + 1).0)
                                .unwrap_or(1);
                            dep(&mut m, "cargo", pkg, ver, line, dev);
                        }
                    }
                }
            }
        }
        "pom.xml" => {
            let props: std::collections::HashMap<String, String> = POM_PROP
                .captures_iter(text)
                .map(|c| (c[1].to_string(), c[2].trim().to_string()))
                .collect();
            for c in POM_DEP.captures_iter(text) {
                let line = line_of(text, &idx, c.get(2).unwrap().start());
                let mut ver = c.get(3).map(|x| x.as_str().to_string());
                if let Some(v) = &ver
                    && let Some(key) = v.strip_prefix("${").and_then(|x| x.strip_suffix('}'))
                {
                    ver = props.get(key).cloned();
                }
                dep(
                    &mut m,
                    "maven",
                    &format!("{}:{}", &c[1], &c[2]),
                    ver.as_deref(),
                    line,
                    false,
                );
            }
            if let Some(c) = POM_JAVA.captures(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                m.runtimes.push(RuntimeVer {
                    id: "java",
                    version: c[1].to_string(),
                    line,
                });
            }
        }
        "build.gradle" | "build.gradle.kts" => {
            for c in GRADLE_DEP.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                dep(
                    &mut m,
                    "maven",
                    &format!("{}:{}", &c[1], &c[2]),
                    Some(&c[3]),
                    line,
                    false,
                );
            }
            if let Some(c) = GRADLE_JAVA.captures(text) {
                let v = (1..=4)
                    .find_map(|i| c.get(i))
                    .map(|x| x.as_str().to_string())
                    .unwrap_or_default();
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                m.runtimes.push(RuntimeVer {
                    id: "java",
                    version: v,
                    line,
                });
            }
        }
        "gemfile" => {
            for c in GEM.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                dep(
                    &mut m,
                    "gem",
                    &c[1],
                    c.get(2).map(|x| x.as_str()),
                    line,
                    false,
                );
            }
        }
        "composer.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                for (section, dev) in [("require", false), ("require-dev", true)] {
                    if let Some(obj) = v.get(section).and_then(|d| d.as_object()) {
                        for (k, ver) in obj {
                            let line = find_line(text, &idx, &format!("\"{k}\""));
                            dep(&mut m, "composer", k, ver.as_str(), line, dev);
                        }
                    }
                }
            }
        }
        "package.swift" => {
            for c in SWIFT_PKG.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                dep(
                    &mut m,
                    "swift",
                    &c[1],
                    c.get(2).map(|x| x.as_str()),
                    line,
                    false,
                );
            }
        }
        "mix.exs" => {
            for c in MIX_DEP.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                dep(&mut m, "hex", &c[1], Some(&c[2]), line, false);
            }
        }
        "global.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text)
                && let Some(s) = v.pointer("/sdk/version").and_then(|x| x.as_str())
            {
                m.runtimes.push(RuntimeVer {
                    id: "dotnet",
                    version: s.to_string(),
                    line: find_line(text, &idx, "\"version\""),
                });
            }
        }
        _ if n.ends_with("proj") || n == "packages.config" || n == "directory.packages.props" => {
            for c in CSPROJ_REF.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                let name = c.get(1).or(c.get(3)).map(|x| x.as_str()).unwrap_or("");
                let ver = c.get(2).or(c.get(4)).map(|x| x.as_str());
                dep(&mut m, "nuget", name, ver, line, false);
            }
            if let Some(c) = CSPROJ_TFM.captures(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                // net8.0;net10.0 → newest
                let best = c[1]
                    .split(';')
                    .filter_map(|t| {
                        t.trim().strip_prefix("net").filter(|r| {
                            r.chars().next().is_some_and(|ch| ch.is_ascii_digit())
                                && r.contains('.')
                        })
                    })
                    .max_by(|a, b| {
                        if libraries::version_lt(a, b) == Some(true) {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Greater
                        }
                    });
                if let Some(v) = best {
                    m.runtimes.push(RuntimeVer {
                        id: "dotnet",
                        version: v.to_string(),
                        line,
                    });
                }
            }
        }
        _ if n.starts_with("requirements") => {
            for c in REQ_LINE.captures_iter(text) {
                if c[1].starts_with('-') {
                    continue;
                }
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                dep(
                    &mut m,
                    "pypi",
                    &c[1],
                    c.get(2).map(|x| x.as_str()),
                    line,
                    false,
                );
            }
        }
        _ => {
            // Dockerfile / Containerfile
            for c in DOCKER_FROM.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                let Some(tag) = c.get(2).map(|x| x.as_str()) else {
                    continue;
                };
                let id = match &c[1] {
                    "golang" => "go",
                    "node" => "node",
                    i if i.contains("dotnet") => "dotnet",
                    _ => "java",
                };
                let ver = if id == "java" && (c[1].eq("maven") || c[1].eq("gradle")) {
                    // maven:3.9-eclipse-temurin-21 → 21
                    match tag.rsplit_once('-') {
                        Some((_, j)) if j.chars().all(|ch| ch.is_ascii_digit()) => j.to_string(),
                        _ => continue,
                    }
                } else {
                    tag.to_string()
                };
                if ver.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
                    m.runtimes.push(RuntimeVer {
                        id,
                        version: ver,
                        line,
                    });
                }
            }
            for c in DOCKER_OPENSSL.captures_iter(text) {
                let line = line_of(text, &idx, c.get(0).unwrap().start());
                m.runtimes.push(RuntimeVer {
                    id: "openssl",
                    version: c[1].to_string(),
                    line,
                });
            }
        }
    }
    m
}

fn purl(d: &Dep) -> String {
    let (ty, name) = match d.ecosystem {
        "npm" => ("npm", d.name.replace('@', "%40")),
        "pypi" => ("pypi", d.name.to_ascii_lowercase()),
        "go" => ("golang", d.name.clone()),
        "maven" => ("maven", d.name.replace(':', "/")),
        "nuget" => ("nuget", d.name.clone()),
        "cargo" => ("cargo", d.name.clone()),
        "gem" => ("gem", d.name.clone()),
        "composer" => ("composer", d.name.clone()),
        "hex" => ("hex", d.name.clone()),
        _ => ("swift", d.name.clone()),
    };
    match &d.version {
        Some(v) => format!(
            "pkg:{ty}/{name}@{}",
            v.trim_start_matches(['^', '~', '=', '>', '<', ' ', 'v'])
        ),
        None => format!("pkg:{ty}/{name}"),
    }
}

fn note(lib: &Library, lang: Lang) -> String {
    lib.note.get(lang).to_string()
}

/// Scans one manifest.
pub fn scan_file(ctx: &FileCtx<'_>) -> FileOutput {
    let mut out = FileOutput::default();
    let Some(text) = ctx.text else { return out };
    let m = parse(ctx.file_name, text);
    let idx = LineIndex::new(text);
    let k = kb();
    let test = super::lang::is_test_path(ctx.path);
    let loc = |line: usize| Location {
        path: Some(ctx.path.to_string()),
        line: Some(line),
        column: None,
        endpoint: None,
        snippet: Some(snippet(idx.line(text, line))),
    };
    for d in &m.deps {
        let Some(lib) = libraries::find(d.ecosystem, &d.name) else {
            continue;
        };
        let support = libraries::support(lib, d.version.as_deref());
        out.libraries.push(LibraryAsset {
            id: format!("{}:{}", d.ecosystem, d.name),
            ecosystem: d.ecosystem.into(),
            name: d.name.clone(),
            version: d.version.clone(),
            purl: Some(purl(d)),
            pqc_support: support.into(),
            algorithms: lib.algorithms.clone(),
            manifest: ctx.path.into(),
        });
        let (rule, alg_id, status) = match support {
            "full" | "partial" => {
                let pq = lib
                    .algorithms
                    .iter()
                    .find(|a| k.get(a).is_some_and(|x| x.status.is_positive()))
                    .cloned()
                    .unwrap_or_else(|| "ml-kem".into());
                ("dep.library-pq", pq, None)
            }
            _ => (
                if lib.since.is_some() {
                    "dep.library-upgrade"
                } else {
                    "dep.library"
                },
                lib.algorithms
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "rsa".into()),
                Some(QuantumStatus::Vulnerable),
            ),
        };
        let mut dr = Draft::new(
            rule,
            Category::Dependency,
            k.algorithm_ref(&alg_id, None, None),
            Operation::Dependency,
        );
        dr.status = status;
        dr.confidence = Confidence::Medium;
        dr.location = loc(d.line);
        dr.context.insert("package".into(), d.name.clone());
        dr.context.insert(
            "version".into(),
            d.version.clone().unwrap_or_else(|| "*".into()),
        );
        dr.context.insert("ecosystem".into(), d.ecosystem.into());
        dr.context.insert("pqc_support".into(), support.into());
        if let Some(s) = &lib.since {
            dr.context.insert("pq_since".into(), s.clone());
        }
        if d.dev || test {
            dr.context.insert("test".into(), "true".into());
        }
        dr.note = Some(note(lib, ctx.lang)).filter(|s| !s.is_empty());
        out.findings.push(finish(dr, ctx.lang));
    }
    for r in &m.runtimes {
        let Some(rt) = libraries::runtime(r.id) else {
            continue;
        };
        let Some(old) = libraries::version_lt(&r.version, rt.min) else {
            continue;
        };
        let (rule, alg, status) = if old {
            (
                "dep.runtime-outdated",
                "ecdh",
                Some(QuantumStatus::Vulnerable),
            )
        } else {
            (
                "dep.runtime-pq",
                if r.id == "java" || r.id == "dotnet" {
                    "ml-kem"
                } else {
                    "x25519mlkem768"
                },
                None,
            )
        };
        let mut dr = Draft::new(
            rule,
            Category::Dependency,
            k.algorithm_ref(alg, None, None),
            Operation::Dependency,
        );
        dr.status = status;
        dr.primitive = Some(crate::model::Primitive::KeyAgree);
        dr.confidence = Confidence::High;
        dr.location = loc(r.line);
        dr.context.insert("runtime".into(), rt.name.into());
        dr.context.insert("version".into(), r.version.clone());
        dr.context.insert("min".into(), rt.min.into());
        if test {
            dr.context.insert("test".into(), "true".into());
        }
        dr.note = Some(
            if ctx.lang == Lang::Tr {
                rt.note_tr
            } else {
                rt.note_en
            }
            .to_string(),
        );
        out.findings.push(finish(dr, ctx.lang));
    }
    super::source::apply_inline_suppressions(&mut out.findings, text);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifests() {
        let m = parse(
            "go.mod",
            "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n)\n",
        );
        assert_eq!(m.runtimes[0].version, "1.22");
        assert_eq!(m.deps[0].name, "github.com/golang-jwt/jwt/v5");
        let m = parse(
            "package.json",
            r#"{"dependencies":{"node-forge":"^1.3.1"},"engines":{"node":">=20"}}"#,
        );
        assert_eq!(m.deps[0].version.as_deref(), Some("^1.3.1"));
        assert_eq!(m.runtimes[0].version, ">=20");
        let m = parse(
            "pom.xml",
            "<properties><bc.version>1.78</bc.version><java.version>17</java.version></properties><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version></dependency>",
        );
        assert_eq!(m.deps[0].version.as_deref(), Some("1.78"));
        assert_eq!(m.runtimes[0].version, "17");
        let m = parse(
            "requirements.txt",
            "cryptography>=41.0\nPyJWT==2.8.0  # tokens\n-r other.txt\n",
        );
        assert_eq!(m.deps.len(), 2);
        let m = parse(
            "App.csproj",
            r#"<TargetFramework>net8.0</TargetFramework><PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />"#,
        );
        assert_eq!(m.runtimes[0].version, "8.0");
        assert_eq!(m.deps[0].name, "BouncyCastle.Cryptography");
        let m = parse(
            "Dockerfile",
            "FROM golang:1.23-alpine AS build\nFROM node:24.10-slim\nRUN apk add openssl=3.3.2-r0\n",
        );
        assert_eq!(m.runtimes.len(), 3);
    }
}
