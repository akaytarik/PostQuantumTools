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

/// Lockfiles: resolved (exact) versions, including transitive dependencies.
pub const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "cargo.lock",
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
    "go.sum",
    "composer.lock",
    "gemfile.lock",
    "packages.lock.json",
    "package.resolved",
    "pubspec.lock",
];

/// Is this file a lockfile (scanned by the dependency scanner only)?
pub fn is_lockfile(name: &str) -> bool {
    LOCKFILES.contains(&name.to_ascii_lowercase().as_str())
}

#[derive(Debug, Clone)]
pub struct RuntimeVer {
    pub id: &'static str,
    pub version: String,
    pub line: usize,
    /// Container image the version was inferred from (`FROM python:3.12-slim-bookworm`).
    pub image: Option<String>,
}

/// A container base image whose system OpenSSL could not be determined.
#[derive(Debug, Clone)]
pub struct UnpinnedImage {
    pub image: String,
    pub line: usize,
}

#[derive(Default)]
pub struct Manifest {
    pub deps: Vec<Dep>,
    pub runtimes: Vec<RuntimeVer>,
    pub unpinned_images: Vec<UnpinnedImage>,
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
            | "libs.versions.toml"
            | "pubspec.yaml"
            | "cmakelists.txt"
            | "vcpkg.json"
            | "conanfile.txt"
            | "conanfile.py"
            | "release"
    ) || is_lockfile(&n)
        || (n.starts_with("requirements") && n.ends_with(".txt"))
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
    Regex::new(r#"(?m)["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(?:==|>=|~=|<=|>|<)\s*([0-9][^"',;\s]*))?["']"#).unwrap()
});
static GO_REQ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+(v[0-9][^\s]*)")
        .unwrap()
});
static GO_VER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(go|toolchain)\s+(?:go)?([0-9][0-9.]*)").unwrap());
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
    Regex::new(r#"<Package(?:Reference|Version)\b[^>]*?\b(?:Include|Update)\s*=\s*"([^"]+)"(?:[^>]*?\bVersion\s*=\s*"([^"]+)")?|<package\s+id\s*=\s*"([^"]+)"\s+version\s*=\s*"([^"]+)""#).unwrap()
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

static POETRY_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(?:"[\^~>=<\s]*([0-9][^"]*)"|\{[^\n}]*?version\s*=\s*"[\^~>=<\s]*([0-9][^"]*)"|\{)"#)
        .unwrap()
});
static POM_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<dependency>(.*?)</dependency>").unwrap());
static POM_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<(groupId|artifactId|version|scope)>\s*([^<\s]+)\s*</(?:groupId|artifactId|version|scope)>")
        .unwrap()
});
static DOCKER_IMAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?mi)^[ \t]*FROM\s+(?:--platform=\S+\s+)?([^\s]+)").unwrap());
static PNPM_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^  ['"]?/?((?:@[^/\s'"]+/)?[^@/\s'"(]+)[@/]([0-9][^:'"(\s]*)"#).unwrap()
});
static GO_SUM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^(\S+)\s+(v[^\s/]+)(/go\.mod)?\s+h1:").unwrap());
static GEMFILE_LOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^    ([A-Za-z0-9_.-]+) \(([0-9][^)]*)\)\s*$").unwrap());
static PUBSPEC_DEP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^  ([a-z0-9_]+):[ \t]*['"]?([\^~>=<\s]*[0-9][^'"\s#]*)?['"]?[ \t]*(?:#.*)?$"#)
        .unwrap()
});
static CMAKE_FIND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bfind_package\(\s*(OpenSSL|wolfSSL|Botan|Botan3|liboqs|oqs|MbedTLS|sodium|libsodium|GnuTLS|BoringSSL)\b(?:\s+([0-9][\w.]*))?").unwrap()
});
static CMAKE_FETCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)\b(?:FetchContent_Declare|ExternalProject_Add)\(\s*(\w+)([^)]*)\)").unwrap()
});
static CMAKE_GIT_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bGIT_TAG\s+[\w-]*?[-_]?v?([0-9]+(?:[._][0-9]+)+)").unwrap());
static CMAKE_PKG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bpkg_(?:check|search)_modules?\([^)]*?\b(libsodium|gnutls|openssl|libssl|wolfssl|botan-[23]|liboqs)\b(?:\s*>=\s*([0-9][\w.]*))?").unwrap()
});
static CONAN_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:^|["'])([a-z0-9_.+-]+)/\[?\s*(?:>=\s*)?([0-9][^@"'\]\s,]*)"#).unwrap()
});

/// Canonical catalogue name of a C/C++ crypto library (`libssl` → `openssl`).
fn cpp_name(raw: &str) -> Option<&'static str> {
    Some(match raw.to_ascii_lowercase().as_str() {
        "openssl" | "libssl" | "openssl3" => "openssl",
        "boringssl" => "boringssl",
        "wolfssl" => "wolfssl",
        "botan" | "botan3" | "botan-2" | "botan-3" => "botan",
        "liboqs" | "oqs" => "liboqs",
        "mbedtls" => "mbedtls",
        "sodium" | "libsodium" => "libsodium",
        "gnutls" => "gnutls",
        _ => return None,
    })
}

/// Version of the system OpenSSL in a container base image, from its
/// distribution release; `None` when the image does not pin a release.
pub fn image_openssl(image: &str) -> Option<&'static str> {
    let reference = image
        .rsplit('/')
        .next()
        .unwrap_or(image)
        .to_ascii_lowercase();
    let (name, tag) = reference
        .split_once(':')
        .map(|(n, t)| (n.to_string(), t.split('@').next().unwrap_or(t).to_string()))
        .unwrap_or((reference.clone(), String::new()));
    let release = |codename: &str| -> Option<&'static str> {
        Some(match codename {
            "bullseye" | "debian11" => "1.1.1",
            "bookworm" | "debian12" => "3.0",
            "trixie" | "debian13" => "3.5",
            "focal" => "1.1.1",
            "jammy" | "noble" => "3.0",
            "oracular" => "3.3",
            "plucky" => "3.4",
            "questing" => "3.5",
            _ => return None,
        })
    };
    let alpine = |v: &str| -> Option<&'static str> {
        let parts = libraries::version_parts(v);
        match (parts.first(), parts.get(1)) {
            (Some(3), Some(m)) => Some(match m {
                17 => "3.0",
                18 | 19 => "3.1",
                20 | 21 => "3.3",
                m if *m >= 22 => "3.5",
                _ => "1.1.1",
            }),
            _ => None,
        }
    };
    let ubuntu = |v: &str| -> Option<&'static str> {
        Some(match v {
            "20.04" => "1.1.1",
            "22.04" | "24.04" => "3.0",
            "24.10" => "3.3",
            "25.04" => "3.4",
            "25.10" => "3.5",
            _ => return None,
        })
    };
    // The distribution itself.
    let direct = match name.as_str() {
        "debian" => tag
            .split(['-', '.'])
            .next()
            .and_then(|t| release(t).or_else(|| release(&format!("debian{t}")))),
        "ubuntu" => ubuntu(&tag).or_else(|| release(tag.split('-').next().unwrap_or(""))),
        "alpine" => alpine(&tag),
        _ => None,
    };
    if direct.is_some() {
        return direct;
    }
    // Language and server images built on Debian or Alpine: python:3.12-slim-bookworm, ruby:3.3-alpine3.20.
    if !matches!(
        name.as_str(),
        "python" | "ruby" | "php" | "nginx" | "httpd" | "haproxy" | "perl" | "pypy"
    ) {
        return None;
    }
    for part in tag.split('-') {
        if let Some(v) = release(part) {
            return Some(v);
        }
        if let Some(rest) = part.strip_prefix("alpine")
            && let Some(v) = alpine(rest)
        {
            return Some(v);
        }
    }
    None
}

/// Language/server images whose system OpenSSL depends on an unpinned base distribution.
fn distro_dependent(image: &str) -> bool {
    let reference = image
        .rsplit('/')
        .next()
        .unwrap_or(image)
        .to_ascii_lowercase();
    let name = reference.split([':', '@']).next().unwrap_or("");
    matches!(
        name,
        "python"
            | "ruby"
            | "php"
            | "nginx"
            | "httpd"
            | "haproxy"
            | "perl"
            | "pypy"
            | "debian"
            | "ubuntu"
            | "alpine"
    ) && !reference.starts_with("scratch")
}

/// Parses a manifest into dependencies and runtime versions.
pub fn parse(name: &str, text: &str) -> Manifest {
    let idx = LineIndex::new(text);
    parse_inner(name, text, &idx, false)
}

fn mask_hash_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if line.trim_start().starts_with('#') {
            for b in line.bytes() {
                if b == b'\n' || b == b'\r' {
                    out.push(b as char);
                } else {
                    out.push(' ');
                }
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

fn mask_xml_comments(text: &str) -> String {
    let mut out = text.as_bytes().to_vec();
    let mut i = 0usize;
    while i + 3 < out.len() {
        if &out[i..i + 4] == b"<!--" {
            let start = i;
            i += 4;
            while i + 2 < out.len() && &out[i..i + 3] != b"-->" {
                i += 1;
            }
            let end = (i + 3).min(out.len());
            for b in &mut out[start..end] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

fn parse_inner(name: &str, text: &str, idx: &LineIndex, only_catalogued: bool) -> Manifest {
    let n = name.to_ascii_lowercase();
    let mut m = Manifest::default();
    let want_lock_line =
        |eco: &str, pkg: &str| -> bool { !only_catalogued || libraries::find(eco, pkg).is_some() };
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
        // A JDK or JRE installation: `release` next to `bin/` and `lib/`.
        "release" => {
            for (i, l) in text.lines().enumerate() {
                if let Some(v) = l.strip_prefix("JAVA_VERSION=") {
                    let v = v.trim().trim_matches('"');
                    if v.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                        m.runtimes.push(RuntimeVer {
                            id: "java",
                            version: v.to_string(),
                            line: i + 1,
                            image: None,
                        });
                    }
                }
            }
        }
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
                            let line = if want_lock_line("npm", k) {
                                find_line(text, idx, &format!("\"{k}\""))
                            } else {
                                1
                            };
                            dep(&mut m, "npm", k, ver.as_str(), line, dev);
                        }
                    }
                }
                if let Some(node) = v.pointer("/engines/node").and_then(|x| x.as_str()) {
                    m.runtimes.push(RuntimeVer {
                        id: "node",
                        version: node.to_string(),
                        line: find_line(text, idx, "\"node\""),
                        image: None,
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
                    image: None,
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
                    image: None,
                });
            }
        }
        "rust-toolchain.toml" => {}
        "pyproject.toml" | "pipfile" | "setup.cfg" => {
            for c in PEP508.captures_iter(text) {
                if libraries::find("pypi", &c[1]).is_some() {
                    let line = line_of(text, idx, c.get(0).unwrap().start());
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
            // Poetry / Pipfile tables: name = "version" or { version = "..." }
            for c in POETRY_TABLE.captures_iter(text) {
                if libraries::find("pypi", &c[1]).is_some() {
                    let line = line_of(text, idx, c.get(0).unwrap().start());
                    let ver = c.get(2).or_else(|| c.get(3)).map(|x| x.as_str());
                    dep(&mut m, "pypi", &c[1], ver, line, false);
                }
            }
        }
        "package-lock.json" | "npm-shrinkwrap.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                if let Some(pkgs) = v.get("packages").and_then(|p| p.as_object()) {
                    // lockfileVersion 2/3: "node_modules/a/node_modules/@s/b": {...}
                    for (path, info) in pkgs {
                        let Some(name) = path.rsplit_once("node_modules/").map(|(_, n)| n) else {
                            continue;
                        };
                        if !want_lock_line("npm", name) {
                            continue;
                        }
                        let ver = info.get("version").and_then(|x| x.as_str());
                        let dev = info.get("dev").and_then(|x| x.as_bool()).unwrap_or(false);
                        let line = find_line(text, idx, &format!("\"{path}\""));
                        dep(&mut m, "npm", name, ver, line, dev);
                    }
                } else if let Some(deps) = v.get("dependencies").and_then(|d| d.as_object()) {
                    // lockfileVersion 1: nested "dependencies".
                    let mut stack: Vec<&serde_json::Map<String, serde_json::Value>> = vec![deps];
                    while let Some(level) = stack.pop() {
                        for (name, info) in level {
                            if want_lock_line("npm", name) {
                                let ver = info.get("version").and_then(|x| x.as_str());
                                let dev =
                                    info.get("dev").and_then(|x| x.as_bool()).unwrap_or(false);
                                let line = find_line(text, idx, &format!("\"{name}\""));
                                dep(&mut m, "npm", name, ver, line, dev);
                            }
                            if let Some(sub) = info.get("dependencies").and_then(|d| d.as_object())
                            {
                                stack.push(sub);
                            }
                        }
                    }
                }
            }
        }
        "pnpm-lock.yaml" => {
            for c in PNPM_KEY.captures_iter(text) {
                if !want_lock_line("npm", &c[1]) {
                    continue;
                }
                let line = line_of(text, idx, c.get(0).unwrap().start());
                dep(&mut m, "npm", &c[1], Some(&c[2]), line, false);
            }
        }
        "yarn.lock" => {
            // Classic:  "a@^1.0.0", a@^1.1.0:\n  version "1.2.0"
            // Berry:    "a@npm:^1.0.0":\n  version: 1.2.0
            let mut current: Option<(String, usize)> = None;
            for (i, l) in text.lines().enumerate() {
                if !l.starts_with([' ', '#']) && l.trim_end().ends_with(':') {
                    let spec = l
                        .trim_end()
                        .trim_end_matches(':')
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_matches('"');
                    current = spec
                        .char_indices()
                        .skip(1)
                        .find(|&(_, ch)| ch == '@')
                        .map(|(p, _)| (spec[..p].to_string(), i + 1))
                        .filter(|(n, _)| !n.starts_with("__"));
                } else if let Some(rest) = l.trim_start().strip_prefix("version")
                    && l.starts_with("  ")
                    && !l.starts_with("    ")
                    && let Some((name, line)) = current.take()
                {
                    let ver = rest.trim_start_matches(':').trim().trim_matches('"');
                    dep(&mut m, "npm", &name, Some(ver), line, false);
                }
            }
        }
        "cargo.lock" | "poetry.lock" | "uv.lock" => {
            let eco = if n == "cargo.lock" { "cargo" } else { "pypi" };
            if let Ok(t) = toml::from_str::<toml::Table>(text) {
                for p in t
                    .get("package")
                    .and_then(|p| p.as_array())
                    .into_iter()
                    .flatten()
                {
                    let (Some(name), ver) = (
                        p.get("name").and_then(|x| x.as_str()),
                        p.get("version").and_then(|x| x.as_str()),
                    ) else {
                        continue;
                    };
                    if !want_lock_line(eco, name) {
                        continue;
                    }
                    let line = find_line(text, idx, &format!("name = \"{name}\""));
                    let dev = p.get("category").and_then(|x| x.as_str()) == Some("dev");
                    dep(&mut m, eco, name, ver, line, dev);
                }
            }
        }
        "pipfile.lock" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                for (section, dev) in [("default", false), ("develop", true)] {
                    for (name, info) in v
                        .get(section)
                        .and_then(|d| d.as_object())
                        .into_iter()
                        .flatten()
                    {
                        if !want_lock_line("pypi", name) {
                            continue;
                        }
                        let ver = info
                            .get("version")
                            .and_then(|x| x.as_str())
                            .map(|x| x.trim_start_matches("=="));
                        let line = find_line(text, idx, &format!("\"{name}\""));
                        dep(&mut m, "pypi", name, ver, line, dev);
                    }
                }
            }
        }
        "go.sum" => {
            // Several versions per module: keep the newest.
            let mut best: std::collections::BTreeMap<String, (String, usize)> =
                std::collections::BTreeMap::new();
            for c in GO_SUM.captures_iter(text) {
                if !want_lock_line("go", &c[1]) {
                    continue;
                }
                let line = line_of(text, idx, c.get(0).unwrap().start());
                let v = c[2].trim_end_matches("+incompatible").to_string();
                let e = best.entry(c[1].to_string()).or_insert((v.clone(), line));
                if libraries::version_lt(&e.0, &v) == Some(true) {
                    *e = (v, line);
                }
            }
            for (name, (v, line)) in best {
                dep(&mut m, "go", &name, Some(&v), line, false);
            }
        }
        "composer.lock" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                for (section, dev) in [("packages", false), ("packages-dev", true)] {
                    for p in v
                        .get(section)
                        .and_then(|d| d.as_array())
                        .into_iter()
                        .flatten()
                    {
                        let Some(name) = p.get("name").and_then(|x| x.as_str()) else {
                            continue;
                        };
                        if !want_lock_line("composer", name) {
                            continue;
                        }
                        let ver = p.get("version").and_then(|x| x.as_str());
                        let line = find_line(text, idx, &format!("\"name\": \"{name}\""));
                        dep(&mut m, "composer", name, ver, line, dev);
                    }
                }
            }
        }
        "gemfile.lock" => {
            for c in GEMFILE_LOCK.captures_iter(text) {
                if !want_lock_line("gem", &c[1]) {
                    continue;
                }
                let line = line_of(text, idx, c.get(0).unwrap().start());
                let ver = c[2].split('-').next().unwrap_or(&c[2]).to_string();
                dep(&mut m, "gem", &c[1], Some(&ver), line, false);
            }
        }
        "packages.lock.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                for tfm in v
                    .get("dependencies")
                    .and_then(|d| d.as_object())
                    .into_iter()
                    .flatten()
                {
                    for (name, info) in tfm.1.as_object().into_iter().flatten() {
                        if !want_lock_line("nuget", name) {
                            continue;
                        }
                        let ver = info.get("resolved").and_then(|x| x.as_str());
                        let line = find_line(text, idx, &format!("\"{name}\""));
                        dep(&mut m, "nuget", name, ver, line, false);
                    }
                }
            }
        }
        "package.resolved" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                let pins = v
                    .get("pins")
                    .or_else(|| v.pointer("/object/pins"))
                    .and_then(|p| p.as_array());
                for p in pins.into_iter().flatten() {
                    let name = p
                        .get("identity")
                        .or_else(|| p.get("package"))
                        .and_then(|x| x.as_str())
                        .map(str::to_string)
                        .or_else(|| {
                            p.get("location")
                                .or_else(|| p.get("repositoryURL"))
                                .and_then(|x| x.as_str())
                                .and_then(|u| u.trim_end_matches(".git").rsplit('/').next())
                                .map(str::to_string)
                        });
                    let Some(name) = name else { continue };
                    if !want_lock_line("swift", &name) {
                        continue;
                    }
                    let ver = p.pointer("/state/version").and_then(|x| x.as_str());
                    let line = find_line(text, idx, &format!("\"{name}\""));
                    dep(&mut m, "swift", &name, ver, line, false);
                }
            }
        }
        "libs.versions.toml" => {
            if let Ok(t) = toml::from_str::<toml::Table>(text) {
                let versions = t.get("versions").and_then(|v| v.as_table());
                let version_of = |v: &toml::Value| -> Option<String> {
                    match v {
                        toml::Value::String(s) => Some(s.clone()),
                        toml::Value::Table(tt) => tt
                            .get("ref")
                            .and_then(|r| r.as_str())
                            .and_then(|r| versions.and_then(|vs| vs.get(r)))
                            .and_then(|x| x.as_str().map(str::to_string))
                            .or_else(|| {
                                ["strictly", "require", "prefer"]
                                    .iter()
                                    .find_map(|k| tt.get(*k).and_then(|x| x.as_str()))
                                    .map(str::to_string)
                            }),
                        _ => None,
                    }
                };
                for (alias, lib) in t
                    .get("libraries")
                    .and_then(|l| l.as_table())
                    .into_iter()
                    .flatten()
                {
                    let (coord, ver) = match lib {
                        toml::Value::String(s) => {
                            let mut it = s.splitn(3, ':');
                            match (it.next(), it.next(), it.next()) {
                                (Some(g), Some(a), v) => {
                                    (format!("{g}:{a}"), v.map(str::to_string))
                                }
                                _ => continue,
                            }
                        }
                        toml::Value::Table(tt) => {
                            let coord = match (
                                tt.get("module").and_then(|x| x.as_str()),
                                tt.get("group").and_then(|x| x.as_str()),
                                tt.get("name").and_then(|x| x.as_str()),
                            ) {
                                (Some(mo), _, _) => mo.to_string(),
                                (None, Some(g), Some(a)) => format!("{g}:{a}"),
                                _ => continue,
                            };
                            let ver = tt.get("version").and_then(&version_of).or_else(|| {
                                tt.get("version.ref")
                                    .and_then(|r| r.as_str())
                                    .and_then(|r| versions.and_then(|vs| vs.get(r)))
                                    .and_then(|x| x.as_str().map(str::to_string))
                            });
                            (coord, ver)
                        }
                        _ => continue,
                    };
                    let line = find_line(text, idx, &format!("{alias} ="));
                    dep(&mut m, "maven", &coord, ver.as_deref(), line, false);
                }
            }
        }
        "pubspec.yaml" | "pubspec.lock" => {
            let lock = n == "pubspec.lock";
            let mut section = "";
            let mut current: Option<(String, usize)> = None;
            for (i, l) in text.lines().enumerate() {
                if !l.starts_with(' ') && l.trim_end().ends_with(':') {
                    section = if l.starts_with("dependencies") || l.starts_with("packages") {
                        "deps"
                    } else if l.starts_with("dev_dependencies") {
                        "dev"
                    } else {
                        ""
                    };
                    continue;
                }
                if section.is_empty() {
                    continue;
                }
                if lock {
                    if let Some(name) = l.strip_prefix("  ").and_then(|r| r.strip_suffix(':'))
                        && !name.starts_with(' ')
                    {
                        current = Some((name.to_string(), i + 1));
                    } else if let Some(v) = l.trim_start().strip_prefix("version:")
                        && let Some((name, line)) = current.take()
                    {
                        dep(
                            &mut m,
                            "pub",
                            &name,
                            Some(v.trim().trim_matches('"')),
                            line,
                            false,
                        );
                    }
                } else if let Some(c) = PUBSPEC_DEP.captures(l) {
                    dep(
                        &mut m,
                        "pub",
                        &c[1],
                        c.get(2).map(|x| x.as_str()),
                        i + 1,
                        section == "dev",
                    );
                }
            }
        }
        "cmakelists.txt" => {
            let masked = mask_hash_comments(text);
            for c in CMAKE_FIND.captures_iter(&masked) {
                if let Some(name) = cpp_name(&c[1]) {
                    let line = line_of(&masked, idx, c.get(0).unwrap().start());
                    dep(
                        &mut m,
                        "cmake",
                        name,
                        c.get(2).map(|x| x.as_str()),
                        line,
                        false,
                    );
                }
            }
            for c in CMAKE_FETCH.captures_iter(&masked) {
                if let Some(name) = cpp_name(&c[1]) {
                    let line = line_of(&masked, idx, c.get(0).unwrap().start());
                    let ver = CMAKE_GIT_TAG
                        .captures(&c[2])
                        .map(|t| t[1].replace('_', "."));
                    dep(&mut m, "cmake", name, ver.as_deref(), line, false);
                }
            }
            for c in CMAKE_PKG.captures_iter(&masked) {
                if let Some(name) = cpp_name(&c[1]) {
                    let line = line_of(&masked, idx, c.get(0).unwrap().start());
                    dep(
                        &mut m,
                        "cmake",
                        name,
                        c.get(2).map(|x| x.as_str()),
                        line,
                        false,
                    );
                }
            }
        }
        "vcpkg.json" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                let overrides: std::collections::HashMap<String, String> = v
                    .get("overrides")
                    .and_then(|o| o.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|o| {
                        Some((
                            o.get("name")?.as_str()?.to_string(),
                            o.get("version")
                                .or_else(|| o.get("version-string"))?
                                .as_str()?
                                .to_string(),
                        ))
                    })
                    .collect();
                for d in v
                    .get("dependencies")
                    .and_then(|d| d.as_array())
                    .into_iter()
                    .flatten()
                {
                    let (raw, min) = match d {
                        serde_json::Value::String(s) => (s.as_str(), None),
                        serde_json::Value::Object(o) => (
                            o.get("name").and_then(|x| x.as_str()).unwrap_or(""),
                            o.get("version>=").and_then(|x| x.as_str()),
                        ),
                        _ => continue,
                    };
                    let Some(name) = cpp_name(raw) else { continue };
                    let ver = overrides.get(raw).map(String::as_str).or(min);
                    let line = find_line(text, idx, &format!("\"{raw}\""));
                    dep(
                        &mut m,
                        "vcpkg",
                        name,
                        ver.map(|v| v.split('#').next().unwrap_or(v)),
                        line,
                        false,
                    );
                }
            }
        }
        "conanfile.txt" | "conanfile.py" => {
            let mut in_requires = n == "conanfile.py";
            for (i, l) in text.lines().enumerate() {
                let t = l.trim();
                if n == "conanfile.txt" && t.starts_with('[') {
                    in_requires =
                        matches!(t, "[requires]" | "[tool_requires]" | "[build_requires]");
                    continue;
                }
                if !in_requires || t.starts_with('#') {
                    continue;
                }
                for c in CONAN_REF.captures_iter(t) {
                    if let Some(name) = cpp_name(&c[1]) {
                        dep(&mut m, "conan", name, Some(&c[2]), i + 1, false);
                    }
                }
            }
        }
        "go.mod" => {
            for c in GO_REQ.captures_iter(text) {
                let line = line_of(text, idx, c.get(0).unwrap().start());
                dep(&mut m, "go", &c[1], Some(&c[2]), line, false);
            }
            let mut go: Option<RuntimeVer> = None;
            for c in GO_VER.captures_iter(text) {
                let line = line_of(text, idx, c.get(0).unwrap().start());
                let v = RuntimeVer {
                    id: "go",
                    version: c[2].to_string(),
                    line,
                    image: None,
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
            let masked = mask_xml_comments(text);
            let props: std::collections::HashMap<String, String> = POM_PROP
                .captures_iter(&masked)
                .map(|c| (c[1].to_string(), c[2].trim().to_string()))
                .collect();
            // Each <dependency> block on its own: tags in any order, never
            // borrowing a <version> from the next block.
            for block in POM_BLOCK.captures_iter(&masked) {
                let body = block.get(1).unwrap();
                let (mut group, mut artifact, mut ver, mut scope) = (None, None, None, None);
                let mut artifact_pos = body.start();
                for t in POM_TAG.captures_iter(body.as_str()) {
                    let v = t[2].to_string();
                    match &t[1] {
                        "groupId" => group = group.or(Some(v)),
                        "artifactId" => {
                            if artifact.is_none() {
                                artifact_pos = body.start() + t.get(0).unwrap().start();
                                artifact = Some(v);
                            }
                        }
                        "version" => ver = ver.or(Some(v)),
                        _ => scope = scope.or(Some(v)),
                    }
                }
                let (Some(g), Some(a)) = (group, artifact) else {
                    continue;
                };
                if let Some(v) = &ver
                    && let Some(key) = v.strip_prefix("${").and_then(|x| x.strip_suffix('}'))
                {
                    ver = props.get(key).cloned();
                }
                let line = line_of(&masked, idx, artifact_pos);
                dep(
                    &mut m,
                    "maven",
                    &format!("{g}:{a}"),
                    ver.as_deref(),
                    line,
                    scope.as_deref() == Some("test"),
                );
            }
            if let Some(c) = POM_JAVA.captures(&masked) {
                let line = line_of(&masked, idx, c.get(0).unwrap().start());
                m.runtimes.push(RuntimeVer {
                    id: "java",
                    version: c[1].to_string(),
                    line,
                    image: None,
                });
            }
        }
        "build.gradle" | "build.gradle.kts" => {
            for c in GRADLE_DEP.captures_iter(text) {
                let line = line_of(text, idx, c.get(0).unwrap().start());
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
                let line = line_of(text, idx, c.get(0).unwrap().start());
                m.runtimes.push(RuntimeVer {
                    id: "java",
                    version: v,
                    line,
                    image: None,
                });
            }
        }
        "gemfile" => {
            for c in GEM.captures_iter(text) {
                let line = line_of(text, idx, c.get(0).unwrap().start());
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
                            let line = find_line(text, idx, &format!("\"{k}\""));
                            dep(&mut m, "composer", k, ver.as_str(), line, dev);
                        }
                    }
                }
            }
        }
        "package.swift" => {
            for c in SWIFT_PKG.captures_iter(text) {
                let line = line_of(text, idx, c.get(0).unwrap().start());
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
                let line = line_of(text, idx, c.get(0).unwrap().start());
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
                    line: find_line(text, idx, "\"version\""),
                    image: None,
                });
            }
        }
        _ if n.ends_with("proj") || n == "packages.config" || n == "directory.packages.props" => {
            for c in CSPROJ_REF.captures_iter(text) {
                let line = line_of(text, idx, c.get(0).unwrap().start());
                let name = c.get(1).or(c.get(3)).map(|x| x.as_str()).unwrap_or("");
                let ver = c.get(2).or(c.get(4)).map(|x| x.as_str());
                dep(&mut m, "nuget", name, ver, line, false);
            }
            if let Some(c) = CSPROJ_TFM.captures(text) {
                let line = line_of(text, idx, c.get(0).unwrap().start());
                // net8.0;net10.0 → newest
                let best = c[1]
                    .split(';')
                    .filter_map(|t| {
                        t.trim().strip_prefix("net").filter(|r| {
                            r.chars().next().is_some_and(|ch| ch.is_ascii_digit())
                                && r.contains('.')
                        })
                    })
                    .max_by(|a, b| libraries::version_parts(a).cmp(&libraries::version_parts(b)));
                if let Some(v) = best {
                    m.runtimes.push(RuntimeVer {
                        id: "dotnet",
                        version: v.to_string(),
                        line,
                        image: None,
                    });
                }
            }
        }
        _ if n.starts_with("requirements") => {
            for c in REQ_LINE.captures_iter(text) {
                if c[1].starts_with('-') {
                    continue;
                }
                let line = line_of(text, idx, c.get(0).unwrap().start());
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
            let masked = mask_hash_comments(text);
            for c in DOCKER_FROM.captures_iter(&masked) {
                let line = line_of(&masked, idx, c.get(0).unwrap().start());
                let Some(tag) = c.get(2).map(|x| x.as_str()) else {
                    continue;
                };
                let img = c[1].to_ascii_lowercase();
                let id = match img.as_str() {
                    "golang" => "go",
                    "node" => "node",
                    i if i.contains("dotnet") => "dotnet",
                    _ => "java",
                };
                let ver = if id == "java" && matches!(img.as_str(), "maven" | "gradle") {
                    // maven:3.9-eclipse-temurin-21 or gradle:8-jdk21-jammy → 21
                    tag.split('-')
                        .find_map(|seg| {
                            seg.strip_prefix("jdk")
                                .or_else(|| seg.strip_prefix("JDK"))
                                .filter(|d| {
                                    !d.is_empty() && d.chars().all(|ch| ch.is_ascii_digit())
                                })
                        })
                        .or_else(|| {
                            tag.split_once('-').and_then(|(_, rest)| {
                                rest.rsplit('-').find(|seg| {
                                    !seg.is_empty() && seg.chars().all(|ch| ch.is_ascii_digit())
                                })
                            })
                        })
                        .map(str::to_string)
                } else {
                    Some(tag.to_string())
                };
                if let Some(ver) = ver
                    && ver.chars().next().is_some_and(|ch| ch.is_ascii_digit())
                {
                    m.runtimes.push(RuntimeVer {
                        id,
                        version: ver,
                        line,
                        image: None,
                    });
                }
            }
            for c in DOCKER_IMAGE.captures_iter(&masked) {
                let image = &c[1];
                if image.starts_with('$') || image.eq_ignore_ascii_case("scratch") {
                    continue;
                }
                let line = line_of(&masked, idx, c.get(0).unwrap().start());
                match image_openssl(image) {
                    Some(v) => m.runtimes.push(RuntimeVer {
                        id: "openssl",
                        version: v.to_string(),
                        line,
                        image: Some(image.to_string()),
                    }),
                    None if distro_dependent(image) => m.unpinned_images.push(UnpinnedImage {
                        image: image.to_string(),
                        line,
                    }),
                    None => {}
                }
            }
            for c in DOCKER_OPENSSL.captures_iter(&masked) {
                let line = line_of(&masked, idx, c.get(0).unwrap().start());
                m.runtimes.push(RuntimeVer {
                    id: "openssl",
                    version: c[1].to_string(),
                    line,
                    image: None,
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
        "pub" => ("pub", d.name.clone()),
        "conan" => ("conan", d.name.clone()),
        "cmake" | "vcpkg" => ("generic", d.name.clone()),
        _ => ("swift", d.name.clone()),
    };
    match &d.version {
        // Go module versions keep their `v` (pkg:golang/…@v0.31.0).
        Some(v) if d.ecosystem == "go" => format!(
            "pkg:{ty}/{name}@{}",
            v.trim_start_matches(['^', '~', '=', '>', '<', ' '])
        ),
        Some(v) => format!(
            "pkg:{ty}/{name}@{}",
            v.trim_start_matches(['^', '~', '=', '>', '<', ' ', 'v'])
        ),
        None => format!("pkg:{ty}/{name}"),
    }
}

/// Package URL of a catalogued dependency.
pub(crate) fn package_url(ecosystem: &'static str, name: &str, version: Option<&str>) -> String {
    purl(&Dep {
        ecosystem,
        name: name.to_string(),
        version: version.map(str::to_string),
        line: 0,
        dev: false,
    })
}

fn note(lib: &Library, lang: Lang) -> String {
    lib.note.get(lang).to_string()
}

/// The inventory entry and the finding (still a draft, for the caller's
/// context) for a catalogued library: from a manifest, a lockfile, a system
/// package or a compiled program.
#[allow(clippy::too_many_arguments)]
pub(crate) fn library_draft(
    lib: &Library,
    ecosystem: &str,
    name: &str,
    version: Option<&str>,
    purl: String,
    manifest: &str,
    location: Location,
    lang: Lang,
) -> (LibraryAsset, Draft) {
    let k = kb();
    let support = libraries::support(lib, version);
    let asset = LibraryAsset {
        id: format!("{ecosystem}:{name}"),
        ecosystem: ecosystem.into(),
        name: name.to_string(),
        version: version.map(str::to_string),
        purl: Some(purl),
        pqc_support: support.into(),
        algorithms: lib.algorithms.clone(),
        manifest: manifest.into(),
    };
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
        "pre-standard" => (
            "dep.library-prestandard",
            lib.algorithms
                .first()
                .cloned()
                .unwrap_or_else(|| "ml-kem".into()),
            Some(QuantumStatus::Weak),
        ),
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
    dr.location = location;
    dr.context.insert("package".into(), name.to_string());
    dr.context
        .insert("version".into(), version.unwrap_or("*").to_string());
    dr.context.insert("ecosystem".into(), ecosystem.into());
    dr.context.insert("pqc_support".into(), support.into());
    if let Some(s) = &lib.since {
        dr.context.insert("pq_since".into(), s.clone());
    }
    dr.note = Some(note(lib, lang)).filter(|s| !s.is_empty());
    (asset, dr)
}

/// The finding (a draft) for a runtime or system library at `version`:
/// `dep.runtime-outdated` below the runtime's post-quantum minimum,
/// `dep.runtime-pq` from it on; `None` when the version has no digits.
pub(crate) fn runtime_draft(
    rt: &libraries::Runtime,
    version: &str,
    location: Location,
    lang: Lang,
) -> Option<Draft> {
    let old = libraries::version_lt(version, rt.min)?;
    let (rule, alg, status) = if old {
        (
            "dep.runtime-outdated",
            "ecdh",
            Some(QuantumStatus::Vulnerable),
        )
    } else {
        (
            "dep.runtime-pq",
            match rt.id {
                "java" | "dotnet" => "ml-kem",
                "openssh" if libraries::version_lt(version, "9.9") == Some(true) => {
                    "sntrup761x25519-sha512"
                }
                "openssh" => "mlkem768x25519-sha256",
                _ => "x25519mlkem768",
            },
            None,
        )
    };
    let mut dr = Draft::new(
        rule,
        Category::Dependency,
        kb().algorithm_ref(alg, None, None),
        Operation::Dependency,
    );
    dr.status = status;
    dr.primitive = Some(crate::model::Primitive::KeyAgree);
    dr.confidence = Confidence::High;
    dr.location = location;
    dr.context.insert("runtime".into(), rt.name.into());
    dr.context.insert("version".into(), version.to_string());
    dr.context.insert("min".into(), rt.min.into());
    dr.note = Some(
        if lang == Lang::Tr {
            rt.note_tr
        } else {
            rt.note_en
        }
        .to_string(),
    );
    Some(dr)
}

/// Scans one manifest.
pub fn scan_file(ctx: &FileCtx<'_>) -> FileOutput {
    let mut out = FileOutput::default();
    let Some(text) = ctx.text else { return out };
    let idx = LineIndex::new(text);
    let m = parse_inner(ctx.file_name, text, &idx, true);
    let k = kb();
    let test = super::lang::is_test_path(ctx.path);
    let loc = |line: usize| Location {
        path: Some(ctx.path.to_string()),
        line: Some(line),
        column: None,
        endpoint: None,
        snippet: Some(snippet(idx.line(text, line))),
    };
    let lockfile = is_lockfile(ctx.file_name);
    let mut seen = std::collections::HashSet::new();
    for d in &m.deps {
        let Some(lib) = libraries::find(d.ecosystem, &d.name) else {
            continue;
        };
        // Lockfiles repeat packages (nested copies, snapshots): one finding per version.
        if !seen.insert((d.ecosystem, d.name.clone(), d.version.clone())) {
            continue;
        }
        let (asset, mut dr) = library_draft(
            lib,
            d.ecosystem,
            &d.name,
            d.version.as_deref(),
            purl(d),
            ctx.path,
            loc(d.line),
            ctx.lang,
        );
        out.libraries.push(asset);
        if lockfile {
            dr.context.insert("lockfile".into(), "true".into());
        }
        if d.dev || test {
            dr.context.insert("test".into(), "true".into());
        }
        out.findings.push(finish(dr, ctx.lang));
    }
    for r in &m.runtimes {
        let Some(rt) = libraries::runtime(r.id) else {
            continue;
        };
        let Some(mut dr) = runtime_draft(rt, &r.version, loc(r.line), ctx.lang) else {
            continue;
        };
        let old = dr.rule_id == "dep.runtime-outdated";
        if let Some(image) = &r.image {
            dr.context.insert("image".into(), image.clone());
            let key = if old {
                "rule.dep.runtime-image-outdated"
            } else {
                "rule.dep.runtime-image-pq"
            };
            dr.title = Some(crate::i18n::tf(
                ctx.lang,
                key,
                &[
                    ("image", image),
                    ("runtime", rt.name),
                    ("version", &r.version),
                    ("min", rt.min),
                ],
            ));
        }
        if test {
            dr.context.insert("test".into(), "true".into());
        }
        out.findings.push(finish(dr, ctx.lang));
    }
    for u in &m.unpinned_images {
        let mut dr = Draft::new(
            "dep.base-image-unpinned",
            Category::Dependency,
            k.algorithm_ref("tls", None, None),
            Operation::Dependency,
        );
        dr.status = Some(QuantumStatus::Unknown);
        dr.primitive = Some(crate::model::Primitive::Protocol);
        dr.confidence = Confidence::Low;
        dr.location = loc(u.line);
        dr.context.insert("image".into(), u.image.clone());
        if test {
            dr.context.insert("test".into(), "true".into());
        }
        dr.note = Some(crate::i18n::t(
            ctx.lang,
            "rule.dep.base-image-unpinned-note",
        ));
        out.findings.push(finish(dr, ctx.lang));
    }
    super::source::apply_inline_suppressions_with_idx(&mut out.findings, text, &idx);
    out
}

/// A package found both in a manifest and in the lockfile next to it is
/// reported once, from the lockfile (its resolved version decides the
/// post-quantum support); the finding records where it was declared.
pub fn merge_lockfile_duplicates(
    findings: &mut Vec<crate::model::Finding>,
    libraries: &mut Vec<LibraryAsset>,
) {
    use std::collections::{HashMap, HashSet};
    let key = |f: &crate::model::Finding| -> Option<(String, String, String)> {
        if f.category != Category::Dependency {
            return None;
        }
        let pkg = f.context.get("package")?.to_ascii_lowercase();
        let eco = f.context.get("ecosystem")?;
        let eco = match eco.as_str() {
            "cmake" | "vcpkg" | "conan" => "cpp".to_string(),
            e => e.to_string(),
        };
        let path = f.location.path.as_deref().unwrap_or("");
        let dir = path
            .rsplit_once('/')
            .map(|(d, _)| d)
            .unwrap_or("")
            .to_string();
        Some((dir, eco, pkg))
    };
    let mut locked: HashMap<(String, String, String), Vec<usize>> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        if f.context.get("lockfile").is_some_and(|v| v == "true")
            && let Some(k) = key(f)
        {
            locked.entry(k).or_default().push(i);
        }
    }
    if locked.is_empty() {
        return;
    }
    let mut drop = HashSet::new();
    let mut declared: Vec<(usize, String)> = Vec::new();
    let mut dropped_libs: HashSet<(String, String)> = HashSet::new();
    for (i, f) in findings.iter().enumerate() {
        if f.context.get("lockfile").is_some_and(|v| v == "true") {
            continue;
        }
        let Some(k) = key(f) else { continue };
        let Some(lock_idx) = locked.get(&k) else {
            continue;
        };
        drop.insert(i);
        let at = format!(
            "{}:{}",
            f.location.path.as_deref().unwrap_or(""),
            f.location.line.unwrap_or(0)
        );
        for &j in lock_idx {
            declared.push((j, at.clone()));
        }
        if let (Some(eco), Some(pkg), Some(path)) = (
            f.context.get("ecosystem"),
            f.context.get("package"),
            f.location.path.as_ref(),
        ) {
            dropped_libs.insert((format!("{eco}:{pkg}"), path.clone()));
        }
    }
    for (j, at) in declared {
        let f = &mut findings[j];
        if let Some(d) = f.context.get_mut("declared_in") {
            if !d.split(", ").any(|x| x == at) {
                d.push_str(", ");
                d.push_str(&at);
            }
        } else {
            f.context.insert("declared_in".into(), at);
        }
    }
    let mut i = 0;
    findings.retain(|_| {
        let keep = !drop.contains(&i);
        i += 1;
        keep
    });
    libraries.retain(|l| !dropped_libs.contains(&(l.id.clone(), l.manifest.clone())));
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

    fn dep<'a>(m: &'a Manifest, name: &str) -> &'a Dep {
        m.deps
            .iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("{name} not parsed: {:?}", m.deps))
    }

    fn ver<'a>(m: &'a Manifest, name: &str) -> Option<&'a str> {
        dep(m, name).version.as_deref()
    }

    #[test]
    fn lockfiles_are_recognised() {
        for n in [
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "Cargo.lock",
            "poetry.lock",
            "uv.lock",
            "Pipfile.lock",
            "go.sum",
            "composer.lock",
            "Gemfile.lock",
            "packages.lock.json",
            "Package.resolved",
            "pubspec.lock",
        ] {
            assert!(is_lockfile(n), "{n}");
            assert!(is_manifest(n), "{n}");
        }
        assert!(!is_lockfile("flake.lock"));
        for n in [
            "libs.versions.toml",
            "pubspec.yaml",
            "CMakeLists.txt",
            "vcpkg.json",
            "conanfile.txt",
            "conanfile.py",
        ] {
            assert!(is_manifest(n), "{n}");
        }
    }

    #[test]
    fn parses_npm_lockfiles() {
        let m = parse(
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/node-forge":{"version":"1.3.1"},"node_modules/a/node_modules/jsonwebtoken":{"version":"8.5.1","dev":true}}}"#,
        );
        assert_eq!(ver(&m, "node-forge"), Some("1.3.1"));
        assert!(dep(&m, "jsonwebtoken").dev);
        assert!(m.deps[0].line > 0);
        let m = parse(
            "package-lock.json",
            r#"{"lockfileVersion":1,"dependencies":{"node-forge":{"version":"0.10.0","dependencies":{"jsrsasign":{"version":"10.5.0"}}}}}"#,
        );
        assert_eq!(ver(&m, "node-forge"), Some("0.10.0"));
        assert_eq!(ver(&m, "jsrsasign"), Some("10.5.0"));
        let m = parse(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\npackages:\n\n  node-forge@1.3.1:\n    resolution: {}\n\n  '@noble/post-quantum@0.5.2':\n    resolution: {}\n",
        );
        assert_eq!(ver(&m, "node-forge"), Some("1.3.1"));
        assert_eq!(ver(&m, "@noble/post-quantum"), Some("0.5.2"));
        let m = parse(
            "yarn.lock",
            "# yarn lockfile v1\n\nnode-forge@^1.3.0, node-forge@^1.3.1:\n  version \"1.3.1\"\n\n\"@noble/post-quantum@npm:^0.5.0\":\n  version: 0.5.2\n",
        );
        assert_eq!(ver(&m, "node-forge"), Some("1.3.1"));
        assert_eq!(ver(&m, "@noble/post-quantum"), Some("0.5.2"));
    }

    #[test]
    fn parses_other_lockfiles() {
        let m = parse(
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"rustls\"\nversion = \"0.23.10\"\n\n[[package]]\nname = \"pqcrypto-kyber\"\nversion = \"0.8.1\"\n",
        );
        assert_eq!(ver(&m, "rustls"), Some("0.23.10"));
        assert_eq!(dep(&m, "pqcrypto-kyber").line, 8);
        let m = parse(
            "poetry.lock",
            "[[package]]\nname = \"cryptography\"\nversion = \"42.0.5\"\n",
        );
        assert_eq!(ver(&m, "cryptography"), Some("42.0.5"));
        let m = parse(
            "Pipfile.lock",
            r#"{"default":{"pyjwt":{"version":"==2.8.0"}},"develop":{"rsa":{"version":"==4.9"}}}"#,
        );
        assert_eq!(ver(&m, "pyjwt"), Some("2.8.0"));
        assert!(dep(&m, "rsa").dev);
        let m = parse(
            "go.sum",
            "golang.org/x/crypto v0.17.0 h1:abc=\ngolang.org/x/crypto v0.17.0/go.mod h1:def=\ngolang.org/x/crypto v0.31.0 h1:ghi=\n",
        );
        assert_eq!(m.deps.len(), 1);
        assert_eq!(ver(&m, "golang.org/x/crypto"), Some("v0.31.0"));
        let m = parse(
            "composer.lock",
            r#"{"packages":[{"name":"phpseclib/phpseclib","version":"3.0.37"}],"packages-dev":[{"name":"firebase/php-jwt","version":"v6.10.0"}]}"#,
        );
        assert_eq!(ver(&m, "phpseclib/phpseclib"), Some("3.0.37"));
        assert!(dep(&m, "firebase/php-jwt").dev);
        let m = parse(
            "Gemfile.lock",
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    jwt (2.7.1)\n      base64\n    openssl (3.2.0)\n\nPLATFORMS\n  ruby\n",
        );
        assert_eq!(ver(&m, "jwt"), Some("2.7.1"));
        assert_eq!(ver(&m, "openssl"), Some("3.2.0"));
        assert!(m.deps.iter().all(|d| d.name != "base64"));
        let m = parse(
            "packages.lock.json",
            r#"{"version":1,"dependencies":{"net8.0":{"BouncyCastle.Cryptography":{"type":"Direct","resolved":"2.4.0"}}}}"#,
        );
        assert_eq!(ver(&m, "BouncyCastle.Cryptography"), Some("2.4.0"));
        let m = parse(
            "Package.resolved",
            r#"{"pins":[{"identity":"swift-crypto","location":"https://github.com/apple/swift-crypto.git","state":{"version":"3.3.0"}}],"version":2}"#,
        );
        assert_eq!(ver(&m, "swift-crypto"), Some("3.3.0"));
    }

    #[test]
    fn parses_gradle_catalog_and_pub() {
        let m = parse(
            "libs.versions.toml",
            "[versions]\nbc = \"1.78\"\n\n[libraries]\nbcprov = { module = \"org.bouncycastle:bcprov-jdk18on\", version.ref = \"bc\" }\njjwt = { group = \"io.jsonwebtoken\", name = \"jjwt-api\", version = \"0.12.5\" }\nnimbus = \"com.nimbusds:nimbus-jose-jwt:9.37\"\n",
        );
        assert_eq!(ver(&m, "org.bouncycastle:bcprov-jdk18on"), Some("1.78"));
        assert_eq!(ver(&m, "io.jsonwebtoken:jjwt-api"), Some("0.12.5"));
        assert_eq!(ver(&m, "com.nimbusds:nimbus-jose-jwt"), Some("9.37"));
        let m = parse(
            "pubspec.yaml",
            "name: app\ndependencies:\n  pointycastle: ^3.7.3\n  flutter:\n    sdk: flutter\ndev_dependencies:\n  encrypt: 5.0.1\n",
        );
        assert_eq!(ver(&m, "pointycastle"), Some("^3.7.3"));
        assert!(dep(&m, "encrypt").dev);
        assert!(m.deps.iter().all(|d| d.ecosystem == "pub"));
        let m = parse(
            "pubspec.lock",
            "packages:\n  pointycastle:\n    dependency: \"direct main\"\n    source: hosted\n    version: \"3.9.1\"\n",
        );
        assert_eq!(ver(&m, "pointycastle"), Some("3.9.1"));
    }

    #[test]
    fn parses_cpp_manifests() {
        let m = parse(
            "CMakeLists.txt",
            "cmake_minimum_required(VERSION 3.20)\nfind_package(OpenSSL 3.0 REQUIRED)\nfind_package(Threads)\nFetchContent_Declare(\n  liboqs\n  GIT_REPOSITORY https://github.com/open-quantum-safe/liboqs.git\n  GIT_TAG 0.12.0\n)\npkg_check_modules(SODIUM REQUIRED libsodium>=1.0.18)\n",
        );
        assert_eq!(ver(&m, "openssl"), Some("3.0"));
        assert_eq!(dep(&m, "openssl").line, 2);
        assert_eq!(ver(&m, "liboqs"), Some("0.12.0"));
        assert_eq!(ver(&m, "libsodium"), Some("1.0.18"));
        assert!(m.deps.iter().all(|d| d.ecosystem == "cmake"));
        let m = parse(
            "vcpkg.json",
            r#"{"name":"app","dependencies":["openssl",{"name":"wolfssl","version>=":"5.7.2"}],"overrides":[{"name":"openssl","version":"3.4.0"}]}"#,
        );
        assert_eq!(ver(&m, "openssl"), Some("3.4.0"));
        assert_eq!(ver(&m, "wolfssl"), Some("5.7.2"));
        let m = parse(
            "conanfile.txt",
            "[requires]\nopenssl/3.5.0\nbotan/[>=3.6.0]\nzlib/1.3.1\n",
        );
        assert_eq!(ver(&m, "openssl"), Some("3.5.0"));
        assert_eq!(ver(&m, "botan"), Some("3.6.0"));
        assert!(m.deps.iter().all(|d| d.name != "zlib"));
        let m = parse(
            "conanfile.py",
            "class App(ConanFile):\n    requires = \"openssl/3.0.13\", \"mbedtls/3.6.0\"\n",
        );
        assert_eq!(ver(&m, "openssl"), Some("3.0.13"));
        assert_eq!(ver(&m, "mbedtls"), Some("3.6.0"));
    }

    #[test]
    fn pom_blocks_do_not_bleed() {
        // artifactId before groupId, no version: must not borrow the next block's version.
        let m = parse(
            "pom.xml",
            "<dependencies>\n<dependency>\n<artifactId>jjwt-api</artifactId>\n<groupId>io.jsonwebtoken</groupId>\n</dependency>\n<dependency>\n<groupId>org.bouncycastle</groupId>\n<version>1.80</version>\n<artifactId>bcprov-jdk18on</artifactId>\n<scope>test</scope>\n</dependency>\n</dependencies>",
        );
        assert_eq!(m.deps.len(), 2);
        assert_eq!(ver(&m, "io.jsonwebtoken:jjwt-api"), None);
        assert_eq!(dep(&m, "io.jsonwebtoken:jjwt-api").line, 3);
        assert_eq!(ver(&m, "org.bouncycastle:bcprov-jdk18on"), Some("1.80"));
        assert!(dep(&m, "org.bouncycastle:bcprov-jdk18on").dev);
    }

    #[test]
    fn docker_base_image_openssl() {
        assert_eq!(image_openssl("debian:bookworm-slim"), Some("3.0"));
        assert_eq!(image_openssl("debian:12"), Some("3.0"));
        assert_eq!(image_openssl("debian:trixie"), Some("3.5"));
        assert_eq!(image_openssl("ubuntu:24.04"), Some("3.0"));
        assert_eq!(image_openssl("ubuntu:noble-20250101"), Some("3.0"));
        assert_eq!(image_openssl("docker.io/library/alpine:3.22"), Some("3.5"));
        assert_eq!(image_openssl("alpine:3.17.2"), Some("3.0"));
        assert_eq!(image_openssl("python:3.12-slim-bookworm"), Some("3.0"));
        assert_eq!(image_openssl("python:3.13-alpine3.22"), Some("3.5"));
        assert_eq!(image_openssl("nginx:1.27-trixie"), Some("3.5"));
        assert_eq!(image_openssl("python:3.12-slim"), None);
        assert_eq!(image_openssl("debian:latest"), None);
        // A language image tag that is not a distribution release.
        assert_eq!(image_openssl("node:24-bookworm"), None);
        let m = parse(
            "Dockerfile",
            "ARG BASE=debian\nFROM python:3.12-slim-bookworm AS app\nFROM python:3.12-slim\nFROM alpine:3.22\nFROM $BASE\nFROM scratch\nFROM ubuntu\n",
        );
        let ssl: Vec<(&str, usize, Option<&str>)> = m
            .runtimes
            .iter()
            .filter(|r| r.id == "openssl")
            .map(|r| (r.version.as_str(), r.line, r.image.as_deref()))
            .collect();
        assert_eq!(
            ssl,
            [
                ("3.0", 2, Some("python:3.12-slim-bookworm")),
                ("3.5", 4, Some("alpine:3.22"))
            ]
        );
        let unpinned: Vec<(&str, usize)> = m
            .unpinned_images
            .iter()
            .map(|u| (u.image.as_str(), u.line))
            .collect();
        assert_eq!(unpinned, [("python:3.12-slim", 3), ("ubuntu", 7)]);
    }
}
