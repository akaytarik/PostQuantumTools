//! Installed packages: the Debian/Ubuntu dpkg database (`var/lib/dpkg/status`
//! and the per-package files of distroless images in `status.d/`), Alpine's
//! apk database (`lib/apk/db/installed`) and Python distributions
//! (`*.dist-info/METADATA`, `*.egg-info/PKG-INFO`). What a container image or
//! a server root file system has installed, rather than what a manifest asks
//! for.

use super::deps::{library_draft, package_url, runtime_draft};
use super::finding::finish;
use super::{FileCtx, FileOutput};
use crate::kb::libraries;
use crate::model::{LibraryAsset, Location};
use sha2::Digest;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// Is `path` a package database or a Python distribution's metadata?
pub fn is_package_db(path: &str) -> bool {
    let p = path.replace('\\', "/");
    p.ends_with("var/lib/dpkg/status")
        || (p.contains("var/lib/dpkg/status.d/") && !p.ends_with(".md5sums"))
        || p.ends_with("lib/apk/db/installed")
        || p.ends_with(".dist-info/METADATA")
        || p.ends_with(".egg-info/PKG-INFO")
}

/// One installed package.
#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    pub name: String,
    /// Source (dpkg) or origin (apk) package; the name when absent.
    pub source: String,
    pub version: String,
    pub line: usize,
    /// "deb", "apk" or "pypi".
    pub ecosystem: &'static str,
}

/// Paragraphs of `Key: value` (dpkg) or `K:value` (apk) lines.
fn paragraphs(text: &str, sep: &str) -> Vec<(usize, BTreeMap<String, String>)> {
    let mut out = Vec::new();
    let mut cur = BTreeMap::new();
    let mut start = 1;
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                out.push((start, std::mem::take(&mut cur)));
            }
            start = i + 2;
            continue;
        }
        if line.starts_with([' ', '\t']) {
            continue;
        }
        if let Some((k, v)) = line.split_once(sep) {
            cur.entry(k.trim().to_string())
                .or_insert_with(|| v.trim().to_string());
        }
    }
    if !cur.is_empty() {
        out.push((start, cur));
    }
    out
}

/// Installed packages listed by a dpkg status file (or a `status.d/` entry).
pub fn dpkg(text: &str) -> Vec<Package> {
    paragraphs(text, ":")
        .into_iter()
        .filter(|(_, p)| {
            p.get("Status")
                .is_none_or(|s| s.ends_with(" installed") && !s.contains("not-installed"))
        })
        .filter_map(|(line, p)| {
            let name = p.get("Package")?.clone();
            let version = p.get("Version")?.clone();
            // "openssl (3.0.13-0ubuntu3)" when the binary version differs.
            let source = p
                .get("Source")
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or(&name)
                .to_string();
            Some(Package {
                name,
                source,
                version,
                line,
                ecosystem: "deb",
            })
        })
        .collect()
}

/// Installed packages listed by an apk database.
pub fn apk(text: &str) -> Vec<Package> {
    paragraphs(text, ":")
        .into_iter()
        .filter_map(|(line, p)| {
            let name = p.get("P")?.clone();
            let version = p.get("V")?.clone();
            let source = p.get("o").cloned().unwrap_or_else(|| name.clone());
            Some(Package {
                name,
                source,
                version,
                line,
                ecosystem: "apk",
            })
        })
        .collect()
}

/// The distribution a Python `METADATA` / `PKG-INFO` file describes.
pub fn python(text: &str) -> Option<Package> {
    let mut name = None;
    let mut version = None;
    let mut line = 1;
    for (i, l) in text.lines().enumerate() {
        if l.trim().is_empty() {
            break;
        }
        if let Some(v) = l.strip_prefix("Name:") {
            name = Some(v.trim().to_string());
            line = i + 1;
        } else if let Some(v) = l.strip_prefix("Version:") {
            version = Some(v.trim().to_string());
        }
    }
    let name = name?;
    Some(Package {
        source: name.clone(),
        name,
        version: version?,
        line,
        ecosystem: "pypi",
    })
}

/// Upstream version of a distribution package version: no epoch ("1:"), no
/// Debian revision ("-0ubuntu3.4") and no Alpine release ("-r0").
pub fn upstream(version: &str, ecosystem: &str) -> String {
    let v = version.split_once(':').map_or(version, |(_, v)| v);
    let v = match ecosystem {
        "deb" => v.rsplit_once('-').map_or(v, |(u, _)| u),
        "apk" => v.rsplit_once("-r").map_or(v, |(u, _)| u),
        _ => v,
    };
    // "+dfsg", "~deb12u1" and similar packaging suffixes.
    v.split(['+', '~']).next().unwrap_or(v).to_string()
}

/// What a package is, for the knowledge base.
#[derive(Debug, Clone, PartialEq)]
enum Kind {
    /// A runtime of `kb::libraries::RUNTIMES` ("openssl", "openssh", "go" …).
    Runtime(&'static str),
    /// A C library of the catalogue ("gnutls", "nss" …).
    Library(&'static str),
    /// A Python distribution of the catalogue.
    Python(String),
}

fn kind(p: &Package) -> Option<Kind> {
    let src = p.source.to_ascii_lowercase();
    let name = p.name.to_ascii_lowercase();
    if p.ecosystem == "pypi" {
        return Some(Kind::Python(name));
    }
    let k = match src.as_str() {
        "openssl" | "openssl3" | "openssl1.1-compat" | "openssl1.1" => Kind::Runtime("openssl"),
        "openssh" | "openssh-portable" => Kind::Runtime("openssh"),
        "gnutls28" | "gnutls" => Kind::Library("gnutls"),
        "nss" => Kind::Library("nss"),
        "mbedtls" | "mbedtls2" | "mbedtls3" => Kind::Library("mbedtls"),
        "wolfssl" => Kind::Library("wolfssl"),
        "libressl" => Kind::Library("libressl"),
        "botan" | "botan2" | "botan3" => Kind::Library("botan"),
        "liboqs" => Kind::Library("liboqs"),
        "go" | "golang" => Kind::Runtime("go"),
        s if s.starts_with("golang-1.") => Kind::Runtime("go"),
        s if s.starts_with("openjdk-") || s.starts_with("openjdk") => Kind::Runtime("java"),
        s if s.starts_with("dotnet") => Kind::Runtime("dotnet"),
        _ => {
            // Python libraries packaged by the distribution.
            let py = name
                .strip_prefix("python3-")
                .or_else(|| name.strip_prefix("py3-"))?;
            Kind::Python(py.to_string())
        }
    };
    // Only the packages that carry the library or runtime itself: the
    // documentation and headers share the source package.
    let skip = ["-doc", "-dev", "-dbg", "-dbgsym", "-static", "-src"];
    if skip.iter().any(|s| name.ends_with(s)) {
        return None;
    }
    Some(k)
}

/// Display name of a catalogued C library.
fn display(id: &str) -> Option<&'static str> {
    Some(match id {
        "gnutls" => "GnuTLS",
        "nss" => "NSS",
        "mbedtls" => "Mbed TLS",
        "wolfssl" => "wolfSSL",
        "libressl" => "LibreSSL",
        "botan" => "Botan",
        "liboqs" => "liboqs",
        _ => return None,
    })
}

/// Findings and inventory for an installed-package database.
pub fn scan_file(ctx: &FileCtx<'_>) -> FileOutput {
    let mut out = FileOutput::default();
    let Some(text) = ctx.text else { return out };
    let path = ctx.path.replace('\\', "/");
    let pkgs = if path.ends_with("lib/apk/db/installed") {
        apk(text)
    } else if path.contains("var/lib/dpkg/status") {
        dpkg(text)
    } else {
        python(text).into_iter().collect()
    };
    // One finding per library and version: openssl and libssl3 are one OpenSSL.
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for p in &pkgs {
        let Some(k) = kind(p) else { continue };
        let up = upstream(&p.version, p.ecosystem);
        let id = match &k {
            Kind::Runtime(r) | Kind::Library(r) => (*r).to_string(),
            Kind::Python(n) => format!("pypi:{n}"),
        };
        if let Some(&i) = seen.get(&(id.clone(), up.clone())) {
            let f: &mut crate::model::Finding = &mut out.findings[i];
            let list = f.context.entry("packages".into()).or_default();
            if !list.split(", ").any(|x| x == p.name) {
                list.push_str(", ");
                list.push_str(&p.name);
            }
            continue;
        }
        let loc = Location {
            path: Some(ctx.path.to_string()),
            line: Some(p.line),
            snippet: Some(format!("{} {}", p.name, p.version)),
            ..Default::default()
        };
        let purl = match p.ecosystem {
            "pypi" => package_url("pypi", &p.name, Some(&p.version)),
            e => format!("pkg:{e}/{}@{}", p.name, p.version),
        };
        let draft = match &k {
            Kind::Runtime(r) => libraries::runtime(r).and_then(|rt| {
                out.libraries.push(LibraryAsset {
                    id: format!("{}:{}", p.ecosystem, p.name),
                    ecosystem: p.ecosystem.into(),
                    name: p.name.clone(),
                    version: Some(p.version.clone()),
                    purl: Some(purl.clone()),
                    pqc_support: match libraries::version_lt(&up, rt.min) {
                        Some(true) => "none",
                        Some(false) => "partial",
                        None => "unknown",
                    }
                    .into(),
                    algorithms: Vec::new(),
                    manifest: ctx.path.into(),
                });
                runtime_draft(rt, &up, loc.clone(), ctx.lang)
            }),
            Kind::Library(l) => libraries::find("cpp", l).map(|lib| {
                let (asset, d) = library_draft(
                    lib,
                    p.ecosystem,
                    &p.name,
                    Some(&up),
                    purl.clone(),
                    ctx.path,
                    loc.clone(),
                    ctx.lang,
                );
                out.libraries.push(asset);
                d
            }),
            Kind::Python(n) => libraries::find("pypi", n).map(|lib| {
                let (asset, d) = library_draft(
                    lib,
                    "pypi",
                    n,
                    Some(&up),
                    purl.clone(),
                    ctx.path,
                    loc.clone(),
                    ctx.lang,
                );
                out.libraries.push(asset);
                d
            }),
        };
        let Some(mut d) = draft else { continue };
        if let Kind::Runtime(r) | Kind::Library(r) = &k {
            d.context.insert("component".into(), (*r).to_string());
        }
        d.context.insert("origin".into(), "package".into());
        d.context.insert("upstream_version".into(), up.clone());
        // "GnuTLS 3.7.9", not "libgnutls30 3.7.9": the packages are listed
        // in `packages`.
        let shown = match &k {
            Kind::Library(l) => display(l).unwrap_or(&p.name),
            _ => &p.name,
        };
        d.context.insert("package".into(), shown.to_string());
        d.context.insert("packages".into(), p.name.clone());
        d.context
            .insert("package_version".into(), p.version.clone());
        d.context.insert("ecosystem".into(), p.ecosystem.into());
        seen.insert((id, up), out.findings.len());
        out.findings.push(finish(d, ctx.lang));
    }
    out
}

/// A file checksum recorded by the package manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checksum {
    /// dpkg `md5sums` and `Conffiles`.
    Md5(Vec<u8>),
    /// apk `Z:Q1…`.
    Sha1(Vec<u8>),
    /// apk `Z:Q2…`.
    Sha256(Vec<u8>),
}

impl Checksum {
    fn matches(&self, data: &[u8]) -> bool {
        match self {
            Checksum::Md5(h) => md5::Md5::digest(data)[..] == h[..],
            Checksum::Sha1(h) => sha1::Sha1::digest(data)[..] == h[..],
            Checksum::Sha256(h) => sha2::Sha256::digest(data)[..] == h[..],
        }
    }
}

/// The files a package manager installed, with the checksums it recorded:
/// what a distribution shipped, as opposed to what the image's builder added
/// or changed.
#[derive(Debug, Default)]
pub struct Owned(HashMap<String, (String, Checksum)>);

impl Owned {
    /// Reads the dpkg (`status` conffiles, `info/*.md5sums`, distroless
    /// `status.d/`) and apk (`lib/apk/db/installed`) records under `root`.
    pub fn load(root: &Path) -> Owned {
        let mut o = Owned::default();
        let read = |p: &Path| std::fs::read_to_string(p).ok();
        if let Some(s) = read(&root.join("var/lib/dpkg/status")) {
            o.dpkg_conffiles(&s);
        }
        for dir in ["var/lib/dpkg/info", "var/lib/dpkg/status.d"] {
            let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
                continue;
            };
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if let Some(stem) = name.strip_suffix(".md5sums") {
                    if let Some(text) = read(&e.path()) {
                        // "libssl3:amd64.md5sums" belongs to libssl3.
                        o.md5sums(stem.split(':').next().unwrap_or(stem), &text);
                    }
                } else if dir.ends_with("status.d")
                    && let Some(text) = read(&e.path())
                {
                    o.dpkg_conffiles(&text);
                }
            }
        }
        if let Some(s) = read(&root.join("lib/apk/db/installed")) {
            o.apk(&s);
        }
        o
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn add(&mut self, path: &str, pkg: &str, sum: Checksum) {
        self.0
            .entry(path.trim_start_matches('/').to_string())
            .or_insert_with(|| (pkg.to_string(), sum));
    }

    /// `Conffiles:` entries of dpkg status paragraphs (" /etc/x.conf <md5>").
    fn dpkg_conffiles(&mut self, text: &str) {
        let mut pkg = String::new();
        let mut in_conffiles = false;
        for line in text.lines() {
            if line.trim().is_empty() {
                pkg.clear();
                in_conffiles = false;
            } else if line.starts_with([' ', '\t']) {
                let mut it = line.split_whitespace();
                if in_conffiles
                    && !pkg.is_empty()
                    && let (Some(path), Some(h)) = (it.next(), it.next())
                    && let Ok(d) = hex::decode(h)
                    && d.len() == 16
                {
                    self.add(path, &pkg, Checksum::Md5(d));
                }
            } else {
                in_conffiles = line.starts_with("Conffiles:");
                if let Some(v) = line.strip_prefix("Package:") {
                    pkg = v.trim().to_string();
                }
            }
        }
    }

    /// `<md5>  <path>` lines of a dpkg `.md5sums` file.
    fn md5sums(&mut self, pkg: &str, text: &str) {
        for line in text.lines() {
            if let Some((h, path)) = line.split_once("  ")
                && let Ok(d) = hex::decode(h.trim())
                && d.len() == 16
            {
                self.add(path.trim(), pkg, Checksum::Md5(d));
            }
        }
    }

    /// `F:` (directory), `R:` (file) and `Z:` (checksum) lines of the apk
    /// database.
    fn apk(&mut self, text: &str) {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut pkg = String::new();
        let mut dir = String::new();
        let mut file: Option<String> = None;
        for line in text.lines() {
            if line.is_empty() {
                pkg.clear();
                dir.clear();
                file = None;
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            match k {
                "P" => pkg = v.to_string(),
                "F" => {
                    dir = v.to_string();
                    file = None;
                }
                "R" => {
                    file = Some(if dir.is_empty() {
                        v.to_string()
                    } else {
                        format!("{dir}/{v}")
                    })
                }
                "Z" => {
                    let Some(f) = file.take() else { continue };
                    let sum = match (v.get(..2), v.get(2..).map(|b| b64.decode(b))) {
                        (Some("Q1"), Some(Ok(d))) if d.len() == 20 => Checksum::Sha1(d),
                        (Some("Q2"), Some(Ok(d))) if d.len() == 32 => Checksum::Sha256(d),
                        _ => continue,
                    };
                    if !pkg.is_empty() {
                        self.add(&f, &pkg, sum);
                    }
                }
                _ => {}
            }
        }
    }

    /// The package that installed `path` (relative to `root`), when the file
    /// is still exactly as that package shipped it.
    pub fn unmodified(&self, root: &Path, path: &str) -> Option<&str> {
        let (pkg, sum) = self.0.get(path)?;
        if path.split('/').any(|c| c == "..") {
            return None;
        }
        let data = std::fs::read(root.join(path)).ok()?;
        sum.matches(&data).then_some(pkg.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    const DPKG: &str = "Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3.4\n\n\
Package: libssl3t64\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.13-0ubuntu3.4\n\n\
Package: openssh-server\nStatus: install ok installed\nSource: openssh\nVersion: 1:9.6p1-3ubuntu13.5\n\
Description: secure shell (SSH) server\n continuation line\n\n\
Package: libgnutls30t64\nStatus: install ok installed\nSource: gnutls28\nVersion: 3.8.3-1.1ubuntu3.2\n\n\
Package: libssl-dev\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.13-0ubuntu3.4\n\n\
Package: python3-cryptography\nStatus: install ok installed\nSource: python-cryptography\nVersion: 41.0.7-4ubuntu0.1\n\n\
Package: oldpkg\nStatus: deinstall ok config-files\nSource: openssl\nVersion: 1.1.1f-1ubuntu2\n";

    const APK: &str = "C:Q1abc=\nP:libssl3\nV:3.5.4-r0\nA:x86_64\no:openssl\n\n\
C:Q1def=\nP:openssh-server\nV:10.0_p1-r7\no:openssh\n\n\
C:Q1ghi=\nP:go\nV:1.24.7-r0\no:go\n";

    fn ctx<'a>(path: &'a str, text: &'a str) -> FileCtx<'a> {
        FileCtx {
            path,
            file_name: path.rsplit('/').next().unwrap(),
            bytes: text.as_bytes(),
            text: Some(text),
            lang: Lang::En,
            keystore_password: None,
        }
    }

    #[test]
    fn versions_and_package_names() {
        assert_eq!(upstream("1:9.6p1-3ubuntu13.5", "deb"), "9.6p1");
        assert_eq!(upstream("3.0.13-0ubuntu3.4", "deb"), "3.0.13");
        assert_eq!(upstream("18.19.1+dfsg-6ubuntu5", "deb"), "18.19.1");
        assert_eq!(upstream("3.5.4-r0", "apk"), "3.5.4");
        assert_eq!(upstream("10.0_p1-r7", "apk"), "10.0_p1");
        assert!(is_package_db("img.tar!/var/lib/dpkg/status"));
        assert!(is_package_db("var/lib/dpkg/status.d/libssl3"));
        assert!(!is_package_db("var/lib/dpkg/status.d/libssl3.md5sums"));
        assert!(is_package_db("lib/apk/db/installed"));
        assert!(is_package_db(
            "usr/lib/python3/dist-packages/cryptography-41.0.7.dist-info/METADATA"
        ));
        assert!(!is_package_db("docs/status"));
    }

    #[test]
    fn dpkg_database() {
        let out = scan_file(&ctx("var/lib/dpkg/status", DPKG));
        let by = |c: &str| {
            out.findings
                .iter()
                .find(|f| f.context.get("component").map(String::as_str) == Some(c))
                .unwrap()
        };
        let ssl = by("openssl");
        assert_eq!(ssl.rule_id, "dep.runtime-outdated");
        assert_eq!(ssl.context["packages"], "openssl, libssl3t64");
        assert_eq!(ssl.location.line, Some(1));
        let ssh = by("openssh");
        assert_eq!(ssh.rule_id, "dep.runtime-pq", "9.6 uses sntrup761x25519");
        assert_eq!(ssh.algorithm.id, "sntrup761x25519-sha512");
        assert_eq!(by("gnutls").rule_id, "dep.library-upgrade");
        assert!(
            out.findings
                .iter()
                .any(|f| f.context.get("package").map(String::as_str)
                    == Some("python3-cryptography")),
            "{:?}",
            out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
        // Removed packages and -dev packages are not installed libraries.
        assert_eq!(
            out.findings
                .iter()
                .filter(|f| f.context.get("component").map(String::as_str) == Some("openssl"))
                .count(),
            1
        );
    }

    #[test]
    fn files_still_as_the_package_shipped_them() {
        use base64::Engine as _;
        let dir = crate::scan::image::TempDir::new().unwrap();
        let root = dir.path();
        let put = |p: &str, data: &[u8]| {
            let f = root.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, data).unwrap();
        };
        let md5 = |d: &[u8]| hex::encode(md5::Md5::digest(d));
        let q1 = |d: &[u8]| {
            format!(
                "Q1{}",
                base64::engine::general_purpose::STANDARD.encode(sha1::Sha1::digest(d))
            )
        };
        put(
            "var/lib/dpkg/status",
            format!(
                "Package: openssl\nStatus: install ok installed\nConffiles:\n \
                 /etc/ssl/openssl.cnf {}\n /etc/ssl/gone.cnf newconffile obsolete\n\
                 Version: 3.0.13-1\n\nPackage: other\nVersion: 1\n",
                md5(b"shipped")
            )
            .as_bytes(),
        );
        put("etc/ssl/openssl.cnf", b"shipped");
        put(
            "var/lib/dpkg/info/debian-archive-keyring.md5sums",
            format!(
                "{}  etc/apt/trusted.gpg.d/debian.asc\n{}  usr/share/keyrings/edited.gpg\n",
                md5(b"archive key"),
                md5(b"original")
            )
            .as_bytes(),
        );
        put("etc/apt/trusted.gpg.d/debian.asc", b"archive key");
        put(
            "usr/share/keyrings/edited.gpg",
            b"changed by the image builder",
        );
        put(
            "var/lib/dpkg/status.d/libssl3.md5sums",
            format!("{}  usr/lib/libssl.so.3\n", md5(b"lib")).as_bytes(),
        );
        put("usr/lib/libssl.so.3", b"lib");
        put(
            "lib/apk/db/installed",
            format!(
                "C:Q1x=\nP:alpine-keys\nV:2.5-r0\nF:etc/apk/keys\nR:alpine.rsa.pub\na:0:0:644\nZ:{}\n\n\
                 P:openssl\nF:etc/ssl1.1\nR:openssl.cnf\nZ:{}\n",
                q1(b"alpine key"),
                q1(b"original")
            )
            .as_bytes(),
        );
        put("etc/apk/keys/alpine.rsa.pub", b"alpine key");
        put("etc/ssl1.1/openssl.cnf", b"hardened by us");
        put("etc/added-by-us.conf", b"ours");

        let o = Owned::load(root);
        assert_eq!(o.unmodified(root, "etc/ssl/openssl.cnf"), Some("openssl"));
        assert_eq!(
            o.unmodified(root, "etc/apt/trusted.gpg.d/debian.asc"),
            Some("debian-archive-keyring")
        );
        assert_eq!(o.unmodified(root, "usr/lib/libssl.so.3"), Some("libssl3"));
        assert_eq!(
            o.unmodified(root, "etc/apk/keys/alpine.rsa.pub"),
            Some("alpine-keys")
        );
        // Edited, unknown to the package manager, or missing.
        assert_eq!(o.unmodified(root, "usr/share/keyrings/edited.gpg"), None);
        assert_eq!(o.unmodified(root, "etc/ssl1.1/openssl.cnf"), None);
        assert_eq!(o.unmodified(root, "etc/added-by-us.conf"), None);
        assert_eq!(o.unmodified(root, "etc/ssl/gone.cnf"), None);
        assert_eq!(o.unmodified(root, "../etc/ssl/openssl.cnf"), None);
    }

    #[test]
    fn apk_database_and_python_metadata() {
        let out = scan_file(&ctx("lib/apk/db/installed", APK));
        let rules: Vec<(&str, &str)> = out
            .findings
            .iter()
            .map(|f| (f.context["component"].as_str(), f.rule_id.as_str()))
            .collect();
        assert!(rules.contains(&("openssl", "dep.runtime-pq")), "{rules:?}");
        assert!(rules.contains(&("openssh", "dep.runtime-pq")), "{rules:?}");
        assert!(rules.contains(&("go", "dep.runtime-pq")), "{rules:?}");
        let ssh = out
            .findings
            .iter()
            .find(|f| f.context["component"] == "openssh")
            .unwrap();
        assert_eq!(ssh.algorithm.id, "mlkem768x25519-sha256");
        let meta = "Metadata-Version: 2.1\nName: paramiko\nVersion: 3.4.0\nSummary: SSH2\n\nlong description\nName: other";
        let out = scan_file(&ctx(
            "usr/lib/python3.12/site-packages/paramiko-3.4.0.dist-info/METADATA",
            meta,
        ));
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].context["package"], "paramiko");
        assert_eq!(
            out.libraries[0].purl.as_deref(),
            Some("pkg:pypi/paramiko@3.4.0")
        );
    }
}
