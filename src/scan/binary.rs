//! Compiled programs and libraries (ELF, PE, Mach-O, WebAssembly): the
//! cryptographic libraries built into them, found by the version strings those
//! libraries compile in (OpenSSL, LibreSSL, BoringSSL, GnuTLS, NSS, Mbed TLS,
//! OpenSSH, Node.js), and Go build information — the toolchain version, the
//! module dependencies and the `GODEBUG` defaults that can switch post-quantum
//! TLS off. Nothing is executed; large files are streamed.

use super::deps::{library_draft, package_url, runtime_draft};
use super::finding::{Draft, finish};
use super::{FileCtx, FileOutput};
use crate::i18n::Lang;
use crate::kb::kb;
use crate::kb::libraries;
use crate::model::{
    Category, Confidence, Finding, LibraryAsset, Location, Operation, Primitive, QuantumStatus,
};
use regex::bytes::Regex;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::LazyLock;

/// Largest file the binary scanner reads.
pub const MAX_BINARY: u64 = 1 << 30;
/// Bytes read per step when streaming a file.
const CHUNK: usize = 8 << 20;
/// Bytes carried from one step to the next, longer than any version string.
const OVERLAP: usize = 256;
/// Most bytes of Go build information read.
const MAX_BUILDINFO: usize = 4 << 20;
const GO_MAGIC: &[u8] = b"\xff Go buildinf:";

/// Does `head` start like a program, a library or a WebAssembly module?
pub fn is_executable(head: &[u8]) -> bool {
    match head {
        [0x7f, b'E', b'L', b'F', ..] | [b'M', b'Z', ..] | [0, b'a', b's', b'm', ..] => true,
        [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..] | [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..] => true,
        // Universal (fat) Mach-O. Java class files share the magic, but where
        // Mach-O has its (small) architecture count they have a version ≥ 45.
        [0xca, 0xfe, 0xba, 0xbe, a, b, c, d, ..] => u32::from_be_bytes([*a, *b, *c, *d]) < 20,
        _ => false,
    }
}

/// Does the file at `path` start like a program or library?
pub fn file_is_executable(path: &Path) -> bool {
    let mut head = [0u8; 8];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && is_executable(&head)
}

/// Version strings the libraries compile in. `OPENSSL_VERSION_TEXT` reads
/// "OpenSSL 3.0.13 30 Jan 2024" (two spaces before the day up to 1.1.1);
/// BoringSSL calls itself "OpenSSL 1.1.1 (compatible; BoringSSL)"; OpenSSH's
/// compatibility table ("OpenSSH_7.4*") is not a version.
static VERSIONS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?-u)OpenSSL (?P<openssl>\d{1,2}\.\d{1,2}\.\d{1,3}[a-z]{0,2})(?:[-+][A-Za-z0-9.]{1,16}){0,3} {1,2}\d{1,2} [A-Z][a-z]{2} \d{4}",
        r"|OpenSSL 1\.1\.1 \(compatible; (?P<boringssl>BoringSSL)\)",
        r"|LibreSSL (?P<libressl>\d{1,2}\.\d{1,2}\.\d{1,3})",
        r"|OpenSSH_(?P<openssh>\d{1,2}\.\d{1,2}(?:p\d{1,2})?)(?:[ \x00]|$)",
        r"|Enabled GnuTLS (?P<gnutls>\d{1,2}\.\d{1,2}\.\d{1,3}) logging",
        r"|NSS (?P<nss>\d{1,2}\.\d{1,3}(?:\.\d{1,3})?) Basic ECC",
        r"|[Mm]bed TLS (?P<mbedtls>\d{1,2}\.\d{1,2}\.\d{1,3})",
        r"|node-v(?P<node>\d{1,2}\.\d{1,2}\.\d{1,3})",
    ))
    .expect("version patterns are valid")
});

/// Components [`VERSIONS`] recognises: (capture group, display name).
const COMPONENTS: &[(&str, &str)] = &[
    ("openssl", "OpenSSL"),
    ("boringssl", "BoringSSL"),
    ("libressl", "LibreSSL"),
    ("openssh", "OpenSSH"),
    ("gnutls", "GnuTLS"),
    ("nss", "NSS"),
    ("mbedtls", "Mbed TLS"),
    ("node", "Node.js"),
];

/// Go build information (Go 1.18+ layout, `debug/buildinfo`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GoInfo {
    /// Toolchain version without the `go` prefix ("1.24.7"); "<1.18" for the
    /// older pointer-based layout.
    pub version: String,
    /// Main package path (`path` line), "cmd/go" for the go command.
    pub path: Option<String>,
    /// Module dependencies after replacements: (module, version).
    pub deps: Vec<(String, String)>,
    /// Build settings (`build` lines): `DefaultGODEBUG`, `CGO_ENABLED` …
    pub settings: Vec<(String, String)>,
}

impl GoInfo {
    /// The `GODEBUG` defaults the binary was linked with.
    pub fn default_godebug(&self) -> Vec<(String, String)> {
        self.settings
            .iter()
            .filter(|(k, _)| k == "DefaultGODEBUG")
            .flat_map(|(_, v)| godebug_pairs(v))
            .collect()
    }
}

/// `k=v` pairs of a `GODEBUG` value ("tlsmlkem=0,tls3des=1").
pub fn godebug_pairs(v: &str) -> Vec<(String, String)> {
    v.split(',')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

/// What a compiled file contains.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Contents {
    /// Component (capture group name) → version ("" for BoringSSL).
    pub libs: BTreeMap<&'static str, String>,
    pub go: Option<GoInfo>,
}

/// Prefers the higher version, then the longer spelling ("9.6p1" over "9.6").
fn better(new: &str, old: &str) -> bool {
    let (a, b) = (libraries::version_parts(new), libraries::version_parts(old));
    a > b || (a == b && new.len() > old.len())
}

fn note_versions(hay: &[u8], c: &mut Contents) {
    for caps in VERSIONS.captures_iter(hay) {
        for (group, _) in COMPONENTS {
            if let Some(m) = caps.name(group) {
                let v = if *group == "boringssl" {
                    String::new()
                } else {
                    String::from_utf8_lossy(m.as_bytes()).into_owned()
                };
                match c.libs.get(group) {
                    Some(old) if !better(&v, old) => {}
                    _ => {
                        c.libs.insert(group, v);
                    }
                }
            }
        }
    }
}

/// Unsigned LEB128 (Go's `binary.Uvarint`).
fn uvarint(b: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    for (i, &byte) in b.iter().enumerate().take(10) {
        x |= u64::from(byte & 0x7f) << (7 * i);
        if byte < 0x80 {
            return Some((x, i + 1));
        }
    }
    None
}

/// A length-prefixed string and the rest.
fn decode_string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (n, used) = uvarint(b)?;
    let n = usize::try_from(n).ok()?;
    let rest = b.get(used..)?;
    (n <= rest.len()).then(|| rest.split_at(n))
}

/// Printable text of a field from an untrusted file.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Parses Go build information starting at its magic (`data[0..14]`).
pub fn parse_buildinfo(data: &[u8]) -> Option<GoInfo> {
    // Pointer size, then flags: bit 0 big-endian, bit 1 inline strings
    // (Go 1.18+). Anything else is not build information.
    if data.len() < 32
        || !data.starts_with(GO_MAGIC)
        || !matches!(data[14], 4 | 8)
        || data[15] & !3 != 0
    {
        return None;
    }
    if data[15] & 2 == 0 {
        // Before Go 1.18 the strings are reached through pointers.
        return Some(GoInfo {
            version: "<1.18".into(),
            ..Default::default()
        });
    }
    let (vers, rest) = decode_string(&data[32..])?;
    let (modinfo, _) = decode_string(rest)?;
    let vers = std::str::from_utf8(vers).ok()?;
    let version = vers.strip_prefix("go").unwrap_or(vers);
    if !(version.starts_with(|c: char| c.is_ascii_digit()) || vers.starts_with("devel")) {
        return None;
    }
    let mut info = GoInfo {
        version: clean(version.split_whitespace().next().unwrap_or(version), 40),
        ..Default::default()
    };
    // Module information is framed by two 16-byte sentinels.
    let modinfo = if modinfo.len() >= 33 && modinfo[modinfo.len() - 17] == b'\n' {
        &modinfo[16..modinfo.len() - 16]
    } else {
        &[][..]
    };
    for line in String::from_utf8_lossy(modinfo).lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["path", p, ..] => info.path = Some(clean(p, 200)),
            ["dep", m, v, ..] => info.deps.push((clean(m, 200), clean(v, 80))),
            ["=>", _, v, ..] => {
                if let Some(last) = info.deps.last_mut() {
                    last.1 = clean(v, 80);
                }
            }
            ["build", kv, ..] => {
                if let Some((k, v)) = kv.split_once('=') {
                    info.settings.push((clean(k, 80), clean(v, 2000)));
                }
            }
            _ => {}
        }
    }
    Some(info)
}

fn scan_go_slice(hay: &[u8]) -> Option<GoInfo> {
    let mut from = 0;
    while let Some(p) = find(&hay[from..], GO_MAGIC).map(|p| p + from) {
        if let Some(info) = parse_buildinfo(&hay[p..]) {
            return Some(info);
        }
        from = p + 1;
    }
    None
}

/// Scans an in-memory binary slice without allocating a chunk buffer.
fn read_slice(bytes: &[u8]) -> Contents {
    let mut c = Contents::default();
    let limit = bytes.len().min(MAX_BINARY as usize);
    let hay = &bytes[..limit];
    note_versions(hay, &mut c);
    c.go = scan_go_slice(hay);
    c
}

/// Reads what a compiled file contains, a chunk at a time.
pub fn read_contents<R: Read + Seek>(r: &mut R) -> std::io::Result<Contents> {
    let mut c = Contents::default();
    let (mut base, buf_len) = match (r.stream_position(), r.seek(SeekFrom::End(0))) {
        (Ok(pos), Ok(end)) => {
            let _ = r.seek(SeekFrom::Start(pos));
            let rem = end.saturating_sub(pos).min(MAX_BINARY);
            (
                pos,
                (rem as usize)
                    .saturating_add(1)
                    .clamp(OVERLAP + 1, CHUNK + OVERLAP),
            )
        }
        _ => (0, CHUNK + OVERLAP),
    };
    let mut buf = vec![0u8; buf_len];
    let mut keep = 0usize;
    let mut total = 0u64;
    loop {
        let mut n = 0;
        let mut eof = false;
        while keep + n < buf.len() {
            let got = r.read(&mut buf[keep + n..])?;
            if got == 0 {
                eof = true;
                break;
            }
            n += got;
        }
        total += n as u64;
        let len = keep + n;
        let hay = &buf[..len];
        note_versions(hay, &mut c);
        if c.go.is_none() {
            let mut from = 0;
            while let Some(p) = find(&hay[from..], GO_MAGIC).map(|p| p + from) {
                let info = if eof || hay.len() - p >= MAX_BUILDINFO {
                    parse_buildinfo(&hay[p..])
                } else {
                    // Near the end of the chunk: read the blob on its own.
                    let back = base + len as u64;
                    r.seek(SeekFrom::Start(base + p as u64))?;
                    let mut blob = Vec::new();
                    r.by_ref()
                        .take(MAX_BUILDINFO as u64)
                        .read_to_end(&mut blob)?;
                    r.seek(SeekFrom::Start(back))?;
                    parse_buildinfo(&blob)
                };
                if info.is_some() {
                    c.go = info;
                    break;
                }
                from = p + 1;
            }
        }
        if eof || total >= MAX_BINARY {
            break;
        }
        let start = len.saturating_sub(OVERLAP);
        buf.copy_within(start..len, 0);
        base += start as u64;
        keep = len - start;
    }
    Ok(c)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `GODEBUG` settings that switch post-quantum key exchange off.
const GODEBUG_PQ_OFF: &[(&str, &str, &str)] = &[
    ("tlsmlkem", "0", "X25519MLKEM768"),
    ("tlssecpmlkem", "0", "SecP256r1MLKEM768, SecP384r1MLKEM1024"),
    ("tlskyber", "0", "X25519Kyber768Draft00"),
];

/// A `GODEBUG` setting that brings back weak or quantum-exposed cryptography.
struct WeakSetting {
    setting: &'static str,
    value: &'static str,
    algorithm: &'static str,
    parameter: Option<&'static str>,
    status: QuantumStatus,
    primitive: Primitive,
    /// Key under `binary.godebug` in the locale files.
    effect: &'static str,
}

const GODEBUG_WEAK: &[WeakSetting] = &[
    WeakSetting {
        setting: "tlsrsakex",
        value: "1",
        algorithm: "rsa",
        parameter: None,
        status: QuantumStatus::Vulnerable,
        primitive: Primitive::Pke,
        effect: "rsakex",
    },
    WeakSetting {
        setting: "tls3des",
        value: "1",
        algorithm: "3des",
        parameter: None,
        status: QuantumStatus::Broken,
        primitive: Primitive::BlockCipher,
        effect: "3des",
    },
    WeakSetting {
        setting: "tls10server",
        value: "1",
        algorithm: "tls",
        parameter: Some("1.0"),
        status: QuantumStatus::Broken,
        primitive: Primitive::Protocol,
        effect: "tls10",
    },
    WeakSetting {
        setting: "x509sha1",
        value: "1",
        algorithm: "sha1",
        parameter: None,
        status: QuantumStatus::Broken,
        primitive: Primitive::Hash,
        effect: "sha1",
    },
    WeakSetting {
        setting: "rsa1024min",
        value: "0",
        algorithm: "rsa",
        parameter: Some("1024"),
        status: QuantumStatus::Broken,
        primitive: Primitive::Signature,
        effect: "rsa1024",
    },
];

/// Findings for `GODEBUG` settings, from a binary's defaults or from an
/// image's environment (`env` set).
pub fn godebug_findings(
    pairs: &[(String, String)],
    location: &Location,
    go_version: Option<&str>,
    env: bool,
    lang: Lang,
) -> Vec<Finding> {
    let k = kb();
    let mut out = Vec::new();
    let suffix = if env { "#env" } else { "" };
    let off: Vec<String> = pairs
        .iter()
        .filter(|(key, v)| {
            GODEBUG_PQ_OFF
                .iter()
                .any(|(s, val, _)| s == key && val == v)
        })
        .map(|(key, v)| format!("{key}={v}"))
        .collect();
    if !off.is_empty() {
        let groups: Vec<&str> = pairs
            .iter()
            .filter_map(|(key, v)| {
                GODEBUG_PQ_OFF
                    .iter()
                    .find(|(s, val, _)| s == key && val == v)
                    .map(|(_, _, g)| *g)
            })
            .collect();
        let mut d = Draft::new(
            "bin.go-godebug-disable-pq",
            Category::Dependency,
            k.algorithm_ref("x25519", None, None),
            Operation::Configuration,
        );
        d.status = Some(QuantumStatus::Vulnerable);
        d.primitive = Some(Primitive::KeyAgree);
        d.confidence = Confidence::High;
        d.location = Location {
            snippet: Some(format!("GODEBUG={}", off.join(","))),
            ..location.clone()
        };
        d.context.insert("setting".into(), off.join(","));
        d.context.insert("groups".into(), groups.join(", "));
        if let Some(v) = go_version {
            d.context.insert("go".into(), v.to_string());
        }
        d.title = Some(super::finding::default_title(
            &format!("bin.go-godebug-disable-pq{suffix}"),
            &d.algorithm,
            d.operation,
            &d.context,
            lang,
        ));
        out.push(finish(d, lang));
    }
    for (key, v) in pairs {
        let Some(w) = GODEBUG_WEAK
            .iter()
            .find(|w| w.setting == key && w.value == v)
        else {
            continue;
        };
        let mut d = Draft::new(
            "bin.go-godebug-weak",
            Category::Dependency,
            k.algorithm_ref(w.algorithm, w.parameter, None),
            Operation::Configuration,
        );
        d.status = Some(w.status);
        d.primitive = Some(w.primitive);
        d.confidence = Confidence::High;
        d.location = Location {
            snippet: Some(format!("GODEBUG={key}={v}")),
            ..location.clone()
        };
        d.context.insert("setting".into(), format!("{key}={v}"));
        d.context.insert(
            "effect".into(),
            crate::i18n::t(lang, &format!("binary.godebug.{}", w.effect)),
        );
        d.title = Some(super::finding::default_title(
            &format!("bin.go-godebug-weak{suffix}"),
            &d.algorithm,
            d.operation,
            &d.context,
            lang,
        ));
        out.push(finish(d, lang));
    }
    out
}

/// Catalogue entry of a C library component.
fn c_library(component: &str) -> Option<&'static libraries::Library> {
    libraries::find("cpp", component)
}

/// Findings and inventory for what a compiled file contains.
pub fn outputs(c: &Contents, display: &str, file_name: &str, lang: Lang) -> FileOutput {
    let mut out = FileOutput::default();
    let at = |snippet: String| Location {
        path: Some(display.to_string()),
        snippet: Some(snippet),
        ..Default::default()
    };
    let mark = |d: &mut Draft, component: &str, version: &str| {
        d.context.insert("component".into(), component.into());
        d.context.insert("origin".into(), "binary".into());
        d.context
            .insert("upstream_version".into(), version.to_string());
        d.context.insert("file".into(), file_name.to_string());
    };
    for (component, version) in &c.libs {
        let name = COMPONENTS
            .iter()
            .find(|(g, _)| g == component)
            .map(|(_, n)| *n)
            .unwrap_or(component);
        let shown = if version.is_empty() {
            name.to_string()
        } else {
            format!("{name} {version}")
        };
        out.libraries.push(LibraryAsset {
            id: format!("binary:{component}"),
            ecosystem: "binary".into(),
            name: (*component).to_string(),
            version: Some(version.clone()).filter(|v| !v.is_empty()),
            purl: Some(if version.is_empty() {
                format!("pkg:generic/{component}")
            } else {
                format!("pkg:generic/{component}@{version}")
            }),
            pqc_support: match *component {
                "openssl" | "openssh" => libraries::runtime(component)
                    .and_then(|rt| libraries::version_lt(version, rt.min))
                    .map(|old| if old { "none" } else { "partial" })
                    .unwrap_or("unknown")
                    .into(),
                c => c_library(c)
                    .map(|l| {
                        libraries::support(l, Some(version.as_str()).filter(|v| !v.is_empty()))
                    })
                    .unwrap_or("unknown")
                    .into(),
            },
            algorithms: Vec::new(),
            manifest: display.to_string(),
        });
        let draft = match *component {
            "openssl" | "openssh" => libraries::runtime(component)
                .and_then(|rt| runtime_draft(rt, version, at(shown.clone()), lang)),
            // Node.js TLS is its bundled OpenSSL, reported on its own.
            "node" => None,
            c => c_library(c).map(|lib| {
                library_draft(
                    lib,
                    "binary",
                    c,
                    Some(version.as_str()).filter(|v| !v.is_empty()),
                    format!("pkg:generic/{c}"),
                    display,
                    at(shown.clone()),
                    lang,
                )
                .1
            }),
        };
        if let Some(mut d) = draft {
            mark(&mut d, component, version);
            d.context.insert("package".into(), name.to_string());
            if version.is_empty() {
                // BoringSSL has no version string.
                d.title = Some(super::finding::default_title(
                    &format!("{}#unversioned", d.rule_id),
                    &d.algorithm,
                    d.operation,
                    &d.context,
                    lang,
                ));
            }
            out.findings.push(finish(d, lang));
        }
    }
    if let Some(go) = &c.go {
        go_outputs(go, display, file_name, lang, &mut out);
    }
    out
}

fn go_outputs(go: &GoInfo, display: &str, file_name: &str, lang: Lang, out: &mut FileOutput) {
    let path = go.path.as_deref().unwrap_or("");
    // The toolchain's own tools (compile, link, vet …) repeat the go command.
    if path.starts_with("cmd/") && path != "cmd/go" {
        return;
    }
    let loc = |snippet: String| Location {
        path: Some(display.to_string()),
        snippet: Some(snippet),
        ..Default::default()
    };
    let godebug = go.default_godebug();
    let pq_off = godebug
        .iter()
        .any(|(k, v)| GODEBUG_PQ_OFF.iter().any(|(s, val, _)| s == k && val == v));
    out.libraries.push(LibraryAsset {
        id: "binary:go".into(),
        ecosystem: "binary".into(),
        name: "go".into(),
        version: Some(go.version.clone()),
        purl: Some(format!("pkg:golang/stdlib@v{}", go.version)),
        pqc_support: match libraries::version_lt(&go.version, "1.24") {
            Some(false) if !pq_off => "partial",
            Some(_) => "none",
            None => "unknown",
        }
        .into(),
        algorithms: Vec::new(),
        manifest: display.into(),
    });
    if let Some(rt) = libraries::runtime("go")
        && let Some(mut d) = runtime_draft(rt, &go.version, loc(format!("go{}", go.version)), lang)
        // A post-quantum capable toolchain whose binary switches it off is
        // reported by the GODEBUG finding instead.
        && !(pq_off && d.rule_id == "dep.runtime-pq")
    {
        d.context.insert("component".into(), "go".into());
        d.context.insert("origin".into(), "binary".into());
        d.context
            .insert("upstream_version".into(), go.version.clone());
        d.context.insert("file".into(), file_name.into());
        if !path.is_empty() {
            d.context.insert("main".into(), path.into());
        }
        out.findings.push(finish(d, lang));
    }
    let at = Location {
        path: Some(display.to_string()),
        ..Default::default()
    };
    for mut f in godebug_findings(&godebug, &at, Some(&go.version), false, lang) {
        f.context.insert("file".into(), file_name.into());
        out.findings.push(f);
    }
    if path.starts_with("cmd/") {
        return;
    }
    let mut seen = HashMap::new();
    for (module, version) in &go.deps {
        let Some(lib) = libraries::find("go", module) else {
            continue;
        };
        if seen.insert(module.clone(), ()).is_some() {
            continue;
        }
        let (asset, mut d) = library_draft(
            lib,
            "go",
            module,
            Some(version.as_str()),
            package_url("go", module, Some(version)),
            display,
            loc(format!("dep {module} {version}")),
            lang,
        );
        out.libraries.push(asset);
        d.context.insert("origin".into(), "binary".into());
        d.context.insert("file".into(), file_name.into());
        out.findings.push(finish(d, lang));
    }
}

/// Scans a compiled file already in memory.
pub fn scan_bytes(ctx: &FileCtx<'_>) -> FileOutput {
    let c = read_slice(ctx.bytes);
    outputs(&c, ctx.path, ctx.file_name, ctx.lang)
}

/// Streams a compiled file from disk.
pub fn scan_path(
    path: &Path,
    display: &str,
    file_name: &str,
    lang: Lang,
) -> std::io::Result<FileOutput> {
    let mut f = std::io::BufReader::with_capacity(1 << 16, std::fs::File::open(path)?);
    let c = read_contents(&mut f)?;
    Ok(outputs(&c, display, file_name, lang))
}

/// A library reported both by a system package database and by the files the
/// package installed is reported once, from the package: the finding lists
/// the files (`files`). Copies built into other programs stay separate.
pub fn merge_package_duplicates(findings: &mut Vec<Finding>) {
    let image_scope = |f: &Finding| -> String {
        f.location
            .path
            .as_deref()
            .and_then(|p| p.split_once("!/").map(|(img, _)| img.to_string()))
            .unwrap_or_default()
    };
    let key = |f: &Finding| -> Option<(String, String, Vec<u64>)> {
        let c = f.context.get("component")?;
        let v = f.context.get("upstream_version")?;
        Some((image_scope(f), c.clone(), libraries::version_parts(v)))
    };
    let mut packaged: HashMap<(String, String, Vec<u64>), usize> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        if f.context.get("origin").map(String::as_str) == Some("package")
            && let Some(k) = key(f)
        {
            packaged.entry(k).or_insert(i);
        }
    }
    if packaged.is_empty() {
        return;
    }
    let mut files: HashMap<usize, Vec<String>> = HashMap::new();
    let mut drop = vec![false; findings.len()];
    for (i, f) in findings.iter().enumerate() {
        if f.context.get("origin").map(String::as_str) != Some("binary") {
            continue;
        }
        if let Some(&p) = key(f).and_then(|k| packaged.get(&k)) {
            drop[i] = true;
            if let Some(path) = &f.location.path {
                files.entry(p).or_default().push(path.clone());
            }
        }
    }
    for (p, mut paths) in files {
        paths.sort();
        paths.dedup();
        let more = paths.len().saturating_sub(10);
        paths.truncate(10);
        let mut v = paths.join(", ");
        if more > 0 {
            v.push_str(&format!(" (+{more})"));
        }
        findings[p].context.insert("files".into(), v);
    }
    let mut i = 0;
    findings.retain(|_| {
        let keep = !drop[i];
        i += 1;
        keep
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Go 1.18+ build information blob.
    pub(crate) fn buildinfo(version: &str, modinfo: &str) -> Vec<u8> {
        let mut b = GO_MAGIC.to_vec();
        b.push(8);
        b.push(2);
        b.resize(32, 0);
        let mut push = |s: &[u8]| {
            let mut n = s.len();
            loop {
                let byte = (n & 0x7f) as u8;
                n >>= 7;
                if n == 0 {
                    b.push(byte);
                    break;
                }
                b.push(byte | 0x80);
            }
            b.extend_from_slice(s);
        };
        push(version.as_bytes());
        let framed = format!("0123456789abcdef{modinfo}\n0123456789abcdef");
        push(framed.as_bytes());
        b
    }

    #[test]
    fn magic_numbers() {
        assert!(is_executable(b"\x7fELF\x02\x01\x01\0"));
        assert!(is_executable(b"MZ\x90\0\x03\0\0\0"));
        assert!(is_executable(&[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1]));
        assert!(is_executable(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]));
        // A Java class file (version 65) is not a fat Mach-O.
        assert!(!is_executable(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65]));
        assert!(!is_executable(b"#!/bin/sh\n"));
    }

    #[test]
    fn finds_library_versions_across_chunks() {
        // The first string straddles the end of the first read.
        let mut data = vec![0u8; CHUNK + OVERLAP - 10];
        data.extend_from_slice(b"OpenSSL 1.1.1w  11 Sep 2023\0");
        data.extend_from_slice(
            b"OpenSSH_7.4*,OpenSSH_7.5*\0OpenSSH_9.6\0OpenSSH_9.6p1 Ubuntu-3ubuntu13\0",
        );
        data.extend_from_slice(b"Enabled GnuTLS 3.8.3 logging...\0Mbed TLS 2.28.8\0");
        data.extend_from_slice(b"Version: NSS 3.98 Basic ECC Unvalidated\0LibreSSL 3.8.2\0");
        data.extend_from_slice(b"OpenSSL 1.1.1 (compatible; BoringSSL)\0node-v22.23.5\0");
        let c = read_contents(&mut std::io::Cursor::new(&data)).unwrap();
        let get = |k: &str| c.libs.get(k).map(String::as_str);
        assert_eq!(get("openssl"), Some("1.1.1w"));
        assert_eq!(
            get("openssh"),
            Some("9.6p1"),
            "compat table entries are not versions"
        );
        assert_eq!(get("gnutls"), Some("3.8.3"));
        assert_eq!(get("mbedtls"), Some("2.28.8"));
        assert_eq!(get("nss"), Some("3.98"));
        assert_eq!(get("libressl"), Some("3.8.2"));
        assert_eq!(get("boringssl"), Some(""));
        assert_eq!(get("node"), Some("22.23.5"));
        assert!(c.go.is_none());
    }

    #[test]
    fn reads_go_build_information_and_godebug_defaults() {
        let modinfo = "path\texample.com/api\nmod\texample.com/api\t(devel)\t\n\
             dep\tgithub.com/golang-jwt/jwt/v5\tv5.2.1\th1:x\n\
             dep\tgolang.org/x/crypto\tv0.31.0\th1:y\n=>\t../crypto\t(devel)\t\n\
             build\tDefaultGODEBUG=tls3des=1,tlsmlkem=0,rsa1024min=0\nbuild\tCGO_ENABLED=0";
        let mut data = b"\x7fELF".to_vec();
        data.resize(4096, 0);
        data.extend(buildinfo("go1.24.7", modinfo));
        data.resize(data.len() + 100, 0);
        let c = read_contents(&mut std::io::Cursor::new(&data)).unwrap();
        let go = c.go.clone().unwrap();
        assert_eq!(go.version, "1.24.7");
        assert_eq!(go.path.as_deref(), Some("example.com/api"));
        assert_eq!(go.deps[1], ("golang.org/x/crypto".into(), "(devel)".into()));
        let ctx = FileCtx {
            path: "bin/api",
            file_name: "api",
            bytes: &data,
            text: None,
            lang: Lang::En,
            keystore_password: None,
        };
        let out = scan_bytes(&ctx);
        let rules: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains(&"bin.go-godebug-disable-pq"), "{rules:?}");
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == "bin.go-godebug-weak")
                .count(),
            2,
            "3DES and small RSA keys: {rules:?}"
        );
        // Go 1.24 would be post-quantum, but this binary switched it off.
        assert!(!rules.contains(&"dep.runtime-pq"), "{rules:?}");
        assert!(rules.contains(&"dep.library"), "jwt: {rules:?}");
        let pq = out
            .findings
            .iter()
            .find(|f| f.rule_id == "bin.go-godebug-disable-pq")
            .unwrap();
        assert!(pq.title.contains("X25519MLKEM768"), "{}", pq.title);
        assert_eq!(pq.status, QuantumStatus::Vulnerable);
    }

    #[test]
    fn old_go_binaries_and_toolchain_tools() {
        let mut old = GO_MAGIC.to_vec();
        old.extend_from_slice(&[8, 0]);
        old.resize(64, 0);
        assert_eq!(parse_buildinfo(&old).unwrap().version, "<1.18");
        // The magic string as a constant inside debug/buildinfo is not a header.
        let mut constant = GO_MAGIC.to_vec();
        constant.extend_from_slice(b"\x00\x00rest of rodata .....................");
        assert!(parse_buildinfo(&constant).is_none());
        let tool = buildinfo("go1.24.7", "path\tcmd/compile\nbuild\tCGO_ENABLED=0");
        let c = read_contents(&mut std::io::Cursor::new(&tool)).unwrap();
        let out = outputs(&c, "go/pkg/tool/compile", "compile", Lang::En);
        assert!(out.findings.is_empty());
    }

    #[test]
    fn packaged_libraries_are_reported_once() {
        let f = |origin: &str, path: &str| {
            let mut d = Draft::new(
                "dep.runtime-outdated",
                Category::Dependency,
                kb().algorithm_ref("ecdh", None, None),
                Operation::Dependency,
            );
            d.location.path = Some(path.into());
            d.context.insert("component".into(), "openssl".into());
            d.context.insert("origin".into(), origin.into());
            d.context.insert("upstream_version".into(), "3.0.13".into());
            finish(d, Lang::En)
        };
        let mut v = vec![
            f("binary", "usr/lib/libcrypto.so.3"),
            f("package", "var/lib/dpkg/status"),
            f("binary", "opt/app/vendored"),
        ];
        v[2].context
            .insert("upstream_version".into(), "1.1.1w".into());
        merge_package_duplicates(&mut v);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].context["files"], "usr/lib/libcrypto.so.3");
        assert_eq!(v[1].location.path.as_deref(), Some("opt/app/vendored"));
    }
}
