//! Container images and file-system archives: `docker save` / `podman save`
//! archives, OCI image layouts (a directory or an `oci-archive` tar) and plain
//! tars of a root file system (`docker export`), gzip-compressed or not.
//!
//! Layers are applied in order — whiteouts and opaque directories included —
//! into a private temporary directory, which is then scanned like any other
//! tree; findings point into the archive as `image.tar!/usr/lib/…`. Only
//! regular files are written: links and devices are skipped, and paths that
//! would leave the directory are rejected. Public CA bundles, documentation
//! and locale data are not extracted.

use super::ScanOptions;
use crate::i18n::Lang;
use crate::model::{Location, ScanIssue, ScanReport};
use crate::sniff::capture::GzReader;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Most bytes written while applying the layers of one archive.
const MAX_EXTRACT: u64 = 8 << 30;
/// Largest manifest, index or configuration read.
const MAX_JSON: u64 = 16 << 20;
/// Largest PAX header or GNU long name.
const MAX_META: u64 = 1 << 20;

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// One archive member.
#[derive(Debug, Clone)]
pub struct TarEntry {
    /// Normalised relative path; `None` when it would leave the archive root.
    pub name: Option<String>,
    /// The name as stored.
    pub raw: String,
    pub kind: u8,
    pub size: u64,
}

impl TarEntry {
    pub fn is_file(&self) -> bool {
        matches!(self.kind, b'0' | 0 | b'7')
    }
    pub fn is_dir(&self) -> bool {
        self.kind == b'5'
    }
}

/// A streaming reader of ustar, PAX and GNU tar archives.
pub struct TarReader<R: Read> {
    r: R,
    /// Unread bytes of the current member, then its padding.
    remaining: u64,
    pad: u64,
    /// Offset of the next byte in the underlying stream.
    pos: u64,
}

fn read_block<R: Read>(r: &mut R, b: &mut [u8; 512]) -> io::Result<bool> {
    let mut n = 0;
    while n < 512 {
        let got = r.read(&mut b[n..])?;
        if got == 0 {
            return if n == 0 {
                Ok(false)
            } else {
                Err(invalid("truncated tar header"))
            };
        }
        n += got;
    }
    Ok(true)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Octal (with NUL/space padding) or GNU base-256 number.
fn number(b: &[u8]) -> io::Result<u64> {
    if b.first().is_some_and(|c| c & 0x80 != 0) {
        let mut v: u64 = u64::from(b[0] & 0x7f);
        for &c in &b[1..] {
            v = v
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(c)))
                .ok_or_else(|| invalid("tar size overflow"))?;
        }
        return Ok(v);
    }
    let s = cstr(b);
    let s = s.trim_matches(|c: char| c == ' ' || c == '\0');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| invalid("bad tar number"))
}

fn checksum_ok(h: &[u8; 512]) -> bool {
    let Ok(want) = number(&h[148..156]) else {
        return false;
    };
    let (mut unsigned, mut signed) = (0u64, 0i64);
    for (i, &b) in h.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { b };
        unsigned += u64::from(b);
        signed += i64::from(b as i8);
    }
    unsigned == want || signed == want as i64
}

/// A relative path inside the archive root, or `None` for names that would
/// leave it (`..`, drive letters, backslashes).
pub fn normalize(name: &str) -> Option<String> {
    let mut parts = Vec::new();
    for c in name.split('/') {
        match c {
            "" | "." => {}
            ".." => return None,
            c if c.contains(['\\', ':', '\0']) => return None,
            c => parts.push(c),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// PAX extended header records ("len key=value\n").
fn pax_records(data: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut rest = data;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|&c| c == b' ') else {
            break;
        };
        let Some(len) = std::str::from_utf8(&rest[..sp])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        if len <= sp || len > rest.len() {
            break;
        }
        let rec = &rest[sp + 1..len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&c| c == b'=') {
            out.insert(
                String::from_utf8_lossy(&rec[..eq]).into_owned(),
                String::from_utf8_lossy(&rec[eq + 1..]).into_owned(),
            );
        }
        rest = &rest[len..];
    }
    out
}

impl<R: Read> TarReader<R> {
    pub fn new(r: R) -> Self {
        TarReader {
            r,
            remaining: 0,
            pad: 0,
            pos: 0,
        }
    }

    /// Offset of the current member's data in the underlying stream (right
    /// after `next` returned it).
    pub fn data_offset(&self) -> u64 {
        self.pos
    }

    fn skip(&mut self, mut n: u64) -> io::Result<()> {
        let mut buf = [0u8; 8192];
        while n > 0 {
            let want = usize::try_from(n.min(buf.len() as u64)).unwrap_or(buf.len());
            let got = self.r.read(&mut buf[..want])?;
            if got == 0 {
                return Err(invalid("truncated tar member"));
            }
            n -= got as u64;
            self.pos += got as u64;
        }
        Ok(())
    }

    fn read_meta(&mut self, size: u64) -> io::Result<Vec<u8>> {
        if size > MAX_META {
            return Err(invalid("tar extended header too large"));
        }
        let mut v = vec![0u8; usize::try_from(size).unwrap_or(0)];
        self.r.read_exact(&mut v)?;
        self.pos += size;
        self.skip((512 - size % 512) % 512)?;
        Ok(v)
    }

    /// The next member; its data can then be read through `Read`.
    pub fn next_entry(&mut self) -> io::Result<Option<TarEntry>> {
        self.skip(self.remaining)?;
        self.skip(self.pad)?;
        self.remaining = 0;
        self.pad = 0;
        let mut long_name = None;
        let mut pax = BTreeMap::new();
        loop {
            let mut h = [0u8; 512];
            if !read_block(&mut self.r, &mut h)? {
                return Ok(None);
            }
            self.pos += 512;
            if h.iter().all(|&b| b == 0) {
                return Ok(None);
            }
            if !checksum_ok(&h) {
                return Err(invalid("bad tar header checksum"));
            }
            let size = number(&h[124..136])?;
            let kind = h[156];
            match kind {
                b'L' => {
                    long_name = Some(cstr(&self.read_meta(size)?));
                    continue;
                }
                b'x' => {
                    pax = pax_records(&self.read_meta(size)?);
                    continue;
                }
                b'g' | b'K' => {
                    self.read_meta(size)?;
                    continue;
                }
                _ => {}
            }
            let raw = pax.remove("path").or(long_name.take()).unwrap_or_else(|| {
                let name = cstr(&h[0..100]);
                // POSIX ustar splits long names into prefix and name; the
                // GNU format uses those bytes for other fields.
                let prefix = cstr(&h[345..500]);
                if &h[257..263] == b"ustar\0" && !prefix.is_empty() {
                    format!("{prefix}/{name}")
                } else {
                    name
                }
            });
            let size = pax
                .get("size")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(size);
            // Hard links, symbolic links, devices and FIFOs carry no data in
            // the archive whatever their size field says.
            let data = if matches!(kind, b'1' | b'2' | b'3' | b'4' | b'6') {
                0
            } else {
                size
            };
            self.remaining = data;
            self.pad = (512 - data % 512) % 512;
            return Ok(Some(TarEntry {
                name: normalize(&raw),
                raw,
                kind,
                size: data,
            }));
        }
    }
}

impl<R: Read> Read for TarReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max = usize::try_from(self.remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        if max == 0 {
            return Ok(0);
        }
        let n = self.r.read(&mut buf[..max])?;
        if n == 0 {
            return Err(invalid("truncated tar member"));
        }
        self.remaining -= n as u64;
        self.pos += n as u64;
        Ok(n)
    }
}

/// A private temporary directory, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> io::Result<Self> {
        let mut rnd = [0u8; 8];
        let _ = getrandom::fill(&mut rnd);
        let p = std::env::temp_dir().join(format!("pqtools-image-{}", hex::encode(rnd)));
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&p)?;
        Ok(TempDir(p))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Paths not extracted: public CA bundles (every root of the Mozilla store
/// would be a finding), documentation, locale data, kernel file systems.
fn skipped(rel: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "proc/",
        "sys/",
        "dev/",
        "run/",
        "var/cache/",
        "var/log/",
        "usr/share/doc/",
        "usr/share/man/",
        "usr/share/info/",
        "usr/share/locale/",
        "usr/share/i18n/",
        "usr/share/zoneinfo/",
        "usr/share/ca-certificates/",
        "usr/share/mime/",
        "usr/share/icons/",
        "usr/share/fonts/",
        "usr/share/terminfo/",
        "usr/lib/locale/",
        "usr/include/",
        "etc/ssl/certs/",
        "etc/pki/ca-trust/",
        "etc/pki/tls/certs/",
        "etc/ca-certificates/",
    ];
    const SUFFIXES: &[&str] = &[
        ".pyc",
        "/lib/security/cacerts",
        "/certifi/cacert.pem",
        "/ca-bundle.crt",
        "/ca-certificates.crt",
    ];
    PREFIXES.iter().any(|p| rel.starts_with(p)) || SUFFIXES.iter().any(|s| rel.ends_with(s))
}

/// Trees of an image whose files are read only for what they are (binaries,
/// package databases, installed runtimes), not as source code or
/// configuration: installed libraries, toolchains and their sources.
pub const SYSTEM_TREES: &[&str] = &[
    "usr/lib/**",
    "usr/lib64/**",
    "usr/libexec/**",
    "usr/share/**",
    "usr/bin/**",
    "usr/sbin/**",
    "usr/local/lib/**",
    "usr/local/bin/**",
    "usr/local/go/**",
    "usr/local/share/**",
    "lib/**",
    "lib64/**",
    "bin/**",
    "sbin/**",
    "var/lib/**",
    "opt/java/**",
    "opt/conda/**",
    "**/site-packages/**",
    "**/dist-packages/**",
    "**/node_modules/**",
];

/// Where layers are written and what has been written.
struct Fs<'a> {
    root: &'a Path,
    /// Extracted file → layer that wrote it.
    files: BTreeMap<String, usize>,
    written: u64,
    max_file: u64,
    max_binary: u64,
    truncated: bool,
}

impl Fs<'_> {
    /// Removes what lower layers put at `target` (and below it); with
    /// `children_only` only below it (an opaque directory).
    fn whiteout(&mut self, target: &str, layer: usize, children_only: bool) {
        let mut doomed: Vec<String> = if target.is_empty() {
            self.files
                .iter()
                .filter(|(_, l)| **l < layer)
                .map(|(k, _)| k.clone())
                .collect()
        } else {
            let prefix = format!("{target}/");
            self.files
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
                .filter(|(_, l)| **l < layer)
                .map(|(k, _)| k.clone())
                .collect()
        };
        if !children_only
            && !target.is_empty()
            && self.files.get(target).is_some_and(|l| *l < layer)
        {
            doomed.push(target.to_string());
        }
        for k in doomed {
            let _ = fs::remove_file(self.root.join(&k));
            self.files.remove(&k);
        }
    }

    fn ensure_dir(&self, rel: &str) -> io::Result<PathBuf> {
        let mut p = self.root.to_path_buf();
        for c in rel.split('/') {
            p.push(c);
            match fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    fs::remove_file(&p)?;
                    fs::create_dir(&p)?;
                }
                Err(_) => fs::create_dir(&p)?,
            }
        }
        Ok(p)
    }

    /// Applies one layer (a tar stream).
    fn apply<R: Read>(&mut self, r: R, layer: usize) -> io::Result<()> {
        let mut t = TarReader::new(r);
        while let Some(e) = t.next_entry()? {
            let Some(rel) = e.name.clone() else { continue };
            let (dir, base) = rel.rsplit_once('/').unwrap_or(("", rel.as_str()));
            if let Some(hidden) = base.strip_prefix(".wh.") {
                if hidden == ".wh..opq" {
                    self.whiteout(dir, layer, true);
                } else if !hidden.is_empty() {
                    let target = if dir.is_empty() {
                        hidden.to_string()
                    } else {
                        format!("{dir}/{hidden}")
                    };
                    self.whiteout(&target, layer, false);
                }
                continue;
            }
            if e.is_dir() {
                if !skipped(&format!("{rel}/")) {
                    self.ensure_dir(&rel)?;
                }
                continue;
            }
            if !e.is_file() || skipped(&rel) || self.truncated {
                continue;
            }
            if e.size > self.max_binary {
                continue;
            }
            let mut head = Vec::with_capacity(8);
            if e.size > self.max_file && !super::keys::archive::is_archive(base) {
                // Large files are only worth keeping when they are programs or signed archives.
                (&mut t).take(8).read_to_end(&mut head)?;
                if !super::binary::is_executable(&head) {
                    continue;
                }
            }
            if self.written + e.size > MAX_EXTRACT {
                self.truncated = true;
                continue;
            }
            let parent = if dir.is_empty() {
                self.root.to_path_buf()
            } else {
                self.ensure_dir(dir)?
            };
            let path = parent.join(base);
            if let Ok(m) = fs::symlink_metadata(&path) {
                if m.is_dir() {
                    fs::remove_dir_all(&path)?;
                } else {
                    fs::remove_file(&path)?;
                }
            }
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            f.write_all(&head)?;
            io::copy(&mut t, &mut f)?;
            self.written += e.size;
            self.files.insert(rel, layer);
        }
        Ok(())
    }
}

/// Opens a layer or blob stored in a file region, decompressing gzip.
fn layer_reader(file: &Path, offset: u64, size: u64) -> io::Result<Box<dyn Read>> {
    let mut f = File::open(file)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut r = BufReader::with_capacity(1 << 16, f.take(size));
    let head = {
        use io::BufRead;
        r.fill_buf()?
            .get(..4)
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    };
    match head.as_slice() {
        [0x1f, 0x8b, ..] => Ok(Box::new(GzReader::new(r))),
        [0x28, 0xb5, 0x2f, 0xfd] => Err(invalid(
            "zstd-compressed layers are not supported; export the image with gzip or uncompressed layers (docker save)",
        )),
        _ => Ok(Box::new(r)),
    }
}

/// Where an archive member's data lives.
#[derive(Debug, Clone, Copy)]
struct Region {
    offset: u64,
    size: u64,
}

/// The members of an uncompressed tar file.
fn index(file: &Path) -> io::Result<BTreeMap<String, Region>> {
    let mut t = TarReader::new(BufReader::with_capacity(1 << 16, File::open(file)?));
    let mut out = BTreeMap::new();
    while let Some(e) = t.next_entry()? {
        let file = e.is_file();
        if let (Some(n), true) = (e.name, file) {
            out.insert(
                n,
                Region {
                    offset: t.data_offset(),
                    size: e.size,
                },
            );
        }
    }
    Ok(out)
}

/// Where the image's files come from.
enum Source {
    /// A tar file (uncompressed) and its member index.
    Tar(PathBuf, BTreeMap<String, Region>),
    /// An OCI layout directory.
    Dir(PathBuf),
}

impl Source {
    fn region(&self, name: &str) -> Option<(PathBuf, Region)> {
        match self {
            Source::Tar(f, idx) => {
                let rel = normalize(name)?;
                idx.get(&rel).map(|r| (f.clone(), *r))
            }
            Source::Dir(d) => {
                let rel = normalize(name)?;
                let p = d.join(rel);
                let size = fs::metadata(&p).ok().filter(|m| m.is_file())?.len();
                Some((p, Region { offset: 0, size }))
            }
        }
    }
    fn json(&self, name: &str) -> Result<serde_json::Value> {
        let (f, r) = self
            .region(name)
            .with_context(|| format!("{name} is missing"))?;
        if r.size > MAX_JSON {
            bail!("{name} is too large");
        }
        let mut s = String::new();
        let mut file = File::open(&f)?;
        file.seek(SeekFrom::Start(r.offset))?;
        file.take(r.size).read_to_string(&mut s)?;
        serde_json::from_str(&s).with_context(|| format!("{name} is not valid JSON"))
    }
}

fn blob(digest: &str) -> Option<String> {
    let (alg, hex) = digest.split_once(':')?;
    (alg.chars().all(|c| c.is_ascii_alphanumeric())
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit()))
    .then(|| format!("blobs/{alg}/{hex}"))
}

/// What the image manifest says.
struct Layout {
    layers: Vec<String>,
    config: Option<String>,
    reference: Option<String>,
}

/// Finds the layers: Docker's `manifest.json` first, then the OCI index.
fn layout(src: &Source) -> Result<Option<Layout>> {
    if src.region("manifest.json").is_some() {
        let m = src.json("manifest.json")?;
        let first = m
            .as_array()
            .and_then(|a| a.first())
            .context("manifest.json lists no image")?;
        let layers = first["Layers"]
            .as_array()
            .context("manifest.json has no Layers")?
            .iter()
            .filter_map(|l| l.as_str().map(str::to_string))
            .collect();
        return Ok(Some(Layout {
            layers,
            config: first["Config"].as_str().map(str::to_string),
            reference: first["RepoTags"]
                .as_array()
                .and_then(|t| t.first())
                .and_then(|t| t.as_str())
                .map(str::to_string),
        }));
    }
    if src.region("index.json").is_none() {
        return Ok(None);
    }
    let mut doc = src.json("index.json")?;
    let mut reference = None;
    // An index may point to another index (multi-platform): follow it, then
    // pick linux/amd64 when platforms are listed, else the first manifest.
    for _ in 0..4 {
        let Some(manifests) = doc["manifests"].as_array().cloned() else {
            break;
        };
        let pick = manifests
            .iter()
            .find(|m| m["platform"]["os"] == "linux" && m["platform"]["architecture"] == "amd64")
            .or_else(|| manifests.first())
            .context("index.json lists no manifest")?;
        reference = reference.or_else(|| {
            pick["annotations"]["org.opencontainers.image.ref.name"]
                .as_str()
                .or_else(|| pick["annotations"]["io.containerd.image.name"].as_str())
                .map(str::to_string)
        });
        let name = pick["digest"]
            .as_str()
            .and_then(blob)
            .context("manifest digest is not valid")?;
        doc = src.json(&name)?;
    }
    let layers = doc["layers"]
        .as_array()
        .context("image manifest has no layers")?
        .iter()
        .filter_map(|l| l["digest"].as_str().and_then(blob))
        .collect();
    Ok(Some(Layout {
        layers,
        config: doc["config"]["digest"].as_str().and_then(blob),
        reference,
    }))
}

/// Is this a tar file (gzip-compressed or not) or an OCI layout directory?
pub fn is_image(path: &Path) -> bool {
    if path.is_dir() {
        return path.join("oci-layout").is_file() && path.join("index.json").is_file();
    }
    let Ok(f) = File::open(path) else {
        return false;
    };
    let mut r = BufReader::new(f);
    let gz = {
        use io::BufRead;
        r.fill_buf().is_ok_and(|b| b.starts_with(&[0x1f, 0x8b]))
    };
    let mut h = [0u8; 512];
    let ok = if gz {
        GzReader::new(r).read_exact(&mut h).is_ok()
    } else {
        r.read_exact(&mut h).is_ok()
    };
    ok && &h[257..262] == b"ustar" && checksum_ok(&h)
}

/// `GODEBUG` set in the image configuration's environment.
fn config_findings(
    src: &Source,
    config: &str,
    display: &str,
    lang: Lang,
) -> Vec<crate::model::Finding> {
    let Ok(c) = src.json(config) else {
        return Vec::new();
    };
    let env = c["config"]["Env"]
        .as_array()
        .or_else(|| c["container_config"]["Env"].as_array());
    let Some(env) = env else { return Vec::new() };
    let mut out = Vec::new();
    for v in env.iter().filter_map(|v| v.as_str()) {
        if let Some(val) = v.strip_prefix("GODEBUG=") {
            let at = Location {
                path: Some(format!("{display}!/{config}")),
                ..Default::default()
            };
            out.extend(super::binary::godebug_findings(
                &super::binary::godebug_pairs(val),
                &at,
                None,
                true,
                lang,
            ));
        }
    }
    out
}

/// Keys and configuration files that the distribution shipped and nobody
/// changed (the package manager's checksum still matches) are the vendor's to
/// migrate, not the image builder's: they are kept in the report, suppressed,
/// with the package named. What the builder added or edited stays active.
/// Package versions (`dep.*`) and compiled programs (`bin.*`) are always the
/// builder's choice and are never suppressed this way.
fn vendor_defaults(report: &mut ScanReport, root: &Path) {
    let owned = super::packages::Owned::load(root);
    if owned.is_empty() {
        return;
    }
    for f in &mut report.findings {
        if f.suppressed.is_some() || f.rule_id.starts_with("dep.") || f.rule_id.starts_with("bin.")
        {
            continue;
        }
        let Some(pkg) = f
            .location
            .path
            .as_deref()
            .and_then(|p| owned.unmodified(root, p))
        else {
            continue;
        };
        f.context.insert("installed_by".into(), pkg.to_string());
        f.suppressed = Some(format!("vendor default: unmodified file of package {pkg}"));
    }
}

/// Extracts and scans an image, an OCI layout or a file-system tar.
pub fn scan(target: &Path, opts: &ScanOptions) -> Result<ScanReport> {
    let rules = super::rules::RuleSet::load(&opts.extra_rules)?;
    scan_with_rules(target, opts, &rules)
}

pub(super) fn scan_with_rules(
    target: &Path,
    opts: &ScanOptions,
    rules: &super::rules::RuleSet,
) -> Result<ScanReport> {
    let display = target.display().to_string();
    let work = TempDir::new().context("cannot create a temporary directory")?;
    let root = work.path().join("rootfs");
    fs::create_dir(&root)?;
    let src = if target.is_dir() {
        Source::Dir(target.to_path_buf())
    } else {
        // A compressed archive is decompressed once so its members can be
        // read in any order.
        let mut r = BufReader::new(File::open(target)?);
        let gz = {
            use io::BufRead;
            r.fill_buf()?.starts_with(&[0x1f, 0x8b])
        };
        let tar = if gz {
            let p = work.path().join("archive.tar");
            let mut out = File::create(&p)?;
            io::copy(&mut GzReader::new(r).take(MAX_EXTRACT), &mut out)?;
            p
        } else {
            target.to_path_buf()
        };
        let idx = index(&tar).with_context(|| format!("{display}: not a readable tar archive"))?;
        Source::Tar(tar, idx)
    };
    let mut fsw = Fs {
        root: &root,
        files: BTreeMap::new(),
        written: 0,
        max_file: opts.walk.max_file_size,
        max_binary: opts.walk.max_binary_size,
        truncated: false,
    };
    let mut issues = Vec::new();
    let mut extra = Vec::new();
    let reference = match layout(&src)? {
        Some(l) => {
            for (i, name) in l.layers.iter().enumerate() {
                let Some((file, region)) = src.region(name) else {
                    issues.push(ScanIssue {
                        target: format!("{display}!/{name}"),
                        message: "layer is missing from the archive".into(),
                    });
                    continue;
                };
                let applied =
                    layer_reader(&file, region.offset, region.size).and_then(|r| fsw.apply(r, i));
                if let Err(e) = applied {
                    issues.push(ScanIssue {
                        target: format!("{display}!/{name}"),
                        message: e.to_string(),
                    });
                }
            }
            if let Some(c) = &l.config {
                extra = config_findings(&src, c, &display, opts.lang);
            }
            l.reference
        }
        None => {
            // No manifest: the archive is a file system itself.
            let Source::Tar(file, _) = &src else {
                bail!("{display}: no image manifest");
            };
            let size = fs::metadata(file)?.len();
            if let Err(e) = layer_reader(file, 0, size).and_then(|r| fsw.apply(r, 0)) {
                issues.push(ScanIssue {
                    target: display.clone(),
                    message: e.to_string(),
                });
            }
            None
        }
    };
    if fsw.truncated {
        issues.push(ScanIssue {
            target: display.clone(),
            message: format!(
                "stopped extracting after {} GiB; the rest of the image was not scanned",
                MAX_EXTRACT >> 30
            ),
        });
    }
    let mut walk = opts.walk.clone();
    walk.include_vendored = true;
    walk.hidden = true;
    walk.follow_links = false;
    walk.system = SYSTEM_TREES.iter().map(|s| s.to_string()).collect();
    walk.changed_since = None;
    let sub = ScanOptions {
        targets: vec![root.clone()],
        walk,
        ..opts.clone()
    };
    let mut report = super::run_with_rules(&sub, rules)?;
    vendor_defaults(&mut report, &root);
    report.prefix_paths(&format!("{display}!"));
    report.findings.extend(extra);
    report.issues.extend(issues);
    report.scan.targets = vec![match &reference {
        Some(r) => format!("{display} ({r})"),
        None => display.clone(),
    }];
    Ok(report)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds an uncompressed tar from (name, type, data).
    pub fn tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, data) in entries {
            let mut h = [0u8; 512];
            let put_name = |h: &mut [u8; 512], n: &str| {
                h[..n.len()].copy_from_slice(n.as_bytes());
            };
            if name.len() > 100 {
                // GNU long name.
                let mut l = [0u8; 512];
                put_name(&mut l, "././@LongLink");
                write_header(&mut l, b'L', name.len() as u64 + 1);
                out.extend_from_slice(&l);
                let mut d = name.as_bytes().to_vec();
                d.push(0);
                d.resize(d.len().div_ceil(512) * 512, 0);
                out.extend_from_slice(&d);
                put_name(&mut h, &name[..100]);
            } else {
                put_name(&mut h, name);
            }
            write_header(&mut h, *kind, data.len() as u64);
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    fn write_header(h: &mut [u8; 512], kind: u8, size: u64) {
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    }

    #[test]
    fn tar_names_are_confined_to_the_root() {
        assert_eq!(normalize("./usr//lib/x"), Some("usr/lib/x".into()));
        assert_eq!(normalize("/etc/passwd"), Some("etc/passwd".into()));
        assert_eq!(normalize("../../etc/passwd"), None);
        assert_eq!(normalize("a/../../b"), None);
        assert_eq!(normalize("..\\..\\evil"), None);
        assert_eq!(normalize("C:/Windows"), None);
        assert_eq!(normalize("./"), None);
    }

    #[test]
    fn reads_ustar_gnu_long_names_and_pax() {
        let long = format!("{}/file.txt", "d".repeat(120));
        let pax = b"30 path=pax/very/long/name.txt\n";
        let data = tar(&[
            ("a.txt", b'0', b"hello"),
            (&long, b'0', b"long"),
            ("././@PaxHeader", b'x', pax),
            ("short", b'0', b"pax"),
            ("link", b'2', b""),
        ]);
        let mut t = TarReader::new(&data[..]);
        let mut seen = Vec::new();
        while let Some(e) = t.next_entry().unwrap() {
            let mut s = String::new();
            t.read_to_string(&mut s).unwrap();
            seen.push((e.name.unwrap(), e.kind, s));
        }
        assert_eq!(seen[0], ("a.txt".into(), b'0', "hello".into()));
        assert_eq!(seen[1], (long.clone(), b'0', "long".into()));
        assert_eq!(
            seen[2],
            ("pax/very/long/name.txt".into(), b'0', "pax".into())
        );
        assert_eq!(seen[3].1, b'2');
        let mut bad = data.clone();
        bad[10] ^= 1;
        assert!(TarReader::new(&bad[..]).next_entry().is_err());
    }

    #[test]
    fn layers_apply_whiteouts_and_never_leave_the_root() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("rootfs");
        fs::create_dir(&root).unwrap();
        let mut fsw = Fs {
            root: &root,
            files: BTreeMap::new(),
            written: 0,
            max_file: 1 << 20,
            max_binary: 1 << 30,
            truncated: false,
        };
        let l0 = tar(&[
            ("etc/", b'5', b""),
            ("etc/keep.conf", b'0', b"a"),
            ("etc/gone.conf", b'0', b"b"),
            ("opt/app/old.txt", b'0', b"c"),
            ("opt/app/sub/x.txt", b'0', b"d"),
            ("../escape.txt", b'0', b"evil"),
            ("usr/share/doc/README", b'0', b"doc"),
            ("etc/ssl/certs/ca-certificates.crt", b'0', b"ca"),
        ]);
        fsw.apply(&l0[..], 0).unwrap();
        let l1 = tar(&[
            ("etc/.wh.gone.conf", b'0', b""),
            ("opt/app/.wh..wh..opq", b'0', b""),
            ("opt/app/new.txt", b'0', b"e"),
            ("etc/keep.conf", b'0', b"A"),
        ]);
        fsw.apply(&l1[..], 1).unwrap();
        let read = |p: &str| fs::read_to_string(root.join(p)).ok();
        assert_eq!(read("etc/keep.conf").as_deref(), Some("A"));
        assert_eq!(read("etc/gone.conf"), None);
        assert_eq!(read("opt/app/old.txt"), None);
        assert_eq!(read("opt/app/sub/x.txt"), None);
        assert_eq!(read("opt/app/new.txt").as_deref(), Some("e"));
        assert_eq!(read("usr/share/doc/README"), None);
        assert_eq!(read("etc/ssl/certs/ca-certificates.crt"), None);
        assert!(!dir.path().join("escape.txt").exists());
    }
}
