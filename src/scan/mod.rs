//! Static scanners: source code, certificates and keys, configuration,
//! infrastructure-as-code and dependency manifests.

pub mod binary;
pub mod changed;
pub mod config;
pub mod deps;
pub mod der;
pub mod finding;
pub mod iac;
pub mod image;
pub mod keys;
pub mod lang;
pub mod lexer;
pub mod packages;
pub mod redact;
pub mod rules;
pub mod samples;
pub mod source;
pub mod walker;

use crate::i18n::Lang;
use crate::model::{
    CertificateAsset, Finding, KeyAsset, LibraryAsset, ScanIssue, ScanReport, UnresolvedToken,
};
use anyhow::Result;
use rayon::prelude::*;
use rules::RuleSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use walker::WalkOptions;

/// Which static scanners to run.
#[derive(Debug, Clone, Copy)]
pub struct Scanners {
    pub source: bool,
    pub keys: bool,
    pub config: bool,
    pub deps: bool,
    pub binaries: bool,
}

impl Default for Scanners {
    fn default() -> Self {
        Scanners {
            source: true,
            keys: true,
            config: true,
            deps: true,
            binaries: true,
        }
    }
}

impl Scanners {
    pub const NAMES: &'static [&'static str] = &["source", "keys", "config", "deps", "binaries"];

    pub fn from_names(names: &[String]) -> Result<Self> {
        if names.is_empty() {
            return Ok(Self::default());
        }
        let mut s = Scanners {
            source: false,
            keys: false,
            config: false,
            deps: false,
            binaries: false,
        };
        for n in names {
            match n.trim().to_ascii_lowercase().as_str() {
                "source" | "code" => s.source = true,
                "keys" | "certs" | "certificates" => s.keys = true,
                "config" | "iac" => s.config = true,
                "deps" | "dependencies" | "packages" => s.deps = true,
                "binaries" | "binary" | "bin" => s.binaries = true,
                "all" => s = Self::default(),
                other => anyhow::bail!(
                    "unknown scanner '{other}' (available: {})",
                    Self::NAMES.join(", ")
                ),
            }
        }
        Ok(s)
    }

    pub fn names(&self) -> Vec<String> {
        let mut v = Vec::new();
        for (on, n) in [
            (self.source, "source"),
            (self.keys, "keys"),
            (self.config, "config"),
            (self.deps, "deps"),
            (self.binaries, "binaries"),
        ] {
            if on {
                v.push(n.to_string());
            }
        }
        v
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub targets: Vec<PathBuf>,
    pub walk: WalkOptions,
    pub extra_rules: Vec<PathBuf>,
    pub scanners: Scanners,
    pub lang: Lang,
    /// Opens encrypted PKCS#12 keystores; never written to reports.
    pub keystore_password: Option<Secret>,
}

/// A secret string that is redacted in `Debug` output.
#[derive(Clone, Default)]
pub struct Secret(pub String);

impl std::str::FromStr for Secret {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Secret(s.to_string()))
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Everything one file contributed.
#[derive(Default)]
pub struct FileOutput {
    pub findings: Vec<Finding>,
    pub certificates: Vec<CertificateAsset>,
    pub keys: Vec<KeyAsset>,
    pub libraries: Vec<LibraryAsset>,
    pub issues: Vec<ScanIssue>,
    pub unresolved: Vec<UnresolvedToken>,
}

impl FileOutput {
    fn extend(&mut self, o: FileOutput) {
        self.findings.extend(o.findings);
        self.certificates.extend(o.certificates);
        self.keys.extend(o.keys);
        self.libraries.extend(o.libraries);
        self.issues.extend(o.issues);
        self.unresolved.extend(o.unresolved);
    }
}

/// Context handed to per-file scanners.
pub struct FileCtx<'a> {
    /// Display path (relative to the scan root).
    pub path: &'a str,
    pub file_name: &'a str,
    pub bytes: &'a [u8],
    /// UTF-8 text (lossy) unless the file is binary.
    pub text: Option<&'a str>,
    pub lang: Lang,
    /// Password for encrypted PKCS#12 keystores (`--keystore-password`).
    pub keystore_password: Option<&'a str>,
}

fn scan_file(
    rules: &RuleSet,
    opts: &ScanOptions,
    ctx: &FileCtx<'_>,
    detected: Option<lang::Language>,
    deps_only: bool,
    system: bool,
) -> FileOutput {
    let mut out = FileOutput::default();
    if opts.scanners.binaries && ctx.text.is_none() && binary::is_executable(ctx.bytes) {
        out.extend(binary::scan_bytes(ctx));
    }
    if opts.scanners.deps && packages::is_package_db(ctx.path) {
        out.extend(packages::scan_file(ctx));
    }
    if system {
        // Installed software is read for what it is, not as source code:
        // a JDK's `release` file is the one manifest there.
        if opts.scanners.deps && ctx.file_name == "release" {
            out.extend(deps::scan_file(ctx));
        }
        return out;
    }
    if deps_only {
        if opts.scanners.deps {
            out.extend(deps::scan_file(ctx));
        }
        return out;
    }
    // Rule packs cover source code (scanner "source") and config/IaC files (scanner "config").
    let rules_apply = detected.is_some_and(|l| {
        if l.is_code() {
            opts.scanners.source
        } else {
            opts.scanners.config
        }
    });
    if rules_apply && let (Some(text), Some(l)) = (ctx.text, detected) {
        let r = source::scan_text(rules, l, ctx.path, text, ctx.lang);
        out.findings.extend(r.findings);
        out.unresolved.extend(r.unresolved);
    }
    if opts.scanners.config && ctx.text.is_some() {
        out.extend(config::scan_file(ctx));
        out.extend(iac::scan_file(ctx));
    }
    if opts.scanners.deps && deps::is_manifest(ctx.file_name) {
        out.extend(deps::scan_file(ctx));
    }
    if opts.scanners.keys && keys::is_candidate(ctx.file_name, ctx.text) {
        let k = keys::scan_file(ctx, detected.is_some_and(|l| l.is_code()));
        // A JSON Web Key file parsed structurally: the generic JOSE text rules
        // would only repeat (less precisely) what the key scanner reports.
        if k.keys.iter().any(|a| a.format == "jwk") {
            out.findings.retain(|f| {
                !(f.rule_id.starts_with("generic.jwk-") || f.rule_id.starts_with("generic.jose-"))
            });
        }
        out.extend(k);
    }
    finding::dedup_same_line(&mut out.findings);
    out
}

/// Runs the static scanners over all targets.
pub fn run(opts: &ScanOptions) -> Result<ScanReport> {
    let rules = RuleSet::load(&opts.extra_rules)?;
    run_with_rules(opts, &rules)
}

pub(super) fn run_with_rules(opts: &ScanOptions, rules: &RuleSet) -> Result<ScanReport> {
    let started = time::OffsetDateTime::now_utc();
    let t0 = Instant::now();
    let mut report = ScanReport::new();
    let skipped = AtomicUsize::new(0);
    let scanned = AtomicUsize::new(0);
    let bytes = AtomicU64::new(0);
    let multi = opts.targets.len() > 1;
    // Targets that could be read at all; when none could, the scan fails
    // instead of reporting a clean result for a mistyped path.
    let mut readable = 0usize;
    for target in &opts.targets {
        if !target.exists() {
            report.issues.push(ScanIssue {
                target: target.display().to_string(),
                message: "path does not exist".into(),
            });
            continue;
        }
        // Container images, OCI layouts and file-system tars are unpacked
        // and scanned as the tree they contain.
        if image::is_image(target) {
            match image::scan_with_rules(target, opts, rules) {
                Ok(sub) => {
                    scanned.fetch_add(sub.scan.files_scanned, Ordering::Relaxed);
                    skipped.fetch_add(sub.scan.files_skipped, Ordering::Relaxed);
                    bytes.fetch_add(sub.scan.bytes_scanned, Ordering::Relaxed);
                    report.findings.extend(sub.findings);
                    report.certificates.extend(sub.certificates);
                    report.keys.extend(sub.keys);
                    report.libraries.extend(sub.libraries);
                    report.issues.extend(sub.issues);
                    report.unresolved.extend(sub.unresolved);
                    report.scan.targets.extend(sub.scan.targets);
                    readable += 1;
                }
                Err(e) => report.issues.push(ScanIssue {
                    target: target.display().to_string(),
                    message: format!("{e:#}"),
                }),
            }
            continue;
        }
        let entries = match &opts.walk.changed_since {
            Some(reference) => {
                let (_, files) = changed::changed_files(target, reference)?;
                walker::walk_only(target, &opts.walk, Some(&files))?
            }
            None => walker::walk(target, &opts.walk)?,
        };
        let target_is_file = target.is_file();
        let target_disp_owned = target.display().to_string();
        let target_disp = target_disp_owned.trim_end_matches('/');
        let mut outputs: Vec<FileOutput> = entries
            .par_iter()
            .map(|e| {
                let display = if target_is_file {
                    // A single file target: show the path as given.
                    if multi {
                        target_disp.to_string()
                    } else {
                        e.rel.clone()
                    }
                } else if multi {
                    format!("{target_disp}/{}", e.rel)
                } else {
                    e.rel.clone()
                };
                let file_name = e
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if keys::archive::is_archive(&file_name) {
                    if !opts.scanners.keys || e.deps_only || e.system {
                        return FileOutput::default();
                    }
                    let ctx = FileCtx {
                        path: &display,
                        file_name: &file_name,
                        bytes: &[],
                        text: None,
                        lang: opts.lang,
                        keystore_password: None,
                    };
                    let out = match std::fs::File::open(&e.path) {
                        Ok(f) => keys::archive::scan(&mut std::io::BufReader::new(f), &ctx),
                        Err(err) => {
                            skipped.fetch_add(1, Ordering::Relaxed);
                            return FileOutput {
                                issues: vec![ScanIssue {
                                    target: display,
                                    message: err.to_string(),
                                }],
                                ..Default::default()
                            };
                        }
                    };
                    scanned.fetch_add(1, Ordering::Relaxed);
                    bytes.fetch_add(e.size, Ordering::Relaxed);
                    return out;
                }
                // Programs above the size limit are streamed.
                if e.size > opts.walk.max_file_size {
                    if !opts.scanners.binaries
                        || e.size > opts.walk.max_binary_size
                        || !binary::file_is_executable(&e.path)
                    {
                        return FileOutput::default();
                    }
                    return match binary::scan_path(&e.path, &display, &file_name, opts.lang) {
                        Ok(out) => {
                            scanned.fetch_add(1, Ordering::Relaxed);
                            bytes.fetch_add(e.size, Ordering::Relaxed);
                            out
                        }
                        Err(err) => {
                            skipped.fetch_add(1, Ordering::Relaxed);
                            FileOutput {
                                issues: vec![ScanIssue {
                                    target: display,
                                    message: err.to_string(),
                                }],
                                ..Default::default()
                            }
                        }
                    };
                }
                let data = match std::fs::read(&e.path) {
                    Ok(d) => d,
                    Err(err) => {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return FileOutput {
                            issues: vec![ScanIssue {
                                target: display,
                                message: err.to_string(),
                            }],
                            ..Default::default()
                        };
                    }
                };
                let binary = walker::looks_binary(&data);
                let text = (!binary).then(|| String::from_utf8_lossy(&data));
                let detected = lang::detect(&e.path);
                let ctx = FileCtx {
                    path: &display,
                    file_name: &file_name,
                    bytes: &data,
                    text: text.as_deref(),
                    lang: opts.lang,
                    keystore_password: opts.keystore_password.as_ref().map(|s| s.0.as_str()),
                };
                let out = scan_file(rules, opts, &ctx, detected, e.deps_only, e.system);
                scanned.fetch_add(1, Ordering::Relaxed);
                bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                out
            })
            .collect();
        // Who has to act: the owners CODEOWNERS gives each file.
        if let Some((co, prefix)) = crate::owners::discover(target) {
            for (e, o) in entries.iter().zip(outputs.iter_mut()) {
                if o.findings.is_empty() {
                    continue;
                }
                let who = co.owners_of(&format!("{prefix}{}", e.rel));
                if who.is_empty() {
                    continue;
                }
                let who = who.join(" ");
                for f in &mut o.findings {
                    f.context
                        .insert(crate::owners::CONTEXT_KEY.into(), who.clone());
                }
            }
        }
        let mut all = FileOutput::default();
        for o in outputs {
            all.extend(o);
        }
        report.findings.extend(all.findings);
        report.certificates.extend(all.certificates);
        report.keys.extend(all.keys);
        report.libraries.extend(all.libraries);
        report.issues.extend(all.issues);
        report.unresolved.extend(all.unresolved);
        report.scan.targets.push(target.display().to_string());
        readable += 1;
    }
    if readable == 0 && !opts.targets.is_empty() {
        let why: Vec<String> = report
            .issues
            .iter()
            .map(|i| format!("{}: {}", i.target, i.message))
            .collect();
        anyhow::bail!("nothing could be scanned ({})", why.join("; "));
    }
    deps::merge_lockfile_duplicates(&mut report.findings, &mut report.libraries);
    binary::merge_package_duplicates(&mut report.findings);
    finding::assign_ids(&mut report.findings);
    report.unresolved.sort_by(|a, b| {
        (&a.path, a.line, &a.rule_id, &a.token).cmp(&(&b.path, b.line, &b.rule_id, &b.token))
    });
    let fmt = time::format_description::well_known::Rfc3339;
    report.scan.started_at = started.format(&fmt).unwrap_or_default();
    report.scan.finished_at = time::OffsetDateTime::now_utc()
        .format(&fmt)
        .unwrap_or_default();
    report.scan.duration_ms = t0.elapsed().as_millis() as u64;
    report.scan.files_scanned = scanned.into_inner();
    report.scan.files_skipped = skipped.into_inner();
    report.scan.bytes_scanned = bytes.into_inner();
    report.scan.scanners = opts.scanners.names();
    report.scan.changed_since = opts.walk.changed_since.clone();
    Ok(report)
}
