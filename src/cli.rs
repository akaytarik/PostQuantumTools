//! Command-line interface.

use crate::config::{self, Config};
use crate::i18n::{Lang, t, tf};
use crate::kb::{kb, landscape, profiles};
use crate::model::{ScanReport, Severity};
use crate::probe::Protocol;
use crate::report::{self, Format};
use crate::risk::{self, Engine, Mosca};
use crate::scan::{self, Scanners, walker::WalkOptions};
use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "pqtools",
    version,
    about = "Post-quantum cryptography migration toolkit: inventory, risk, CBOM and migration plan",
    long_about = None,
    after_help = "Examples:\n  pqtools scan .\n  pqtools scan . -o report.html -o cbom.cdx.json --profile cnsa2\n  pqtools scan . --format sarif -o pqtools.sarif --fail-on high\n  pqtools news --lang tr"
)]
pub struct Cli {
    /// Interface language (en, tr). Default: $PQTOOLS_LANG / $LANG.
    #[arg(long, global = true, value_name = "LANG")]
    pub lang: Option<String>,
    /// Colored output.
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Scan source code, certificates, keys, configuration, IaC and dependencies.
    Scan(ScanArgs),
    /// Probe live TLS or SSH endpoints for post-quantum key exchange. Only probe systems you are authorised to test.
    Probe(ProbeArgs),
    /// Re-render a saved JSON report in another format.
    Report(ReportArgs),
    /// Build a wave-by-wave migration plan from a JSON report or by scanning paths.
    Plan(PlanArgs),
    /// Compare two JSON reports: new, fixed and unchanged findings.
    Diff(DiffArgs),
    /// Merge JSON reports (e.g. one per repository plus probes) into one
    /// deduplicated, re-scored report: `merge a.json b.json -o all.json -o all.html`.
    Merge(MergeArgs),
    /// CycloneDX CBOM utilities.
    #[command(subcommand)]
    Cbom(CbomCommand),
    /// Create a .pqtools.toml configuration file.
    Init {
        /// Directory to create the file in.
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Show the latest post-quantum cryptography developments (December 2026 and earlier).
    News {
        /// Number of events to show.
        #[arg(short = 'n', long, default_value_t = 10)]
        limit: usize,
    },
    /// List compliance profiles and their deadlines.
    Profiles {
        /// Show one profile in detail.
        id: Option<String>,
    },
    /// List known algorithms and their quantum status.
    Algorithms {
        /// Filter by status (broken, vulnerable, weak, hybrid, safe).
        #[arg(long)]
        status: Option<String>,
    },
    /// List detection rules.
    Rules {
        /// Filter by language.
        #[arg(long)]
        language: Option<String>,
        /// Extra rule packs to load and validate.
        #[arg(long, value_name = "PATH")]
        rules: Vec<PathBuf>,
    },
    /// Evaluate Mosca's theorem: is data with this shelf life at risk?
    Mosca {
        /// Years the data must stay confidential (x).
        #[arg(long, default_value_t = 5)]
        shelf_life: u16,
        /// Years needed to migrate (y).
        #[arg(long, default_value_t = 3)]
        migration: u16,
        /// Year a cryptographically relevant quantum computer is assumed (z).
        #[arg(long, default_value_t = 2033)]
        crqc_year: u16,
    },
}

#[derive(Args, Debug, Clone, Default)]
pub struct OutputArgs {
    /// Output format for stdout and for output files without a known extension.
    #[arg(short, long, value_name = "FORMAT")]
    pub format: Option<String>,
    /// Output file(s); the format is inferred from the extension (.json, .cdx.json, .sarif, .html, .md, .csv).
    #[arg(short, long, value_name = "FILE")]
    pub output: Vec<PathBuf>,
    /// Compliance profile (nist, cnsa2, eu, us-federal, uk, au, ca, tr).
    #[arg(long)]
    pub profile: Option<String>,
    /// Exit with code 1 when an active finding reaches this severity (critical, high, medium, low, never).
    #[arg(long, value_name = "SEVERITY")]
    pub fail_on: Option<String>,
    /// Only print the summary line.
    #[arg(short, long)]
    pub quiet: bool,
    /// Previous JSON report: findings already in it are suppressed as "baseline", so only new ones fail the build.
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct ConfigArgs {
    /// Configuration file (default: discover .pqtools.toml).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Ignore .pqtools.toml.
    #[arg(long, conflicts_with = "config")]
    pub no_config: bool,
}

#[derive(Args, Debug, Default)]
pub struct ScanArgs {
    /// Files or directories to scan.
    #[arg(default_value = ".")]
    pub paths: Vec<PathBuf>,
    #[command(flatten)]
    pub out: OutputArgs,
    #[command(flatten)]
    pub cfg: ConfigArgs,
    /// Additional rule pack file or directory.
    #[arg(long, value_name = "PATH")]
    pub rules: Vec<PathBuf>,
    /// Glob pattern to exclude (repeatable).
    #[arg(long, value_name = "GLOB")]
    pub exclude: Vec<String>,
    /// Also scan vendored and build directories (node_modules, vendor, target ...).
    #[arg(long)]
    pub include_vendored: bool,
    /// Scanners to run (source, keys, config, deps). Default: all.
    #[arg(long, value_delimiter = ',')]
    pub scanners: Vec<String>,
    /// Maximum file size in MiB.
    #[arg(long, value_name = "MIB")]
    pub max_file_size: Option<u64>,
    /// Password to open encrypted PKCS#12 keystores and list the certificates and
    /// keys inside (prefer the environment variable: arguments are visible to other users).
    #[arg(
        long,
        value_name = "PASSWORD",
        env = "PQTOOLS_KEYSTORE_PASSWORD",
        hide_env_values = true
    )]
    pub keystore_password: Option<scan::Secret>,
    /// Also probe this TLS endpoint (repeatable; `smtp://host` etc. use STARTTLS).
    /// Only probe systems you own or are authorised to test.
    #[arg(long, value_name = "TARGET")]
    pub probe_tls: Vec<String>,
    /// Also probe this SSH endpoint (repeatable).
    #[arg(long, value_name = "TARGET")]
    pub probe_ssh: Vec<String>,
    /// Assumed CRQC year for Mosca's theorem.
    #[arg(long)]
    pub crqc_year: Option<u16>,
    /// List rule captures that did not resolve to a known algorithm on stderr.
    #[arg(long)]
    pub debug_unresolved: bool,
    /// Verbose diagnostics on stderr (includes --debug-unresolved).
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ProbeProtocol {
    Tls,
    Ssh,
}

#[derive(Args, Debug)]
pub struct ProbeArgs {
    /// Protocol to probe.
    #[arg(value_enum)]
    pub protocol: ProbeProtocol,
    /// Targets: host, host:port, [v6]:port or URL (default: `[probe]` in .pqtools.toml).
    /// TLS URLs with smtp://, imap://, pop3://, ftp://, postgres:// or ldap:// use STARTTLS.
    pub targets: Vec<String>,
    /// Read targets from a file (one per line, # comments allowed).
    #[arg(long, value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Connect/read timeout in seconds (default 8, or `[probe] timeout`).
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<u64>,
    /// SNI server name (TLS); defaults to the target host.
    #[arg(long)]
    pub sni: Option<String>,
    /// Upgrade a plaintext connection first (TLS): smtp, imap, pop3, ftp, postgres, ldap.
    /// Targets without a port use the protocol's standard port.
    #[arg(long, value_name = "PROTOCOL")]
    pub starttls: Option<crate::probe::StartTls>,
    /// Number of endpoints probed in parallel (default 16, or `[probe] concurrency`).
    #[arg(long, value_name = "N")]
    pub concurrency: Option<usize>,
    #[command(flatten)]
    pub out: OutputArgs,
    #[command(flatten)]
    pub cfg: ConfigArgs,
}

#[derive(Args, Debug)]
pub struct ReportArgs {
    /// JSON report produced by `pqtools scan -o report.json`.
    pub input: PathBuf,
    #[command(flatten)]
    pub out: OutputArgs,
    /// Re-assess with this configuration (risk settings, asset classes and policy).
    /// Without --config, --profile or --baseline the report's own scores are kept.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct PlanArgs {
    /// JSON report, or files/directories to scan.
    #[arg(default_value = ".")]
    pub input: Vec<PathBuf>,
    /// Output format: text, markdown or json.
    #[arg(short, long, default_value = "text")]
    pub format: String,
    /// Write the plan to a file instead of stdout (format inferred from .md / .json).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Compliance profile used when scanning or re-assessing.
    #[arg(long)]
    pub profile: Option<String>,
    #[command(flatten)]
    pub cfg: ConfigArgs,
    /// Previous JSON report: findings already in it are left out of the plan.
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,
    /// Additional rule pack file or directory (when scanning).
    #[arg(long, value_name = "PATH")]
    pub rules: Vec<PathBuf>,
    /// Glob pattern to exclude (repeatable, when scanning).
    #[arg(long, value_name = "GLOB")]
    pub exclude: Vec<String>,
    /// Scanners to run (source, keys, config, deps). Default: all.
    #[arg(long, value_delimiter = ',')]
    pub scanners: Vec<String>,
}

#[derive(Subcommand, Debug)]
pub enum CbomCommand {
    /// Merge a pqtools scan into an existing CycloneDX SBOM (Syft, Trivy, cdxgen ...)
    /// without dropping anything it contains.
    Enrich(EnrichArgs),
}

#[derive(Args, Debug)]
pub struct EnrichArgs {
    /// CycloneDX JSON SBOM to enrich.
    pub sbom: PathBuf,
    /// JSON report produced by `pqtools scan -o report.json`.
    #[arg(long, value_name = "REPORT")]
    pub scan: PathBuf,
    /// Write the merged SBOM here instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct MergeArgs {
    /// JSON reports produced by `pqtools scan` / `pqtools probe` (`-o report.json`).
    #[arg(required = true, num_args = 2.., value_name = "REPORT")]
    pub inputs: Vec<PathBuf>,
    #[command(flatten)]
    pub out: OutputArgs,
    /// Re-assess with this configuration (default: the risk settings of the first report).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct DiffArgs {
    /// Baseline JSON report (e.g. from the main branch).
    pub base: PathBuf,
    /// New JSON report (e.g. from the pull request).
    pub head: PathBuf,
    /// Output format: text, markdown or json.
    #[arg(short, long, default_value = "text")]
    pub format: String,
    /// Write to a file instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Exit with code 1 when a new finding reaches this severity.
    #[arg(long, value_name = "SEVERITY")]
    pub fail_on: Option<String>,
}

fn resolve_lang(cli: &Cli) -> Result<Lang> {
    match &cli.lang {
        Some(l) => l.parse().map_err(|e: String| anyhow::anyhow!(e)),
        None => Ok(Lang::from_env()),
    }
}

/// Entry point; returns the process exit code.
pub fn run(cli: Cli) -> Result<i32> {
    let lang = resolve_lang(&cli)?;
    let color = report::console::color_enabled(match cli.color {
        ColorChoice::Auto => None,
        ColorChoice::Always => Some(true),
        ColorChoice::Never => Some(false),
    });
    match cli.command {
        Command::Scan(a) => cmd_scan(a, lang, color),
        Command::Probe(a) => cmd_probe(a, lang, color),
        Command::Report(a) => cmd_report(a, lang, color),
        Command::Plan(a) => cmd_plan(a, lang),
        Command::Diff(a) => cmd_diff(a, lang),
        Command::Merge(a) => cmd_merge(a, lang, color),
        Command::Cbom(CbomCommand::Enrich(a)) => cmd_cbom_enrich(a, lang),
        Command::Init { dir, force } => {
            let p = dir.join(config::FILE_NAME);
            if p.exists() && !force {
                eprintln!(
                    "{}",
                    tf(
                        lang,
                        "cli.init_exists",
                        &[("path", &p.display().to_string())]
                    )
                );
                return Ok(2);
            }
            std::fs::write(&p, config::TEMPLATE)?;
            println!(
                "{}",
                tf(
                    lang,
                    "cli.init_written",
                    &[("path", &p.display().to_string())]
                )
            );
            Ok(0)
        }
        Command::News { limit } => {
            cmd_news(limit, lang, color);
            Ok(0)
        }
        Command::Profiles { id } => cmd_profiles(id.as_deref(), lang),
        Command::Algorithms { status } => cmd_algorithms(status.as_deref(), lang),
        Command::Rules { language, rules } => cmd_rules(language.as_deref(), &rules),
        Command::Mosca {
            shelf_life,
            migration,
            crqc_year,
        } => {
            let m = Mosca::new(shelf_life, migration, crqc_year, risk::today());
            let verdict = match (m.exposed(), lang) {
                (true, Lang::Tr) => format!("RİSKTE — {} yıl açık (x + y > z)", m.margin()),
                (true, Lang::En) => {
                    format!("AT RISK — exposed by {} year(s) (x + y > z)", m.margin())
                }
                (false, Lang::Tr) => format!("Güvenli marj: {} yıl (x + y ≤ z)", -m.margin()),
                (false, Lang::En) => {
                    format!("Within margin by {} year(s) (x + y ≤ z)", -m.margin())
                }
            };
            println!(
                "{}",
                tf(
                    lang,
                    "cli.mosca_inputs",
                    &[
                        ("x", &shelf_life.to_string()),
                        ("y", &migration.to_string()),
                        ("year", &crqc_year.to_string()),
                        ("z", &m.years_to_crqc.to_string()),
                    ]
                )
            );
            println!("{verdict}");
            Ok(if m.exposed() { 1 } else { 0 })
        }
    }
}

/// Loads `--config`, or discovers `.pqtools.toml` from `discover_from` upwards.
fn load_config(
    a: &ConfigArgs,
    discover_from: Option<&Path>,
    lang: Lang,
    quiet: bool,
) -> Result<Config> {
    if a.no_config {
        return Ok(Config::default());
    }
    let path = match &a.config {
        Some(p) => Some(p.clone()),
        None => discover_from.and_then(Config::discover),
    };
    match path {
        Some(p) => {
            if !quiet {
                eprintln!(
                    "{}",
                    tf(
                        lang,
                        "cli.config_loaded",
                        &[("path", &p.display().to_string())]
                    )
                );
            }
            Config::load(&p)
        }
        None => Ok(Config::default()),
    }
}

fn parse_fail_on(s: Option<&str>) -> Result<Option<Severity>> {
    match s.map(|s| s.trim().to_ascii_lowercase()) {
        None => Ok(None),
        Some(s) if s == "never" || s == "none" => Ok(None),
        Some(s) => s
            .parse::<Severity>()
            .map(Some)
            .map_err(|e| anyhow::anyhow!(e)),
    }
}

/// Runs a scan and assesses it; returns the report and the effective configuration.
fn scan_report(a: &ScanArgs, lang: Lang) -> Result<(ScanReport, Config)> {
    let mut cfg = load_config(
        &a.cfg,
        a.paths.first().map(PathBuf::as_path),
        lang,
        a.out.quiet,
    )?;
    if let Some(p) = &a.out.profile {
        cfg.risk.profile = p.clone();
    }
    if let Some(y) = a.crqc_year {
        cfg.risk.crqc_year = y;
    }
    if a.out.fail_on.is_some() {
        cfg.policy.fail_on = a.out.fail_on.clone();
    }
    let engine = Engine::new(cfg.clone(), lang)?;
    let mut walk = WalkOptions {
        include_vendored: a.include_vendored || cfg.scan.include_vendored,
        max_file_size: a.max_file_size.unwrap_or(cfg.scan.max_file_size_mb) * 1024 * 1024,
        ..Default::default()
    };
    walk.exclude = cfg.scan.exclude.clone();
    walk.exclude.extend(a.exclude.iter().cloned());
    let mut extra_rules = cfg.scan.rules.clone();
    extra_rules.extend(a.rules.iter().cloned());
    let scanners = if a.scanners.is_empty() {
        &cfg.scan.scanners
    } else {
        &a.scanners
    };
    let opts = scan::ScanOptions {
        targets: a.paths.clone(),
        walk,
        extra_rules,
        scanners: Scanners::from_names(scanners)?,
        lang,
        keystore_password: a.keystore_password.clone(),
    };
    let mut report = scan::run(&opts)?;
    let union = |cfg: &[String], cli: &[String]| -> Vec<String> {
        let mut v: Vec<String> = cfg.to_vec();
        v.extend(cli.iter().filter(|t| !cfg.contains(t)).cloned());
        v
    };
    let tls = union(&cfg.probe.tls, &a.probe_tls);
    let ssh = union(&cfg.probe.ssh, &a.probe_ssh);
    if !tls.is_empty() || !ssh.is_empty() {
        if !a.out.quiet {
            eprintln!("{}", t(lang, "cli.probe_warning"));
        }
        let base = probe_options(&cfg, None, None, None, lang);
        for (targets, protocol) in [(&tls, Protocol::Tls), (&ssh, Protocol::Ssh)] {
            if !targets.is_empty() {
                report.merge(crate::probe::run_targets(targets, protocol, &base)?);
            }
        }
    }
    apply_baseline(&mut report, &a.out, lang)?;
    engine.assess(&mut report);
    Ok((report, cfg))
}

fn apply_baseline(report: &mut ScanReport, out: &OutputArgs, lang: Lang) -> Result<()> {
    if let Some(b) = &out.baseline {
        let base = report::load_json(b)?;
        let n = crate::diff::apply_baseline(report, &base);
        if !out.quiet {
            eprintln!(
                "{}",
                tf(
                    lang,
                    "cli.baseline",
                    &[("n", &n.to_string()), ("path", &b.display().to_string())]
                )
            );
        }
    }
    Ok(())
}

fn cmd_scan(a: ScanArgs, lang: Lang, color: bool) -> Result<i32> {
    let (report, cfg) = scan_report(&a, lang)?;
    if a.debug_unresolved || a.verbose {
        report_unresolved(&report, lang);
    }
    finish(report, &a.out, cfg.policy.fail_on.as_deref(), lang, color)
}

/// Prints rule captures that the knowledge base could not resolve (stderr).
fn report_unresolved(report: &ScanReport, lang: Lang) {
    for u in &report.unresolved {
        eprintln!(
            "{}",
            tf(
                lang,
                "cli.unresolved",
                &[
                    ("path", &u.path),
                    ("line", &u.line.to_string()),
                    ("rule", &u.rule_id),
                    ("token", &u.token),
                ]
            )
        );
    }
    eprintln!(
        "{}",
        tf(
            lang,
            "cli.unresolved_total",
            &[("n", &report.unresolved.len().to_string())]
        )
    );
}

/// Probe settings: command-line values over `[probe]` in the configuration.
fn probe_options(
    cfg: &Config,
    timeout: Option<u64>,
    concurrency: Option<usize>,
    sni: Option<String>,
    lang: Lang,
) -> crate::probe::ProbeOptions {
    use crate::probe::{DEFAULT_CONCURRENCY, ProbeOptions};
    ProbeOptions {
        timeout: std::time::Duration::from_secs(timeout.or(cfg.probe.timeout).unwrap_or(8).max(1)),
        sni,
        concurrency: concurrency
            .or(cfg.probe.concurrency)
            .unwrap_or(DEFAULT_CONCURRENCY)
            .max(1),
        ..ProbeOptions::new(Protocol::Tls, Vec::new(), lang)
    }
}

fn cmd_probe(a: ProbeArgs, lang: Lang, color: bool) -> Result<i32> {
    let protocol = match a.protocol {
        ProbeProtocol::Tls => Protocol::Tls,
        ProbeProtocol::Ssh => {
            if a.starttls.is_some() {
                bail!("--starttls applies to TLS probes only");
            }
            Protocol::Ssh
        }
    };
    let mut cfg = load_config(&a.cfg, Some(Path::new(".")), lang, a.out.quiet)?;
    let mut raw: Vec<String> = a.targets.clone();
    if let Some(f) = &a.file {
        let s = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        raw.extend(
            s.lines()
                .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
                .filter(|l| !l.is_empty()),
        );
    }
    if raw.is_empty() {
        raw = match protocol {
            Protocol::Tls => cfg.probe.tls.clone(),
            Protocol::Ssh => cfg.probe.ssh.clone(),
        };
    }
    if raw.is_empty() {
        bail!("no targets given");
    }
    // Validate every target before contacting any of them.
    crate::probe::group_targets(&raw, protocol, a.starttls)?;
    if !a.out.quiet {
        eprintln!("{}", t(lang, "cli.probe_warning"));
    }
    let base = crate::probe::ProbeOptions {
        starttls: a.starttls,
        ..probe_options(&cfg, a.timeout, a.concurrency, a.sni.clone(), lang)
    };
    if let Some(p) = &a.out.profile {
        cfg.risk.profile = p.clone();
    }
    if a.out.fail_on.is_some() {
        cfg.policy.fail_on = a.out.fail_on.clone();
    }
    let engine = Engine::new(cfg, lang)?;
    let mut report = crate::probe::run_targets(&raw, protocol, &base)?;
    apply_baseline(&mut report, &a.out, lang)?;
    engine.assess(&mut report);
    finish(
        report,
        &a.out,
        engine.config.policy.fail_on.as_deref(),
        lang,
        color,
    )
}

/// Re-assesses a loaded JSON report when the caller asked for it (`--profile`,
/// `--baseline` or `--config`); otherwise the report's own scores, findings
/// and suppressions are kept as they are. Without `--config` the risk settings
/// recorded in the report (profile, CRQC year, migration time, shelf life) and
/// its policy suppressions are reused. Returns the configured `fail_on`, if any.
fn reassess_loaded(
    report: &mut ScanReport,
    out: &OutputArgs,
    config: Option<&Path>,
    always: bool,
    lang: Lang,
) -> Result<Option<String>> {
    if !always && out.profile.is_none() && out.baseline.is_none() && config.is_none() {
        return Ok(None);
    }
    let mut cfg = match config {
        Some(p) => load_config(
            &ConfigArgs {
                config: Some(p.to_path_buf()),
                no_config: false,
            },
            None,
            lang,
            out.quiet,
        )?,
        None => {
            let mut cfg = Config::default();
            if let Some(r) = &report.scan.risk {
                cfg.risk.profile = r.profile.clone();
                cfg.risk.crqc_year = r.crqc_year;
                cfg.risk.migration_years = r.migration_years;
                cfg.risk.shelf_life = r.shelf_life;
            } else if !report.scan.profile.is_empty() {
                cfg.risk.profile = report.scan.profile.clone();
            }
            cfg
        }
    };
    if let Some(p) = &out.profile {
        cfg.risk.profile = p.clone();
    }
    let mut engine = Engine::new(cfg, lang)?;
    engine.keep_policy = config.is_none();
    apply_baseline(report, out, lang)?;
    engine.assess(report);
    Ok(engine.config.policy.fail_on.clone())
}

fn cmd_report(a: ReportArgs, lang: Lang, color: bool) -> Result<i32> {
    let mut report = report::load_json(&a.input)?;
    let configured = reassess_loaded(&mut report, &a.out, a.config.as_deref(), false, lang)?;
    let fail_on = a.out.fail_on.clone().or(configured);
    finish(report, &a.out, fail_on.as_deref(), lang, color)
}

/// Writes outputs and evaluates `--fail-on`.
pub fn finish(
    report: ScanReport,
    out: &OutputArgs,
    fail_on: Option<&str>,
    lang: Lang,
    color: bool,
) -> Result<i32> {
    let stdout_format = match &out.format {
        Some(f) => Format::parse(f)?,
        None => Format::Console,
    };
    for path in &out.output {
        let fmt = Format::from_path(path).unwrap_or(stdout_format);
        let body = report::render(&report, fmt, lang, false)?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        std::fs::write(path, body).with_context(|| format!("writing {}", path.display()))?;
        if !out.quiet {
            eprintln!(
                "{}",
                tf(
                    lang,
                    "cli.written",
                    &[("path", &path.display().to_string())]
                )
            );
        }
    }
    let print_stdout = out.output.is_empty() || out.format.is_some();
    let mut so = std::io::stdout().lock();
    if out.quiet {
        let s = &report.summary;
        writeln!(
            so,
            "{}: {}/100 ({}) · {}: {}",
            t(lang, "report.readiness"),
            s.readiness_score,
            s.grade,
            t(lang, "report.findings"),
            s.total_findings - s.suppressed
        )?;
    } else if print_stdout {
        let body = report::render(
            &report,
            stdout_format,
            lang,
            color && stdout_format == Format::Console,
        )?;
        so.write_all(body.as_bytes())?;
    }
    drop(so);
    if let Some(level) = parse_fail_on(fail_on)? {
        let n = report
            .active_findings()
            .filter(|f| f.status.needs_action() && f.severity >= level)
            .count();
        if n > 0 {
            eprintln!(
                "{}",
                tf(
                    lang,
                    "cli.fail",
                    &[("n", &n.to_string()), ("level", level.as_str())]
                )
            );
            return Ok(1);
        }
    }
    Ok(0)
}

fn text_format(f: &str, output: Option<&std::path::Path>) -> Result<&'static str> {
    let by_ext = output
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    Ok(match by_ext.as_deref() {
        Some("md") | Some("markdown") => "markdown",
        Some("json") => "json",
        _ => match f.to_ascii_lowercase().as_str() {
            "text" | "console" | "txt" => "text",
            "markdown" | "md" => "markdown",
            "json" => "json",
            other => bail!("unknown format '{other}' (available: text, markdown, json)"),
        },
    })
}

fn emit(body: String, output: Option<&std::path::Path>, lang: Lang) -> Result<()> {
    match output {
        Some(p) => {
            std::fs::write(p, body).with_context(|| format!("writing {}", p.display()))?;
            eprintln!(
                "{}",
                tf(lang, "cli.written", &[("path", &p.display().to_string())])
            );
        }
        None => std::io::stdout().lock().write_all(body.as_bytes())?,
    }
    Ok(())
}

fn cmd_plan(a: PlanArgs, lang: Lang) -> Result<i32> {
    let is_json = a.input.len() == 1
        && a.input[0].is_file()
        && a.input[0]
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let out = OutputArgs {
        profile: a.profile.clone(),
        baseline: a.baseline.clone(),
        quiet: true,
        ..Default::default()
    };
    let report = if is_json {
        let mut r = report::load_json(&a.input[0])?;
        reassess_loaded(&mut r, &out, a.cfg.config.as_deref(), false, lang)?;
        r
    } else {
        let sa = ScanArgs {
            paths: a.input.clone(),
            out,
            cfg: a.cfg.clone(),
            rules: a.rules.clone(),
            exclude: a.exclude.clone(),
            scanners: a.scanners.clone(),
            ..Default::default()
        };
        scan_report(&sa, lang)?.0
    };
    let plan = crate::plan::build(&report, lang);
    let out = a.output.as_deref();
    let body = match text_format(&a.format, out)? {
        "markdown" => crate::plan::render_markdown(&plan, lang),
        "json" => serde_json::to_string_pretty(&plan)? + "\n",
        _ => crate::plan::render_text(&plan, lang),
    };
    emit(body, out, lang)?;
    Ok(0)
}

fn cmd_cbom_enrich(a: EnrichArgs, lang: Lang) -> Result<i32> {
    let raw = std::fs::read_to_string(&a.sbom)
        .with_context(|| format!("reading {}", a.sbom.display()))?;
    let sbom: serde_json::Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", a.sbom.display()))?;
    let report = report::load_json(&a.scan)?;
    let (merged, stats) = report::cbom::enrich(sbom, &report)
        .with_context(|| format!("enriching {}", a.sbom.display()))?;
    emit(
        serde_json::to_string_pretty(&merged)? + "\n",
        a.output.as_deref(),
        lang,
    )?;
    eprintln!(
        "{}",
        tf(
            lang,
            "cli.cbom_enriched",
            &[
                ("added", &stats.added.to_string()),
                ("matched", &stats.matched.to_string()),
                ("deps", &stats.dependencies.to_string()),
            ]
        )
    );
    Ok(0)
}

fn cmd_merge(a: MergeArgs, lang: Lang, color: bool) -> Result<i32> {
    let mut inputs = a.inputs.iter();
    let first = inputs.next().context("no reports given")?;
    let mut report = report::load_json(first)?;
    for p in inputs {
        report.merge(report::load_json(p)?);
    }
    report.dedup();
    report.scan.scanners.sort();
    // Summary, scores and readiness must cover the combined findings.
    let configured = reassess_loaded(&mut report, &a.out, a.config.as_deref(), true, lang)?;
    if !a.out.quiet {
        eprintln!(
            "{}",
            tf(
                lang,
                "cli.merged",
                &[
                    ("n", &a.inputs.len().to_string()),
                    ("findings", &report.findings.len().to_string()),
                    ("endpoints", &report.endpoints.len().to_string()),
                ]
            )
        );
    }
    let fail_on = a.out.fail_on.clone().or(configured);
    finish(report, &a.out, fail_on.as_deref(), lang, color)
}

fn cmd_diff(a: DiffArgs, lang: Lang) -> Result<i32> {
    let base = report::load_json(&a.base)?;
    let head = report::load_json(&a.head)?;
    let d = crate::diff::compare(&base, &head);
    let out = a.output.as_deref();
    let body = match text_format(&a.format, out)? {
        "markdown" => crate::diff::render_markdown(&d, lang),
        "json" => serde_json::to_string_pretty(&d)? + "\n",
        _ => crate::diff::render_text(&d, lang),
    };
    emit(body, out, lang)?;
    if let Some(level) = parse_fail_on(a.fail_on.as_deref())? {
        let n = d.new.iter().filter(|f| f.severity >= level).count();
        if n > 0 {
            eprintln!(
                "{}",
                tf(
                    lang,
                    "cli.fail",
                    &[("n", &n.to_string()), ("level", level.as_str())]
                )
            );
            return Ok(1);
        }
    }
    Ok(0)
}

fn cmd_news(limit: usize, lang: Lang, color: bool) {
    let st = report::console::Style::new(color);
    println!("{}\n", st.bold(&t(lang, "report.landscape")));
    for e in landscape::events().iter().take(limit) {
        println!("{}  {}", st.bold(&e.date), st.bold(e.title.get(lang)));
        println!("            {}", e.body.get(lang));
        let impact = e.impact.get(lang);
        if !impact.is_empty() {
            println!("            → {impact}");
        }
        println!("            {}\n", st.dim(&e.source));
    }
}

fn cmd_profiles(id: Option<&str>, lang: Lang) -> Result<i32> {
    match id {
        None => {
            let w = profiles::PROFILES
                .iter()
                .map(|p| p.name.chars().count())
                .max()
                .unwrap_or(4)
                .max(4);
            let heads = [
                t(lang, "dimension.key-exchange"),
                t(lang, "dimension.signatures"),
                t(lang, "cli.profile_final"),
            ];
            let [a, b, c] = heads.each_ref().map(|h| h.chars().count().max(10));
            println!(
                "{:<12} {:<w$}  {:<a$}  {:<b$}  {:<c$}",
                "id",
                t(lang, "cli.profile_name"),
                heads[0],
                heads[1],
                heads[2],
            );
            for p in profiles::PROFILES {
                println!(
                    "{:<12} {:<w$}  {:<a$}  {:<b$}  {:<c$}",
                    p.id, p.name, p.kex_deadline, p.signature_deadline, p.final_deadline
                );
            }
        }
        Some(id) => {
            let Some(p) = profiles::get(id) else {
                bail!(
                    "unknown profile '{id}' (available: {})",
                    profiles::ids().join(", ")
                );
            };
            println!("{} ({}) — {}", p.name, p.id, p.region);
            println!(
                "  {}: {}  {}: {}  {}: {}",
                t(lang, "dimension.key-exchange"),
                p.kex_deadline,
                t(lang, "dimension.signatures"),
                p.signature_deadline,
                t(lang, "cli.profile_final"),
                p.final_deadline
            );
            println!(
                "  {}: AES-{}, SHA-{}, ML-KEM-{}, ML-DSA-{}",
                t(lang, "cli.profile_minimums"),
                p.min_aes_bits,
                p.min_hash_bits,
                p.min_mlkem,
                p.min_mldsa
            );
            for m in p.milestones {
                println!(
                    "  {}  {}",
                    m.date,
                    if lang == Lang::Tr { m.tr } else { m.en }
                );
            }
            println!("  {}", p.note(lang));
            for r in p.references {
                println!("  {r}");
            }
        }
    }
    Ok(0)
}

fn cmd_algorithms(status: Option<&str>, lang: Lang) -> Result<i32> {
    let filter = status
        .map(|s| s.parse::<crate::model::QuantumStatus>())
        .transpose()
        .map_err(|e| anyhow::anyhow!(e))?;
    for a in &kb().algorithms {
        if filter.is_some_and(|f| f != a.status) {
            continue;
        }
        println!(
            "{:<22} {:<11} {:<28} {}",
            a.id,
            a.status.as_str(),
            a.name,
            a.replacement.get(lang)
        );
    }
    Ok(0)
}

fn cmd_rules(language: Option<&str>, extra: &[PathBuf]) -> Result<i32> {
    let rs = scan::rules::RuleSet::load(extra)?;
    let lang_filter = language
        .map(|l| {
            scan::lang::Language::from_name(l).with_context(|| format!("unknown language '{l}'"))
        })
        .transpose()?;
    let mut n = 0;
    for r in &rs.rules {
        if lang_filter.is_some_and(|l| !r.languages.contains(&l)) {
            continue;
        }
        n += 1;
        println!(
            "{:<44} {:<12} {:<16} {}",
            r.id,
            r.pack,
            r.operation.as_str(),
            r.algorithm
        );
    }
    eprintln!("{n} rules");
    Ok(0)
}

/// Used by tests and the binary.
pub fn main_with_args<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 };
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            2
        }
    }
}
