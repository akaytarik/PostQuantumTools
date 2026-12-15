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
    after_help = "Examples:\n  pqtools scan .\n  pqtools scan . -o report.html -o cbom.cdx.json --profile cnsa2\n  pqtools scan . --format sarif -o pqtools.sarif --fail-on high\n  pqtools sniff capture.pcapng -o traffic.html\n  pqtools news --lang tr"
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
    /// Measure post-quantum key exchange in captured traffic: pcap/pcapng files
    /// (TLS, QUIC, SSH) and Zeek ssl/ssh/conn logs. Shows which share of
    /// sessions and bytes is protected, which traffic can be recorded today and
    /// decrypted later, and whether the server or the client is to blame.
    /// Reads files only; nothing is sent on the network.
    Sniff(SniffArgs),
    /// Re-render a saved JSON report in another format.
    Report(ReportArgs),
    /// Build a wave-by-wave migration plan from a JSON report or by scanning paths.
    Plan(PlanArgs),
    /// Quantum exposure: how likely protected data becomes readable, or a key
    /// still in use, before the migration is done (CRQC expert-survey model).
    Exposure(ExposureArgs),
    /// Rewrite configuration for post-quantum readiness: hybrid ML-KEM groups,
    /// TLS 1.3, post-quantum SSH key exchange, no legacy algorithms. Prints a
    /// reviewable patch; `--apply` writes it (keeping `<file>.pqtools.bak`).
    Fix(FixArgs),
    /// Explain a rule, a finding (with --report) or an algorithm: what it finds,
    /// why it matters and how to fix it, with the change `pqtools fix` makes.
    /// `explain --all --format markdown` writes a reference of every rule.
    Explain(ExplainArgs),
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
    /// Check custom rule packs and run the samples written next to each rule
    /// (`# expect: <code that must match>`, `# ok: <code that must not>`).
    /// Exits with 1 when a pack does not load or a sample fails.
    ValidateRules(ValidateRulesArgs),
    /// Print a shell completion script: `pqtools completions bash > /etc/bash_completion.d/pqtools`.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Evaluate Mosca's theorem: is data with this shelf life at risk?
    Mosca {
        /// Years the data must stay confidential (x).
        #[arg(long, default_value_t = 5)]
        shelf_life: u16,
        /// Years needed to migrate (y).
        #[arg(long, visible_alias = "migration-years", default_value_t = 3)]
        migration: u16,
        /// Year a cryptographically relevant quantum computer is assumed (z).
        #[arg(long, default_value_t = 2033)]
        crqc_year: u16,
    },
}

#[derive(Args, Debug, Clone)]
pub struct ValidateRulesArgs {
    /// Rule pack files or directories of `.toml` packs.
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Output format: text or json.
    #[arg(short, long, default_value = "text")]
    pub format: String,
}

#[derive(Args, Debug, Clone, Default)]
pub struct OutputArgs {
    /// Output format for stdout and for output files without a known extension.
    #[arg(short, long, value_name = "FORMAT")]
    pub format: Option<String>,
    /// Output file(s); the format is inferred from the extension (.json, .cdx.json, .sarif, .html, .md, .csv).
    #[arg(short, long, value_name = "FILE")]
    pub output: Vec<PathBuf>,
    /// Compliance profile (nist, cnsa2, eu, us-federal, uk, au, ca, bsi, anssi, pci, tr, custom).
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
    /// Only scan files that differ from this git commit, branch or tag (staged,
    /// unstaged and untracked files included), e.g. origin/main in a pull request.
    #[arg(long, value_name = "GIT_REF")]
    pub changed_since: Option<String>,
    /// Scanners to run (source, keys, config, deps, binaries). Default: all.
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
    /// Project name recorded in the report (default: the scanned directory's
    /// name). `pqtools merge` prefixes the paths of reports from different
    /// projects with it, so `api/src/app.py` and `web/src/app.py` stay apart.
    #[arg(long, value_name = "NAME")]
    pub project: Option<String>,
    /// Also probe the endpoints listed under `[probe]` in the configuration file.
    /// Without this flag a scan opens no network connection on behalf of a
    /// configuration file (a scanned repository cannot make pqtools contact hosts).
    #[arg(long)]
    pub probe_config: bool,
    /// Only keep findings in files CODEOWNERS assigns to this owner (repeatable;
    /// `@org/team`, `@user` or an e-mail; `none` selects files nobody owns).
    #[arg(long, value_name = "OWNER")]
    pub owner: Vec<String>,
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
pub struct SniffArgs {
    /// Packet captures (.pcap, .pcapng, optionally .gz) and Zeek logs (ssl.log,
    /// ssh.log, conn.log; TSV or JSON), or directories containing them.
    #[arg(required = true, value_name = "INPUT")]
    pub inputs: Vec<PathBuf>,
    /// Number of most exposed endpoints listed in the summary.
    #[arg(long, value_name = "N", default_value_t = 10)]
    pub top: usize,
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
    /// Only keep findings in files CODEOWNERS assigns to this owner (repeatable;
    /// `@org/team`, `@user` or an e-mail; `none` selects files nobody owns).
    #[arg(long, value_name = "OWNER")]
    pub owner: Vec<String>,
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
    /// Scanners to run (source, keys, config, deps, binaries). Default: all.
    #[arg(long, value_delimiter = ',')]
    pub scanners: Vec<String>,
    /// Only keep findings in files CODEOWNERS assigns to this owner (repeatable;
    /// `@org/team`, `@user` or an e-mail; `none` selects files nobody owns).
    #[arg(long, value_name = "OWNER")]
    pub owner: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ExposureArgs {
    /// JSON report, or files/directories to scan.
    #[arg(default_value = ".")]
    pub input: Vec<PathBuf>,
    /// Output format: text, markdown or json.
    #[arg(short, long, default_value = "text")]
    pub format: String,
    /// Write to a file instead of stdout (format inferred from .md / .json).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Compliance profile used when scanning or re-assessing.
    #[arg(long)]
    pub profile: Option<String>,
    #[command(flatten)]
    pub cfg: ConfigArgs,
    /// Years every harvest-exposed secret must stay confidential (default: the
    /// report's risk settings and asset classes).
    #[arg(long, value_name = "YEARS")]
    pub shelf_life: Option<u16>,
    /// Years the whole migration takes; the plan's waves are spread over them
    /// (default: `risk.migration_years`).
    #[arg(long, value_name = "YEARS")]
    pub migration_years: Option<f64>,
    /// Chance of a CRQC within 10 years, as a percent range (default 28-49,
    /// Global Risk Institute 2025).
    #[arg(long = "crqc-10y", value_name = "LOW-HIGH")]
    pub crqc_10y: Option<String>,
    /// Chance of a CRQC within 15 years, as a percent range (default 51-70).
    #[arg(long = "crqc-15y", value_name = "LOW-HIGH")]
    pub crqc_15y: Option<String>,
    /// Only model findings CODEOWNERS assigns to this owner (repeatable).
    #[arg(long, value_name = "OWNER")]
    pub owner: Vec<String>,
}

#[derive(Args, Debug)]
pub struct FixArgs {
    /// Files or directories to fix.
    #[arg(default_value = ".")]
    pub paths: Vec<PathBuf>,
    /// Write the changes (default: dry run that prints the patch).
    #[arg(long)]
    pub apply: bool,
    /// With --apply: do not keep the original as `<file>.pqtools.bak`.
    #[arg(long, requires = "apply")]
    pub no_backup: bool,
    /// Exit with code 1 when changes are pending (for CI); writes nothing.
    #[arg(long, conflicts_with = "apply")]
    pub check: bool,
    /// Output: text (summary and patch), diff (patch only, for `git apply`) or json.
    #[arg(short, long, value_name = "FORMAT")]
    pub format: Option<String>,
    /// Write the patch (or JSON with a .json extension) to a file.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Hybrid TLS group to add: X25519MLKEM768 (default), SecP256r1MLKEM768 or
    /// SecP384r1MLKEM1024 (default with --profile cnsa2).
    #[arg(long, value_name = "GROUP")]
    pub group: Option<String>,
    /// Compliance profile (picks the default group).
    #[arg(long)]
    pub profile: Option<String>,
    /// OpenSSL version your TLS servers use (`openssl version`). Below 3.5 group
    /// changes are listed as manual work instead: they would stop the service.
    #[arg(long, value_name = "VERSION")]
    pub openssl: Option<String>,
    /// OpenSSH version of the hosts (`ssh -V`): 9.9+ gets mlkem768x25519-sha256,
    /// 8.5–9.8 sntrup761x25519-sha512; older versions are listed as manual work.
    #[arg(long, value_name = "VERSION")]
    pub openssh: Option<String>,
    /// Only fix findings of these rules (comma-separated or repeated).
    #[arg(long, value_delimiter = ',', value_name = "RULE")]
    pub only: Vec<String>,
    /// Also change files in test directories (left alone by default).
    #[arg(long)]
    pub include_tests: bool,
    /// Only change files CODEOWNERS assigns to this owner (repeatable; `none`
    /// selects files nobody owns).
    #[arg(long, value_name = "OWNER")]
    pub owner: Vec<String>,
    /// Glob pattern to exclude (repeatable).
    #[arg(long, value_name = "GLOB")]
    pub exclude: Vec<String>,
    /// Additional rule pack file or directory.
    #[arg(long, value_name = "PATH")]
    pub rules: Vec<PathBuf>,
    #[command(flatten)]
    pub cfg: ConfigArgs,
}

#[derive(Args, Debug)]
pub struct ExplainArgs {
    /// Rule id (conf.nginx.ecdh-curve), finding id (with --report) or
    /// algorithm (rsa, ML-KEM-768, X25519MLKEM768).
    #[arg(required_unless_present = "all")]
    pub id: Option<String>,
    /// JSON report in which to look up finding ids (a unique prefix is enough).
    #[arg(long, value_name = "FILE")]
    pub report: Option<PathBuf>,
    /// Explain every rule: a reference document (best with --format markdown).
    #[arg(long, conflicts_with = "id")]
    pub all: bool,
    /// Output format: text, markdown or json.
    #[arg(short, long, default_value = "text")]
    pub format: String,
    /// Write to a file instead of stdout (format inferred from .md / .json).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Compliance profile (selects the hybrid group shown in fix examples).
    #[arg(long)]
    pub profile: Option<String>,
    /// Additional rule pack file or directory.
    #[arg(long, value_name = "PATH")]
    pub rules: Vec<PathBuf>,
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
    /// Only keep findings in files CODEOWNERS assigns to this owner (repeatable;
    /// `@org/team`, `@user` or an e-mail; `none` selects files nobody owns).
    #[arg(long, value_name = "OWNER")]
    pub owner: Vec<String>,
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
        Command::Sniff(a) => cmd_sniff(a, lang, color),
        Command::Report(a) => cmd_report(a, lang, color),
        Command::Plan(a) => cmd_plan(a, lang),
        Command::Exposure(a) => cmd_exposure(a, lang),
        Command::Fix(a) => cmd_fix(a, lang, color),
        Command::Explain(a) => cmd_explain(a, lang, color),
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
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(&dir)
                    .with_context(|| format!("creating {}", dir.display()))?;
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
        Command::ValidateRules(a) => cmd_validate_rules(a, lang),
        Command::Completions { shell } => {
            let mut cmd = <Cli as clap::CommandFactory>::command();
            let mut out = Vec::new();
            clap_complete::generate(shell, &mut cmd, "pqtools", &mut out);
            print_out(&String::from_utf8_lossy(&out))?;
            Ok(0)
        }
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
    parse_fail_on(cfg.policy.fail_on.as_deref())?;
    let engine = Engine::new(cfg.clone(), lang)?;
    let mut walk = WalkOptions {
        include_vendored: a.include_vendored || cfg.scan.include_vendored,
        max_file_size: a
            .max_file_size
            .unwrap_or(cfg.scan.max_file_size_mb)
            .saturating_mul(1024 * 1024),
        ..Default::default()
    };
    walk.exclude = cfg.scan.exclude.clone();
    walk.exclude.extend(a.exclude.iter().cloned());
    if let Some(r) = &a.changed_since {
        scan::changed::check_ref(r)?;
        walk.changed_since = Some(r.clone());
    }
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
    report.scan.project = a
        .project
        .clone()
        .filter(|p| !p.trim().is_empty())
        .or_else(|| default_project(&a.paths));
    let union = |cfg: &[String], cli: &[String]| -> Vec<String> {
        let mut v: Vec<String> = cfg.to_vec();
        v.extend(cli.iter().filter(|t| !cfg.contains(t)).cloned());
        v
    };
    // Endpoints from the configuration are only contacted on request: the file
    // may come from the repository being scanned.
    let (cfg_tls, cfg_ssh): (&[String], &[String]) = if a.probe_config {
        (&cfg.probe.tls, &cfg.probe.ssh)
    } else {
        let skipped = cfg.probe.tls.len() + cfg.probe.ssh.len();
        if skipped > 0 && !a.out.quiet {
            eprintln!(
                "{}",
                tf(
                    lang,
                    "cli.probe_config_skipped",
                    &[("n", &skipped.to_string())]
                )
            );
        }
        (&[], &[])
    };
    let tls = union(cfg_tls, &a.probe_tls);
    let ssh = union(cfg_ssh, &a.probe_ssh);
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
    crate::owners::retain(&mut report, &a.owner);
    assess_and_baseline(&mut report, &a.out, &engine, lang)?;
    Ok((report, cfg))
}

/// The name of a single scanned directory (`.` → the current directory's name).
fn default_project(paths: &[PathBuf]) -> Option<String> {
    let [p] = paths else { return None };
    if !p.is_dir() {
        return None;
    }
    std::fs::canonicalize(p)
        .ok()?
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
}

fn assess_and_baseline(
    report: &mut ScanReport,
    out: &OutputArgs,
    engine: &Engine,
    lang: Lang,
) -> Result<()> {
    engine.assess(report);
    if let Some(b) = &out.baseline {
        let base = report::load_json_raw(b)?;
        let n = crate::diff::apply_baseline(report, &base);
        report.summary = crate::risk::summarize(report, engine);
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
                    ("path", &report::console::terminal_safe(&u.path)),
                    ("line", &u.line.to_string()),
                    ("rule", &u.rule_id),
                    ("token", &report::console::terminal_safe(&u.token)),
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
    parse_fail_on(cfg.policy.fail_on.as_deref())?;
    let engine = Engine::new(cfg, lang)?;
    let mut report = crate::probe::run_targets(&raw, protocol, &base)?;
    assess_and_baseline(&mut report, &a.out, &engine, lang)?;
    finish(
        report,
        &a.out,
        engine.config.policy.fail_on.as_deref(),
        lang,
        color,
    )
}

fn cmd_sniff(a: SniffArgs, lang: Lang, color: bool) -> Result<i32> {
    let mut cfg = load_config(&a.cfg, Some(Path::new(".")), lang, a.out.quiet)?;
    if let Some(p) = &a.out.profile {
        cfg.risk.profile = p.clone();
    }
    if a.out.fail_on.is_some() {
        cfg.policy.fail_on = a.out.fail_on.clone();
    }
    parse_fail_on(cfg.policy.fail_on.as_deref())?;
    let engine = Engine::new(cfg, lang)?;
    let opts = crate::sniff::SniffOptions { lang, top: a.top };
    let mut report = crate::sniff::run(&a.inputs, &opts)?;
    if !a.out.quiet {
        for i in &report.issues {
            // A capture that was read up to a damaged record is a source,
            // not a skipped file.
            let partial = report
                .traffic
                .as_ref()
                .is_some_and(|t| t.sources.contains(&i.target));
            eprintln!(
                "{}",
                tf(
                    lang,
                    if partial {
                        "cli.sniff_partial"
                    } else {
                        "cli.sniff_skipped"
                    },
                    &[
                        ("path", &report::console::terminal_safe(&i.target)),
                        ("error", &report::console::terminal_safe(&i.message)),
                    ]
                )
            );
        }
    }
    assess_and_baseline(&mut report, &a.out, &engine, lang)?;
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
                cfg.risk.custom_profile = r.custom_profile.clone();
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
    assess_and_baseline(report, out, &engine, lang)?;
    Ok(engine.config.policy.fail_on.clone())
}

/// Narrows a loaded report to the findings of `--owner` and recomputes its
/// summary with the report's own risk settings (scores are kept).
fn narrow_to_owners(report: &mut ScanReport, owners: &[String], lang: Lang) -> Result<()> {
    if owners.is_empty() {
        return Ok(());
    }
    crate::owners::retain(report, owners);
    let mut cfg = Config::default();
    if let Some(r) = &report.scan.risk {
        cfg.risk.profile = r.profile.clone();
        cfg.risk.custom_profile = r.custom_profile.clone();
    } else if !report.scan.profile.is_empty() {
        cfg.risk.profile = report.scan.profile.clone();
    }
    let engine = Engine::new(cfg, lang)?;
    report.summary = crate::risk::summarize(report, &engine);
    Ok(())
}

fn cmd_report(a: ReportArgs, lang: Lang, color: bool) -> Result<i32> {
    let mut report = report::load_json(&a.input)?;
    let configured = reassess_loaded(&mut report, &a.out, a.config.as_deref(), false, lang)?;
    narrow_to_owners(&mut report, &a.owner, lang)?;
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
    let fail_level = parse_fail_on(fail_on)?;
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
    if out.quiet {
        let s = &report.summary;
        print_out(&format!(
            "{}: {}/100 ({}) · {}: {}\n",
            t(lang, "report.readiness"),
            s.readiness_score,
            s.grade,
            t(lang, "report.findings"),
            s.total_findings - s.suppressed
        ))?;
    } else if print_stdout {
        let body = report::render(
            &report,
            stdout_format,
            lang,
            color && stdout_format == Format::Console,
        )?;
        print_out(&body)?;
    }
    if let Some(level) = fail_level {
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
            if let Some(parent) = p.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            std::fs::write(p, body).with_context(|| format!("writing {}", p.display()))?;
            eprintln!(
                "{}",
                tf(lang, "cli.written", &[("path", &p.display().to_string())])
            );
        }
        None => print_out(&body)?,
    }
    Ok(())
}

/// Writes to stdout. A reader that stops early (`pqtools rules | head`)
/// closes the pipe: the rest of the output is simply not wanted. That is not
/// an error and must not change the exit code (`--fail-on`, `fix --check`)
/// or stop `fix --apply` half-way.
fn print_out(text: &str) -> Result<()> {
    match std::io::stdout().lock().write_all(text.as_bytes()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        r => Ok(r?),
    }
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
        narrow_to_owners(&mut r, &a.owner, lang)?;
        r
    } else {
        let sa = ScanArgs {
            paths: a.input.clone(),
            out,
            cfg: a.cfg.clone(),
            rules: a.rules.clone(),
            exclude: a.exclude.clone(),
            scanners: a.scanners.clone(),
            owner: a.owner.clone(),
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

/// `28-49` → (0.28, 0.49).
fn percent_range(s: &str, flag: &str) -> Result<(f64, f64)> {
    let parse = |x: &str| -> Option<f64> {
        let v: f64 = x.trim().trim_end_matches('%').trim().parse().ok()?;
        (v > 0.0 && v < 100.0).then_some(v / 100.0)
    };
    let (lo, hi) = match s.split_once(['-', '–']) {
        Some((a, b)) => (parse(a), parse(b)),
        None => (parse(s), parse(s)),
    };
    match (lo, hi) {
        (Some(lo), Some(hi)) if lo <= hi => Ok((lo, hi)),
        _ => bail!("--{flag}: expected a percent range like 28-49, got '{s}'"),
    }
}

fn cmd_exposure(a: ExposureArgs, lang: Lang) -> Result<i32> {
    use crate::exposure::{GRI_2025, Options, Survey};
    let mut survey: Option<Survey> = None;
    if a.crqc_10y.is_some() || a.crqc_15y.is_some() {
        let mut s = GRI_2025;
        s.source = "custom survey ranges (--crqc-10y, --crqc-15y)";
        s.url = "";
        if let Some(r) = &a.crqc_10y {
            let (lo, hi) = percent_range(r, "crqc-10y")?;
            s.horizons[0] = (10.0, lo, hi);
        }
        if let Some(r) = &a.crqc_15y {
            let (lo, hi) = percent_range(r, "crqc-15y")?;
            s.horizons[1] = (15.0, lo, hi);
        }
        s.validate()?;
        survey = Some(s);
    }
    if let Some(m) = a.migration_years {
        anyhow::ensure!(
            (0.0..=100.0).contains(&m),
            "--migration-years: expected 0 to 100 years, got {m}"
        );
    }
    let report = load_or_scan(&a.input, a.profile.clone(), &a.cfg, &a.owner, lang)?;
    let e = crate::exposure::analyse(
        &report,
        Options {
            shelf_life: a.shelf_life,
            migration_years: a.migration_years,
            survey,
        },
        lang,
    );
    let out = a.output.as_deref();
    let body = match text_format(&a.format, out)? {
        "markdown" => crate::exposure::render_markdown(&e, lang),
        "json" => serde_json::to_string_pretty(&e)? + "\n",
        _ => crate::exposure::render_text(&e, lang),
    };
    emit(body, out, lang)?;
    Ok(0)
}

/// A JSON report (re-assessed if a profile is given), or a scan of the paths.
fn load_or_scan(
    input: &[PathBuf],
    profile: Option<String>,
    cfg: &ConfigArgs,
    owner: &[String],
    lang: Lang,
) -> Result<ScanReport> {
    let is_json = input.len() == 1
        && input[0].is_file()
        && input[0]
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let out = OutputArgs {
        profile,
        quiet: true,
        ..Default::default()
    };
    if is_json {
        let mut r = report::load_json(&input[0])?;
        reassess_loaded(&mut r, &out, cfg.config.as_deref(), false, lang)?;
        narrow_to_owners(&mut r, owner, lang)?;
        Ok(r)
    } else {
        let sa = ScanArgs {
            paths: input.to_vec(),
            out,
            cfg: cfg.clone(),
            owner: owner.to_vec(),
            ..Default::default()
        };
        Ok(scan_report(&sa, lang)?.0)
    }
}

fn cmd_fix(a: FixArgs, lang: Lang, color: bool) -> Result<i32> {
    use crate::fix::{self, FixOptions, Group, Version};
    let version = |v: &Option<String>, what: &str| -> Result<Option<Version>> {
        v.as_deref()
            .map(|s| {
                Version::parse(s).with_context(|| {
                    format!("--{what}: expected a version like 3.5 or 9.9, got '{s}'")
                })
            })
            .transpose()
    };
    let openssl = version(&a.openssl, "openssl")?;
    let openssh = version(&a.openssh, "openssh")?;
    let format = match (a.format.as_deref(), a.output.as_deref()) {
        (Some(f), _) => f.to_ascii_lowercase(),
        (None, Some(p))
            if p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json")) =>
        {
            "json".into()
        }
        (None, Some(_)) => "diff".into(),
        (None, None) => "text".into(),
    };
    if !matches!(format.as_str(), "text" | "diff" | "patch" | "json") {
        bail!("unknown format '{format}' (available: text, diff, json)");
    }
    let quiet = format != "text" || a.output.is_some();
    let sa = ScanArgs {
        paths: a.paths.clone(),
        out: OutputArgs {
            profile: a.profile.clone(),
            quiet,
            ..Default::default()
        },
        cfg: a.cfg.clone(),
        rules: a.rules.clone(),
        exclude: a.exclude.clone(),
        scanners: vec!["source".into(), "config".into()],
        owner: a.owner.clone(),
        ..Default::default()
    };
    let (report, cfg) = scan_report(&sa, lang)?;
    let group = match &a.group {
        Some(g) => Group::parse(g).with_context(|| {
            format!(
                "unknown group '{g}' (available: {})",
                Group::NAMES.join(", ")
            )
        })?,
        None => Group::for_profile(&cfg.risk.profile),
    };
    let opts = FixOptions {
        group,
        openssl,
        openssh,
        include_tests: a.include_tests,
        only: a.only.clone(),
    };
    // Report paths are relative to a single scanned directory, or start with
    // the target when several were given.
    let targets = a.paths.clone();
    let resolve = move |p: &str| -> PathBuf {
        match targets.as_slice() {
            [t] if t.is_file() => t.clone(),
            [t] => t.join(p),
            _ => PathBuf::from(p),
        }
    };
    let plan = fix::build(&report, &resolve, &opts, lang);
    let body = match format.as_str() {
        "json" => serde_json::to_string_pretty(&plan)? + "\n",
        "diff" | "patch" => plan.diff(),
        _ => fix::render_text(&plan, lang, color && a.output.is_none()),
    };
    emit(body, a.output.as_deref(), lang)?;
    let say = |s: String| {
        if format == "text" && a.output.is_none() {
            let _ = print_out(&format!("{s}\n"));
        } else {
            eprintln!("{s}");
        }
    };
    if a.apply {
        let mut failed = 0;
        for r in fix::apply(&plan, !a.no_backup) {
            match r {
                Ok(done) => say(match done.backup {
                    Some(b) => tf(
                        lang,
                        "fix.applied_backup",
                        &[("path", &done.path), ("backup", &b)],
                    ),
                    None => tf(lang, "fix.applied", &[("path", &done.path)]),
                }),
                Err((path, error)) => {
                    failed += 1;
                    say(tf(
                        lang,
                        "fix.apply_failed",
                        &[("path", &path), ("error", &error)],
                    ));
                }
            }
        }
        if !plan.files.is_empty() {
            say(t(lang, "fix.after"));
        }
        return Ok(if failed > 0 { 1 } else { 0 });
    }
    if a.check {
        if plan.files.is_empty() {
            return Ok(0);
        }
        say(tf(
            lang,
            "fix.pending",
            &[("n", &plan.files.len().to_string())],
        ));
        return Ok(1);
    }
    if !plan.files.is_empty() && format == "text" {
        say(format!("\n{}", t(lang, "fix.dry_run")));
    }
    Ok(0)
}

fn cmd_explain(a: ExplainArgs, lang: Lang, color: bool) -> Result<i32> {
    use crate::explain;
    let rules = scan::rules::RuleSet::load(&a.rules)?;
    let opts = crate::fix::FixOptions {
        group: crate::fix::Group::for_profile(a.profile.as_deref().unwrap_or("")),
        ..Default::default()
    };
    let out = a.output.as_deref();
    let format = text_format(&a.format, out)?;
    let paint = color && out.is_none();
    if a.all {
        let body = match format {
            "json" => serde_json::to_string_pretty(&explain::all(&rules, &opts, lang))? + "\n",
            "markdown" => explain::reference(&rules, &opts, lang),
            _ => explain::all(&rules, &opts, lang)
                .iter()
                .map(|e| explain::render_text(e, lang, paint))
                .collect::<Vec<_>>()
                .join("\n"),
        };
        emit(body, out, lang)?;
        return Ok(0);
    }
    let report = a.report.as_deref().map(report::load_json).transpose()?;
    let id = a.id.as_deref().unwrap_or_default();
    match explain::explain(id, &rules, report.as_ref(), &opts, lang) {
        Ok(e) => {
            let body = match format {
                "markdown" => explain::render_markdown(&e, lang, 2),
                "json" => serde_json::to_string_pretty(&e)? + "\n",
                _ => explain::render_text(&e, lang, paint),
            };
            emit(body, out, lang)?;
            Ok(0)
        }
        Err(msg) => {
            eprintln!("{msg}");
            Ok(2)
        }
    }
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
    let mut reports = a
        .inputs
        .iter()
        .map(|p| report::load_json(p))
        .collect::<Result<Vec<_>>>()?;
    // Reports of different projects (repositories) get their paths prefixed
    // with the project name: identical relative paths in two repositories are
    // different findings. Rescans of the same project still collapse.
    let has_files = |r: &ScanReport| {
        r.findings.iter().any(|f| f.location.path.is_some())
            || !r.certificates.is_empty()
            || !r.keys.is_empty()
            || !r.libraries.is_empty()
    };
    let projects: std::collections::BTreeSet<&str> = reports
        .iter()
        .filter(|r| has_files(r))
        .filter_map(|r| r.scan.project.as_deref())
        .collect();
    let namespaced = projects.len() > 1;
    if namespaced {
        for r in &mut reports {
            if let Some(p) = r.scan.project.clone().filter(|_| has_files(r)) {
                r.prefix_paths(&p);
                scan::finding::assign_ids(&mut r.findings);
            }
        }
    }
    let mut reports = reports.into_iter();
    let mut report = reports.next().context("no reports given")?;
    for r in reports {
        report.merge(r);
    }
    if namespaced {
        report.scan.project = None;
    }
    report.dedup();
    report.scan.scanners.sort();
    // Summary, scores and readiness must cover the combined findings.
    let configured = reassess_loaded(&mut report, &a.out, a.config.as_deref(), true, lang)?;
    narrow_to_owners(&mut report, &a.owner, lang)?;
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
    let fail_level = parse_fail_on(a.fail_on.as_deref())?;
    let base = report::load_json_raw(&a.base)?;
    let head = report::load_json_raw(&a.head)?;
    let d = crate::diff::compare(&base, &head);
    let out = a.output.as_deref();
    let body = match text_format(&a.format, out)? {
        "markdown" => crate::diff::render_markdown(&d, lang),
        "json" => serde_json::to_string_pretty(&d)? + "\n",
        _ => crate::diff::render_text(&d, lang),
    };
    emit(body, out, lang)?;
    if let Some(level) = fail_level {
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
            if p.hybrid_required {
                println!("  {}", t(lang, "cli.profile_hybrid"));
            }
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

fn cmd_validate_rules(a: ValidateRulesArgs, lang: Lang) -> Result<i32> {
    let v = crate::validate::validate(&a.paths)?;
    let body = match a.format.to_ascii_lowercase().as_str() {
        "text" | "console" | "txt" => crate::validate::render_text(&v, lang),
        "json" => serde_json::to_string_pretty(&v)? + "\n",
        other => bail!("unknown format '{other}' (available: text, json)"),
    };
    print_out(&body)?;
    Ok(if v.passed() { 0 } else { 1 })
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
