//! `.pqtools.toml` project configuration.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FILE_NAME: &str = ".pqtools.toml";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub scan: ScanConfig,
    pub risk: RiskConfig,
    pub policy: PolicyConfig,
    pub probe: ProbeConfig,
}

/// Endpoints probed by `pqtools probe` (when no target is given) and by
/// `pqtools scan --probe-config` (in addition to `--probe-tls` / `--probe-ssh`).
/// A plain `scan` never contacts them. Only list systems you own or are
/// authorised to test.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeConfig {
    /// TLS targets: `host`, `host:port` or a URL; `smtp://`, `imap://`, `pop3://`,
    /// `ftp://`, `postgres://` and `ldap://` upgrade with STARTTLS first.
    pub tls: Vec<String>,
    /// SSH targets: `host` or `host:port`.
    pub ssh: Vec<String>,
    /// Connect/read timeout in seconds (default 8).
    pub timeout: Option<u64>,
    /// Endpoints probed in parallel (default 16).
    pub concurrency: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    /// Extra glob patterns to skip.
    pub exclude: Vec<String>,
    /// Scan vendored / build directories too.
    pub include_vendored: bool,
    /// Maximum file size in MiB.
    pub max_file_size_mb: u64,
    /// Additional rule pack files or directories.
    pub rules: Vec<PathBuf>,
    /// Scanners to run (default: all static scanners).
    pub scanners: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            exclude: Vec::new(),
            include_vendored: false,
            max_file_size_mb: 5,
            rules: Vec::new(),
            scanners: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskConfig {
    /// Compliance profile id (`nist`, `cnsa2`, `eu`, ...).
    pub profile: String,
    /// Assumed year a cryptographically relevant quantum computer (CRQC) exists.
    pub crqc_year: u16,
    /// Expected years needed to migrate (Mosca's "y").
    pub migration_years: u16,
    /// Default confidentiality shelf life of data in years (Mosca's "x").
    pub shelf_life: u16,
    /// Per-path data classification.
    pub assets: Vec<AssetClass>,
    /// Organisation-specific deadlines and minimum strengths, used with
    /// `profile = "custom"`.
    pub custom_profile: Option<crate::kb::profiles::CustomProfile>,
}

impl Default for RiskConfig {
    fn default() -> Self {
        RiskConfig {
            profile: "nist".into(),
            crqc_year: 2033,
            migration_years: 3,
            shelf_life: 5,
            assets: Vec::new(),
            custom_profile: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetClass {
    pub name: String,
    /// Glob matched against finding paths or endpoints.
    pub path: String,
    #[serde(default)]
    pub shelf_life: Option<u16>,
    /// `low`, `medium`, `high`, `critical`: shifts the score.
    #[serde(default)]
    pub criticality: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// Exit non-zero when an active finding reaches this severity.
    pub fail_on: Option<String>,
    pub ignore: Vec<IgnoreRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IgnoreRule {
    /// Rule id or prefix (`py.hashlib` matches `py.hashlib.weak`).
    pub rule: Option<String>,
    /// Glob on the finding path.
    pub path: Option<String>,
    /// Algorithm id (`sha1`, `rsa`).
    pub algorithm: Option<String>,
    pub reason: Option<String>,
    /// Expiry date (YYYY-MM-DD) after which the exception no longer applies.
    pub until: Option<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let src =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: Config =
            toml::from_str(&src).with_context(|| format!("invalid {}", path.display()))?;
        cfg.validate()
            .with_context(|| format!("invalid {}", path.display()))?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(level) = &self.policy.fail_on {
            let l = level.trim().to_ascii_lowercase();
            if l != "never" && l != "none" {
                l.parse::<crate::model::Severity>()
                    .map_err(|e| anyhow::anyhow!("policy.fail_on: {e}"))?;
            }
        }
        Ok(())
    }

    /// Finds `.pqtools.toml` in `start` or its parents, up to the root of the
    /// enclosing work tree (the nearest directory holding `.git`, `.hg` or
    /// `.svn`). Outside a work tree only `start` itself is checked, so a file
    /// left in a shared parent directory (`/tmp`, a CI workspace, `/`) is never
    /// picked up.
    pub fn discover(start: &Path) -> Option<PathBuf> {
        let start = if start.is_file() {
            match start.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            }
        } else {
            start
        };
        let start = std::fs::canonicalize(start).ok()?;
        let in_work_tree = start.ancestors().any(is_work_tree_root);
        for dir in start.ancestors() {
            let cand = dir.join(FILE_NAME);
            if cand.is_file() {
                return Some(cand);
            }
            if !in_work_tree || is_work_tree_root(dir) {
                return None;
            }
        }
        None
    }
}

/// A version-control work tree root (`.git` may be a directory or, for
/// worktrees and submodules, a file).
fn is_work_tree_root(dir: &Path) -> bool {
    [".git", ".hg", ".svn"].iter().any(|m| dir.join(m).exists())
}

/// Template written by `pqtools init`.
pub const TEMPLATE: &str = r#"# pqtools configuration — https://github.com/akaytarik/PostQuantumTools

[scan]
# exclude = ["docs/**", "**/*.generated.*"]
# include_vendored = false
# max_file_size_mb = 5
# rules = ["./pqtools-rules"]   # extra rule packs

[risk]
# Compliance profile: nist, cnsa2, eu, us-federal, uk, au, ca, bsi, anssi, pci, tr
# or "custom" with the [risk.custom_profile] section below
profile = "nist"
# Mosca's theorem: data is at risk when  shelf_life + migration_years > crqc_year - this year
crqc_year = 2033
migration_years = 3
shelf_life = 5

# Classify data by path to raise or lower risk
# [[risk.assets]]
# name = "Payments"
# path = "services/payments/**"
# shelf_life = 10
# criticality = "critical"

# Your own deadlines and minimum strengths (select with profile = "custom");
# every field left out comes from `base`.
# [risk.custom_profile]
# base = "nist"
# name = "Acme Bank PQC policy"
# kex_deadline = "2029-12-31"         # harvest-now-decrypt-later exposed key exchange
# signature_deadline = "2031-12-31"
# final_deadline = "2033-12-31"
# min_aes_bits = 256                  # 128 | 192 | 256
# min_hash_bits = 384                 # 224 | 256 | 384 | 512
# min_mlkem = 1024                    # 512 | 768 | 1024
# min_mldsa = 87                      # 44 | 65 | 87
# hybrid_required = true              # stand-alone ML-KEM / ML-DSA fall short

[policy]
# Fail CI when a finding reaches this severity: critical, high, medium, low
# fail_on = "high"

[probe]
# Endpoints probed by `pqtools probe` and `pqtools scan --probe-config` (a plain
# scan never contacts them) — only systems you own or are authorised to test.
# smtp://, imap://, pop3://, ftp://, postgres:// and ldap:// targets use STARTTLS.
# tls = ["www.example.com", "smtp://mail.example.com"]
# ssh = ["git.example.com:22"]
# timeout = 8

# [[policy.ignore]]
# rule = "py.hashlib.weak"
# path = "tests/**"
# reason = "non-security checksum in tests"
# until = "2027-06-30"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_stops_at_the_work_tree_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // A stray file above the repository is never used.
        std::fs::write(root.join(FILE_NAME), "").unwrap();
        let repo = root.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("src/deep")).unwrap();
        assert_eq!(Config::discover(&repo.join("src/deep")), None);
        // Inside the work tree the search walks up to its root.
        std::fs::write(repo.join(FILE_NAME), "").unwrap();
        let found = Config::discover(&repo.join("src/deep")).unwrap();
        assert_eq!(found, repo.canonicalize().unwrap().join(FILE_NAME));
        std::fs::write(repo.join("src/deep/a.py"), "x = 1\n").unwrap();
        assert_eq!(
            Config::discover(&repo.join("src/deep/a.py")).unwrap(),
            found
        );
        // Outside a work tree only the start directory counts.
        let plain = root.join("plain/sub");
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::write(root.join("plain").join(FILE_NAME), "").unwrap();
        assert_eq!(Config::discover(&plain), None);
        assert!(Config::discover(&root.join("plain")).is_some());
    }

    #[test]
    fn template_parses() {
        let c: Config = toml::from_str(TEMPLATE).unwrap();
        assert_eq!(c.risk.profile, "nist");
        assert!(c.probe.tls.is_empty() && c.probe.ssh.is_empty());
        let c: Config = toml::from_str(
            "[probe]\ntls = [\"example.com\", \"smtp://mail.example.com\"]\nssh = [\"h:2222\"]\ntimeout = 3\n",
        )
        .unwrap();
        assert_eq!(c.probe.tls.len(), 2);
        assert_eq!(c.probe.ssh, ["h:2222"]);
        assert_eq!(c.probe.timeout, Some(3));
        assert!(toml::from_str::<Config>("[probe]\nhosts = []\n").is_err());
        assert_eq!(c.scan.max_file_size_mb, 5);

        let dir = tempfile::tempdir().unwrap();
        let ok_path = dir.path().join("ok.toml");
        std::fs::write(&ok_path, "[policy]\nfail_on = \"HIGH\"\n").unwrap();
        assert!(Config::load(&ok_path).is_ok());

        let bad_path = dir.path().join("bad.toml");
        std::fs::write(&bad_path, "[policy]\nfail_on = \"bogus\"\n").unwrap();
        assert!(Config::load(&bad_path).is_err());
    }
}
