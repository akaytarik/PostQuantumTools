//! Risk engine: scores findings, applies compliance profiles, Mosca's theorem and
//! policy, and computes the post-quantum readiness summary.

use crate::config::{Config, IgnoreRule};
use crate::i18n::Lang;
use crate::kb::profiles::{self, Profile};
use crate::model::{
    Category, Confidence, Dimension, Finding, Primitive, QuantumStatus, RiskSettings, ScanReport,
    Severity, Summary,
};
use globset::{Glob, GlobMatcher};
use std::collections::BTreeMap;
use time::Date;
use time::macros::format_description;

/// Today's date (overridable with `PQTOOLS_TODAY=YYYY-MM-DD` for reproducible reports).
pub fn today() -> Date {
    std::env::var("PQTOOLS_TODAY")
        .ok()
        .and_then(|s| parse_date(&s))
        .unwrap_or_else(|| time::OffsetDateTime::now_utc().date())
}

pub fn parse_date(s: &str) -> Option<Date> {
    Date::parse(s.trim(), format_description!("[year]-[month]-[day]")).ok()
}

pub fn fmt_date(d: Date) -> String {
    d.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

/// Mosca's inequality: data encrypted today is at risk if `x + y > z`
/// (shelf life + migration time > years until a CRQC exists).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mosca {
    pub shelf_life: u16,
    pub migration_years: u16,
    pub years_to_crqc: i32,
}

impl Mosca {
    pub fn new(shelf_life: u16, migration_years: u16, crqc_year: u16, today: Date) -> Self {
        Mosca {
            shelf_life,
            migration_years,
            years_to_crqc: crqc_year as i32 - today.year(),
        }
    }

    pub fn exposed(&self) -> bool {
        (self.shelf_life as i32 + self.migration_years as i32) > self.years_to_crqc
    }

    /// Years of exposure (positive = at risk).
    pub fn margin(&self) -> i32 {
        self.shelf_life as i32 + self.migration_years as i32 - self.years_to_crqc
    }
}

struct AssetMatcher {
    name: String,
    glob: GlobMatcher,
    shelf_life: Option<u16>,
    criticality: i32,
}

struct IgnoreMatcher {
    rule: Option<String>,
    path: Option<GlobMatcher>,
    algorithm: Option<String>,
    reason: String,
    active: bool,
}

/// Configured risk engine.
pub struct Engine {
    pub profile: &'static Profile,
    pub config: Config,
    pub today: Date,
    pub lang: Lang,
    /// Keep `policy:` suppressions already present in a loaded report instead
    /// of re-deriving them from this engine's (possibly default) policy.
    pub keep_policy: bool,
    assets: Vec<AssetMatcher>,
    ignores: Vec<IgnoreMatcher>,
}

fn criticality_shift(c: Option<&str>) -> i32 {
    match c.map(|s| s.to_ascii_lowercase()) {
        Some(s) if s == "critical" => 12,
        Some(s) if s == "high" => 6,
        Some(s) if s == "low" => -10,
        _ => 0,
    }
}

impl Engine {
    pub fn new(config: Config, lang: Lang) -> anyhow::Result<Self> {
        if config
            .risk
            .profile
            .trim()
            .eq_ignore_ascii_case(profiles::CUSTOM_ID)
        {
            let Some(def) = &config.risk.custom_profile else {
                anyhow::bail!(
                    "profile 'custom' needs a [risk.custom_profile] section in the configuration"
                );
            };
            profiles::register_custom(def)?;
        }
        let profile = profiles::get(&config.risk.profile).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown profile '{}' (available: {})",
                config.risk.profile,
                profiles::ids().join(", ")
            )
        })?;
        let today = today();
        let mut assets = Vec::new();
        for a in &config.risk.assets {
            assets.push(AssetMatcher {
                name: a.name.clone(),
                glob: Glob::new(&a.path)?.compile_matcher(),
                shelf_life: a.shelf_life,
                criticality: criticality_shift(a.criticality.as_deref()),
            });
        }
        let mut ignores = Vec::new();
        for IgnoreRule {
            rule,
            path,
            algorithm,
            reason,
            until,
        } in &config.policy.ignore
        {
            let active = match until.as_deref().map(parse_date) {
                Some(Some(d)) => today <= d,
                Some(None) => anyhow::bail!("invalid `until` date in policy.ignore"),
                None => true,
            };
            ignores.push(IgnoreMatcher {
                rule: rule.clone(),
                path: path
                    .as_deref()
                    .map(|p| Glob::new(p).map(|g| g.compile_matcher()))
                    .transpose()?,
                algorithm: algorithm.clone(),
                reason: reason.clone().unwrap_or_else(|| "policy".into()),
                active,
            });
        }
        Ok(Engine {
            profile,
            config,
            today,
            lang,
            keep_policy: false,
            assets,
            ignores,
        })
    }

    fn asset_for(&self, f: &Finding) -> Option<&AssetMatcher> {
        let key = f
            .location
            .path
            .as_deref()
            .or(f.location.endpoint.as_deref())?;
        self.assets.iter().find(|a| a.glob.is_match(key))
    }

    /// Profile-specific strength requirements (e.g. CNSA 2.0 requires AES-256, ML-KEM-1024).
    fn profile_status(&self, f: &Finding) -> Option<(QuantumStatus, String)> {
        if f.status == QuantumStatus::Broken {
            return None;
        }
        let p = self.profile;
        let param_num = || f.algorithm.param.as_deref().and_then(last_number);
        let (status, need) = match f.algorithm.id.as_str() {
            "aes" => match f.algorithm.bits {
                Some(b) if b < p.min_aes_bits => {
                    (QuantumStatus::Weak, format!("AES-{}", p.min_aes_bits))
                }
                _ => return None,
            },
            "sha2" | "sha3" => {
                let is_xof = f.algorithm.param.as_deref().is_some_and(|s| {
                    let lower = s.to_ascii_lowercase();
                    lower.starts_with("shake") || lower.starts_with("kmac")
                });
                let bits = if is_xof {
                    match param_num() {
                        Some(128) => Some(256),
                        Some(256) => Some(512),
                        other => other,
                    }
                } else {
                    f.algorithm.bits.or_else(param_num)
                };
                match bits {
                    Some(b) if b < p.min_hash_bits && b >= 224 => {
                        (QuantumStatus::Weak, format!("SHA-{}", p.min_hash_bits))
                    }
                    _ => return None,
                }
            }
            "ml-kem" => match param_num() {
                Some(n) if n < p.min_mlkem => {
                    (QuantumStatus::Weak, format!("ML-KEM-{}", p.min_mlkem))
                }
                _ if p.hybrid_required => (
                    QuantumStatus::Weak,
                    format!(
                        "X25519MLKEM768 / SecP384r1MLKEM1024 ({})",
                        p.id.to_uppercase()
                    ),
                ),
                _ => return None,
            },
            // Hybrid KEMs carry the strength of their ML-KEM component.
            id if hybrid_mlkem_level(id, f.algorithm.param.as_deref()).is_some() => {
                match hybrid_mlkem_level(id, f.algorithm.param.as_deref()) {
                    Some(n) if n < p.min_mlkem => (
                        QuantumStatus::Weak,
                        format!("ML-KEM-{} (SecP384r1MLKEM1024)", p.min_mlkem),
                    ),
                    _ => return None,
                }
            }
            // Streamlined NTRU Prime is not a NIST-standardised KEM: profiles that
            // demand ML-KEM-1024 (CNSA 2.0, ASD ISM) do not accept it.
            "sntrup761x25519-sha512" if p.min_mlkem >= 1024 => (
                QuantumStatus::Weak,
                format!("ML-KEM-{} (mlkem1024nistp384-sha384)", p.min_mlkem),
            ),
            "ml-dsa" => match param_num() {
                Some(n) if n < p.min_mldsa => {
                    (QuantumStatus::Weak, format!("ML-DSA-{}", p.min_mldsa))
                }
                _ if p.hybrid_required => (
                    QuantumStatus::Weak,
                    format!("composite ML-DSA-{} ({})", p.min_mldsa, p.id.to_uppercase()),
                ),
                _ => return None,
            },
            "composite-ml-dsa" => match param_num() {
                Some(n) if n < p.min_mldsa => (
                    QuantumStatus::Weak,
                    format!("composite ML-DSA-{}", p.min_mldsa),
                ),
                _ => return None,
            },
            _ => return None,
        };
        Some((status, need))
    }

    fn deadline(&self, f: &Finding) -> Option<String> {
        if !f.status.needs_action() {
            return None;
        }
        if f.status == QuantumStatus::Broken {
            return Some(fmt_date(self.today));
        }
        let p = self.profile;
        Some(
            if f.primitive.is_key_establishment() || f.hndl {
                p.kex_deadline
            } else if f.primitive == Primitive::Signature {
                p.signature_deadline
            } else {
                p.final_deadline
            }
            .to_string(),
        )
    }

    /// Risk score 0-100 for one finding.
    pub fn score(&self, f: &Finding, mosca: Option<Mosca>, asset_shift: i32) -> u8 {
        let base: i32 = match f.status {
            QuantumStatus::Broken => match f.primitive {
                Primitive::Hash
                | Primitive::BlockCipher
                | Primitive::StreamCipher
                | Primitive::Mac => 58,
                Primitive::Protocol => 70,
                _ => 88,
            },
            QuantumStatus::Vulnerable => {
                if f.hndl {
                    70
                } else if f.primitive == Primitive::Signature {
                    50
                } else {
                    58
                }
            }
            QuantumStatus::Weak => 25,
            QuantumStatus::Unknown => 15,
            QuantumStatus::Hybrid | QuantumStatus::Safe => return 0,
        };
        let mut s = base;
        match f.category {
            Category::Network => s += 12,
            Category::Config | Category::Infrastructure => s += 6,
            Category::Dependency => s -= 30,
            _ => {}
        }
        if f.context.get("ca").is_some_and(|v| v == "true") {
            s += 10;
        }
        if f.context
            .get("expires_after_deadline")
            .is_some_and(|v| v == "true")
        {
            s += 8;
        }
        if f.context.get("test").is_some_and(|v| v == "true") {
            s -= 25;
        }
        match f.confidence {
            Confidence::Low => s -= 15,
            Confidence::Medium => s -= 5,
            Confidence::High => {}
        }
        if f.hndl && mosca.is_some_and(|m| m.exposed()) {
            s += 8;
        }
        s += asset_shift;
        s.clamp(1, 100) as u8
    }

    fn ignored(&self, f: &Finding) -> Option<String> {
        for ig in self.ignores.iter().filter(|i| i.active) {
            if let Some(r) = &ig.rule
                && !(f.rule_id == *r
                    || f.rule_id
                        .strip_prefix(r.as_str())
                        .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('#')))
            {
                continue;
            }
            if let Some(g) = &ig.path {
                let key = f
                    .location
                    .path
                    .as_deref()
                    .or(f.location.endpoint.as_deref())
                    .unwrap_or("");
                if !g.is_match(key) {
                    continue;
                }
            }
            if let Some(a) = &ig.algorithm
                && !a.eq_ignore_ascii_case(&f.algorithm.id)
            {
                continue;
            }
            if ig.rule.is_none() && ig.path.is_none() && ig.algorithm.is_none() {
                continue;
            }
            return Some(format!("policy: {}", ig.reason));
        }
        None
    }

    /// Scores, annotates and summarises a report in place.
    pub fn assess(&self, report: &mut ScanReport) {
        let r = &self.config.risk;
        for f in report.findings.iter_mut() {
            // Re-assessment: undo what an earlier profile and policy changed.
            if let Some(orig) = f.context.remove(STATUS_BEFORE_PROFILE)
                && let Ok(st) = orig.parse()
            {
                f.status = st;
            }
            f.context.remove("profile_requires");
            // Annotations derived from the previous profile, deadline, asset
            // classes and risk settings are recomputed below.
            for k in DERIVED_CONTEXT {
                f.context.remove(*k);
            }
            if !self.keep_policy
                && f.suppressed
                    .as_deref()
                    .is_some_and(|s| s.starts_with("policy:"))
            {
                f.suppressed = None;
            }
            if let Some((st, need)) = self.profile_status(f) {
                f.context
                    .insert(STATUS_BEFORE_PROFILE.into(), f.status.as_str().into());
                f.status = st;
                f.context.insert("profile_requires".into(), need);
            }
            let asset = self.asset_for(f);
            let shelf = asset.and_then(|a| a.shelf_life).unwrap_or(r.shelf_life);
            let mosca = Mosca::new(shelf, r.migration_years, r.crqc_year, self.today);
            if let Some(a) = asset {
                f.context.insert("asset_class".into(), a.name.clone());
            }
            if f.hndl {
                f.context
                    .insert("mosca_margin_years".into(), mosca.margin().to_string());
                f.context
                    .insert("shelf_life_years".into(), shelf.to_string());
            }
            f.score = self.score(f, Some(mosca), asset.map(|a| a.criticality).unwrap_or(0));
            f.severity = if f.status.needs_action() {
                Severity::from_score(f.score)
            } else {
                Severity::Info
            };
            f.deadline = self.deadline(f);
            // Certificates that outlive the migration deadline need re-issuance before expiry.
            if let (Some(na), Some(dl)) = (f.context.get("not_after").cloned(), f.deadline.clone())
                && f.status.needs_action()
                && na > dl
                && !f.context.contains_key("expires_after_deadline")
            {
                f.context
                    .insert("expires_after_deadline".into(), "true".into());
                f.score = (f.score as u16 + 8).min(100) as u8;
                f.severity = Severity::from_score(f.score);
            }
            if f.suppressed.is_none() {
                f.suppressed = self.ignored(f);
            }
        }
        report.findings.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| cmp_location(&a.location, &b.location))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        report.scan.profile = self.profile.id.to_string();
        report.scan.lang = self.lang.code().to_string();
        report.scan.risk = Some(RiskSettings {
            profile: self.profile.id.to_string(),
            crqc_year: r.crqc_year,
            migration_years: r.migration_years,
            shelf_life: r.shelf_life,
            custom_profile: (self.profile.id == profiles::CUSTOM_ID)
                .then(|| r.custom_profile.clone())
                .flatten(),
        });
        report.summary = summarize(report, self);
    }

    /// Highest active severity, for `--fail-on`.
    pub fn max_severity(report: &ScanReport) -> Option<Severity> {
        report
            .active_findings()
            .filter(|f| f.status.needs_action())
            .map(|f| f.severity)
            .max()
    }
}

fn cmp_location(a: &crate::model::Location, b: &crate::model::Location) -> std::cmp::Ordering {
    (a.endpoint.as_deref(), a.path.as_deref(), a.line, a.column).cmp(&(
        b.endpoint.as_deref(),
        b.path.as_deref(),
        b.line,
        b.column,
    ))
}

/// Context key holding a finding's status before a profile raised it to weak.
const STATUS_BEFORE_PROFILE: &str = "status_before_profile";

/// Context keys that [`Engine::assess`] derives from the profile, deadline,
/// asset classes and risk settings; cleared before every (re-)assessment so a
/// report re-scored under another profile carries no stale annotation.
const DERIVED_CONTEXT: &[&str] = &[
    "expires_after_deadline",
    "asset_class",
    "mosca_margin_years",
    "shelf_life_years",
];

/// The last run of digits in a parameter (`SHA3-256` → 256, `ML-KEM-768` → 768).
fn last_number(s: &str) -> Option<u32> {
    let end = s.rfind(|c: char| c.is_ascii_digit())? + 1;
    let start = s[..end]
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .len();
    s[start..end].parse().ok()
}

/// ML-KEM parameter set inside a hybrid KEM.
fn hybrid_mlkem_level(id: &str, param: Option<&str>) -> Option<u32> {
    match id {
        "x25519mlkem768"
        | "secp256r1mlkem768"
        | "mlkem768x25519-sha256"
        | "x-wing"
        | "x25519kyber768" => Some(768),
        "secp384r1mlkem1024" => Some(1024),
        "composite-ml-kem" => param.and_then(last_number).or(Some(768)),
        _ => None,
    }
}

pub const DIMENSIONS: &[(&str, u8)] = &[
    ("key-exchange", 35),
    ("signatures", 20),
    ("hygiene", 20),
    ("symmetric", 10),
    ("network", 15),
];

/// Readiness dimensions a finding counts in.
///
/// Network rule: when the report has probed endpoints, each reachable endpoint
/// counts once in the network dimension and the findings that describe those
/// endpoints count only in their primitive's dimension (no double counting).
/// Without endpoints, network findings count in the network dimension.
fn dimension_of(f: &Finding, has_endpoints: bool) -> Vec<&'static str> {
    let mut v = Vec::new();
    if f.category == Category::Network && !has_endpoints {
        v.push("network");
    }
    // Key generation / loading of RSA, DH, EC keys establishes keys as often as
    // it signs: it counts as key exchange even when classically broken.
    let asymmetric_key = matches!(
        f.algorithm.id.as_str(),
        "rsa" | "dh" | "ecdh" | "ecc" | "elgamal" | "sm2" | "x25519" | "x448"
    );
    match f.primitive {
        p if p.is_key_establishment() => v.push("key-exchange"),
        Primitive::Signature => v.push("signatures"),
        Primitive::BlockCipher
        | Primitive::StreamCipher
        | Primitive::Ae
        | Primitive::Mac
        | Primitive::Hash
        | Primitive::Kdf => v.push("symmetric"),
        Primitive::Unknown if asymmetric_key || f.status != QuantumStatus::Broken => {
            v.push("key-exchange")
        }
        _ => {}
    }
    v.push("hygiene");
    v
}

fn is_ready(dim: &str, f: &Finding) -> bool {
    match dim {
        "hygiene" => f.status != QuantumStatus::Broken,
        _ => !f.status.needs_action(),
    }
}

fn grade(score: u8) -> &'static str {
    match score {
        85.. => "A",
        70..=84 => "B",
        55..=69 => "C",
        40..=54 => "D",
        25..=39 => "E",
        _ => "F",
    }
}

#[derive(Default, Clone, Copy)]
struct DimCounts {
    w_total: f64,
    w_ready: f64,
    total: usize,
    ready: usize,
}

/// Computes the summary block.
pub fn summarize(report: &ScanReport, engine: &Engine) -> Summary {
    let mut s = Summary {
        total_findings: report.findings.len(),
        ..Default::default()
    };
    s.suppressed = report.findings.iter().filter(|f| f.is_suppressed()).count();
    let mut dims: BTreeMap<&str, DimCounts> = BTreeMap::new();
    let mut next_deadline: Option<String> = None;
    let has_endpoints = report.endpoints.iter().any(|e| e.reachable);
    for f in &report.findings {
        // Baseline-suppressed findings are still real debt: they count towards
        // readiness but not towards the active totals or --fail-on.
        let baseline = f.suppressed.as_deref() == Some("baseline");
        if f.is_suppressed() && !baseline {
            continue;
        }
        if !baseline {
            count_active(&mut s, f, &mut next_deadline);
        }
        readiness_weight(&mut dims, f, has_endpoints);
    }
    finish_summary(s, dims, next_deadline, report, engine)
}

fn count_active(s: &mut Summary, f: &Finding, next_deadline: &mut Option<String>) {
    *s.by_severity.entry(f.severity.as_str().into()).or_default() += 1;
    *s.by_status.entry(f.status.as_str().into()).or_default() += 1;
    *s.by_category.entry(f.category.as_str().into()).or_default() += 1;
    if f.status.needs_action() {
        *s.by_algorithm.entry(f.algorithm.name.clone()).or_default() += 1;
        if let Some(d) = &f.deadline
            && next_deadline.as_ref().is_none_or(|n| d < n)
        {
            *next_deadline = Some(d.clone());
        }
    }
    if f.hndl {
        s.hndl_exposed += 1;
    }
}

fn readiness_weight(
    dims: &mut BTreeMap<&'static str, DimCounts>,
    f: &Finding,
    has_endpoints: bool,
) {
    // Test code and low-confidence matches weigh less.
    let mut w = 1.0;
    if f.context.get("test").is_some_and(|v| v == "true") {
        w *= 0.25;
    }
    if f.confidence == Confidence::Low {
        w *= 0.5;
    }
    // Broken findings weigh more.
    if f.status == QuantumStatus::Broken {
        w *= 2.0;
    }
    for d in dimension_of(f, has_endpoints) {
        let e = dims.entry(d).or_default();
        e.w_total += w;
        e.total += 1;
        if is_ready(d, f) {
            e.w_ready += w;
            e.ready += 1;
        }
    }
}

/// Readiness score (0-100), grade and dimensions of a report's findings and
/// endpoints, exactly as [`summarize`] computes them. Used on its own to
/// project the score of a report in which planned work is marked as done.
pub fn readiness(report: &ScanReport) -> (u8, &'static str, Vec<Dimension>) {
    let mut dims: BTreeMap<&str, DimCounts> = BTreeMap::new();
    let has_endpoints = report.endpoints.iter().any(|e| e.reachable);
    for f in &report.findings {
        let baseline = f.suppressed.as_deref() == Some("baseline");
        if f.is_suppressed() && !baseline {
            continue;
        }
        readiness_weight(&mut dims, f, has_endpoints);
    }
    score_dimensions(dims, report)
}

fn score_dimensions(
    mut dims: BTreeMap<&'static str, DimCounts>,
    report: &ScanReport,
) -> (u8, &'static str, Vec<Dimension>) {
    // Endpoints count towards the network dimension.
    for ep in report.endpoints.iter().filter(|e| e.reachable) {
        let e = dims.entry("network").or_default();
        e.w_total += 1.0;
        e.total += 1;
        if ep.pq_ready {
            e.w_ready += 1.0;
            e.ready += 1;
        }
    }
    let mut weighted = 0.0;
    let mut weights = 0.0;
    let mut out = Vec::new();
    for (id, weight) in DIMENSIONS {
        let c = dims.get(id).copied().unwrap_or_default();
        let score = (c.w_total > 0.0).then(|| ((c.w_ready / c.w_total) * 100.0).round() as u8);
        if let Some(sc) = score {
            weighted += sc as f64 * *weight as f64;
            weights += *weight as f64;
        }
        out.push(Dimension {
            id: id.to_string(),
            score,
            weight: *weight,
            total: c.total,
            ready: c.ready,
        });
    }
    let score = if weights > 0.0 {
        (weighted / weights).round() as u8
    } else {
        100
    };
    (score, grade(score), out)
}

fn finish_summary(
    mut s: Summary,
    dims: BTreeMap<&'static str, DimCounts>,
    next_deadline: Option<String>,
    report: &ScanReport,
    engine: &Engine,
) -> Summary {
    let (score, grade, dimensions) = score_dimensions(dims, report);
    s.dimensions = dimensions;
    s.readiness_score = score;
    s.grade = grade.to_string();
    s.next_deadline = next_deadline.or_else(|| {
        let p = engine.profile;
        (s.by_status.get("vulnerable").copied().unwrap_or(0) > 0)
            .then(|| p.kex_deadline.to_string())
    });
    s.by_owner = crate::owners::loads(&report.findings);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::kb;
    use crate::model::{Location, Operation};
    use crate::scan::finding::{Draft, finish};

    fn finding(
        alg: &str,
        param: Option<&str>,
        bits: Option<u32>,
        op: Operation,
        cat: Category,
    ) -> Finding {
        let a = kb().algorithm_ref(alg, param, bits);
        let mut d = Draft::new("t", cat, a, op);
        d.location = Location {
            path: Some("src/a.py".into()),
            line: Some(1),
            ..Default::default()
        };
        finish(d, Lang::En)
    }

    fn engine(profile: &str) -> Engine {
        let mut c = Config::default();
        c.risk.profile = profile.into();
        Engine::new(c, Lang::En).unwrap()
    }

    #[test]
    fn mosca() {
        let d = parse_date("2026-12-08").unwrap();
        let m = Mosca::new(5, 3, 2033, d);
        assert_eq!(m.years_to_crqc, 7);
        assert!(m.exposed());
        assert!(!Mosca::new(2, 3, 2033, d).exposed());
    }

    #[test]
    fn scores_and_profiles() {
        let e = engine("nist");
        let mut r = ScanReport::new();
        r.findings.push(finding(
            "rsa",
            None,
            Some(1024),
            Operation::Keygen,
            Category::Code,
        ));
        r.findings.push(finding(
            "ecdh",
            Some("P-256"),
            None,
            Operation::KeyAgreement,
            Category::Config,
        ));
        r.findings.push(finding(
            "ml-kem",
            Some("768"),
            None,
            Operation::Encapsulate,
            Category::Code,
        ));
        r.findings.push(finding(
            "aes",
            Some("128"),
            None,
            Operation::Cipher,
            Category::Code,
        ));
        e.assess(&mut r);
        let by = |id: &str| r.findings.iter().find(|f| f.algorithm.id == id).unwrap();
        assert_eq!(by("rsa").severity, Severity::Critical);
        assert!(by("ecdh").hndl);
        assert!(by("ecdh").severity >= Severity::High);
        assert_eq!(by("ml-kem").severity, Severity::Info);
        assert_eq!(by("aes").status, QuantumStatus::Safe);
        assert!(r.summary.readiness_score < 70);

        let e = engine("cnsa2");
        e.assess(&mut r);
        let by = |id: &str| r.findings.iter().find(|f| f.algorithm.id == id).unwrap();
        assert_eq!(by("ml-kem").status, QuantumStatus::Weak);
        assert_eq!(by("aes").status, QuantumStatus::Weak);
    }

    #[test]
    fn hybrid_groups_follow_the_profile_mlkem_minimum() {
        let mut r = ScanReport::new();
        for id in [
            "x25519mlkem768",
            "secp384r1mlkem1024",
            "x-wing",
            "sntrup761x25519-sha512",
        ] {
            r.findings.push(finding(
                id,
                None,
                None,
                Operation::Negotiation,
                Category::Config,
            ));
        }
        engine("nist").assess(&mut r);
        assert!(r.findings.iter().all(|f| f.status == QuantumStatus::Hybrid));
        engine("cnsa2").assess(&mut r);
        fn st(r: &ScanReport, id: &str) -> QuantumStatus {
            r.findings
                .iter()
                .find(|f| f.algorithm.id == id)
                .unwrap()
                .status
        }
        assert_eq!(st(&r, "x25519mlkem768"), QuantumStatus::Weak);
        assert_eq!(st(&r, "x-wing"), QuantumStatus::Weak);
        assert_eq!(st(&r, "secp384r1mlkem1024"), QuantumStatus::Hybrid);
        // sntrup761 is not ML-KEM: fine for NIST, a warning under CNSA 2.0.
        assert_eq!(st(&r, "sntrup761x25519-sha512"), QuantumStatus::Weak);
        // Re-assessing with a laxer profile restores the original status.
        engine("nist").assess(&mut r);
        assert_eq!(st(&r, "x25519mlkem768"), QuantumStatus::Hybrid);
        assert_eq!(st(&r, "sntrup761x25519-sha512"), QuantumStatus::Hybrid);
        assert!(
            r.findings
                .iter()
                .all(|f| !f.context.contains_key("profile_requires"))
        );
        let risk = r.scan.risk.as_ref().unwrap();
        assert_eq!(risk.profile, "nist");
        assert_eq!(risk.crqc_year, Config::default().risk.crqc_year);
    }

    #[test]
    fn parameter_numbers_and_sha3() {
        assert_eq!(last_number("SHA3-256"), Some(256));
        assert_eq!(last_number("ML-KEM-768"), Some(768));
        assert_eq!(last_number("shake"), None);
        let mut r = ScanReport::new();
        r.findings.push(finding(
            "sha3",
            Some("SHA3-256"),
            None,
            Operation::Digest,
            Category::Code,
        ));
        engine("cnsa2").assess(&mut r);
        assert_eq!(r.findings[0].status, QuantumStatus::Weak);
        assert_eq!(
            r.findings[0]
                .context
                .get("profile_requires")
                .map(String::as_str),
            Some("SHA-384")
        );
    }

    #[test]
    fn dimensions_of_keygen_and_network_findings() {
        let rsa = finding("rsa", None, Some(1024), Operation::Keygen, Category::Code);
        assert_eq!(rsa.status, QuantumStatus::Broken);
        assert!(dimension_of(&rsa, false).contains(&"key-exchange"));
        let net = finding(
            "ecdh",
            Some("P-256"),
            None,
            Operation::Negotiation,
            Category::Network,
        );
        assert!(dimension_of(&net, false).contains(&"network"));
        assert!(!dimension_of(&net, true).contains(&"network"));
        let md5 = finding("md5", None, None, Operation::Digest, Category::Code);
        assert!(!dimension_of(&md5, false).contains(&"key-exchange"));
    }

    #[test]
    fn policy_ignore() {
        let mut c = Config::default();
        c.policy.ignore.push(IgnoreRule {
            rule: Some("t".into()),
            path: Some("src/**".into()),
            ..Default::default()
        });
        let e = Engine::new(c, Lang::En).unwrap();
        let mut r = ScanReport::new();
        r.findings.push(finding(
            "sha1",
            None,
            None,
            Operation::Digest,
            Category::Code,
        ));
        e.assess(&mut r);
        assert!(r.findings[0].suppressed.is_some());
        assert_eq!(Engine::max_severity(&r), None);
    }

    #[test]
    fn reassessment_recomputes_certificate_deadline_annotations() {
        let mut d = Draft::new(
            "cert.public-key",
            Category::Certificate,
            kb().algorithm_ref("rsa", None, Some(2048)),
            Operation::Certificate,
        );
        d.primitive = Some(Primitive::Signature);
        d.location = Location {
            path: Some("certs/a.crt".into()),
            line: Some(1),
            ..Default::default()
        };
        d.context.insert("not_after".into(), "2031-12-07".into());
        let mut r = ScanReport::new();
        r.findings.push(finish(d, Lang::En));
        // NIST: signatures deprecated after 2030, the certificate outlives that.
        engine("nist").assess(&mut r);
        let nist_score = r.findings[0].score;
        assert_eq!(
            r.findings[0]
                .context
                .get("expires_after_deadline")
                .map(String::as_str),
            Some("true")
        );
        // EU: signatures by 2035, the certificate expires first.
        engine("eu").assess(&mut r);
        assert!(!r.findings[0].context.contains_key("expires_after_deadline"));
        assert_eq!(r.findings[0].score + 8, nist_score);
        let mut fresh = ScanReport::new();
        fresh.findings.push(r.findings[0].clone());
        engine("eu").assess(&mut fresh);
        assert_eq!(fresh.findings[0].score, r.findings[0].score);
        // And back: the flag and its weight return exactly once.
        engine("nist").assess(&mut r);
        assert_eq!(r.findings[0].score, nist_score);
    }

    #[test]
    fn empty_report_is_ready() {
        let mut r = ScanReport::new();
        engine("eu").assess(&mut r);
        assert_eq!(r.summary.readiness_score, 100);
        assert_eq!(r.summary.grade, "A");
    }
}
