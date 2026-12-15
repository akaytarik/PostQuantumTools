//! Quantum exposure model: how likely is it that what the findings protect
//! becomes readable (or must already have been replaced) while it still
//! matters?
//!
//! Mosca's theorem compares the shelf life of data plus the migration time
//! with one assumed year for a cryptographically relevant quantum computer
//! (CRQC). Nobody knows that year, so here it is a probability distribution
//! calibrated on the Global Risk Institute's Quantum Threat Timeline Report
//! 2025, in which experts rated a CRQC within 10 years "quite possible"
//! (28–49 %) and within 15 years "likely" (51–70 %).
//!
//! The arrival time is log-normal in years after the survey. Each reading of
//! the survey ranges — from the most optimistic (28 %, 51 %) to the most
//! pessimistic (49 %, 70 %) — fixes one curve; the model averages them, and
//! the two ends give the range shown in brackets. Because no CRQC exists
//! today, every probability is conditioned on that. Everything is computed by
//! numerical integration: the same report always gives the same numbers.
//!
//! Per finding, the horizon that must pass before a CRQC exists is
//! - harvest now, decrypt later: the year the finding is migrated plus the
//!   years its data must stay secret (data recorded until then can be
//!   decrypted later);
//! - anything else quantum-vulnerable: the year it is migrated (it must be
//!   gone before a CRQC can forge or decrypt with it).
//!
//! The migration year comes from the plan: its waves are done one after the
//! other, spread evenly over the configured migration time (Mosca's y).

use crate::i18n::{Lang, t, tf};
use crate::model::{QuantumStatus, ScanReport};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

/// An expert survey of the CRQC timeline.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Survey {
    pub source: &'static str,
    pub url: &'static str,
    /// When the survey's horizons start (fractional year).
    pub base: f64,
    /// `(years, lowest, highest)` probability of a CRQC within `years`.
    pub horizons: [(f64, f64, f64); 2],
}

/// The Global Risk Institute's Quantum Threat Timeline Report 2025.
pub const GRI_2025: Survey = Survey {
    source: "Global Risk Institute, Quantum Threat Timeline Report 2025",
    url: "https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/",
    base: 2026.0,
    horizons: [(10.0, 0.28, 0.49), (15.0, 0.51, 0.70)],
};

/// Readings of the survey ranges averaged by the model.
const READINGS: usize = 64;

/// Complementary error function (Numerical Recipes `erfcc`, relative error
/// below 1.2e-7).
fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.265_512_23
            + t * (1.000_023_68
                + t * (0.374_091_96
                    + t * (0.096_784_18
                        + t * (-0.186_288_06
                            + t * (0.278_868_07
                                + t * (-1.135_203_98
                                    + t * (1.488_515_87
                                        + t * (-0.822_152_23 + t * 0.170_872_77)))))))))
            .exp();
    if x >= 0.0 { r } else { 2.0 - r }
}

/// Standard normal distribution function.
fn phi(x: f64) -> f64 {
    0.5 * erfc(-x / std::f64::consts::SQRT_2)
}

/// Inverse of [`phi`] (Acklam's rational approximation, relative error below
/// 1.2e-9).
fn phi_inv(p: f64) -> f64 {
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838,
        -2.549_732_539_343_734,
        4.374_664_141_464_968,
        2.938_163_982_698_783,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996,
        3.754_408_661_907_416,
    ];
    let tail = |q: f64| {
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    };
    let p = p.clamp(1e-12, 1.0 - 1e-12);
    if p < 0.024_25 {
        tail((-2.0 * p.ln()).sqrt())
    } else if p > 1.0 - 0.024_25 {
        -tail((-2.0 * (1.0 - p).ln()).sqrt())
    } else {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    }
}

impl Survey {
    /// Checks that the horizons describe a growing probability.
    pub fn validate(&self) -> anyhow::Result<()> {
        let [(h1, l1, u1), (h2, l2, u2)] = self.horizons;
        let ok = h1 > 0.0
            && h2 > h1
            && [l1, u1, l2, u2].iter().all(|p| *p > 0.0 && *p < 1.0)
            && l1 <= u1
            && l2 <= u2
            && l2 > l1
            && u2 > u1;
        anyhow::ensure!(
            ok,
            "survey ranges must be probabilities between 0 and 100 % that grow with the horizon"
        );
        Ok(())
    }

    /// Log-normal `(μ, σ)` of the years after `base` for one reading of the
    /// ranges (`u` = 0: lowest probabilities, 1: highest).
    fn lognormal(&self, u: f64) -> (f64, f64) {
        let [(h1, l1, u1), (h2, l2, u2)] = self.horizons;
        let z1 = phi_inv(l1 + u * (u1 - l1));
        let z2 = phi_inv(l2 + u * (u2 - l2));
        let sigma = (h2.ln() - h1.ln()) / (z2 - z1).max(1e-6);
        (h1.ln() - sigma * z1, sigma)
    }

    /// Probability of a CRQC by `year` under one reading.
    fn cdf(&self, year: f64, u: f64) -> f64 {
        let dt = year - self.base;
        if dt <= 0.0 {
            return 0.0;
        }
        let (mu, sigma) = self.lognormal(u);
        phi((dt.ln() - mu) / sigma)
    }
}

/// A probability with the range of survey readings around it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Band {
    /// Most optimistic reading of the survey.
    pub low: f64,
    /// Average over all readings.
    pub mid: f64,
    /// Most pessimistic reading.
    pub high: f64,
}

/// The CRQC timeline as seen from `today`.
#[derive(Debug, Clone, Copy)]
pub struct Model {
    pub survey: Survey,
    /// Fractional year.
    pub today: f64,
}

impl Model {
    pub fn new(survey: Survey, today: time::Date) -> Self {
        let days = if time::util::is_leap_year(today.year()) {
            366.0
        } else {
            365.0
        };
        Model {
            survey,
            today: today.year() as f64 + (today.ordinal() as f64 - 1.0) / days,
        }
    }

    /// Probability that a CRQC exists by `year` (fractional), given that none
    /// exists today.
    pub fn by(&self, year: f64) -> Band {
        if year <= self.today {
            return Band {
                low: 0.0,
                mid: 0.0,
                high: 0.0,
            };
        }
        let cond = |f: f64, f0: f64| {
            if f0 >= 1.0 {
                1.0
            } else {
                ((f - f0) / (1.0 - f0)).clamp(0.0, 1.0)
            }
        };
        let s = &self.survey;
        let (mut f, mut f0) = (0.0, 0.0);
        for i in 0..READINGS {
            let u = (i as f64 + 0.5) / READINGS as f64;
            f += s.cdf(year, u);
            f0 += s.cdf(self.today, u);
        }
        let n = READINGS as f64;
        let lo = cond(s.cdf(year, 0.0), s.cdf(self.today, 0.0));
        let mid = cond(f / n, f0 / n);
        let hi = cond(s.cdf(year, 1.0), s.cdf(self.today, 1.0));
        Band {
            low: lo.min(mid).min(hi),
            mid,
            high: hi.max(mid).max(lo),
        }
    }

    /// The year by which a CRQC exists with probability `p` (average reading).
    pub fn quantile(&self, p: f64) -> f64 {
        let (mut lo, mut hi) = (self.today, self.today + 300.0);
        for _ in 0..60 {
            let m = (lo + hi) / 2.0;
            if self.by(m).mid < p {
                lo = m;
            } else {
                hi = m;
            }
        }
        (lo + hi) / 2.0
    }
}

struct FastModel {
    survey: Survey,
    today: f64,
    readings: Vec<(f64, f64)>,
    f0_avg: f64,
    lo0: f64,
    min_pair: (f64, f64),
    hi0: f64,
    max_pair: (f64, f64),
    cache: BTreeMap<u64, Band>,
}

impl FastModel {
    fn new(model: &Model) -> Self {
        let s = &model.survey;
        let dt0 = model.today - s.base;
        let cdf_pair = |mu: f64, sigma: f64| {
            if dt0 <= 0.0 {
                0.0
            } else {
                phi((dt0.ln() - mu) / sigma)
            }
        };
        let mut readings = Vec::with_capacity(READINGS);
        let mut f0_sum = 0.0;
        for i in 0..READINGS {
            let u = (i as f64 + 0.5) / READINGS as f64;
            let pair = s.lognormal(u);
            f0_sum += cdf_pair(pair.0, pair.1);
            readings.push(pair);
        }
        let min_pair = s.lognormal(0.0);
        let max_pair = s.lognormal(1.0);
        FastModel {
            survey: *s,
            today: model.today,
            readings,
            f0_avg: f0_sum / READINGS as f64,
            lo0: cdf_pair(min_pair.0, min_pair.1),
            min_pair,
            hi0: cdf_pair(max_pair.0, max_pair.1),
            max_pair,
            cache: BTreeMap::new(),
        }
    }

    fn by_cached(&mut self, year: f64) -> Band {
        if year <= self.today {
            return Band {
                low: 0.0,
                mid: 0.0,
                high: 0.0,
            };
        }
        let key = year.to_bits();
        if let Some(&b) = self.cache.get(&key) {
            return b;
        }
        let dt = year - self.survey.base;
        let b = if dt <= 0.0 {
            Band {
                low: 0.0,
                mid: 0.0,
                high: 0.0,
            }
        } else {
            let cond = |f: f64, f0: f64| {
                if f0 >= 1.0 {
                    1.0
                } else {
                    ((f - f0) / (1.0 - f0)).clamp(0.0, 1.0)
                }
            };
            let ln_dt = dt.ln();
            let mut f_sum = 0.0;
            for &(mu, sigma) in &self.readings {
                f_sum += phi((ln_dt - mu) / sigma);
            }
            let lo = cond(phi((ln_dt - self.min_pair.0) / self.min_pair.1), self.lo0);
            let mid = cond(f_sum / self.readings.len() as f64, self.f0_avg);
            let hi = cond(phi((ln_dt - self.max_pair.0) / self.max_pair.1), self.hi0);
            Band {
                low: lo.min(mid).min(hi),
                mid,
                high: hi.max(mid).max(lo),
            }
        };
        self.cache.insert(key, b);
        b
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Harvest now, decrypt later: data recorded until the migration can be
    /// decrypted later, as long as it must stay secret.
    Harvest,
    /// Must be replaced before a CRQC exists (signatures, keys, protocols).
    Replace,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingExposure {
    pub id: String,
    pub rule_id: String,
    pub algorithm: String,
    pub location: String,
    pub kind: Kind,
    /// Years the protected data must stay secret (harvest findings).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shelf_life: Option<u16>,
    /// Year the plan migrates the finding (fractional).
    pub migrated: f64,
    /// A CRQC before this year exposes the finding.
    pub horizon: f64,
    pub probability: Band,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owners: Option<String>,
}

/// Probability, for data that must stay secret `shelf_life` years, that it
/// becomes readable when the migration is done at the given points in time.
#[derive(Debug, Clone, Serialize)]
pub struct DelayRow {
    pub shelf_life: u16,
    /// Harvest findings with this shelf life.
    pub findings: usize,
    pub by_migration: Vec<Band>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct YearBand {
    pub year: u16,
    pub probability: Band,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficExposure {
    /// Bytes captured with classical key exchange.
    pub harvestable_bytes: u64,
    pub shelf_life: u16,
    pub probability: Band,
    pub expected_bytes: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Exposure {
    pub survey: Survey,
    pub today: String,
    /// Probability of a CRQC by the end of these years.
    pub crqc_by_year: Vec<YearBand>,
    pub median_year: f64,
    pub p10_year: f64,
    pub p90_year: f64,
    pub shelf_life: u16,
    pub migration_years: f64,
    /// Points in time (fractional years) of the delay table: now, then the
    /// end of the following years.
    pub migration_points: Vec<f64>,
    pub delay: Vec<DelayRow>,
    /// Data encrypted today with the default shelf life.
    pub today_data: Band,
    pub harvest_findings: usize,
    pub replace_findings: usize,
    pub broken_findings: usize,
    /// Expected number of harvest findings whose data becomes readable
    /// while still secret.
    pub expected_harvest: f64,
    /// Expected number of other findings still in use when a CRQC exists.
    pub expected_replace: f64,
    pub findings: Vec<FindingExposure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic: Option<TrafficExposure>,
}

/// Assumptions that override the report's risk settings.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    pub shelf_life: Option<u16>,
    pub migration_years: Option<f64>,
    pub survey: Option<Survey>,
}

/// Runs the model over a report.
pub fn analyse(report: &ScanReport, opts: Options, lang: Lang) -> Exposure {
    let plan = crate::plan::build(report, lang);
    analyse_with_plan(report, &plan, opts, lang)
}

/// Runs the model over a report using an already-built migration [`crate::plan::Plan`].
pub fn analyse_with_plan(
    report: &ScanReport,
    plan: &crate::plan::Plan,
    opts: Options,
    lang: Lang,
) -> Exposure {
    let _ = lang;
    let today = crate::risk::today();
    let survey = opts.survey.unwrap_or(GRI_2025);
    let model = Model::new(survey, today);
    let mut fast = FastModel::new(&model);
    let dflt_risk = crate::config::RiskConfig::default();
    let default_shelf = opts.shelf_life.unwrap_or_else(|| {
        report
            .scan
            .risk
            .as_ref()
            .map_or(dflt_risk.shelf_life, |r| r.shelf_life)
    });
    let migration = opts
        .migration_years
        .unwrap_or_else(|| {
            report
                .scan
                .risk
                .as_ref()
                .map_or(dflt_risk.migration_years as f64, |r| {
                    r.migration_years as f64
                })
        })
        .max(0.0);

    // When the plan migrates each finding: waves one after the other.
    let n = plan.waves.len().max(1) as f64;
    let mut done: BTreeMap<&str, f64> = BTreeMap::new();
    for (i, w) in plan.waves.iter().enumerate() {
        let at = model.today + migration * (i as f64 + 1.0) / n;
        for it in &w.items {
            for id in &it.finding_ids {
                done.insert(id.as_str(), at);
            }
        }
    }

    let year0 = today.year();
    let crqc_by_year = [2030, 2035, 2040, 2045]
        .into_iter()
        .filter(|y| *y >= year0)
        .map(|y| YearBand {
            year: y as u16,
            probability: fast.by_cached(y as f64 + 1.0),
        })
        .collect();
    let mut points = vec![model.today];
    points.extend([1, 2, 3, 5, 8].map(|d| (year0 + d) as f64 + 1.0));

    let mut findings = Vec::new();
    let mut broken = 0;
    for f in report.active_findings() {
        if f.status == QuantumStatus::Broken {
            broken += 1;
            continue;
        }
        if f.status != QuantumStatus::Vulnerable && !(f.status == QuantumStatus::Weak && f.hndl) {
            continue;
        }
        let migrated = done
            .get(f.id.as_str())
            .copied()
            .unwrap_or(model.today + migration);
        let (kind, shelf_life, horizon) = if f.hndl {
            let shelf = opts.shelf_life.unwrap_or_else(|| {
                f.context
                    .get("shelf_life_years")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(default_shelf)
            });
            (Kind::Harvest, Some(shelf), migrated + shelf as f64)
        } else {
            (Kind::Replace, None, migrated)
        };
        findings.push(FindingExposure {
            id: f.id.clone(),
            rule_id: f.rule_id.clone(),
            algorithm: f.algorithm.name.clone(),
            location: match (&f.location.path, f.location.line) {
                (Some(p), Some(l)) => format!("{p}:{l}"),
                _ => f.location.display(),
            },
            kind,
            shelf_life,
            migrated,
            horizon,
            probability: fast.by_cached(horizon),
            owners: f.context.get(crate::owners::CONTEXT_KEY).cloned(),
        });
    }
    findings.sort_by(|a, b| {
        b.probability
            .mid
            .total_cmp(&a.probability.mid)
            .then(a.location.cmp(&b.location))
    });

    let mut shelves: BTreeMap<u16, usize> = BTreeMap::new();
    for f in &findings {
        if let Some(s) = f.shelf_life {
            *shelves.entry(s).or_default() += 1;
        }
    }
    let delay = shelves
        .into_iter()
        .map(|(s, count)| DelayRow {
            shelf_life: s,
            findings: count,
            by_migration: points
                .iter()
                .map(|p| fast.by_cached(p + s as f64))
                .collect(),
        })
        .collect();
    let sum = |k: Kind| -> (usize, f64) {
        findings
            .iter()
            .filter(|f| f.kind == k)
            .fold((0, 0.0), |(n, x), f| (n + 1, x + f.probability.mid))
    };
    let (harvest_findings, expected_harvest) = sum(Kind::Harvest);
    let (replace_findings, expected_replace) = sum(Kind::Replace);
    let today_data = fast.by_cached(model.today + default_shelf as f64);
    let traffic = report
        .traffic
        .as_ref()
        .filter(|t| t.harvestable_bytes > 0)
        .map(|t| TrafficExposure {
            harvestable_bytes: t.harvestable_bytes,
            shelf_life: default_shelf,
            probability: today_data,
            expected_bytes: t.harvestable_bytes as f64 * today_data.mid,
        });
    Exposure {
        survey,
        today: crate::risk::fmt_date(today),
        crqc_by_year,
        median_year: model.quantile(0.5),
        p10_year: model.quantile(0.1),
        p90_year: model.quantile(0.9),
        shelf_life: default_shelf,
        migration_years: migration,
        migration_points: points,
        delay,
        today_data,
        harvest_findings,
        replace_findings,
        broken_findings: broken,
        expected_harvest,
        expected_replace,
        findings,
        traffic,
    }
}

/// One decimal, with the language's decimal separator (`5.5`, `5,5`).
pub fn decimal(lang: Lang, x: f64) -> String {
    let s = format!("{x:.1}");
    match lang {
        Lang::Tr => s.replace('.', ","),
        Lang::En => s,
    }
}

/// `41%`
pub fn pct(lang: Lang, p: f64) -> String {
    tf(lang, "report.pct", &[("n", &format!("{:.0}", p * 100.0))])
}

/// `35–47%`
pub fn range(lang: Lang, b: Band) -> String {
    let lo = format!("{:.0}", b.low * 100.0);
    let hi = format!("{:.0}", b.high * 100.0);
    tf(lang, "report.pct", &[("n", &format!("{lo}–{hi}"))])
}

/// `41% (35–47%)`
pub fn band(lang: Lang, b: Band) -> String {
    format!("{} ({})", pct(lang, b.mid), range(lang, b))
}

fn year(y: f64) -> String {
    format!("{}", y.floor() as i64)
}

/// Column labels of the delay table: `now`, then years.
pub fn point_labels(e: &Exposure, lang: Lang) -> Vec<String> {
    e.migration_points
        .iter()
        .enumerate()
        .map(|(i, p)| {
            if i == 0 {
                t(lang, "exposure.now")
            } else {
                year(p - 1.0)
            }
        })
        .collect()
}

/// Percentage points one year of delay adds for the most common shelf life
/// (average over the next five years).
pub fn delay_slope(e: &Exposure) -> Option<(u16, f64)> {
    let row = e.delay.iter().max_by_key(|r| (r.findings, r.shelf_life))?;
    let first = row.by_migration.first()?.mid;
    // Point 4 is the end of the year five years from now.
    let (i, last) = row.by_migration.iter().enumerate().nth(4)?;
    let years = e.migration_points[i] - e.migration_points[0];
    (years > 0.0).then(|| (row.shelf_life, (last.mid - first) * 100.0 / years))
}

/// One line for the scan report.
pub fn headline(e: &Exposure, lang: Lang) -> String {
    tf(
        lang,
        "exposure.headline",
        &[
            ("pct", &pct(lang, e.today_data.mid)),
            ("range", &range(lang, e.today_data)),
            ("years", &e.shelf_life.to_string()),
        ],
    )
}

fn survey_line(e: &Exposure, lang: Lang) -> String {
    let [(h1, l1, u1), (h2, l2, u2)] = e.survey.horizons;
    let r = |l: f64, u: f64| {
        range(
            lang,
            Band {
                low: l,
                mid: l,
                high: u,
            },
        )
    };
    tf(
        lang,
        "exposure.model",
        &[
            ("source", e.survey.source),
            ("y1", &format!("{h1:.0}")),
            ("p1", &r(l1, u1)),
            ("y2", &format!("{h2:.0}")),
            ("p2", &r(l2, u2)),
        ],
    )
}

pub const MAX_FINDINGS: usize = 10;

fn finding_detail(f: &FindingExposure, lang: Lang) -> String {
    match f.kind {
        Kind::Harvest => tf(
            lang,
            "exposure.kind_harvest",
            &[
                ("years", &f.shelf_life.unwrap_or(0).to_string()),
                ("done", &year(f.migrated)),
            ],
        ),
        Kind::Replace => tf(
            lang,
            "exposure.kind_replace",
            &[("done", &year(f.migrated))],
        ),
    }
}

fn expectations(e: &Exposure, lang: Lang) -> Vec<String> {
    let mut v = Vec::new();
    if e.harvest_findings > 0 {
        v.push(tf(
            lang,
            "exposure.expected_harvest",
            &[
                ("x", &decimal(lang, e.expected_harvest)),
                ("n", &e.harvest_findings.to_string()),
            ],
        ));
    }
    if e.replace_findings > 0 {
        v.push(tf(
            lang,
            "exposure.expected_replace",
            &[
                ("x", &decimal(lang, e.expected_replace)),
                ("n", &e.replace_findings.to_string()),
            ],
        ));
    }
    if e.broken_findings > 0 {
        v.push(tf(
            lang,
            "exposure.broken",
            &[("n", &e.broken_findings.to_string())],
        ));
    }
    if let Some(tr) = &e.traffic {
        v.push(tf(
            lang,
            "exposure.traffic",
            &[
                (
                    "bytes",
                    &crate::sniff::human_bytes(tr.harvestable_bytes, lang),
                ),
                ("years", &tr.shelf_life.to_string()),
                ("pct", &band(lang, tr.probability)),
                (
                    "expected",
                    &crate::sniff::human_bytes(tr.expected_bytes.round() as u64, lang),
                ),
            ],
        ));
    }
    v
}

pub fn render_text(e: &Exposure, lang: Lang) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}\n{}\n",
        t(lang, "exposure.title"),
        survey_line(e, lang)
    );
    let _ = writeln!(o, "{}", t(lang, "exposure.arrival"));
    let labels: Vec<String> = e
        .crqc_by_year
        .iter()
        .map(|y| tf(lang, "exposure.by_year", &[("year", &y.year.to_string())]))
        .collect();
    let w = labels.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    for (label, y) in labels.iter().zip(&e.crqc_by_year) {
        let _ = writeln!(o, "  {label:<w$}  {}", band(lang, y.probability));
    }
    let _ = writeln!(o, "  {}\n", quantiles(e, lang));
    if e.findings.is_empty() && e.traffic.is_none() {
        let _ = writeln!(o, "{}", t(lang, "exposure.none"));
        for line in expectations(e, lang) {
            let _ = writeln!(o, "{line}");
        }
        let _ = writeln!(o, "\n{}", disclaimer(e, lang));
        return o;
    }
    if !e.delay.is_empty() {
        let _ = writeln!(o, "{}", t(lang, "exposure.harvest"));
        let labels = point_labels(e, lang);
        let head = t(lang, "exposure.done_by");
        let rows: Vec<(String, &DelayRow)> = e
            .delay
            .iter()
            .map(|r| {
                (
                    tf(
                        lang,
                        "exposure.secrets",
                        &[
                            ("years", &r.shelf_life.to_string()),
                            ("n", &r.findings.to_string()),
                        ],
                    ),
                    r,
                )
            })
            .collect();
        let w = rows
            .iter()
            .map(|(l, _)| l.chars().count())
            .chain([head.chars().count()])
            .max()
            .unwrap_or(0);
        let _ = write!(o, "  {head:<w$}");
        for l in &labels {
            let _ = write!(o, " {l:>6}");
        }
        o.push('\n');
        for (label, r) in rows {
            let _ = write!(o, "  {label:<w$}");
            for b in &r.by_migration {
                let _ = write!(o, " {:>6}", pct(lang, b.mid));
            }
            o.push('\n');
        }
        if let Some((years, slope)) = delay_slope(e) {
            let _ = writeln!(
                o,
                "  {}",
                tf(
                    lang,
                    "exposure.delay",
                    &[
                        ("points", &decimal(lang, slope)),
                        ("years", &years.to_string())
                    ]
                )
            );
        }
        o.push('\n');
    }
    if !e.findings.is_empty() {
        let _ = writeln!(
            o,
            "{}",
            tf(
                lang,
                "exposure.findings",
                &[("years", &format!("{:.0}", e.migration_years))]
            )
        );
        for f in e.findings.iter().take(MAX_FINDINGS) {
            let _ = writeln!(
                o,
                "  {:<15}  {}  {}",
                band(lang, f.probability),
                f.algorithm,
                f.location
            );
            let mut detail = finding_detail(f, lang);
            if let Some(w) = &f.owners {
                detail.push_str(&format!(" · {w}"));
            }
            let _ = writeln!(o, "  {:<15}  {detail}", "");
        }
        if e.findings.len() > MAX_FINDINGS {
            let _ = writeln!(
                o,
                "  {}",
                tf(
                    lang,
                    "exposure.more",
                    &[("n", &(e.findings.len() - MAX_FINDINGS).to_string())]
                )
            );
        }
        o.push('\n');
    }
    for line in expectations(e, lang) {
        let _ = writeln!(o, "{line}");
    }
    let _ = writeln!(o, "\n{}", disclaimer(e, lang));
    o
}

fn quantiles(e: &Exposure, lang: Lang) -> String {
    tf(
        lang,
        "exposure.median",
        &[
            ("year", &year(e.median_year)),
            ("p10", &year(e.p10_year)),
            ("p90", &year(e.p90_year)),
        ],
    )
}

fn disclaimer(e: &Exposure, lang: Lang) -> String {
    tf(lang, "exposure.disclaimer", &[("today", &e.today)])
}

pub fn render_markdown(e: &Exposure, lang: Lang) -> String {
    use crate::report::markdown::{cell, code};
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# {}\n\n{}\n",
        t(lang, "exposure.title"),
        survey_line(e, lang)
    );
    if !e.survey.url.is_empty() {
        let _ = writeln!(o, "<{}>\n", e.survey.url);
    }
    let _ = writeln!(o, "## {}\n", t(lang, "exposure.arrival"));
    let _ = writeln!(o, "| | {} |\n|---|---:|", t(lang, "exposure.probability"));
    for y in &e.crqc_by_year {
        let _ = writeln!(
            o,
            "| {} | {} |",
            tf(lang, "exposure.by_year", &[("year", &y.year.to_string())]),
            band(lang, y.probability)
        );
    }
    let _ = writeln!(o, "\n{}\n", quantiles(e, lang));
    if !e.delay.is_empty() {
        let _ = writeln!(o, "## {}\n", t(lang, "exposure.harvest"));
        let labels = point_labels(e, lang);
        let _ = writeln!(
            o,
            "| {} | {} |\n|---|{}",
            t(lang, "exposure.done_by"),
            labels.join(" | "),
            "---:|".repeat(labels.len())
        );
        for r in &e.delay {
            let cells: Vec<String> = r.by_migration.iter().map(|b| pct(lang, b.mid)).collect();
            let _ = writeln!(
                o,
                "| {} | {} |",
                tf(
                    lang,
                    "exposure.secrets",
                    &[
                        ("years", &r.shelf_life.to_string()),
                        ("n", &r.findings.to_string())
                    ]
                ),
                cells.join(" | ")
            );
        }
        if let Some((years, slope)) = delay_slope(e) {
            let _ = writeln!(
                o,
                "\n{}",
                tf(
                    lang,
                    "exposure.delay",
                    &[
                        ("points", &decimal(lang, slope)),
                        ("years", &years.to_string())
                    ]
                )
            );
        }
        o.push('\n');
    }
    if !e.findings.is_empty() {
        let _ = writeln!(
            o,
            "## {}\n\n| {} | {} | {} | {} |\n|---:|---|---|---|",
            tf(
                lang,
                "exposure.findings",
                &[("years", &format!("{:.0}", e.migration_years))]
            ),
            t(lang, "exposure.probability"),
            t(lang, "report.algorithm"),
            t(lang, "report.location"),
            t(lang, "exposure.why")
        );
        for f in e.findings.iter().take(MAX_FINDINGS) {
            let mut detail = cell(&finding_detail(f, lang));
            if let Some(w) = &f.owners {
                detail.push_str(&format!("<br><sub>{}</sub>", cell(w)));
            }
            let _ = writeln!(
                o,
                "| {} | {} | {} | {detail} |",
                band(lang, f.probability),
                cell(&f.algorithm),
                code(&f.location)
            );
        }
        if e.findings.len() > MAX_FINDINGS {
            let _ = writeln!(
                o,
                "\n_{}_",
                tf(
                    lang,
                    "exposure.more",
                    &[("n", &(e.findings.len() - MAX_FINDINGS).to_string())]
                )
            );
        }
        o.push('\n');
    }
    let lines = expectations(e, lang);
    if !lines.is_empty() {
        for line in lines {
            let _ = writeln!(o, "- {}", cell(&line));
        }
        o.push('\n');
    }
    let _ = writeln!(o, "_{}_", disclaimer(e, lang));
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(date: &str) -> Model {
        Model::new(GRI_2025, crate::risk::parse_date(date).unwrap())
    }

    #[test]
    fn normal_distribution_helpers_are_accurate() {
        assert!((phi(0.0) - 0.5).abs() < 1e-7);
        assert!((phi(1.959_963_985) - 0.975).abs() < 1e-6);
        assert!((phi(-1.0) - 0.158_655_254).abs() < 1e-6);
        for p in [0.001, 0.02, 0.28, 0.5, 0.7, 0.975, 0.999] {
            assert!((phi(phi_inv(p)) - p).abs() < 1e-6, "{p}");
        }
    }

    #[test]
    fn every_reading_reproduces_the_survey() {
        let s = GRI_2025;
        s.validate().unwrap();
        for (u, p10, p15) in [(0.0, 0.28, 0.51), (1.0, 0.49, 0.70), (0.5, 0.385, 0.605)] {
            assert!((s.cdf(s.base + 10.0, u) - p10).abs() < 1e-4, "{u}");
            assert!((s.cdf(s.base + 15.0, u) - p15).abs() < 1e-4, "{u}");
        }
        // Seen from the survey's own start, the model gives its answers back.
        let m = Model {
            survey: s,
            today: s.base,
        };
        let b = m.by(s.base + 10.0);
        assert!((b.low - 0.28).abs() < 1e-4 && (b.high - 0.49).abs() < 1e-4);
        assert!(b.low < b.mid && b.mid < b.high);
        assert!((0.37..0.40).contains(&b.mid), "{b:?}");
    }

    #[test]
    fn probabilities_grow_with_time_and_start_at_zero() {
        let m = model("2026-12-10");
        assert_eq!(m.by(m.today).mid, 0.0);
        let mut last = 0.0;
        for y in 2027..2080 {
            let b = m.by(y as f64);
            assert!(b.mid >= last && b.low <= b.mid && b.mid <= b.high, "{y}");
            last = b.mid;
        }
        assert!(last > 0.95);
        let median = m.quantile(0.5);
        assert!((m.by(median).mid - 0.5).abs() < 1e-6);
        assert!((2036.0..2041.0).contains(&median), "{median}");
        assert!(m.quantile(0.1) < median && median < m.quantile(0.9));
    }

    #[test]
    fn invalid_surveys_are_rejected() {
        let mut s = GRI_2025;
        s.horizons[1].1 = 0.2;
        assert!(s.validate().is_err());
        s = GRI_2025;
        s.horizons[0].2 = 1.2;
        assert!(s.validate().is_err());

        let edge = Survey {
            source: "edge",
            url: "",
            base: 2025.0,
            horizons: [(5.0, 1.0, 1.0), (10.0, 1.0, 1.0)],
        };
        let m = Model {
            survey: edge,
            today: 2035.0,
        };
        let b = m.by(2036.0);
        assert!(b.mid.is_finite() && (0.0..=1.0).contains(&b.mid));
        assert!(b.low <= b.mid && b.mid <= b.high);
    }
}
