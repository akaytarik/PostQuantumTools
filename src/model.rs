//! Core data model shared by scanners, the risk engine and reporters.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// Severity of a finding, ordered from least to most severe.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Maps a 0-100 risk score onto a severity bucket.
    pub fn from_score(score: u8) -> Self {
        match score {
            85..=u8::MAX => Severity::Critical,
            65..=84 => Severity::High,
            40..=64 => Severity::Medium,
            15..=39 => Severity::Low,
            _ => Severity::Info,
        }
    }

    /// SARIF result level.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    /// GitHub code scanning `security-severity` (0.0 - 10.0).
    pub fn security_severity(self) -> &'static str {
        match self {
            Severity::Critical => "9.5",
            Severity::High => "8.0",
            Severity::Medium => "5.5",
            Severity::Low => "3.0",
            Severity::Info => "0.5",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "moderate" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(format!("unknown severity '{other}'")),
        }
    }
}

/// Post-quantum status of a cryptographic asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumStatus {
    /// Already insecure against classical attackers (MD5, SHA-1 signatures, DES, RSA-1024 ...).
    Broken,
    /// Secure today but broken by a cryptographically relevant quantum computer (Shor).
    Vulnerable,
    /// Deprecated, pre-standard or below the strength required by the active profile.
    Weak,
    /// Could not be determined.
    Unknown,
    /// Hybrid classical + post-quantum construction.
    Hybrid,
    /// Quantum-resistant.
    Safe,
}

impl QuantumStatus {
    pub const ALL: [QuantumStatus; 6] = [
        QuantumStatus::Broken,
        QuantumStatus::Vulnerable,
        QuantumStatus::Weak,
        QuantumStatus::Unknown,
        QuantumStatus::Hybrid,
        QuantumStatus::Safe,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            QuantumStatus::Broken => "broken",
            QuantumStatus::Vulnerable => "vulnerable",
            QuantumStatus::Weak => "weak",
            QuantumStatus::Unknown => "unknown",
            QuantumStatus::Hybrid => "hybrid",
            QuantumStatus::Safe => "safe",
        }
    }

    /// Hybrid and safe assets are positive signals for migration readiness.
    pub fn is_positive(self) -> bool {
        matches!(self, QuantumStatus::Hybrid | QuantumStatus::Safe)
    }

    /// Needs action (broken, vulnerable or weak).
    pub fn needs_action(self) -> bool {
        matches!(
            self,
            QuantumStatus::Broken | QuantumStatus::Vulnerable | QuantumStatus::Weak
        )
    }
}

impl fmt::Display for QuantumStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for QuantumStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        QuantumStatus::ALL
            .into_iter()
            .find(|v| v.as_str() == s.trim().to_ascii_lowercase())
            .ok_or_else(|| format!("unknown quantum status '{s}'"))
    }
}

/// Cryptographic primitive class (aligned with CycloneDX 1.6 where possible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Primitive {
    Kem,
    KeyAgree,
    Pke,
    Signature,
    Hash,
    BlockCipher,
    StreamCipher,
    Ae,
    Mac,
    Kdf,
    Protocol,
    Other,
    Unknown,
}

impl Primitive {
    pub fn as_str(self) -> &'static str {
        match self {
            Primitive::Kem => "kem",
            Primitive::KeyAgree => "key-agree",
            Primitive::Pke => "pke",
            Primitive::Signature => "signature",
            Primitive::Hash => "hash",
            Primitive::BlockCipher => "block-cipher",
            Primitive::StreamCipher => "stream-cipher",
            Primitive::Ae => "ae",
            Primitive::Mac => "mac",
            Primitive::Kdf => "kdf",
            Primitive::Protocol => "protocol",
            Primitive::Other => "other",
            Primitive::Unknown => "unknown",
        }
    }

    /// CycloneDX `algorithmProperties.primitive` value.
    pub fn cdx(self) -> &'static str {
        match self {
            Primitive::Protocol => "other",
            p => p.as_str(),
        }
    }

    /// True for primitives that protect confidentiality via public-key cryptography
    /// (exposed to "harvest now, decrypt later").
    pub fn is_key_establishment(self) -> bool {
        matches!(self, Primitive::Kem | Primitive::KeyAgree | Primitive::Pke)
    }

    pub fn is_symmetric(self) -> bool {
        matches!(
            self,
            Primitive::BlockCipher | Primitive::StreamCipher | Primitive::Ae | Primitive::Mac
        )
    }
}

impl FromStr for Primitive {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "kem" => Primitive::Kem,
            "key-agree" | "key-agreement" | "kex" => Primitive::KeyAgree,
            "pke" | "encryption" => Primitive::Pke,
            "signature" | "sig" => Primitive::Signature,
            "hash" | "digest" => Primitive::Hash,
            "block-cipher" => Primitive::BlockCipher,
            "stream-cipher" => Primitive::StreamCipher,
            "ae" | "aead" => Primitive::Ae,
            "mac" => Primitive::Mac,
            "kdf" => Primitive::Kdf,
            "protocol" => Primitive::Protocol,
            "other" => Primitive::Other,
            "unknown" => Primitive::Unknown,
            other => return Err(format!("unknown primitive '{other}'")),
        })
    }
}

/// What the code/config does with the algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Operation {
    Keygen,
    Sign,
    Verify,
    Encrypt,
    Decrypt,
    KeyAgreement,
    Encapsulate,
    Decapsulate,
    Digest,
    Mac,
    Cipher,
    KeyLoad,
    Certificate,
    Configuration,
    Negotiation,
    Dependency,
    Usage,
}

impl Operation {
    pub fn as_str(self) -> &'static str {
        match self {
            Operation::Keygen => "keygen",
            Operation::Sign => "sign",
            Operation::Verify => "verify",
            Operation::Encrypt => "encrypt",
            Operation::Decrypt => "decrypt",
            Operation::KeyAgreement => "key-agreement",
            Operation::Encapsulate => "encapsulate",
            Operation::Decapsulate => "decapsulate",
            Operation::Digest => "digest",
            Operation::Mac => "mac",
            Operation::Cipher => "cipher",
            Operation::KeyLoad => "key-load",
            Operation::Certificate => "certificate",
            Operation::Configuration => "configuration",
            Operation::Negotiation => "negotiation",
            Operation::Dependency => "dependency",
            Operation::Usage => "usage",
        }
    }

    /// Operations whose output confidentiality is exposed to "harvest now, decrypt later".
    pub fn protects_confidentiality(self) -> bool {
        matches!(
            self,
            Operation::Encrypt
                | Operation::Decrypt
                | Operation::KeyAgreement
                | Operation::Encapsulate
                | Operation::Decapsulate
                | Operation::Negotiation
        )
    }

    pub fn is_signature(self) -> bool {
        matches!(self, Operation::Sign | Operation::Verify)
    }

    /// CycloneDX `cryptoFunctions` value.
    pub fn cdx_function(self) -> &'static str {
        match self {
            Operation::Keygen => "keygen",
            Operation::Sign => "sign",
            Operation::Verify => "verify",
            Operation::Encrypt | Operation::Cipher => "encrypt",
            Operation::Decrypt => "decrypt",
            Operation::KeyAgreement => "keyderive",
            Operation::Encapsulate => "encapsulate",
            Operation::Decapsulate => "decapsulate",
            Operation::Digest => "digest",
            Operation::Mac => "tag",
            _ => "other",
        }
    }
}

impl FromStr for Operation {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "keygen" | "generate" => Operation::Keygen,
            "sign" => Operation::Sign,
            "verify" => Operation::Verify,
            "encrypt" => Operation::Encrypt,
            "decrypt" => Operation::Decrypt,
            "key-agreement" | "kex" | "derive" => Operation::KeyAgreement,
            "encapsulate" => Operation::Encapsulate,
            "decapsulate" => Operation::Decapsulate,
            "digest" | "hash" => Operation::Digest,
            "mac" => Operation::Mac,
            "cipher" => Operation::Cipher,
            "key-load" | "load" | "import" => Operation::KeyLoad,
            "certificate" => Operation::Certificate,
            "configuration" | "config" => Operation::Configuration,
            "negotiation" => Operation::Negotiation,
            "dependency" => Operation::Dependency,
            "usage" => Operation::Usage,
            other => return Err(format!("unknown operation '{other}'")),
        })
    }
}

/// Where a finding was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Code,
    Certificate,
    Key,
    Config,
    Infrastructure,
    Dependency,
    Network,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::Code,
        Category::Certificate,
        Category::Key,
        Category::Config,
        Category::Infrastructure,
        Category::Dependency,
        Category::Network,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Code => "code",
            Category::Certificate => "certificate",
            Category::Key => "key",
            Category::Config => "config",
            Category::Infrastructure => "infrastructure",
            Category::Dependency => "dependency",
            Category::Network => "network",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    #[default]
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

impl FromStr for Confidence {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Confidence::Low),
            "medium" => Ok(Confidence::Medium),
            "high" => Ok(Confidence::High),
            other => Err(format!("unknown confidence '{other}'")),
        }
    }
}

/// Source location of a finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

impl Location {
    pub fn file(path: impl Into<String>, line: usize, column: usize) -> Self {
        Location {
            path: Some(path.into()),
            line: Some(line),
            column: Some(column),
            ..Default::default()
        }
    }

    pub fn endpoint(target: impl Into<String>) -> Self {
        Location {
            endpoint: Some(target.into()),
            ..Default::default()
        }
    }

    pub fn display(&self) -> String {
        if let Some(ep) = &self.endpoint {
            return ep.clone();
        }
        match (&self.path, self.line) {
            (Some(p), Some(l)) => format!("{p}:{l}"),
            (Some(p), None) => p.clone(),
            _ => "-".to_string(),
        }
    }
}

/// Reference to an algorithm of the knowledge base, with its instance parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmRef {
    /// Knowledge-base id (e.g. `rsa`, `ml-kem`, `x25519mlkem768`).
    pub id: String,
    /// Display name including parameters (e.g. `RSA-2048`, `ECDSA P-256`).
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bits: Option<u32>,
}

/// A single detected cryptographic usage / asset with its risk assessment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable fingerprint (used by baselines and SARIF partial fingerprints).
    pub id: String,
    pub rule_id: String,
    pub category: Category,
    pub title: String,
    pub algorithm: AlgorithmRef,
    pub primitive: Primitive,
    pub operation: Operation,
    pub status: QuantumStatus,
    pub severity: Severity,
    /// 0-100 risk score.
    pub score: u8,
    pub confidence: Confidence,
    /// Exposed to "harvest now, decrypt later".
    #[serde(default)]
    pub hndl: bool,
    pub location: Location,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub context: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Migration deadline under the active compliance profile (YYYY-MM-DD).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    /// Recommended replacement (short form).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Id of the related asset (certificate fingerprint, key id, endpoint ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    /// Suppressed by baseline, inline comment or policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<String>,
}

impl Finding {
    pub fn is_suppressed(&self) -> bool {
        self.suppressed.is_some()
    }
}

/// A certificate found on disk, in a keystore or served by an endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CertificateAsset {
    /// SHA-256 fingerprint (hex).
    pub id: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    /// Validity start date (`YYYY-MM-DD`, UTC).
    pub not_before: String,
    /// Validity end date (`YYYY-MM-DD`, UTC).
    pub not_after: String,
    /// Exact validity start as an RFC 3339 timestamp (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_utc: Option<String>,
    /// Exact validity end as an RFC 3339 timestamp (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_utc: Option<String>,
    pub public_key: AlgorithmRef,
    pub signature: AlgorithmRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hash: Option<String>,
    pub is_ca: bool,
    pub self_signed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub san: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extended_key_usage: Vec<String>,
    pub format: String,
    /// `notAfter` is in the past (relative to the scan date).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expired: bool,
    pub locations: Vec<Location>,
}

/// A key (private or public) found on disk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyAsset {
    pub id: String,
    /// `private-key`, `public-key`, `secret-key`, `parameters`
    pub kind: String,
    pub algorithm: AlgorithmRef,
    pub format: String,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Cipher protecting an encrypted key (PBES2 AES-256, legacy 3DES ...), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<AlgorithmRef>,
    pub locations: Vec<Location>,
}

/// A crypto-relevant third-party library.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LibraryAsset {
    pub id: String,
    pub ecosystem: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// `none`, `partial`, `full`, `unknown`
    pub pqc_support: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<String>,
    pub manifest: String,
}

/// A network endpoint that was probed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndpointAsset {
    pub id: String,
    pub host: String,
    pub port: u16,
    /// `tls` or `ssh`
    pub protocol: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_cipher: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cipher_suites: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_key_algorithms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<String>,
    /// Hybrid / pure post-quantum key exchange negotiated with a PQ-capable client.
    pub pq_ready: bool,
    /// ALPN protocol the server selected (`h2`, `http/1.1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    /// Signature scheme of the server's TLS 1.3 CertificateVerify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_scheme: Option<String>,
    /// STARTTLS protocol used to reach TLS (`smtp`, `imap`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starttls: Option<String>,
    /// SSH: the server enforces strict key exchange (Terrapin, CVE-2023-48795).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_kex: Option<bool>,
    /// SSH: host key type and size read from the server's key exchange reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<AlgorithmRef>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanMeta {
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub targets: Vec<String>,
    pub profile: String,
    pub lang: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_scanned: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scanners: Vec<String>,
    /// Risk settings the report was assessed with (kept when it is re-rendered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<RiskSettings>,
}

/// The Mosca / profile inputs of an assessment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskSettings {
    pub profile: String,
    pub crqc_year: u16,
    pub migration_years: u16,
    pub shelf_life: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanIssue {
    pub target: String,
    pub message: String,
}

/// Score of one readiness dimension.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dimension {
    pub id: String,
    /// 0-100, `None` when nothing relevant was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
    pub weight: u8,
    pub total: usize,
    pub ready: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub readiness_score: u8,
    pub grade: String,
    pub total_findings: usize,
    pub suppressed: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub by_status: BTreeMap<String, usize>,
    pub by_category: BTreeMap<String, usize>,
    /// algorithm display name -> count (actionable findings only)
    pub by_algorithm: BTreeMap<String, usize>,
    pub hndl_exposed: usize,
    pub dimensions: Vec<Dimension>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_deadline: Option<String>,
}

/// The complete result of a scan / probe run. This is the canonical JSON format.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub scan: ScanMeta,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub certificates: Vec<CertificateAsset>,
    #[serde(default)]
    pub keys: Vec<KeyAsset>,
    #[serde(default)]
    pub libraries: Vec<LibraryAsset>,
    #[serde(default)]
    pub endpoints: Vec<EndpointAsset>,
    #[serde(default)]
    pub issues: Vec<ScanIssue>,
    /// `{alg}` captures the knowledge base could not resolve (diagnostics only,
    /// shown with `scan --debug-unresolved`; not part of the JSON format).
    #[serde(skip)]
    pub unresolved: Vec<UnresolvedToken>,
}

/// A rule capture that did not resolve to a known algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedToken {
    pub rule_id: String,
    pub token: String,
    pub path: String,
    pub line: usize,
}

pub const SCHEMA_VERSION: &str = "1";

impl ScanReport {
    pub fn new() -> Self {
        ScanReport {
            schema_version: SCHEMA_VERSION.to_string(),
            tool: ToolInfo {
                name: "pqtools".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            ..Default::default()
        }
    }

    /// Findings that are not suppressed.
    pub fn active_findings(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| !f.is_suppressed())
    }

    /// Merge another report (e.g. network probe results) into this one.
    pub fn merge(&mut self, other: ScanReport) {
        self.findings.extend(other.findings);
        self.certificates.extend(other.certificates);
        self.keys.extend(other.keys);
        self.libraries.extend(other.libraries);
        self.endpoints.extend(other.endpoints);
        self.issues.extend(other.issues);
        self.scan.targets.extend(other.scan.targets);
        self.scan.files_scanned += other.scan.files_scanned;
        self.scan.files_skipped += other.scan.files_skipped;
        self.scan.bytes_scanned += other.scan.bytes_scanned;
        for s in other.scan.scanners {
            if !self.scan.scanners.contains(&s) {
                self.scan.scanners.push(s);
            }
        }
        self.unresolved.extend(other.unresolved);
        // Combined time span; RFC 3339 UTC timestamps order as strings.
        if !other.scan.started_at.is_empty()
            && (self.scan.started_at.is_empty() || other.scan.started_at < self.scan.started_at)
        {
            self.scan.started_at = other.scan.started_at;
        }
        if other.scan.finished_at > self.scan.finished_at {
            self.scan.finished_at = other.scan.finished_at;
        }
        self.scan.duration_ms += other.scan.duration_ms;
    }

    /// Removes duplicates after merging overlapping reports: findings by their
    /// stable fingerprint, assets by id (an endpoint that was reached wins over
    /// one that was not), issues by target and message, and repeated targets.
    pub fn dedup(&mut self) {
        use std::collections::{HashMap, HashSet};
        fn by_key<T>(v: &mut Vec<T>, key: impl Fn(&T) -> String) {
            let mut seen = HashSet::new();
            v.retain(|x| seen.insert(key(x)));
        }
        by_key(&mut self.findings, |f| f.id.clone());
        by_key(&mut self.certificates, |c| c.id.clone());
        by_key(&mut self.keys, |k| k.id.clone());
        by_key(&mut self.libraries, |l| l.id.clone());
        by_key(&mut self.issues, |i| {
            format!("{}\u{0}{}", i.target, i.message)
        });
        by_key(&mut self.scan.targets, |t| t.clone());
        let mut endpoints: Vec<EndpointAsset> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for e in std::mem::take(&mut self.endpoints) {
            match index.get(&e.id) {
                Some(&i) if !endpoints[i].reachable && e.reachable => endpoints[i] = e,
                Some(_) => {}
                None => {
                    index.insert(e.id.clone(), endpoints.len());
                    endpoints.push(e);
                }
            }
        }
        self.endpoints = endpoints;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_and_dedup() {
        let ep = |reachable: bool| EndpointAsset {
            id: "tls:h:443".into(),
            reachable,
            ..Default::default()
        };
        let mut a = ScanReport::new();
        a.scan.started_at = "2026-12-08T10:00:00Z".into();
        a.scan.finished_at = "2026-12-08T10:01:00Z".into();
        a.scan.duration_ms = 60_000;
        a.scan.targets = vec!["src".into()];
        a.endpoints.push(ep(false));
        a.issues.push(ScanIssue {
            target: "h".into(),
            message: "m".into(),
        });
        let mut b = a.clone();
        b.scan.started_at = "2026-12-08T09:00:00Z".into();
        b.scan.finished_at = "2026-12-08T11:00:00Z".into();
        b.endpoints = vec![ep(true)];
        b.certificates.push(CertificateAsset {
            id: "c1".into(),
            ..Default::default()
        });
        let mut c = ScanReport::new();
        c.certificates.push(CertificateAsset {
            id: "c1".into(),
            ..Default::default()
        });
        a.merge(b);
        a.merge(c);
        a.dedup();
        assert_eq!(a.scan.started_at, "2026-12-08T09:00:00Z");
        assert_eq!(a.scan.finished_at, "2026-12-08T11:00:00Z");
        assert_eq!(a.scan.duration_ms, 120_000);
        assert_eq!(a.scan.targets, ["src"]);
        assert_eq!(a.issues.len(), 1);
        assert_eq!(a.certificates.len(), 1);
        assert_eq!(a.endpoints.len(), 1);
        assert!(a.endpoints[0].reachable);
    }

    #[test]
    fn severity_from_score_buckets() {
        assert_eq!(Severity::from_score(0), Severity::Info);
        assert_eq!(Severity::from_score(14), Severity::Info);
        assert_eq!(Severity::from_score(15), Severity::Low);
        assert_eq!(Severity::from_score(40), Severity::Medium);
        assert_eq!(Severity::from_score(65), Severity::High);
        assert_eq!(Severity::from_score(85), Severity::Critical);
        assert_eq!(Severity::from_score(100), Severity::Critical);
    }

    #[test]
    fn severity_ordering_and_parse() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Low > Severity::Info);
        assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
        assert!("bogus".parse::<Severity>().is_err());
    }

    #[test]
    fn status_flags() {
        assert!(QuantumStatus::Hybrid.is_positive());
        assert!(QuantumStatus::Broken.needs_action());
        assert!(!QuantumStatus::Safe.needs_action());
        assert_eq!(
            "vulnerable".parse::<QuantumStatus>().unwrap(),
            QuantumStatus::Vulnerable
        );
    }

    #[test]
    fn location_display() {
        assert_eq!(Location::file("a/b.rs", 3, 1).display(), "a/b.rs:3");
        assert_eq!(
            Location::endpoint("example.com:443").display(),
            "example.com:443"
        );
    }
}
