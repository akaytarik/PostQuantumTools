//! `pqtools fix`: turns configuration findings into reviewable patches.
//!
//! Only rewrites with one well-understood outcome are automated: adding a
//! hybrid ML-KEM group in front of TLS group lists, allowing TLS 1.3 and
//! raising minimum versions, preferring post-quantum SSH key exchange, offering
//! hybrid IKEv2 proposals and removing legacy algorithms from lists. Every
//! change states what must hold before it is deployed (a TLS library that
//! knows the group name, an OpenSSH that knows the key exchange ...) and how
//! to validate it. Findings that need coordination between peers, new keys or
//! code changes are listed for a person instead.
//!
//! The patch is computed from the scan of the same run, so a finding that is
//! suppressed (inline `pqtools:ignore`, baseline, policy) is never changed.

use crate::i18n::{Lang, t, tf};
use crate::kb::ssh;
use crate::model::{Finding, QuantumStatus, ScanReport};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("fix regex")
}

// ------------------------------------------------------------------------------ settings

/// Hybrid TLS key exchange group put in front of group lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    X25519MlKem768,
    SecP256r1MlKem768,
    SecP384r1MlKem1024,
}

impl Group {
    pub const NAMES: &'static [&'static str] =
        &["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];

    pub fn parse(s: &str) -> Option<Group> {
        match s
            .trim()
            .to_ascii_lowercase()
            .replace(['_', '-'], "")
            .as_str()
        {
            "x25519mlkem768" => Some(Group::X25519MlKem768),
            "secp256r1mlkem768" | "p256mlkem768" => Some(Group::SecP256r1MlKem768),
            "secp384r1mlkem1024" | "p384mlkem1024" => Some(Group::SecP384r1MlKem1024),
            _ => None,
        }
    }

    /// The default for a compliance profile: CNSA 2.0 asks for ML-KEM-1024
    /// next to P-384, everything else for the widely deployed X25519MLKEM768.
    pub fn for_profile(profile: &str) -> Group {
        if profile.eq_ignore_ascii_case("cnsa2") {
            Group::SecP384r1MlKem1024
        } else {
            Group::X25519MlKem768
        }
    }

    /// IANA / OpenSSL / Go name.
    pub fn name(self) -> &'static str {
        Self::NAMES[self as usize]
    }

    fn go_version(self) -> &'static str {
        match self {
            Group::X25519MlKem768 => "1.24",
            _ => "1.26",
        }
    }

    fn ike(self) -> &'static str {
        match self {
            Group::SecP384r1MlKem1024 => "mlkem1024",
            _ => "mlkem768",
        }
    }

    /// What replaces `auto`: the hybrid group, then the groups clients commonly offer.
    fn explicit_list(self) -> String {
        match self {
            Group::X25519MlKem768 => "X25519MLKEM768:X25519:prime256v1:secp384r1".into(),
            g => format!("{}:X25519MLKEM768:X25519:prime256v1:secp384r1", g.name()),
        }
    }
}

/// A `major.minor` software version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32);

impl Version {
    /// Reads the first `major.minor` of strings like `3.0.13`, `OpenSSL 3.5.1`
    /// or `OpenSSH_9.6p1`.
    pub fn parse(s: &str) -> Option<Version> {
        static V: LazyLock<Regex> = LazyLock::new(|| re(r"(\d+)\.(\d+)"));
        let c = V.captures(s)?;
        Some(Version(c[1].parse().ok()?, c[2].parse().ok()?))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.0, self.1)
    }
}

/// What `pqtools fix` may change.
#[derive(Debug, Clone)]
pub struct FixOptions {
    pub group: Group,
    /// OpenSSL version the TLS servers use, when known.
    pub openssl: Option<Version>,
    /// OpenSSH version of the hosts, when known.
    pub openssh: Option<Version>,
    /// Also change files under test directories.
    pub include_tests: bool,
    /// Only these rule ids (empty: all).
    pub only: Vec<String>,
}

impl Default for FixOptions {
    fn default() -> Self {
        FixOptions {
            group: Group::X25519MlKem768,
            openssl: None,
            openssh: None,
            include_tests: false,
            only: Vec::new(),
        }
    }
}

// ------------------------------------------------------------------------------ result types

/// One rewrite of one line (plus lines it inserts).
#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub line: usize,
    pub rules: Vec<String>,
    pub findings: Vec<String>,
    pub summary: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validate: Option<String>,
}

/// The changes to one file.
#[derive(Debug, Clone, Serialize)]
pub struct FilePatch {
    /// Path as written in the patch (`a/<path>`, `b/<path>`).
    pub path: String,
    #[serde(skip)]
    pub fs_path: PathBuf,
    #[serde(skip)]
    pub original: String,
    #[serde(skip)]
    pub patched: String,
    pub changes: Vec<Change>,
    pub diff: String,
}

/// A finding pqtools cannot change safely by itself.
#[derive(Debug, Clone, Serialize)]
pub struct ManualItem {
    pub path: String,
    pub line: usize,
    pub rule: String,
    pub finding: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FixPlan {
    /// The hybrid TLS group the changes add.
    pub group: String,
    pub files: Vec<FilePatch>,
    pub manual: Vec<ManualItem>,
    /// Active findings outside configuration (code, certificates, keys ...).
    pub other: usize,
    /// Findings in test files that were left alone.
    pub tests_skipped: usize,
}

impl FixPlan {
    pub fn change_count(&self) -> usize {
        self.files.iter().map(|f| f.changes.len()).sum()
    }

    /// The patch for all files (`git apply` / `patch -p1`).
    pub fn diff(&self) -> String {
        self.files.iter().map(|f| f.diff.as_str()).collect()
    }
}

// ------------------------------------------------------------------------------ fixers

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Server {
    Nginx,
    IngressNginx,
    Apache,
    Haproxy,
    OpenSsl,
    OpenVpn,
    Caddy,
    Envoy,
    Traefik,
    Node,
    Go,
    Spring,
    Kafka,
    Elasticsearch,
    Postgres,
    MySql,
    Dovecot,
}

impl Server {
    fn name(self) -> &'static str {
        match self {
            Server::Nginx => "nginx",
            Server::IngressNginx => "ingress-nginx",
            Server::Apache => "Apache httpd",
            Server::Haproxy => "HAProxy",
            Server::OpenSsl => "OpenSSL",
            Server::OpenVpn => "OpenVPN",
            Server::Caddy => "Caddy",
            Server::Envoy => "Envoy",
            Server::Traefik => "Traefik",
            Server::Node => "Node.js",
            Server::Go => "Go",
            Server::Spring => "Spring Boot",
            Server::Kafka => "Kafka",
            Server::Elasticsearch => "Elasticsearch",
            Server::Postgres => "PostgreSQL",
            Server::MySql => "MySQL",
            Server::Dovecot => "Dovecot",
        }
    }

    /// Links against the system TLS library, so `--openssl` applies.
    fn uses_openssl(self) -> bool {
        matches!(
            self,
            Server::Nginx
                | Server::IngressNginx
                | Server::Apache
                | Server::Haproxy
                | Server::OpenSsl
                | Server::OpenVpn
                | Server::Postgres
                | Server::MySql
                | Server::Dovecot
        )
    }

    /// Command that validates the changed file before the service is reloaded.
    fn validate(self) -> Option<&'static str> {
        Some(match self {
            Server::Nginx => "nginx -t",
            Server::Apache => "apachectl configtest",
            Server::Haproxy => "haproxy -c -f {file}",
            Server::OpenSsl => "openssl list -kem-algorithms",
            Server::OpenVpn => "openvpn --show-groups",
            Server::Caddy => "caddy validate --config {file}",
            Server::Envoy => "envoy --mode validate -c {file}",
            Server::Node => "node -p process.versions.openssl",
            Server::Go => "go build ./... && go test ./...",
            // pg_file_settings re-reads postgresql.conf and reports entries it cannot apply.
            Server::Postgres => {
                "psql -c \"SELECT name, error FROM pg_file_settings WHERE error IS NOT NULL\""
            }
            Server::MySql => "mysqld --validate-config",
            Server::Dovecot => "doveconf -n",
            Server::IngressNginx
            | Server::Traefik
            | Server::Spring
            | Server::Kafka
            | Server::Elasticsearch => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    Groups(Server),
    Protocols(Server),
    ApacheProtocol,
    MinVersion(Server),
    GoVersion,
    NodeVersion,
    NodeSecureProtocol,
    /// Comma-separated protocol lists: Spring Boot, Kafka, Elasticsearch, MySQL.
    ProtocolList(Server),
    TomcatProtocols,
    // SshKex runs before SshLegacy on the same line: the legacy check then
    // sees the post-quantum names it must keep.
    SshKex,
    SshLegacy,
    StrongSwanKe,
    IkeV2,
    Ciphers,
    GoDebug,
    DefaultMd,
    OpenVpnAuth,
    PgPassword,
    MySqlAuth,
    /// An AWS load balancer security policy named in Terraform or CloudFormation.
    ElbPolicy,
    /// A TLS listener that names no security policy at all.
    ElbDefault,
}

fn kind_of(rule: &str) -> Option<Kind> {
    use Kind::*;
    use Server as S;
    Some(match rule {
        "conf.nginx.ecdh-curve" => Groups(S::Nginx),
        "k8s.ingress-nginx.ssl-ecdh-curve" => Groups(S::IngressNginx),
        "conf.apache.curves" => Groups(S::Apache),
        "conf.haproxy.curves" => Groups(S::Haproxy),
        "conf.openssl.groups" => Groups(S::OpenSsl),
        "conf.openvpn.tls-groups" => Groups(S::OpenVpn),
        "conf.caddy.curves" => Groups(S::Caddy),
        "conf.envoy.ecdh-curves" => Groups(S::Envoy),
        "conf.traefik.curves" => Groups(S::Traefik),
        "conf.postgresql.groups" => Groups(S::Postgres),
        "conf.dovecot.curves" => Groups(S::Dovecot),
        "js.node.tls-ecdhcurve" => Groups(S::Node),
        "go.tls.curvepreferences" => Groups(S::Go),
        "conf.nginx.protocols-legacy" | "conf.nginx.protocols-no13" => Protocols(S::Nginx),
        "k8s.ingress-nginx.ssl-protocols" => Protocols(S::IngressNginx),
        "conf.apache.protocol-legacy" => ApacheProtocol,
        "conf.haproxy.min-ver" => MinVersion(S::Haproxy),
        "conf.openssl.min-protocol" => MinVersion(S::OpenSsl),
        "conf.openvpn.tls-version-min" => MinVersion(S::OpenVpn),
        "conf.envoy.min-version" => MinVersion(S::Envoy),
        "conf.traefik.min-version" => MinVersion(S::Traefik),
        "conf.postgresql.min-protocol" => MinVersion(S::Postgres),
        "conf.dovecot.min-protocol" => MinVersion(S::Dovecot),
        "go.tls.minversion" | "go.tls.maxversion12" => GoVersion,
        "js.node.tls-minversion" => NodeVersion,
        "js.node.secureprotocol" => NodeSecureProtocol,
        "conf.spring.ssl-protocols" => ProtocolList(S::Spring),
        "conf.kafka.ssl-protocols" => ProtocolList(S::Kafka),
        "conf.elasticsearch.ssl-protocols" => ProtocolList(S::Elasticsearch),
        "conf.mysql.tls-version" => ProtocolList(S::MySql),
        "conf.tomcat.protocols" => TomcatProtocols,
        "ssh.kex.no-pq" => SshKex,
        "ssh.algorithm.legacy" => SshLegacy,
        "ipsec.ke.no-pq" => StrongSwanKe,
        "ipsec.ikev1" => IkeV2,
        "conf.ciphers.legacy" | "conf.ciphers.static-rsa" => Ciphers,
        "go.tls.godebug-disable-pq" => GoDebug,
        "conf.openssl.default-md" => DefaultMd,
        "conf.openvpn.auth" => OpenVpnAuth,
        "conf.postgresql.password-md5" => PgPassword,
        "conf.mysql.native-password" => MySqlAuth,
        "tf.aws.lb-ssl-policy" | "cfn.elb-ssl-policy" => ElbPolicy,
        "tf.aws.lb-default-ssl-policy" | "cfn.elb-default-ssl-policy" => ElbDefault,
        _ => return None,
    })
}

/// Rules pqtools never rewrites but can say what to do about.
fn manual_hint(rule: &str) -> Option<&'static str> {
    match rule {
        "wireguard.peer-no-psk" => Some("fix.manual.wireguard"),
        "conf.postgresql.hba-md5" => Some("fix.manual.pg_hba"),
        _ => None,
    }
}

/// Can `pqtools fix` rewrite findings of this rule?
pub fn is_fixable(rule: &str) -> bool {
    kind_of(rule).is_some()
}

/// The guidance `pqtools fix` gives for a rule it leaves to a person.
pub fn manual_guidance(rule: &str, lang: Lang) -> Option<String> {
    manual_hint(rule).map(|k| t(lang, k))
}

/// One edit to the document.
enum Edit {
    /// New text for the finding's line.
    Line(String),
    /// A line inserted before line `usize` (0-based).
    Insert(usize, String),
}

struct Rewrite {
    edits: Vec<Edit>,
    summary: String,
    requires: Vec<String>,
    validate: Option<&'static str>,
}

impl Rewrite {
    fn line(text: String, summary: String) -> Rewrite {
        Rewrite {
            edits: vec![Edit::Line(text)],
            summary,
            requires: Vec::new(),
            validate: None,
        }
    }

    fn requires(mut self, r: impl Into<String>) -> Rewrite {
        self.requires.push(r.into());
        self
    }

    fn validate(mut self, v: Option<&'static str>) -> Rewrite {
        self.validate = v;
        self
    }
}

/// `Ok(Some)` change, `Ok(None)` already in the wanted state, `Err` manual (reason).
type Outcome = Result<Option<Rewrite>, String>;

struct Ctx<'a> {
    opts: &'a FixOptions,
    lang: Lang,
    file_name: &'a str,
}

impl Ctx<'_> {
    fn unparsed(&self) -> String {
        t(self.lang, "fix.manual.unparsed")
    }
}

/// Replaces `m` in `line` with `new`.
fn splice(line: &str, m: regex::Match<'_>, new: &str) -> String {
    format!("{}{}{}", &line[..m.start()], new, &line[m.end()..])
}

/// Inserts `text` into `line` at byte offset `at`.
fn insert_at(line: &str, at: usize, text: &str) -> String {
    format!("{}{}{}", &line[..at], text, &line[at..])
}

fn has_token(list: &str, name: &str) -> bool {
    list.split([':', '/', ',', ' '])
        .map(|t| t.trim().trim_start_matches(['*', '?', '-', '+']))
        .map(|t| t.trim_matches(['"', '\'']))
        .any(|t| t.eq_ignore_ascii_case(name))
}

/// Puts `g` in front of a colon-separated OpenSSL group list.
fn prepend_group(list: &str, g: Group) -> Option<String> {
    let l = list.trim();
    if l.eq_ignore_ascii_case("auto") {
        return Some(g.explicit_list());
    }
    if l.is_empty() || has_token(l, g.name()) {
        return None;
    }
    // OpenSSL 3.5 list syntax: `*` marks groups that get a key share.
    let star = l
        .split([':', '/'])
        .any(|t| t.trim_start_matches(['?', '-']).starts_with('*'));
    Some(format!("{}{}:{l}", if star { "*" } else { "" }, g.name()))
}

/// Quote character used around the first item of a YAML / JS list.
fn quote_of(item: &str) -> &'static str {
    match item.trim_start().chars().next() {
        Some('"') => "\"",
        Some('\'') => "'",
        _ => "",
    }
}

fn rewrite(kind: Kind, doc: &Doc, i: usize, c: &Ctx<'_>) -> Outcome {
    let line = doc.cur[i].as_str();
    let lang = c.lang;
    let g = c.opts.group;
    match kind {
        Kind::Groups(server) => groups(server, doc, i, c),
        Kind::Protocols(server) => {
            static NGINX: LazyLock<Regex> = LazyLock::new(|| {
                re(r#"\bssl_protocols\s+["']?(?P<list>[^"';\n]*[^"';\s])\s*["']?\s*;"#)
            });
            static INGRESS: LazyLock<Regex> =
                LazyLock::new(|| re(r#"ssl-protocols:\s*["']?(?P<list>[^"'\n#]*[^"'\s#])"#));
            let rx = if server == Server::Nginx {
                &NGINX
            } else {
                &INGRESS
            };
            let m = rx
                .captures(line)
                .and_then(|cap| cap.name("list"))
                .ok_or_else(|| c.unparsed())?;
            let toks: Vec<&str> = m.as_str().split_whitespace().collect();
            let Some((new, removed)) = protocol_tokens(&toks) else {
                return Ok(None);
            };
            let mut rw = Rewrite::line(splice(line, m, &new.join(" ")), t(lang, "fix.protocols"))
                .requires(tf(lang, "fix.req.tls13", &[("server", server.name())]))
                .validate(server.validate());
            if removed {
                rw = rw.requires(t(lang, "fix.req.clients"));
            }
            Ok(Some(rw))
        }
        Kind::ApacheProtocol => {
            static RX: LazyLock<Regex> =
                LazyLock::new(|| re(r#"\bSSLProtocol\s+["']?(?P<list>[^"'\n#]*[^"'\s#])"#));
            let m = RX
                .captures(line)
                .and_then(|cap| cap.name("list"))
                .ok_or_else(|| c.unparsed())?;
            let want = "-all +TLSv1.2 +TLSv1.3";
            if m.as_str() == want {
                return Ok(None);
            }
            Ok(Some(
                Rewrite::line(splice(line, m, want), t(lang, "fix.protocols"))
                    .requires(t(lang, "fix.req.apache"))
                    .requires(t(lang, "fix.req.clients"))
                    .validate(Some("apachectl configtest")),
            ))
        }
        Kind::MinVersion(server) => {
            static HAPROXY: LazyLock<Regex> =
                LazyLock::new(|| re(r"\bssl-min-ver\s+(?P<v>[\w.]+)"));
            static OPENSSL: LazyLock<Regex> = LazyLock::new(|| {
                re(r#"^\s*MinProtocol\s*=\s*["']?(?P<v>[\w.]+)["']?\s*(?:#.*)?$"#)
            });
            static OPENVPN: LazyLock<Regex> =
                LazyLock::new(|| re(r"^\s*tls-version-min\s+(?P<v>[\d.]+)"));
            static ENVOY: LazyLock<Regex> =
                LazyLock::new(|| re(r#"tls_minimum_protocol_version:\s*["']?(?P<v>\w+)"#));
            static TRAEFIK: LazyLock<Regex> =
                LazyLock::new(|| re(r#"minVersion\s*[:=]\s*["']?(?P<v>\w+)"#));
            static POSTGRES: LazyLock<Regex> =
                LazyLock::new(|| re(r#"^\s*ssl_min_protocol_version\s*=\s*['"]?(?P<v>[\w.]+)"#));
            static DOVECOT: LazyLock<Regex> =
                LazyLock::new(|| re(r#"^\s*ssl_min_protocol\s*=\s*["']?(?P<v>[\w.]+)"#));
            let (rx, to, legacy): (&Regex, &str, &[&str]) = match server {
                Server::Haproxy => (&HAPROXY, "TLSv1.2", &["SSLv3", "TLSv1.0", "TLSv1.1"]),
                Server::OpenSsl => (&OPENSSL, "TLSv1.2", &["SSLv3", "TLSv1", "TLSv1.1"]),
                Server::OpenVpn => (&OPENVPN, "1.2", &["1.0", "1.1"]),
                Server::Envoy => (&ENVOY, "TLSv1_2", &["TLSv1_0", "TLSv1_1"]),
                Server::Postgres => (&POSTGRES, "TLSv1.2", &["TLSv1", "TLSv1.1"]),
                Server::Dovecot => (&DOVECOT, "TLSv1.2", &["SSLv3", "TLSv1", "TLSv1.1"]),
                _ => (&TRAEFIK, "VersionTLS12", &["VersionTLS10", "VersionTLS11"]),
            };
            let m = rx
                .captures(line)
                .and_then(|cap| cap.name("v"))
                .ok_or_else(|| c.unparsed())?;
            if !legacy.iter().any(|x| x.eq_ignore_ascii_case(m.as_str())) {
                return Ok(None);
            }
            Ok(Some(
                Rewrite::line(splice(line, m, to), t(lang, "fix.min_version"))
                    .requires(t(lang, "fix.req.clients"))
                    .validate(server.validate()),
            ))
        }
        Kind::GoVersion => {
            static RX: LazyLock<Regex> = LazyLock::new(|| {
                re(
                    r"\b(?P<k>MinVersion|MaxVersion)\s*:\s*tls\.(?P<v>VersionSSL30|VersionTLS1[0-3])\b",
                )
            });
            let mut out = line.to_string();
            let mut summaries = Vec::new();
            // Right to left, so earlier offsets stay valid.
            let caps: Vec<_> = RX.captures_iter(line).collect();
            for cap in caps.iter().rev() {
                let v = cap.name("v").unwrap();
                let (to, key) = match (&cap["k"], v.as_str()) {
                    ("MinVersion", "VersionTLS12" | "VersionTLS13") => continue,
                    ("MinVersion", _) => ("VersionTLS12", "fix.min_version"),
                    (_, "VersionTLS13") => continue,
                    _ => ("VersionTLS13", "fix.max_version"),
                };
                out = splice(&out, v, to);
                summaries.insert(0, t(lang, key));
            }
            if summaries.is_empty() {
                return if caps.is_empty() {
                    Err(c.unparsed())
                } else {
                    Ok(None)
                };
            }
            Ok(Some(
                Rewrite::line(out, summaries.join("; "))
                    .requires(t(lang, "fix.req.clients"))
                    .validate(Server::Go.validate()),
            ))
        }
        Kind::NodeVersion => {
            static RX: LazyLock<Regex> = LazyLock::new(|| {
                re(
                    r#"\b(?P<k>minVersion|maxVersion)\s*:\s*(?P<q>['"`])(?P<v>TLSv1(?:\.[0-3])?)(?P<q2>['"`])"#,
                )
            });
            let mut out = line.to_string();
            let mut summaries = Vec::new();
            let caps: Vec<_> = RX.captures_iter(line).collect();
            for cap in caps.iter().rev() {
                if cap["q"] != cap["q2"] {
                    continue;
                }
                let v = cap.name("v").unwrap();
                let (to, key) = match (&cap["k"], v.as_str()) {
                    ("minVersion", "TLSv1.2" | "TLSv1.3") => continue,
                    ("minVersion", _) => ("TLSv1.2", "fix.min_version"),
                    (_, "TLSv1.3") => continue,
                    _ => ("TLSv1.3", "fix.max_version"),
                };
                out = splice(&out, v, to);
                summaries.insert(0, t(lang, key));
            }
            if summaries.is_empty() {
                return if caps.is_empty() {
                    Err(c.unparsed())
                } else {
                    Ok(None)
                };
            }
            Ok(Some(
                Rewrite::line(out, summaries.join("; ")).requires(t(lang, "fix.req.clients")),
            ))
        }
        Kind::NodeSecureProtocol => {
            static RX: LazyLock<Regex> = LazyLock::new(|| {
                re(
                    r#"\bsecureProtocol\s*:\s*(?P<q>['"`])(?:SSLv3|TLSv1|TLSv1_1|TLSv1_2)_(?:client_|server_)?method(?P<q2>['"`])"#,
                )
            });
            let Some(cap) = RX.captures(line) else {
                // Already replaced by minVersion?
                return if line.contains("minVersion") {
                    Ok(None)
                } else {
                    Err(c.unparsed())
                };
            };
            if cap["q"] != cap["q2"] || line.contains("minVersion") {
                return Err(c.unparsed());
            }
            let q = &cap["q"];
            Ok(Some(
                Rewrite::line(
                    splice(
                        line,
                        cap.get(0).unwrap(),
                        &format!("minVersion: {q}TLSv1.2{q}"),
                    ),
                    t(lang, "fix.secure_protocol"),
                )
                .requires(t(lang, "fix.req.clients")),
            ))
        }
        Kind::ProtocolList(server) => {
            static SPRING: LazyLock<Regex> = LazyLock::new(|| {
                re(r"server\.ssl\.enabled-protocols\s*[=:]\s*(?P<list>[^\n#]*[^\s#])")
            });
            static KAFKA: LazyLock<Regex> = LazyLock::new(|| {
                re(
                    r"(?:^|\s)(?:[\w.-]+\.)?ssl\.(?:enabled\.protocols|enabledProtocols)\s*[=:]\s*(?P<list>[^\n#]*[^\s#])",
                )
            });
            static ELASTIC: LazyLock<Regex> =
                LazyLock::new(|| re(r"\bsupported_?[pP]rotocols\s*:\s*(?P<list>[^\n#]*[^\s#])"));
            static MYSQL: LazyLock<Regex> = LazyLock::new(|| {
                re(r"^\s*(?:admin[_-])?tls[_-]version\s*=\s*(?P<list>[^\n#]*[^\s#])")
            });
            static SPRING_ONE: LazyLock<Regex> =
                LazyLock::new(|| re(r#"server\.ssl\.protocol\s*[=:]\s*["']?(?P<v>[\w.]+)"#));
            static KAFKA_ONE: LazyLock<Regex> = LazyLock::new(|| {
                re(r#"(?:^|\s)(?:[\w.-]+\.)?ssl\.protocol\s*[=:]\s*["']?(?P<v>[\w.]+)"#)
            });
            let (list, one): (&Regex, Option<&Regex>) = match server {
                Server::Spring => (&SPRING, Some(&SPRING_ONE)),
                Server::Kafka => (&KAFKA, Some(&KAFKA_ONE)),
                Server::Elasticsearch => (&ELASTIC, None),
                _ => (&MYSQL, None),
            };
            let runtime = if server == Server::MySql {
                t(lang, "fix.req.mysql_tls")
            } else {
                t(lang, "fix.req.java")
            };
            if let Some(m) = list.captures(line).and_then(|cap| cap.name("list")) {
                // MySQL option files take the list unquoted; YAML and properties may quote it.
                let v = m.as_str();
                let (q, inner) = match (v.chars().next(), v.chars().last()) {
                    (Some(a @ ('"' | '\'')), Some(b))
                        if a == b && v.len() > 1 && !v[1..v.len() - 1].contains(a) =>
                    {
                        (&v[..1], &v[1..v.len() - 1])
                    }
                    _ => ("", v),
                };
                let Some(new) = csv_protocols(inner) else {
                    return Ok(None);
                };
                return Ok(Some(
                    Rewrite::line(
                        splice(line, m, &format!("{q}{new}{q}")),
                        t(lang, "fix.protocols"),
                    )
                    .requires(runtime)
                    .requires(t(lang, "fix.req.clients"))
                    .validate(server.validate()),
                ));
            }
            let m = one
                .and_then(|rx| rx.captures(line))
                .and_then(|cap| cap.name("v"))
                .ok_or_else(|| c.unparsed())?;
            if !matches!(m.as_str(), "SSLv3" | "TLSv1" | "TLSv1.1") {
                return Ok(None);
            }
            Ok(Some(
                Rewrite::line(splice(line, m, "TLS"), t(lang, "fix.protocols")).requires(runtime),
            ))
        }
        Kind::TomcatProtocols => {
            static RX: LazyLock<Regex> = LazyLock::new(|| {
                re(
                    r#"\b(?:sslEnabledProtocols|protocols)\s*=\s*(?P<q>["'])(?P<list>[^"']*)(?P<q2>["'])"#,
                )
            });
            let cap = RX.captures(line).ok_or_else(|| c.unparsed())?;
            if cap["q"] != cap["q2"] {
                return Err(c.unparsed());
            }
            let m = cap.name("list").unwrap();
            let v = m.as_str();
            if v.contains('-') || v.contains('!') || v.to_ascii_lowercase().contains("all") {
                return Err(c.unparsed());
            }
            let sep = if v.contains(',') {
                if v.contains(", ") { ", " } else { "," }
            } else if v.contains('+') {
                "+"
            } else {
                " "
            };
            let lead = if sep == "+" && v.trim_start().starts_with('+') {
                "+"
            } else {
                ""
            };
            let toks: Vec<&str> = v
                .split(|ch: char| ch == ',' || ch == '+' || ch.is_whitespace())
                .filter(|s| !s.is_empty())
                .collect();
            let Some((new, _)) = protocol_tokens(&toks) else {
                return Ok(None);
            };
            let joined = new.join(sep);
            Ok(Some(
                Rewrite::line(
                    splice(line, m, &format!("{lead}{joined}")),
                    t(lang, "fix.protocols"),
                )
                .requires(t(lang, "fix.req.java"))
                .requires(t(lang, "fix.req.clients")),
            ))
        }
        Kind::SshKex => ssh_kex(line, c),
        Kind::SshLegacy => ssh_legacy(line, c),
        Kind::StrongSwanKe => {
            static RX: LazyLock<Regex> = LazyLock::new(|| {
                re(r"^[ \t]*(?:proposals|esp_proposals)\s*=\s*(?P<list>[^#\n]*[^#\s])")
            });
            let m = RX
                .captures(line)
                .and_then(|cap| cap.name("list"))
                .ok_or_else(|| t(lang, "fix.manual.ipsec"))?;
            let ke = format!("ke1_{}", g.ike());
            let raw = m.as_str();
            let (q, inner) = match (raw.chars().next(), raw.chars().last()) {
                (Some(a @ ('"' | '\'')), Some(b))
                    if a == b && raw.len() > 1 && !raw[1..raw.len() - 1].contains(a) =>
                {
                    (&raw[..1], &raw[1..raw.len() - 1])
                }
                _ => ("", raw),
            };
            let proposals: Vec<&str> = inner
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            let mut out: Vec<String> = Vec::new();
            for p in &proposals {
                let lower = p.to_ascii_lowercase();
                let hybrid_exists = proposals.iter().any(|q| {
                    q.to_ascii_lowercase()
                        .strip_prefix(&lower)
                        .is_some_and(|rest| rest.starts_with("-ke1_"))
                });
                let classical = !lower.contains("mlkem")
                    && !lower.contains("ke1_")
                    && !hybrid_exists
                    && lower
                        .split('-')
                        .any(|tok| crate::scan::config::ike_group(tok).is_some());
                if classical {
                    out.push(format!("{p}-{ke}"));
                }
                out.push(p.to_string());
            }
            if out.len() == proposals.len() {
                return Ok(None);
            }
            let new = out.join(", ");
            Ok(Some(
                Rewrite::line(
                    splice(line, m, &format!("{q}{new}{q}")),
                    tf(lang, "fix.ipsec_ke", &[("ke", &ke)]),
                )
                .requires(t(lang, "fix.req.strongswan"))
                .validate(Some("swanctl --load-all")),
            ))
        }
        Kind::IkeV2 => {
            static RX: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*keyexchange\s*=\s*(?P<v>\w+)"));
            let m = RX
                .captures(line)
                .and_then(|cap| cap.name("v"))
                .ok_or_else(|| c.unparsed())?;
            if !m.as_str().eq_ignore_ascii_case("ikev1") {
                return Ok(None);
            }
            Ok(Some(
                Rewrite::line(splice(line, m, "ikev2"), t(lang, "fix.ikev2"))
                    .requires(t(lang, "fix.req.peers")),
            ))
        }
        Kind::Ciphers => ciphers(line, c),
        Kind::GoDebug => {
            static RX: LazyLock<Regex> =
                LazyLock::new(|| re(r"\b(?:tlsmlkem|tlskyber)\s*=\s*(?P<v>\d+)\b"));
            let caps: Vec<_> = RX.captures_iter(line).collect();
            if caps.is_empty() {
                return Err(c.unparsed());
            }
            let mut out = line.to_string();
            for cap in caps.iter().rev().filter(|cap| &cap["v"] == "0") {
                out = splice(&out, cap.name("v").unwrap(), "1");
            }
            if out == line {
                return Ok(None);
            }
            Ok(Some(Rewrite::line(out, t(lang, "fix.godebug"))))
        }
        Kind::DefaultMd => {
            static RX: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*default_md\s*=\s*(?P<v>\w+)"));
            let m = RX
                .captures(line)
                .and_then(|cap| cap.name("v"))
                .ok_or_else(|| c.unparsed())?;
            if !matches!(
                m.as_str().to_ascii_lowercase().as_str(),
                "md5" | "sha1" | "md4"
            ) {
                return Ok(None);
            }
            Ok(Some(Rewrite::line(
                splice(line, m, "sha256"),
                tf(lang, "fix.default_md", &[("alg", m.as_str())]),
            )))
        }
        Kind::OpenVpnAuth => {
            static RX: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*auth\s+(?P<v>[\w-]+)"));
            let m = RX
                .captures(line)
                .and_then(|cap| cap.name("v"))
                .ok_or_else(|| c.unparsed())?;
            if !matches!(m.as_str().to_ascii_lowercase().as_str(), "md5" | "sha1") {
                return Ok(None);
            }
            Ok(Some(
                Rewrite::line(
                    splice(line, m, "SHA256"),
                    tf(lang, "fix.openvpn_auth", &[("alg", m.as_str())]),
                )
                .requires(t(lang, "fix.req.peers")),
            ))
        }
        Kind::PgPassword => {
            static RX: LazyLock<Regex> = LazyLock::new(|| {
                re(r#"^\s*password_encryption\s*=\s*(?P<v>'[^'\n]*'|"[^"\n]*"|[\w-]+)"#)
            });
            let m = RX
                .captures(line)
                .and_then(|cap| cap.name("v"))
                .ok_or_else(|| c.unparsed())?;
            if !m
                .as_str()
                .trim_matches(['\'', '"'])
                .eq_ignore_ascii_case("md5")
            {
                return Ok(None);
            }
            // A value with dashes must be quoted in postgresql.conf.
            Ok(Some(
                Rewrite::line(
                    splice(line, m, "'scram-sha-256'"),
                    t(lang, "fix.pg_password"),
                )
                .requires(t(lang, "fix.req.pg_scram"))
                .validate(Server::Postgres.validate()),
            ))
        }
        Kind::MySqlAuth => {
            static RX: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?P<v>mysql_native_password)\b"));
            let Some(m) = RX.captures(line).and_then(|cap| cap.name("v")) else {
                return if line.contains("caching_sha2_password") {
                    Ok(None)
                } else {
                    Err(c.unparsed())
                };
            };
            Ok(Some(
                Rewrite::line(
                    splice(line, m, "caching_sha2_password"),
                    t(lang, "fix.mysql_auth"),
                )
                .requires(t(lang, "fix.req.mysql_auth"))
                .validate(Server::MySql.validate()),
            ))
        }
        Kind::ElbPolicy => elb_policy(line, c),
        Kind::ElbDefault => elb_default(doc, i, c),
    }
}

/// AWS load balancer TLS policies and their post-quantum twins: the same
/// protocols and cipher suites plus the hybrid groups X25519MLKEM768,
/// SecP256r1MLKEM768 and SecP384r1MLKEM1024 on TLS 1.3 (AWS, "Security
/// policies for your Application Load Balancer" and "… Network Load
/// Balancer"; the names are the same for both).
const ELB_PQ_TWINS: &[(&str, &str)] = &[
    (
        "ELBSecurityPolicy-TLS13-1-3-2021-06",
        "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-2021-06",
        "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
        "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06",
        "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06",
        "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-0-2021-06",
        "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04",
        "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04",
        "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04",
        "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04",
        "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04",
        "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04",
        "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
    ),
    (
        "ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04",
        "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
    ),
];

/// The post-quantum policies AWS recommends: TLS 1.3 with hybrid ML-KEM,
/// TLS 1.2 with forward-secret AES-GCM suites.
pub const ELB_PQ_RECOMMENDED: &str = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09";
const ELB_PQ_RECOMMENDED_FIPS: &str = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09";

/// Where an ELB policy should go.
enum ElbTarget {
    /// Already post-quantum.
    Done,
    /// Same protocols and suites, post-quantum.
    Twin(&'static str),
    /// TLS 1.1 dropped to reach a post-quantum policy.
    Raise(&'static str),
    /// A policy from before TLS 1.3: AWS's recommendation.
    Replace(&'static str),
    /// Unknown or special-purpose (RFC 9151, CNSA): a person chooses.
    Manual,
}

fn elb_target(policy: &str) -> ElbTarget {
    if policy.contains("-PQ-") {
        return ElbTarget::Done;
    }
    if let Some((_, pq)) = ELB_PQ_TWINS
        .iter()
        .find(|(old, _)| old.eq_ignore_ascii_case(policy))
    {
        return ElbTarget::Twin(pq);
    }
    match policy {
        "ELBSecurityPolicy-TLS13-1-1-2021-06" => {
            ElbTarget::Raise("ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")
        }
        "ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04" => {
            ElbTarget::Raise("ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09")
        }
        p if p.contains("TLS13") || p.contains("RFC9151") || p.contains("CNSA") => {
            ElbTarget::Manual
        }
        p if p.contains("FIPS") => ElbTarget::Replace(ELB_PQ_RECOMMENDED_FIPS),
        _ => ElbTarget::Replace(ELB_PQ_RECOMMENDED),
    }
}

fn elb_validate(file_name: &str) -> &'static str {
    if file_name.ends_with(".tf") {
        "terraform validate"
    } else {
        "cfn-lint {file}"
    }
}

/// `ssl_policy = "…"` (Terraform) or `SslPolicy: …` (CloudFormation).
fn elb_policy(line: &str, c: &Ctx<'_>) -> Outcome {
    static RX: LazyLock<Regex> = LazyLock::new(|| re(r"(?P<p>ELBSecurityPolicy-[\w-]+)"));
    let lang = c.lang;
    let m = RX
        .captures(line)
        .and_then(|cap| cap.name("p"))
        .ok_or_else(|| c.unparsed())?;
    let old = m.as_str();
    let (new, summary, clients) = match elb_target(old) {
        ElbTarget::Done => return Ok(None),
        ElbTarget::Manual => {
            return Err(tf(lang, "fix.manual.elb_policy", &[("policy", old)]));
        }
        ElbTarget::Twin(p) => (p, tf(lang, "fix.elb_twin", &[("policy", p)]), false),
        ElbTarget::Raise(p) => (
            p,
            tf(lang, "fix.elb_raise", &[("old", old), ("policy", p)]),
            true,
        ),
        ElbTarget::Replace(p) => (
            p,
            tf(lang, "fix.elb_replace", &[("old", old), ("policy", p)]),
            true,
        ),
    };
    let mut rw = Rewrite::line(splice(line, m, new), summary)
        .requires(t(lang, "fix.req.elb"))
        .validate(Some(elb_validate(c.file_name)));
    if clients {
        rw = rw.requires(t(lang, "fix.req.clients"));
    }
    Ok(Some(rw))
}

/// Lines `start..end` of the HCL block around line `i`.
fn hcl_block(doc: &Doc, i: usize) -> (usize, usize) {
    let text = doc.cur.join("\n");
    let masked = crate::scan::iac::mask_hcl(&text);
    let masked_lines: Vec<&[u8]> = masked.split(|&b| b == b'\n').collect();
    let braces = |j: usize| -> i64 {
        masked_lines.get(j).map_or(0, |l| {
            let open = l.iter().filter(|&&b| b == b'{').count() as i64;
            let close = l.iter().filter(|&&b| b == b'}').count() as i64;
            open - close
        })
    };
    let mut depth = 0;
    let mut start = 0;
    for j in (0..i).rev() {
        depth -= braces(j);
        if depth < 0 {
            start = j + 1;
            break;
        }
    }
    let mut depth = 0;
    let mut end = doc.cur.len();
    for j in i..doc.cur.len() {
        depth += braces(j);
        if depth < 0 {
            end = j;
            break;
        }
    }
    (start, end)
}

fn yaml_indent(l: &str) -> usize {
    l.len() - l.trim_start_matches(' ').len()
}

/// Does a sibling key of line `i` (same indentation, same mapping) start
/// with `key`?
fn yaml_sibling(doc: &Doc, i: usize, key: &str) -> bool {
    let ind = yaml_indent(&doc.cur[i]);
    let content = |l: &str| !l.trim().is_empty() && !l.trim_start().starts_with('#');
    let check = |j: usize| -> Option<bool> {
        let l = &doc.cur[j];
        if !content(l) {
            return Some(false);
        }
        match yaml_indent(l) {
            k if k < ind => None,
            k if k == ind => Some(l.trim_start().starts_with(key)),
            _ => Some(false),
        }
    };
    for j in (0..i).rev() {
        match check(j) {
            None => break,
            Some(true) => return true,
            Some(false) => {}
        }
    }
    for j in i + 1..doc.cur.len() {
        match check(j) {
            None => break,
            Some(true) => return true,
            Some(false) => {}
        }
    }
    false
}

/// Names the recommended post-quantum policy on a TLS listener that has
/// none: a line after `protocol = "HTTPS"` / `Protocol: HTTPS`.
fn elb_default(doc: &Doc, i: usize, c: &Ctx<'_>) -> Outcome {
    static TF: LazyLock<Regex> =
        LazyLock::new(|| re(r#"(?i)^(?P<i>\s*)protocol(?P<pad>\s*)=\s*"(?:https|tls)""#));
    static CFN: LazyLock<Regex> =
        LazyLock::new(|| re(r#"^(?P<i>\s*)Protocol:\s*["']?(?:HTTPS|TLS)["']?\s*(?:#.*)?$"#));
    static TF_POLICY: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*ssl_policy\s*="));
    let lang = c.lang;
    let line = doc.cur[i].as_str();
    let policy = ELB_PQ_RECOMMENDED;
    let new = if let Some(cap) = TF.captures(line) {
        let (start, end) = hcl_block(doc, i);
        let slice_text = doc.cur[start..end].join("\n");
        let masked = crate::scan::iac::mask_hcl(&slice_text);
        let mut depth = 0i64;
        for (l, mline) in doc.cur[start..end]
            .iter()
            .zip(masked.split(|&b| b == b'\n'))
        {
            if depth == 0 && TF_POLICY.is_match(l) {
                return Ok(None);
            }
            let open = mline.iter().filter(|&&b| b == b'{').count() as i64;
            let close = mline.iter().filter(|&&b| b == b'}').count() as i64;
            depth += open - close;
        }
        // Keep `terraform fmt` alignment: the `=` in the same column.
        let indent = &cap["i"];
        let width = "protocol".len() + cap["pad"].len();
        let pad = width.saturating_sub("ssl_policy".len()).max(1);
        format!("{indent}ssl_policy{}= \"{policy}\"", " ".repeat(pad))
    } else if let Some(cap) = CFN.captures(line) {
        if yaml_sibling(doc, i, "SslPolicy:") {
            return Ok(None);
        }
        format!("{}SslPolicy: {policy}", &cap["i"])
    } else if line.contains("\"Protocol\"") {
        return Err(tf(lang, "fix.manual.elb_json", &[("policy", policy)]));
    } else {
        return Err(c.unparsed());
    };
    // Inserted before the next line, so the protocol line must not be the
    // last one of the file.
    if i + 1 >= doc.cur.len() {
        return Err(c.unparsed());
    }
    Ok(Some(Rewrite {
        edits: vec![Edit::Insert(i + 1, new)],
        summary: tf(lang, "fix.elb_default", &[("policy", policy)]),
        requires: vec![t(lang, "fix.req.elb"), t(lang, "fix.req.clients")],
        validate: Some(elb_validate(c.file_name)),
    }))
}

/// Removes SSLv2/SSLv3/TLS 1.0/TLS 1.1 and makes sure TLS 1.2 and 1.3 are
/// allowed. Returns the new tokens and whether legacy versions were removed,
/// or `None` when nothing changes.
fn protocol_tokens(toks: &[&str]) -> Option<(Vec<String>, bool)> {
    let clean: Vec<&str> = toks
        .iter()
        .map(|t| t.trim().trim_matches(['"', '\'']))
        .filter(|t| !t.is_empty())
        .collect();
    let legacy = |t: &str| {
        matches!(
            t,
            "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.0" | "TLSv1.1" | "SSLv2Hello"
        )
    };
    let removed = clean.iter().any(|t| legacy(t));
    let mut out: Vec<String> = clean
        .iter()
        .filter(|t| !legacy(t))
        .map(|t| t.to_string())
        .collect();
    if (removed || out.is_empty()) && !out.iter().any(|t| t == "TLSv1.2") {
        out.push("TLSv1.2".into());
    }
    if !out.iter().any(|t| t == "TLSv1.3") {
        out.push("TLSv1.3".into());
    }
    if out.iter().all(|t| t == "TLSv1.2" || t == "TLSv1.3") {
        out.sort();
    }
    let same = out.len() == clean.len() && out.iter().zip(clean).all(|(a, b)| a == b);
    (!same).then_some((out, removed))
}

/// Edits a comma-separated Java protocol list (`TLSv1,TLSv1.2`, `[TLSv1, TLSv1.2]`).
fn csv_protocols(list: &str) -> Option<String> {
    let (open, inner, close) = match list.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
        Some(inner) => ("[", inner, "]"),
        None => ("", list, ""),
    };
    let quote = quote_of(inner.split(',').next().unwrap_or(""));
    let toks: Vec<&str> = inner
        .split(',')
        .map(|p| p.trim().trim_matches(['"', '\'']))
        .filter(|p| !p.is_empty())
        .collect();
    let (new, _) = protocol_tokens(&toks)?;
    let sep = if inner.contains(", ") { ", " } else { "," };
    let items: Vec<String> = new.iter().map(|t| format!("{quote}{t}{quote}")).collect();
    Some(format!("{open}{}{close}", items.join(sep)))
}

fn groups(server: Server, doc: &Doc, i: usize, c: &Ctx<'_>) -> Outcome {
    let lang = c.lang;
    let g = c.opts.group;
    let line = doc.cur[i].as_str();
    if server.uses_openssl()
        && let Some(v) = c.opts.openssl
        && v < Version(3, 5)
    {
        return Err(tf(
            lang,
            "fix.manual.openssl_old",
            &[("version", &v.to_string())],
        ));
    }
    let only_x25519 = matches!(server, Server::Caddy | Server::Envoy | Server::Traefik);
    if only_x25519 && g != Group::X25519MlKem768 {
        return Err(tf(
            lang,
            "fix.manual.group_unsupported",
            &[("server", server.name()), ("group", g.name())],
        ));
    }
    let summary = |explicit: bool| {
        if explicit {
            tf(lang, "fix.explicit_group", &[("group", g.name())])
        } else {
            tf(lang, "fix.add_group", &[("group", g.name())])
        }
    };
    let requirement = match server {
        Server::Caddy => t(lang, "fix.req.caddy"),
        Server::Envoy => tf(lang, "fix.req.envoy", &[("group", g.name())]),
        Server::Traefik => tf(lang, "fix.req.traefik", &[("group", g.name())]),
        Server::Node => t(lang, "fix.req.node"),
        Server::Go => tf(lang, "fix.req.go", &[("version", g.go_version())]),
        s => tf(lang, "fix.req.openssl", &[("server", s.name())]),
    };
    // A declared OpenSSL ≥ 3.5 needs no warning.
    let known_good = server.uses_openssl() && c.opts.openssl.is_some();
    let finish = |rw: Rewrite| -> Outcome {
        let rw = rw.validate(server.validate());
        Ok(Some(if known_good {
            rw
        } else {
            rw.requires(requirement.clone())
        }))
    };
    match server {
        Server::Postgres => {
            if line.trim_start().starts_with("ssl_ecdh_curve") {
                return Err(tf(lang, "fix.manual.pg_ecdh_curve", &[("group", g.name())]));
            }
            static RX: LazyLock<Regex> =
                LazyLock::new(|| re(r#"^\s*ssl_groups\s*=\s*(?P<v>'[^'\n]*'|"[^"\n]*"|[^\s#]+)"#));
            let m = RX
                .captures(line)
                .and_then(|cap| cap.name("v"))
                .ok_or_else(|| c.unparsed())?;
            let inner = m.as_str().trim_matches(['\'', '"']);
            if inner.trim().is_empty() {
                return Err(t(lang, "fix.manual.empty_list"));
            }
            let Some(new) = prepend_group(inner, g) else {
                return Ok(None);
            };
            // A list with colons must be quoted in postgresql.conf.
            let explicit = inner.trim().eq_ignore_ascii_case("auto");
            finish(Rewrite::line(
                splice(line, m, &format!("'{new}'")),
                summary(explicit),
            ))
        }
        Server::Nginx
        | Server::IngressNginx
        | Server::Apache
        | Server::Haproxy
        | Server::OpenSsl
        | Server::OpenVpn
        | Server::Dovecot
        | Server::Node => {
            static NGINX: LazyLock<Regex> =
                LazyLock::new(|| re(r#"\bssl_ecdh_curve\s+["']?(?P<list>[^;\s'"]+)"#));
            static INGRESS: LazyLock<Regex> =
                LazyLock::new(|| re(r#"ssl-ecdh-curve:\s*["']?(?P<list>[^"'\s#]+)"#));
            static APACHE: LazyLock<Regex> = LazyLock::new(|| {
                re(r#"\bSSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+["']?(?P<list>[^\s'"]+)"#)
            });
            static HAPROXY: LazyLock<Regex> = LazyLock::new(|| {
                re(
                    r#"\b(?:ssl-default-bind-curves|ssl-default-server-curves|curves)\s+["']?(?P<list>[\w:.*?/-]+)"#,
                )
            });
            static OPENSSL: LazyLock<Regex> =
                LazyLock::new(|| re(r#"^\s*(?:Groups|Curves)\s*=\s*["']?(?P<list>[^\s#'"]+)"#));
            static OPENVPN: LazyLock<Regex> =
                LazyLock::new(|| re(r#"^\s*tls-groups\s+["']?(?P<list>[^\s'"]+)"#));
            static NODE: LazyLock<Regex> =
                LazyLock::new(|| re(r#"\becdhCurve\s*:\s*['"`](?P<list>[^'"`]*)['"`]"#));
            static DOVECOT: LazyLock<Regex> =
                LazyLock::new(|| re(r#"^\s*ssl_curve_list\s*=\s*["']?(?P<list>[^\s#'"]+)"#));
            let rx: &Regex = match server {
                Server::Nginx => &NGINX,
                Server::IngressNginx => &INGRESS,
                Server::Apache => &APACHE,
                Server::Haproxy => &HAPROXY,
                Server::OpenSsl => &OPENSSL,
                Server::OpenVpn => &OPENVPN,
                Server::Dovecot => &DOVECOT,
                _ => &NODE,
            };
            let m = rx
                .captures(line)
                .and_then(|cap| cap.name("list"))
                .ok_or_else(|| c.unparsed())?;
            if m.as_str().trim().is_empty() {
                return Err(t(lang, "fix.manual.empty_list"));
            }
            let Some(new) = prepend_group(m.as_str(), g) else {
                return Ok(None);
            };
            let explicit = m.as_str().trim().eq_ignore_ascii_case("auto");
            finish(Rewrite::line(splice(line, m, &new), summary(explicit)))
        }
        Server::Caddy => {
            static RX: LazyLock<Regex> =
                LazyLock::new(|| re(r"^\s*curves\s+(?P<list>[^\n{}#]*[^\s{}#])"));
            let m = RX
                .captures(line)
                .and_then(|cap| cap.name("list"))
                .ok_or_else(|| c.unparsed())?;
            if has_token(m.as_str(), "x25519mlkem768") {
                return Ok(None);
            }
            let new = format!("x25519mlkem768 {}", m.as_str());
            finish(Rewrite::line(splice(line, m, &new), summary(false)))
        }
        Server::Envoy | Server::Traefik => {
            static ENVOY: LazyLock<Regex> = LazyLock::new(|| re(r"\becdh_curves\s*:(?P<rest>.*)$"));
            static TRAEFIK: LazyLock<Regex> =
                LazyLock::new(|| re(r"\bcurvePreferences\s*:(?P<rest>.*)$"));
            let rx: &Regex = if server == Server::Envoy {
                &ENVOY
            } else {
                &TRAEFIK
            };
            let rest = rx
                .captures(line)
                .and_then(|cap| cap.name("rest"))
                .ok_or_else(|| c.unparsed())?;
            yaml_list(doc, i, rest, g.name(), c).and_then(|o| match o {
                Some(rw) => finish(Rewrite {
                    summary: summary(false),
                    ..rw
                }),
                None => Ok(None),
            })
        }
        Server::Go => {
            static RX: LazyLock<Regex> = LazyLock::new(|| {
                re(r"\bCurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{(?P<rest>.*)$")
            });
            let rest = RX
                .captures(line)
                .and_then(|cap| cap.name("rest"))
                .ok_or_else(|| c.unparsed())?;
            let item = format!("tls.{}", g.name());
            let r = rest.as_str();
            let body = r.split("//").next().unwrap_or("");
            if body.trim().is_empty() {
                // One element per line: insert a line before the first one.
                let j = next_content_line(doc, i, "//").ok_or_else(|| c.unparsed())?;
                let next = doc.cur[j].as_str();
                if has_go_item(next, &item) {
                    return Ok(None);
                }
                if !next.trim_start().starts_with("tls.") {
                    return Err(c.unparsed());
                }
                let indent = &next[..next.len() - next.trim_start().len()];
                return finish(Rewrite {
                    edits: vec![Edit::Insert(j, format!("{indent}{item},"))],
                    summary: summary(false),
                    requires: Vec::new(),
                    validate: None,
                });
            }
            let inner = body.split('}').next().unwrap_or("");
            if body.trim_start().starts_with('}') || inner.trim().is_empty() {
                return Err(t(lang, "fix.manual.empty_list"));
            }
            if has_go_item(inner, &item) {
                return Ok(None);
            }
            let at = rest.start() + (r.len() - r.trim_start().len());
            finish(Rewrite::line(
                insert_at(line, at, &format!("{item}, ")),
                summary(false),
            ))
        }
        Server::Spring | Server::Kafka | Server::Elasticsearch | Server::MySql => Err(c.unparsed()),
    }
}

fn has_go_item(s: &str, item: &str) -> bool {
    s.split([',', '{', '}', ' ', '\t'])
        .any(|t| t.trim() == item)
}

/// The next line after `i` that is neither blank nor a comment.
fn next_content_line(doc: &Doc, i: usize, comment: &str) -> Option<usize> {
    (i + 1..doc.cur.len()).find(|&j| {
        let l = doc.cur[j].trim();
        !l.is_empty() && !l.starts_with(comment)
    })
}

/// Adds `name` in front of a YAML list given inline (`[a, b]`) or as a block.
fn yaml_list(doc: &Doc, i: usize, rest: regex::Match<'_>, name: &str, c: &Ctx<'_>) -> Outcome {
    let line = doc.cur[i].as_str();
    let r = rest.as_str();
    let body = r.split(" #").next().unwrap_or("").trim_end();
    let t0 = body.trim_start();
    if let Some(after) = t0.strip_prefix('[') {
        let inner = after.split(']').next().unwrap_or("");
        if !after.contains(']') {
            return Err(c.unparsed());
        }
        if inner.trim().is_empty() {
            return Err(t(c.lang, "fix.manual.empty_list"));
        }
        if has_token(inner, name) {
            return Ok(None);
        }
        let q = quote_of(inner);
        // Offset of the first item inside the brackets.
        let open = rest.start() + (r.len() - r.trim_start().len()) + 1;
        let at = open + (inner.len() - inner.trim_start().len());
        return Ok(Some(Rewrite::line(
            insert_at(line, at, &format!("{q}{name}{q}, ")),
            String::new(),
        )));
    }
    if !t0.is_empty() {
        return Err(c.unparsed());
    }
    static ITEM: LazyLock<Regex> = LazyLock::new(|| re(r"^(?P<ind>\s*)-\s+(?P<item>\S.*)$"));
    static KV: LazyLock<Regex> = LazyLock::new(|| re(r#"^[^"'\s][^:]*:(?:\s|$)"#));
    let j = next_content_line(doc, i, "#").ok_or_else(|| c.unparsed())?;
    let cap = ITEM.captures(&doc.cur[j]).ok_or_else(|| c.unparsed())?;
    if yaml_indent(&doc.cur[j]) < yaml_indent(line) || KV.is_match(cap["item"].trim_start()) {
        return Err(c.unparsed());
    }
    // The block runs while lines are items at the same indentation.
    let ind = cap["ind"].to_string();
    let mut k = j;
    while k < doc.cur.len() {
        let l = &doc.cur[k];
        if let Some(x) = ITEM.captures(l) {
            if x["ind"] == ind {
                if KV.is_match(x["item"].trim_start()) {
                    return Err(c.unparsed());
                }
                if has_token(&x["item"], name) {
                    return Ok(None);
                }
            } else if yaml_indent(l) < ind.len() {
                break;
            }
        } else if l.trim().is_empty() || l.trim_start().starts_with('#') {
        } else if yaml_indent(l) <= ind.len() {
            break;
        }
        k += 1;
    }
    let q = quote_of(&cap["item"]);
    Ok(Some(Rewrite {
        edits: vec![Edit::Insert(j, format!("{ind}- {q}{name}{q}"))],
        summary: String::new(),
        requires: Vec::new(),
        validate: None,
    }))
}

/// Post-quantum SSH key exchanges the declared OpenSSH version knows.
fn ssh_pq_kex(v: Option<Version>) -> Option<&'static [&'static str]> {
    const BOTH: &[&str] = &[
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512@openssh.com",
    ];
    match v {
        None => Some(BOTH),
        Some(v) if v >= Version(9, 9) => Some(BOTH),
        Some(v) if v >= Version(8, 5) => Some(&BOTH[1..]),
        Some(_) => None,
    }
}

static SSH_LIST: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)^(?P<pre>[ \t]*(?P<key>KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|HostbasedAcceptedAlgorithms|Ciphers|MACs)(?:[ \t]*=[ \t]*|[ \t]+))(?P<mode>[+^-]?)["']?(?P<list>[^\s#"']+)"#,
    )
});

fn ssh_validate(file_name: &str) -> &'static str {
    if file_name.to_ascii_lowercase().contains("sshd") {
        "sshd -t"
    } else {
        "ssh -G localhost"
    }
}

fn ssh_kex(line: &str, c: &Ctx<'_>) -> Outcome {
    let lang = c.lang;
    let cap = SSH_LIST.captures(line).ok_or_else(|| c.unparsed())?;
    if !cap["key"].eq_ignore_ascii_case("kexalgorithms") || matches!(&cap["mode"], "+" | "-") {
        return Err(c.unparsed());
    }
    let Some(pq) = ssh_pq_kex(c.opts.openssh) else {
        let v = c.opts.openssh.map(|v| v.to_string()).unwrap_or_default();
        return Err(tf(lang, "fix.manual.openssh_old", &[("version", &v)]));
    };
    let m = cap.name("list").unwrap();
    let names: Vec<&str> = m.as_str().split(',').collect();
    let add: Vec<&str> = pq
        .iter()
        .copied()
        .filter(|p| !names.iter().any(|n| n.eq_ignore_ascii_case(p)))
        .collect();
    if add.is_empty() {
        return Ok(None);
    }
    let new = format!("{},{}", add.join(","), m.as_str());
    let mut rw = Rewrite::line(
        splice(line, m, &new),
        tf(lang, "fix.ssh_kex", &[("kex", &add.join(", "))]),
    );
    rw = match c.opts.openssh {
        None => rw.requires(t(lang, "fix.req.openssh")),
        Some(v) if v < Version(9, 9) => rw.requires(t(lang, "fix.req.openssh_sntrup")),
        Some(_) => rw,
    };
    Ok(Some(
        rw.requires(t(lang, "fix.req.ssh_session"))
            .validate(Some(ssh_validate(c.file_name))),
    ))
}

fn ssh_legacy(line: &str, c: &Ctx<'_>) -> Outcome {
    let lang = c.lang;
    let cap = SSH_LIST.captures(line).ok_or_else(|| c.unparsed())?;
    let mode = &cap["mode"];
    if mode == "-" {
        return Ok(None);
    }
    let m = cap.name("list").unwrap();
    let legacy = |n: &str| {
        ssh::lookup(n)
            .is_some_and(|a| matches!(a.status, QuantumStatus::Broken | QuantumStatus::Weak))
    };
    let names: Vec<&str> = m.as_str().split(',').filter(|n| !n.is_empty()).collect();
    let removed: Vec<&str> = names.iter().copied().filter(|n| legacy(n)).collect();
    if removed.is_empty() {
        return Ok(None);
    }
    let kept: Vec<&str> = names.iter().copied().filter(|n| !legacy(n)).collect();
    let algs = removed.join(", ");
    let rw = if kept.is_empty() {
        if mode.is_empty() {
            return Err(t(lang, "fix.manual.only_legacy"));
        }
        // `+legacy` / `^legacy` only adds to the defaults: drop the directive.
        let indent = &line[..line.len() - line.trim_start().len()];
        Rewrite::line(
            format!("{indent}# {}", line.trim_start()),
            tf(lang, "fix.ssh_legacy_line", &[("algs", &algs)]),
        )
    } else {
        Rewrite::line(
            splice(line, m, &kept.join(",")),
            tf(lang, "fix.ssh_legacy", &[("algs", &algs)]),
        )
    };
    Ok(Some(
        rw.requires(t(lang, "fix.req.clients"))
            .requires(t(lang, "fix.req.ssh_session"))
            .validate(Some(ssh_validate(c.file_name))),
    ))
}

static CIPHER_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?:3DES|DES-CBC3-SHA|DES-CBC-SHA|RC4(?:-[\w-]+)?|BF-CBC|DES-EDE3-CBC|DES-CBC|NULL-[\w-]+|EXP-[\w-]+|AES(?:128|256)(?:-GCM)?-SHA(?:256|384)?|kRSA|TLS_RSA_WITH_\w+)$",
    )
});

fn ciphers(line: &str, c: &Ctx<'_>) -> Outcome {
    static QUOTED: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"\b(?:ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers|ssl-default-server-ciphers|ciphers|CipherString|server\.ssl\.ciphers|ssl[_-]cipher|ssl_cipher_list)\b(?:\s*[=:]\s*|\s+)(?P<q>["'])(?P<list>[^"'\n]*)(?P<q2>["'])"#,
        )
    });
    static BRACKETED: LazyLock<Regex> =
        LazyLock::new(|| re(r"\b(?:ciphers|server\.ssl\.ciphers)\s*[=:]\s*\[(?P<list>[^\]\n]*)\]"));
    static UNQUOTED: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"\b(?:ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers|ssl-default-server-ciphers|ciphers|CipherString|server\.ssl\.ciphers|ssl[_-]cipher|ssl_cipher_list)\b(?:\s*[=:]\s*|\s+)(?P<list>[^\s;"'#]+)"#,
        )
    });
    let lang = c.lang;
    let m = if let Some(cap) = QUOTED.captures(line) {
        if cap["q"] != cap["q2"] {
            return Err(c.unparsed());
        }
        cap.name("list").unwrap()
    } else if let Some(cap) = BRACKETED.captures(line) {
        cap.name("list").unwrap()
    } else if line.trim_start().starts_with("cipher ") {
        return Err(t(lang, "fix.manual.openvpn_cipher"));
    } else if let Some(m) = UNQUOTED.captures(line).and_then(|cap| cap.name("list")) {
        let rest = line[m.end()..]
            .split([';', '#'])
            .next()
            .unwrap_or("")
            .trim();
        if !rest.is_empty() {
            return Err(c.unparsed());
        }
        m
    } else {
        return Err(c.unparsed());
    };
    let raw = m.as_str();
    if raw.contains(['$', '(', ')', '[', ']', '{', '}']) || raw.trim().is_empty() {
        return Err(c.unparsed());
    }
    let sep = if raw.contains(':') {
        ":"
    } else if raw.contains(',') {
        if raw.contains(", ") { ", " } else { "," }
    } else if raw.contains(char::is_whitespace) {
        " "
    } else {
        ":"
    };
    let toks: Vec<&str> = match sep {
        ":" => raw.split(':').collect(),
        "," | ", " => raw.split(',').map(str::trim).collect(),
        _ => raw.split_whitespace().collect(),
    };
    let is_legacy = |t: &str| {
        let bare = t.trim().trim_matches(['"', '\'']).trim_start_matches('+');
        CIPHER_TOKEN.is_match(bare)
    };
    let removed: Vec<&str> = toks.iter().copied().filter(|t| is_legacy(t)).collect();
    if removed.is_empty() {
        return Ok(None);
    }
    let kept: Vec<&str> = toks.iter().copied().filter(|t| !is_legacy(t)).collect();
    let positive = kept.iter().any(|t| {
        let bare = t.trim().trim_matches(['"', '\'']);
        !bare.is_empty() && !bare.starts_with(['!', '-', '+', '@'])
    });
    if !positive {
        return Err(t(lang, "fix.manual.only_legacy"));
    }
    Ok(Some(
        Rewrite::line(
            splice(line, m, &kept.join(sep)),
            tf(lang, "fix.ciphers", &[("suites", &removed.join(", "))]),
        )
        .requires(t(lang, "fix.req.clients")),
    ))
}

// ------------------------------------------------------------------------------ document

/// A text file as lines, with the edits made so far.
struct Doc {
    orig: Vec<String>,
    cur: Vec<String>,
    inserted: Vec<Vec<String>>,
    eol: Vec<&'static str>,
}

impl Doc {
    fn new(text: &str) -> Doc {
        let mut orig = Vec::new();
        let mut eol = Vec::new();
        for l in text.split_inclusive('\n') {
            if let Some(s) = l.strip_suffix("\r\n") {
                orig.push(s.to_string());
                eol.push("\r\n");
            } else if let Some(s) = l.strip_suffix('\n') {
                orig.push(s.to_string());
                eol.push("\n");
            } else {
                orig.push(l.to_string());
                eol.push("");
            }
        }
        Doc {
            cur: orig.clone(),
            inserted: vec![Vec::new(); orig.len()],
            orig,
            eol,
        }
    }

    fn changed(&self, i: usize) -> bool {
        self.cur[i] != self.orig[i] || !self.inserted[i].is_empty()
    }

    /// Line ending for lines inserted before line `i`.
    fn insert_eol(&self, i: usize) -> &'static str {
        match self.eol[i] {
            "" if self.eol.contains(&"\r\n") => "\r\n",
            "" => "\n",
            e => e,
        }
    }

    fn apply(&mut self, i: usize, edits: Vec<Edit>) {
        for e in edits {
            match e {
                Edit::Line(s) => self.cur[i] = s,
                Edit::Insert(j, s) => self.inserted[j].push(s),
            }
        }
    }

    fn text(&self) -> String {
        let mut s = String::new();
        for i in 0..self.orig.len() {
            for l in &self.inserted[i] {
                s.push_str(l);
                s.push_str(self.insert_eol(i));
            }
            s.push_str(&self.cur[i]);
            s.push_str(self.eol[i]);
        }
        s
    }

    /// Unified diff (3 lines of context) between the original and edited text.
    fn diff(&self, path: &str) -> String {
        const CONTEXT: usize = 3;
        let n = self.orig.len();
        let changed: Vec<usize> = (0..n).filter(|&i| self.changed(i)).collect();
        if changed.is_empty() {
            return String::new();
        }
        let mut hunks: Vec<(usize, usize)> = Vec::new();
        for &i in &changed {
            match hunks.last_mut() {
                Some((_, last)) if i - *last <= 2 * CONTEXT + 1 => *last = i,
                _ => hunks.push((i, i)),
            }
        }
        let mut out = format!("--- a/{path}\n+++ b/{path}\n");
        let mut delta: isize = 0;
        for (first, last) in hunks {
            let start = first.saturating_sub(CONTEXT);
            let end = (last + 1 + CONTEXT).min(n);
            let (mut old_n, mut new_n, mut grown) = (0usize, 0usize, 0isize);
            let mut body = String::new();
            let put = |body: &mut String, prefix: char, text: &str, eol: &str| {
                body.push(prefix);
                body.push_str(text);
                if eol.is_empty() {
                    body.push_str("\n\\ No newline at end of file\n");
                } else {
                    body.push_str(eol);
                }
            };
            let mut i = start;
            while i < end {
                if self.cur[i] == self.orig[i] {
                    for l in &self.inserted[i] {
                        put(&mut body, '+', l, self.insert_eol(i));
                        new_n += 1;
                        grown += 1;
                    }
                    put(&mut body, ' ', &self.orig[i], self.eol[i]);
                    old_n += 1;
                    new_n += 1;
                    i += 1;
                    continue;
                }
                // A run of rewritten lines: the old lines, then the new ones.
                let run_end = (i..end)
                    .find(|&k| self.cur[k] == self.orig[k])
                    .unwrap_or(end);
                for k in i..run_end {
                    put(&mut body, '-', &self.orig[k], self.eol[k]);
                    old_n += 1;
                }
                for k in i..run_end {
                    for l in &self.inserted[k] {
                        put(&mut body, '+', l, self.insert_eol(k));
                        new_n += 1;
                        grown += 1;
                    }
                    put(&mut body, '+', &self.cur[k], self.eol[k]);
                    new_n += 1;
                }
                i = run_end;
            }
            let new_start = start as isize + delta;
            let _ = writeln!(
                out,
                "@@ -{},{} +{},{} @@",
                start + 1,
                old_n,
                new_start + 1,
                new_n
            );
            out.push_str(&body);
            delta += grown;
        }
        out
    }
}

// ------------------------------------------------------------------------------ planning

/// Builds the patch for the active configuration findings of `report`.
/// `resolve` maps a report path to the file on disk.
pub fn build(
    report: &ScanReport,
    resolve: &dyn Fn(&str) -> PathBuf,
    opts: &FixOptions,
    lang: Lang,
) -> FixPlan {
    let mut plan = FixPlan {
        group: opts.group.name().into(),
        ..Default::default()
    };
    let mut by_file: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in report
        .findings
        .iter()
        .filter(|f| !f.is_suppressed() && f.status.needs_action())
    {
        let handled = kind_of(&f.rule_id).is_some() || manual_hint(&f.rule_id).is_some();
        let (Some(path), Some(_)) = (f.location.path.as_deref(), f.location.line) else {
            plan.other += 1;
            continue;
        };
        if !handled {
            plan.other += 1;
            continue;
        }
        if !opts.only.is_empty() && !opts.only.iter().any(|o| o == &f.rule_id) {
            continue;
        }
        if !opts.include_tests && f.context.get("test").is_some_and(|v| v == "true") {
            plan.tests_skipped += 1;
            continue;
        }
        by_file.entry(path).or_default().push(f);
    }
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for (path, findings) in by_file {
        let fs_path = resolve(path);
        let manual_all = |plan: &mut FixPlan, reason: &str| {
            for f in &findings {
                plan.manual.push(manual(f, path, reason.to_string()));
            }
        };
        let real = std::fs::canonicalize(&fs_path).unwrap_or_else(|_| fs_path.clone());
        if !seen.insert(real) {
            // The same file reached twice (symlink): it is patched once.
            continue;
        }
        let text = match std::fs::read(&fs_path).map(String::from_utf8) {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => {
                manual_all(
                    &mut plan,
                    &tf(lang, "fix.manual.unreadable", &[("error", "not UTF-8")]),
                );
                continue;
            }
            Err(e) => {
                manual_all(
                    &mut plan,
                    &tf(lang, "fix.manual.unreadable", &[("error", &e.to_string())]),
                );
                continue;
            }
        };
        let mut doc = Doc::new(&text);
        let file_name = fs_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ctx = Ctx {
            opts,
            lang,
            file_name: &file_name,
        };
        let mut by_line: BTreeMap<(usize, Kind), Vec<&Finding>> = BTreeMap::new();
        for f in &findings {
            let line = f.location.line.unwrap_or(0);
            match kind_of(&f.rule_id) {
                Some(k) => by_line.entry((line, k)).or_default().push(f),
                None => {
                    let reason = manual_hint(&f.rule_id)
                        .map(|k| t(lang, k))
                        .unwrap_or_default();
                    plan.manual.push(manual(f, path, reason));
                }
            }
        }
        let mut changes = Vec::new();
        for ((line, kind), fs) in by_line {
            let outcome = if line == 0 || line > doc.cur.len() {
                Err(t(lang, "fix.manual.unparsed"))
            } else {
                rewrite(kind, &doc, line - 1, &ctx)
            };
            match outcome {
                Ok(Some(rw)) => {
                    let rules: BTreeSet<String> = fs.iter().map(|f| f.rule_id.clone()).collect();
                    changes.push(Change {
                        line,
                        rules: rules.into_iter().collect(),
                        findings: fs.iter().map(|f| f.id.clone()).collect(),
                        summary: rw.summary.clone(),
                        requires: rw.requires.clone(),
                        validate: rw
                            .validate
                            .map(|v| v.replace("{file}", &shell_path(&fs_path))),
                    });
                    doc.apply(line - 1, rw.edits);
                }
                Ok(None) => {}
                Err(reason) => {
                    for f in fs {
                        plan.manual.push(manual(f, path, reason.clone()));
                    }
                }
            }
        }
        if changes.is_empty() {
            continue;
        }
        let shown = patch_path(&fs_path);
        plan.files.push(FilePatch {
            diff: doc.diff(&shown),
            path: shown,
            patched: doc.text(),
            original: text,
            fs_path,
            changes,
        });
    }
    plan
}

fn manual(f: &Finding, path: &str, reason: String) -> ManualItem {
    ManualItem {
        path: path.to_string(),
        line: f.location.line.unwrap_or(0),
        rule: f.rule_id.clone(),
        finding: f.id.clone(),
        reason,
    }
}

/// The path written in the patch: relative to the working directory when
/// possible (`git apply`), otherwise without the leading `/` (`patch -p1 -d /`).
fn patch_path(p: &Path) -> String {
    let rel = match std::env::current_dir() {
        Ok(cwd) if p.is_absolute() => p.strip_prefix(&cwd).unwrap_or(p).to_path_buf(),
        _ => p.to_path_buf(),
    };
    let s = rel.to_string_lossy().replace('\\', "/");
    let mut s = s.as_str();
    while let Some(r) = s.strip_prefix("./") {
        s = r;
    }
    s.trim_start_matches('/').to_string()
}

/// A path quoted for a POSIX shell when it needs it.
fn shell_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let mut s = s.as_ref();
    while let Some(r) = s.strip_prefix("./") {
        s = r;
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+:@".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

// ------------------------------------------------------------------------------ applying

/// Result of writing one file.
pub struct Applied {
    pub path: String,
    /// Where the original was kept (relative to the working directory when possible).
    pub backup: Option<String>,
}

/// Writes the patched files. Each file is replaced atomically (temporary file
/// and rename next to the real file, so symlinks keep pointing at it), keeps
/// its permissions and, with `backup`, its original content in
/// `<file>.pqtools.bak`. A file that changed since it was read is left alone.
pub fn apply(plan: &FixPlan, backup: bool) -> Vec<Result<Applied, (String, String)>> {
    plan.files
        .iter()
        .map(|p| apply_one(p, backup).map_err(|e| (p.path.clone(), e.to_string())))
        .collect()
}

fn apply_one(p: &FilePatch, backup: bool) -> std::io::Result<Applied> {
    let real = std::fs::canonicalize(&p.fs_path)?;
    if std::fs::read(&real)? != p.original.as_bytes() {
        return Err(std::io::Error::other("the file changed since it was read"));
    }
    let meta = std::fs::metadata(&real)?;
    let backup_path = if backup {
        let mut b = real.as_os_str().to_owned();
        b.push(".pqtools.bak");
        Some(create_new_file(
            Path::new(&b),
            p.original.as_bytes(),
            &meta,
        )?)
    } else {
        None
    };
    let dir = real.parent().unwrap_or(Path::new("."));
    let name = real
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = create_new_file(
        &dir.join(format!(".{name}.pqtools-{}.tmp", std::process::id())),
        p.patched.as_bytes(),
        &meta,
    )?;
    let replace = || -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // Keep the owner when running as root; ignored otherwise.
            let _ = std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()));
        }
        std::fs::rename(&tmp, &real)
    };
    if let Err(e) = replace() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(Applied {
        path: p.path.clone(),
        backup: backup_path.map(|b| {
            std::env::current_dir()
                .ok()
                .and_then(|cwd| b.strip_prefix(cwd).ok().map(|r| r.display().to_string()))
                .unwrap_or_else(|| b.display().to_string())
        }),
    })
}

/// Writes `data` to a new file at `base` (or `base.1`, `base.2` …). It never
/// follows or replaces an entry that is already there, a symlink included, and
/// the file is created with the permissions of `like`: a copy of a `0600`
/// configuration holding a password is not readable by others, not even for a
/// moment. `fix --apply` often runs as root.
fn create_new_file(base: &Path, data: &[u8], like: &std::fs::Metadata) -> std::io::Result<PathBuf> {
    for n in 0u32..1000 {
        let path = if n == 0 {
            base.to_path_buf()
        } else {
            let mut s = base.as_os_str().to_owned();
            s.push(format!(".{n}"));
            PathBuf::from(s)
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            options.mode(like.permissions().mode() & 0o777);
        }
        let mut f = match options.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let written = f
            .write_all(data)
            .and_then(|()| f.sync_all())
            .and_then(|()| f.set_permissions(like.permissions()));
        if let Err(e) = written {
            drop(f);
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
        return Ok(path);
    }
    Err(std::io::Error::other(format!(
        "no free file name next to {}",
        base.display()
    )))
}

// ------------------------------------------------------------------------------ rendering

/// Human-readable summary followed by the patch.
pub fn render_text(plan: &FixPlan, lang: Lang, color: bool) -> String {
    use crate::report::console::terminal_safe as safe;
    let paint = |code: &str, s: &str| {
        if color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    };
    let mut o = String::new();
    if plan.files.is_empty() {
        let _ = writeln!(o, "{}", t(lang, "fix.nothing"));
    } else {
        let _ = writeln!(
            o,
            "{}\n",
            paint(
                "1",
                &tf(
                    lang,
                    "fix.header",
                    &[
                        ("changes", &plan.change_count().to_string()),
                        ("files", &plan.files.len().to_string()),
                        ("group", &plan.group),
                    ]
                )
            )
        );
        for f in &plan.files {
            let _ = writeln!(o, "{}", paint("1", &safe(&f.path)));
            let mut validations: Vec<&str> = Vec::new();
            for c in &f.changes {
                let _ = writeln!(
                    o,
                    "  {:>4}  {}  {}",
                    c.line,
                    safe(&c.summary),
                    paint("2", &format!("[{}]", c.rules.join(", ")))
                );
                for r in &c.requires {
                    let _ = writeln!(o, "        {}: {}", t(lang, "fix.requires"), safe(r));
                }
                if let Some(v) = &c.validate
                    && !validations.contains(&v.as_str())
                {
                    validations.push(v);
                }
            }
            for v in validations {
                let _ = writeln!(o, "  {}: {}", t(lang, "fix.validate"), safe(v));
            }
            o.push('\n');
        }
        for l in plan.diff().lines() {
            let s = safe(l.trim_end_matches('\r'));
            let code = if l.starts_with("+++") || l.starts_with("---") {
                "1"
            } else if l.starts_with('+') {
                "32"
            } else if l.starts_with('-') {
                "31"
            } else if l.starts_with("@@") {
                "36"
            } else {
                ""
            };
            let _ = writeln!(
                o,
                "{}",
                if code.is_empty() {
                    s.into_owned()
                } else {
                    paint(code, &s)
                }
            );
        }
    }
    if !plan.manual.is_empty() {
        let _ = writeln!(
            o,
            "\n{}",
            paint(
                "1",
                &tf(
                    lang,
                    "fix.manual_title",
                    &[("n", &plan.manual.len().to_string())]
                )
            )
        );
        for m in &plan.manual {
            let _ = writeln!(
                o,
                "  {}:{}  {} — {}",
                safe(&m.path),
                m.line,
                m.rule,
                safe(&m.reason)
            );
        }
    }
    if plan.other > 0 {
        let _ = writeln!(
            o,
            "\n{}",
            tf(lang, "fix.other", &[("n", &plan.other.to_string())])
        );
    }
    if plan.tests_skipped > 0 {
        let _ = writeln!(
            o,
            "{}",
            tf(
                lang,
                "fix.tests_skipped",
                &[("n", &plan.tests_skipped.to_string())]
            )
        );
    }
    o
}

// ------------------------------------------------------------------------------ explain support

/// Example lines for every rewrite, run through the real fixer by `explain`
/// (and by the tests), so the documentation cannot drift from the code.
pub const EXAMPLES: &[(&str, &str, &str)] = &[
    (
        "tf.aws.lb-ssl-policy",
        "main.tf",
        "  ssl_policy        = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"",
    ),
    (
        "cfn.elb-ssl-policy",
        "template.yaml",
        "      SslPolicy: ELBSecurityPolicy-2016-08",
    ),
    (
        "tf.aws.lb-default-ssl-policy",
        "main.tf",
        "  protocol          = \"HTTPS\"\n}",
    ),
    (
        "cfn.elb-default-ssl-policy",
        "template.yaml",
        "      Protocol: HTTPS\n      Port: 443",
    ),
    (
        "conf.nginx.ecdh-curve",
        "nginx.conf",
        "    ssl_ecdh_curve X25519:prime256v1;",
    ),
    (
        "k8s.ingress-nginx.ssl-ecdh-curve",
        "configmap.yaml",
        "  ssl-ecdh-curve: \"X25519:prime256v1\"",
    ),
    (
        "conf.apache.curves",
        "ssl.conf",
        "SSLOpenSSLConfCmd Curves X25519:secp384r1",
    ),
    (
        "conf.haproxy.curves",
        "haproxy.cfg",
        "    ssl-default-bind-curves X25519:P-256",
    ),
    (
        "conf.openssl.groups",
        "openssl.cnf",
        "Groups = X25519:P-256:P-384",
    ),
    (
        "conf.openvpn.tls-groups",
        "server.conf",
        "tls-groups X25519:prime256v1",
    ),
    (
        "conf.caddy.curves",
        "Caddyfile",
        "        curves x25519 secp256r1",
    ),
    (
        "conf.envoy.ecdh-curves",
        "envoy.yaml",
        "          ecdh_curves: [X25519, P-256]",
    ),
    (
        "conf.traefik.curves",
        "traefik.yml",
        "      curvePreferences: [CurveP256, X25519]",
    ),
    (
        "js.node.tls-ecdhcurve",
        "server.js",
        "  ecdhCurve: 'X25519:P-256',",
    ),
    (
        "go.tls.curvepreferences",
        "server.go",
        "\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},",
    ),
    (
        "conf.nginx.protocols-legacy",
        "nginx.conf",
        "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
    ),
    (
        "conf.nginx.protocols-no13",
        "nginx.conf",
        "    ssl_protocols TLSv1.2;",
    ),
    (
        "k8s.ingress-nginx.ssl-protocols",
        "configmap.yaml",
        "  ssl-protocols: \"TLSv1.2\"",
    ),
    (
        "conf.apache.protocol-legacy",
        "ssl.conf",
        "SSLProtocol TLSv1 TLSv1.1 TLSv1.2",
    ),
    (
        "conf.haproxy.min-ver",
        "haproxy.cfg",
        "    ssl-default-bind-options ssl-min-ver TLSv1.0",
    ),
    (
        "conf.openssl.min-protocol",
        "openssl.cnf",
        "MinProtocol = TLSv1",
    ),
    (
        "conf.openvpn.tls-version-min",
        "server.conf",
        "tls-version-min 1.0",
    ),
    (
        "conf.envoy.min-version",
        "envoy.yaml",
        "            tls_minimum_protocol_version: TLSv1_0",
    ),
    (
        "conf.traefik.min-version",
        "traefik.yml",
        "      minVersion: VersionTLS10",
    ),
    (
        "go.tls.minversion",
        "server.go",
        "\tMinVersion: tls.VersionTLS10,",
    ),
    (
        "go.tls.maxversion12",
        "server.go",
        "\tMaxVersion: tls.VersionTLS12,",
    ),
    (
        "js.node.tls-minversion",
        "server.js",
        "  minVersion: 'TLSv1',",
    ),
    (
        "js.node.secureprotocol",
        "server.js",
        "  secureProtocol: 'TLSv1_2_method',",
    ),
    (
        "conf.spring.ssl-protocols",
        "application.properties",
        "server.ssl.enabled-protocols=TLSv1,TLSv1.1,TLSv1.2",
    ),
    (
        "conf.tomcat.protocols",
        "server.xml",
        "<Connector port=\"8443\" sslEnabledProtocols=\"TLSv1,TLSv1.1,TLSv1.2\" />",
    ),
    (
        "ssh.kex.no-pq",
        "sshd_config",
        "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256",
    ),
    (
        "ssh.algorithm.legacy",
        "sshd_config",
        "Ciphers aes128-ctr,aes128-cbc,3des-cbc",
    ),
    (
        "ipsec.ke.no-pq",
        "swanctl.conf",
        "      proposals = aes256-sha256-ecp256",
    ),
    ("ipsec.ikev1", "ipsec.conf", "  keyexchange=ikev1"),
    (
        "conf.ciphers.legacy",
        "nginx.conf",
        "    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;",
    ),
    (
        "conf.ciphers.static-rsa",
        "nginx.conf",
        "    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA;",
    ),
    (
        "go.tls.godebug-disable-pq",
        "Dockerfile",
        "ENV GODEBUG=tlsmlkem=0",
    ),
    (
        "conf.openssl.default-md",
        "openssl.cnf",
        "default_md = sha1",
    ),
    ("conf.openvpn.auth", "client.conf", "auth SHA1"),
    (
        "conf.postgresql.groups",
        "postgresql.conf",
        "ssl_groups = 'X25519:prime256v1'",
    ),
    (
        "conf.dovecot.curves",
        "10-ssl.conf",
        "ssl_curve_list = X25519:P-256",
    ),
    (
        "conf.postgresql.min-protocol",
        "postgresql.conf",
        "ssl_min_protocol_version = 'TLSv1'",
    ),
    (
        "conf.dovecot.min-protocol",
        "10-ssl.conf",
        "ssl_min_protocol = TLSv1",
    ),
    (
        "conf.kafka.ssl-protocols",
        "server.properties",
        "ssl.enabled.protocols=TLSv1.2,TLSv1.1",
    ),
    (
        "conf.elasticsearch.ssl-protocols",
        "elasticsearch.yml",
        "xpack.security.http.ssl.supported_protocols: [ \"TLSv1.2\", \"TLSv1.1\" ]",
    ),
    (
        "conf.mysql.tls-version",
        "my.cnf",
        "tls_version = TLSv1,TLSv1.1,TLSv1.2",
    ),
    (
        "conf.postgresql.password-md5",
        "postgresql.conf",
        "password_encryption = md5",
    ),
    (
        "conf.mysql.native-password",
        "my.cnf",
        "default_authentication_plugin = mysql_native_password",
    ),
];

/// A worked example of the rewrite for `rule`: before, after, the summary,
/// prerequisites and the validation command.
pub struct Demo {
    pub file: &'static str,
    pub before: String,
    pub after: String,
    pub summary: String,
    pub requires: Vec<String>,
    pub validate: Option<String>,
}

pub fn demo(rule: &str, opts: &FixOptions, lang: Lang) -> Option<Demo> {
    let kind = kind_of(rule)?;
    let &(_, file, line) = EXAMPLES.iter().find(|(r, _, _)| *r == rule)?;
    let mut doc = Doc::new(line);
    let ctx = Ctx {
        opts,
        lang,
        file_name: file,
    };
    let rw = rewrite(kind, &doc, 0, &ctx).ok()??;
    let (summary, requires, validate) = (rw.summary.clone(), rw.requires.clone(), rw.validate);
    doc.apply(0, rw.edits);
    Some(Demo {
        file,
        before: line.to_string(),
        after: doc.text(),
        summary,
        requires,
        validate: validate.map(|v| v.replace("{file}", file)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fix_line(rule: &str, file: &str, line: &str, opts: &FixOptions) -> Outcome {
        let doc = Doc::new(line);
        let ctx = Ctx {
            opts,
            lang: Lang::En,
            file_name: file,
        };
        rewrite(kind_of(rule).unwrap(), &doc, 0, &ctx)
    }

    fn after(rule: &str, line: &str) -> String {
        after_with(rule, line, &FixOptions::default())
    }

    fn after_with(rule: &str, line: &str, opts: &FixOptions) -> String {
        let mut doc = Doc::new(line);
        let ctx = Ctx {
            opts,
            lang: Lang::En,
            file_name: "sshd_config",
        };
        let rw = rewrite(kind_of(rule).unwrap(), &doc, 0, &ctx)
            .unwrap_or_else(|e| panic!("{rule}: manual: {e}"))
            .unwrap_or_else(|| panic!("{rule}: no change for {line:?}"));
        doc.apply(0, rw.edits);
        doc.text()
    }

    #[test]
    fn load_balancer_policies_move_to_their_post_quantum_twins() {
        let opts = FixOptions::default();
        let rw = |line: &str| after_with("tf.aws.lb-ssl-policy", line, &opts);
        assert_eq!(
            rw(r#"  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06""#),
            r#"  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09""#
        );
        assert_eq!(
            rw(r#"  ssl_policy = "ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04""#),
            r#"  ssl_policy = "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09""#
        );
        assert_eq!(
            rw(r#"  ssl_policy = "ELBSecurityPolicy-FS-1-2-Res-2020-10""#),
            r#"  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09""#
        );
        assert_eq!(
            rw(r#"  ssl_policy = "ELBSecurityPolicy-TLS13-1-1-2021-06""#),
            r#"  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09""#
        );
        // Every twin is its policy with the date replaced by "PQ-2025-09".
        for (old, pq) in ELB_PQ_TWINS {
            let base = old.rsplitn(3, '-').last().unwrap();
            assert_eq!(*pq, format!("{base}-PQ-2025-09"), "{old}");
        }
        let fix = |rule: &str, file: &str, text: &str| fix_line(rule, file, text, &opts);
        // Already post-quantum, or special-purpose policies a person chooses.
        assert!(matches!(
            fix(
                "cfn.elb-ssl-policy",
                "t.yaml",
                "SslPolicy: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
            ),
            Ok(None)
        ));
        assert!(
            fix(
                "tf.aws.lb-ssl-policy",
                "main.tf",
                r#"ssl_policy = "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07""#
            )
            .is_err()
        );
        // A listener without a policy: JSON templates and a protocol on the
        // last line are left to a person.
        assert!(
            fix(
                "cfn.elb-default-ssl-policy",
                "t.json",
                r#"        "Protocol": "HTTPS""#
            )
            .is_err()
        );
        assert!(
            fix(
                "cfn.elb-default-ssl-policy",
                "t.yaml",
                "      Protocol: HTTPS"
            )
            .is_err()
        );
    }

    #[test]
    fn listeners_get_a_policy_line_aligned_with_their_attributes() {
        let opts = FixOptions::default();
        let ctx = Ctx {
            opts: &opts,
            lang: Lang::En,
            file_name: "main.tf",
        };
        let text = "resource \"aws_lb_listener\" \"a\" {\n  port     = 443\n  protocol = \"HTTPS\"\n  default_action {\n    ssl_policy = \"nested, not the listener's\"\n  }\n}\n";
        let mut doc = Doc::new(text);
        let rw = rewrite(Kind::ElbDefault, &doc, 2, &ctx).unwrap().unwrap();
        doc.apply(2, rw.edits);
        assert!(
            doc.text()
                .contains("  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n"),
            "{}",
            doc.text()
        );
        // The listener already names a policy further down: nothing to do.
        let text = "resource \"aws_lb_listener\" \"a\" {\n  protocol   = \"TLS\"\n  port       = 443\n  ssl_policy = var.policy\n}\n";
        let doc = Doc::new(text);
        assert!(matches!(rewrite(Kind::ElbDefault, &doc, 1, &ctx), Ok(None)));
    }

    #[test]
    fn every_example_is_rewritten_once_and_then_left_alone() {
        let opts = FixOptions::default();
        let rules = crate::scan::rules::RuleSet::load(&[] as &[PathBuf]).unwrap();
        let config_rules = [
            "ssh.kex.no-pq",
            "ssh.algorithm.legacy",
            "ipsec.ke.no-pq",
            "ipsec.ikev1",
            "tf.aws.lb-default-ssl-policy",
            "cfn.elb-default-ssl-policy",
        ];
        for (rule, file, line) in EXAMPLES {
            assert!(kind_of(rule).is_some(), "{rule} has no fixer");
            assert!(
                config_rules.contains(rule) || rules.rules.iter().any(|r| r.id == *rule),
                "{rule} is not a known rule"
            );
            let d = demo(rule, &opts, Lang::En).unwrap_or_else(|| panic!("{rule}: no demo"));
            assert_ne!(d.before, d.after, "{rule}");
            assert!(!d.summary.is_empty(), "{rule}: no summary");
            // Idempotent: the rewritten line needs no further change.
            let doc = Doc::new(&d.after);
            let ctx = Ctx {
                opts: &opts,
                lang: Lang::En,
                file_name: file,
            };
            let again = rewrite(kind_of(rule).unwrap(), &doc, 0, &ctx);
            assert!(
                matches!(again, Ok(None)),
                "{rule}: {line:?} → {:?} is changed again",
                d.after
            );
        }
        // Every fixable rule has an example.
        for r in rules
            .rules
            .iter()
            .map(|r| r.id.as_str())
            .chain(config_rules)
        {
            if kind_of(r).is_some() {
                assert!(
                    EXAMPLES.iter().any(|(e, _, _)| *e == r),
                    "{r} has no example"
                );
            }
        }
    }

    #[test]
    fn group_lists_get_the_hybrid_group_first() {
        assert_eq!(
            after(
                "conf.nginx.ecdh-curve",
                "  ssl_ecdh_curve X25519:prime256v1;"
            ),
            "  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"
        );
        assert_eq!(
            after("conf.nginx.ecdh-curve", "ssl_ecdh_curve auto;"),
            "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;"
        );
        // OpenSSL 3.5 key share markers are kept consistent.
        assert_eq!(
            after("conf.openssl.groups", "Groups = *X25519/secp256r1"),
            "Groups = *X25519MLKEM768:*X25519/secp256r1"
        );
        assert_eq!(
            after(
                "conf.apache.curves",
                r#"SSLOpenSSLConfCmd Groups "X25519:P-256""#
            ),
            r#"SSLOpenSSLConfCmd Groups "X25519MLKEM768:X25519:P-256""#
        );
        assert_eq!(
            after("js.node.tls-ecdhcurve", "  ecdhCurve: \"auto\","),
            "  ecdhCurve: \"X25519MLKEM768:X25519:prime256v1:secp384r1\","
        );
        let cnsa = FixOptions {
            group: Group::for_profile("cnsa2"),
            ..Default::default()
        };
        assert_eq!(
            after_with(
                "conf.haproxy.curves",
                "  ssl-default-bind-curves P-384",
                &cnsa
            ),
            "  ssl-default-bind-curves SecP384r1MLKEM1024:P-384"
        );
        assert_eq!(
            after_with(
                "go.tls.curvepreferences",
                "CurvePreferences: []tls.CurveID{tls.CurveP384},",
                &cnsa
            ),
            "CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},"
        );
        // Caddy, Envoy and Traefik are only rewritten with X25519MLKEM768.
        assert!(fix_line("conf.caddy.curves", "Caddyfile", "curves x25519", &cnsa).is_err());
    }

    #[test]
    fn an_old_openssl_turns_group_changes_into_manual_work() {
        let old = FixOptions {
            openssl: Version::parse("OpenSSL 3.0.13 30 Jan 2024"),
            ..Default::default()
        };
        let e = fix_line(
            "conf.nginx.ecdh-curve",
            "nginx.conf",
            "ssl_ecdh_curve X25519;",
            &old,
        )
        .err()
        .unwrap();
        assert!(e.contains("3.0") && e.contains("3.5"), "{e}");
        let new = FixOptions {
            openssl: Version::parse("3.5.1"),
            ..Default::default()
        };
        let rw = fix_line(
            "conf.nginx.ecdh-curve",
            "nginx.conf",
            "ssl_ecdh_curve X25519;",
            &new,
        )
        .unwrap()
        .unwrap();
        assert!(
            rw.requires.is_empty(),
            "a declared OpenSSL 3.5 needs no warning"
        );
        // Go and Node do not use the system OpenSSL.
        assert!(
            fix_line(
                "go.tls.curvepreferences",
                "a.go",
                "CurvePreferences: []tls.CurveID{tls.X25519}",
                &old
            )
            .is_ok()
        );
    }

    #[test]
    fn openssh_version_selects_the_key_exchange() {
        let line = "KexAlgorithms curve25519-sha256";
        assert_eq!(
            after("ssh.kex.no-pq", line),
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256"
        );
        let v96 = FixOptions {
            openssh: Version::parse("OpenSSH_9.6p1"),
            ..Default::default()
        };
        assert_eq!(
            after_with("ssh.kex.no-pq", "KexAlgorithms ^curve25519-sha256", &v96),
            "KexAlgorithms ^sntrup761x25519-sha512@openssh.com,curve25519-sha256"
        );
        let v84 = FixOptions {
            openssh: Version::parse("8.4"),
            ..Default::default()
        };
        assert!(fix_line("ssh.kex.no-pq", "sshd_config", line, &v84).is_err());
        let rw = fix_line("ssh.kex.no-pq", "sshd_config", line, &FixOptions::default())
            .unwrap()
            .unwrap();
        assert_eq!(rw.validate, Some("sshd -t"));
        assert!(rw.requires.iter().any(|r| r.contains("9.9")));
    }

    #[test]
    fn legacy_ssh_algorithms_are_removed_or_the_directive_disabled() {
        assert_eq!(
            after(
                "ssh.algorithm.legacy",
                "MACs hmac-sha2-256,hmac-md5,hmac-sha1"
            ),
            "MACs hmac-sha2-256"
        );
        assert_eq!(
            after("ssh.algorithm.legacy", "  HostKeyAlgorithms +ssh-rsa"),
            "  # HostKeyAlgorithms +ssh-rsa"
        );
        // An explicit list of nothing but legacy algorithms needs a person.
        assert!(
            fix_line(
                "ssh.algorithm.legacy",
                "sshd_config",
                "Ciphers 3des-cbc",
                &FixOptions::default()
            )
            .is_err()
        );
        // Post-quantum names added on the same line survive the legacy pass.
        let mut doc = Doc::new("KexAlgorithms diffie-hellman-group14-sha1,curve25519-sha256");
        let o = FixOptions::default();
        let ctx = Ctx {
            opts: &o,
            lang: Lang::En,
            file_name: "sshd_config",
        };
        for k in [Kind::SshKex, Kind::SshLegacy] {
            let rw = rewrite(k, &doc, 0, &ctx).unwrap().unwrap();
            doc.apply(0, rw.edits);
        }
        assert_eq!(
            doc.text(),
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256"
        );
    }

    #[test]
    fn protocol_lists() {
        assert_eq!(
            after("conf.nginx.protocols-no13", "ssl_protocols TLSv1.2;"),
            "ssl_protocols TLSv1.2 TLSv1.3;"
        );
        assert_eq!(
            after(
                "conf.nginx.protocols-legacy",
                "ssl_protocols TLSv1 TLSv1.1;"
            ),
            "ssl_protocols TLSv1.2 TLSv1.3;"
        );
        assert_eq!(
            after(
                "conf.spring.ssl-protocols",
                "server.ssl.enabled-protocols: [\"TLSv1\", \"TLSv1.2\"]"
            ),
            "server.ssl.enabled-protocols: [\"TLSv1.2\", \"TLSv1.3\"]"
        );
        assert_eq!(
            after("conf.spring.ssl-protocols", "server.ssl.protocol=TLSv1"),
            "server.ssl.protocol=TLS"
        );
        assert_eq!(
            after(
                "conf.tomcat.protocols",
                r#"<SSLHostConfig protocols="+TLSv1.1+TLSv1.2">"#
            ),
            r#"<SSLHostConfig protocols="+TLSv1.2+TLSv1.3">"#
        );
        assert!(
            fix_line(
                "conf.tomcat.protocols",
                "server.xml",
                r#"<SSLHostConfig protocols="all,-TLSv1">"#,
                &FixOptions::default()
            )
            .is_err()
        );
        assert_eq!(
            after(
                "go.tls.minversion",
                "MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11,"
            ),
            "MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,"
        );
        assert_eq!(
            after(
                "js.node.tls-minversion",
                "{ minVersion: 'TLSv1.1', maxVersion: \"TLSv1.2\" }"
            ),
            "{ minVersion: 'TLSv1.2', maxVersion: \"TLSv1.3\" }"
        );
    }

    #[test]
    fn strongswan_keeps_the_classical_proposal_as_fallback() {
        assert_eq!(
            after(
                "ipsec.ke.no-pq",
                "    proposals = aes256-sha256-x25519, aes128-sha256-ecp256-ke1_mlkem768, default"
            ),
            "    proposals = aes256-sha256-x25519-ke1_mlkem768, aes256-sha256-x25519, aes128-sha256-ecp256-ke1_mlkem768, default"
        );
        let e = fix_line(
            "ipsec.ke.no-pq",
            "ipsec.conf",
            "  ike=aes256-sha2;dh19",
            &FixOptions::default(),
        )
        .err()
        .unwrap();
        assert!(e.contains("RFC 9370"), "{e}");
    }

    #[test]
    fn cipher_strings_keep_at_least_one_suite() {
        assert_eq!(
            after(
                "conf.ciphers.legacy",
                "ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:RC4-SHA:AES128-SHA:!aNULL';"
            ),
            "ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:!aNULL';"
        );
        assert!(
            fix_line(
                "conf.ciphers.legacy",
                "nginx.conf",
                "ssl_ciphers RC4-SHA:!aNULL;",
                &FixOptions::default()
            )
            .is_err()
        );
        let e = fix_line(
            "conf.ciphers.legacy",
            "server.conf",
            "cipher BF-CBC",
            &FixOptions::default(),
        )
        .err()
        .unwrap();
        assert!(e.contains("data-ciphers"), "{e}");
    }

    #[test]
    fn yaml_and_go_block_lists_get_a_new_first_item() {
        let text =
            "tls:\n  ecdh_curves:\n  # preferred first\n  - \"X25519\"\n  - \"P-256\"\nnext: 1\n";
        let mut doc = Doc::new(text);
        let o = FixOptions::default();
        let ctx = Ctx {
            opts: &o,
            lang: Lang::En,
            file_name: "envoy.yaml",
        };
        let rw = rewrite(Kind::Groups(Server::Envoy), &doc, 1, &ctx)
            .unwrap()
            .unwrap();
        doc.apply(1, rw.edits);
        assert_eq!(
            doc.text(),
            "tls:\n  ecdh_curves:\n  # preferred first\n  - \"X25519MLKEM768\"\n  - \"X25519\"\n  - \"P-256\"\nnext: 1\n"
        );
        let go = "cfg := &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n\t},\n}\n";
        let mut doc = Doc::new(go);
        let rw = rewrite(Kind::Groups(Server::Go), &doc, 1, &ctx)
            .unwrap()
            .unwrap();
        doc.apply(1, rw.edits);
        assert!(
            doc.text()
                .contains("{\n\t\ttls.X25519MLKEM768,\n\t\ttls.X25519,\n"),
            "{}",
            doc.text()
        );
        // An empty list means the library defaults.
        let doc = Doc::new("CurvePreferences: []tls.CurveID{},");
        assert!(rewrite(Kind::Groups(Server::Go), &doc, 0, &ctx).is_err());
    }

    #[test]
    fn unified_diff_counts_context_insertions_and_missing_newline() {
        let text = "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\nm\nlast";
        let mut doc = Doc::new(text);
        doc.cur[1] = "B".into();
        doc.inserted[12].push("new".into());
        doc.cur[13] = "LAST".into();
        let d = doc.diff("x.conf");
        let want = "--- a/x.conf\n+++ b/x.conf\n\
@@ -1,5 +1,5 @@\n a\n-b\n+B\n c\n d\n e\n\
@@ -10,5 +10,6 @@\n j\n k\n l\n+new\n m\n-last\n\\ No newline at end of file\n+LAST\n\\ No newline at end of file\n";
        assert_eq!(d, want);
        assert_eq!(
            doc.text(),
            "a\nB\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\nnew\nm\nLAST"
        );
        // CRLF files keep CRLF, in the file and in the patch.
        let mut doc = Doc::new("x\r\ny\r\n");
        doc.cur[0] = "X".into();
        assert_eq!(doc.text(), "X\r\ny\r\n");
        assert!(doc.diff("w.conf").contains("-x\r\n+X\r\n y\r\n"));
    }

    #[test]
    fn versions_and_groups_parse() {
        assert_eq!(
            Version::parse("OpenSSL 3.5.1 1 Jul 2025"),
            Some(Version(3, 5))
        );
        assert_eq!(Version::parse("OpenSSH_10.0p2"), Some(Version(10, 0)));
        assert!(Version(10, 0) > Version(9, 9));
        assert_eq!(Version::parse("none"), None);
        assert_eq!(Group::parse("x25519mlkem768"), Some(Group::X25519MlKem768));
        assert_eq!(
            Group::parse("SecP384r1MLKEM1024").map(Group::name),
            Some("SecP384r1MLKEM1024")
        );
        assert_eq!(Group::parse("kyber"), None);
    }

    #[test]
    fn databases_brokers_and_mail_servers() {
        // PostgreSQL 18: a group list needs quotes once it holds a colon.
        assert_eq!(
            after("conf.postgresql.groups", "ssl_groups = prime256v1"),
            "ssl_groups = 'X25519MLKEM768:prime256v1'"
        );
        assert_eq!(
            after(
                "conf.postgresql.groups",
                "ssl_groups = 'X25519:prime256v1'  # tls"
            ),
            "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'  # tls"
        );
        // PostgreSQL ≤ 17 takes one curve: never rewritten.
        let manual = fix_line(
            "conf.postgresql.groups",
            "postgresql.conf",
            "ssl_ecdh_curve = 'prime256v1'",
            &FixOptions::default(),
        );
        assert!(matches!(manual, Err(e) if e.contains("ssl_groups")));
        // An old OpenSSL makes the group change manual, as for every OpenSSL server.
        let old = FixOptions {
            openssl: Version::parse("3.0.13"),
            ..FixOptions::default()
        };
        assert!(
            fix_line(
                "conf.dovecot.curves",
                "10-ssl.conf",
                "ssl_curve_list = P-256",
                &old
            )
            .is_err()
        );
        assert_eq!(
            after(
                "conf.postgresql.password-md5",
                "password_encryption = 'md5'"
            ),
            "password_encryption = 'scram-sha-256'"
        );
        assert!(matches!(
            fix_line(
                "conf.postgresql.password-md5",
                "postgresql.conf",
                "password_encryption = scram-sha-256",
                &FixOptions::default()
            ),
            Ok(None)
        ));
        assert_eq!(
            after(
                "conf.mysql.native-password",
                "authentication_policy = mysql_native_password,,"
            ),
            "authentication_policy = caching_sha2_password,,"
        );
        assert_eq!(
            after("conf.mysql.tls-version", "tls_version = 'TLSv1.1'"),
            "tls_version = 'TLSv1.2,TLSv1.3'"
        );
        assert_eq!(
            after("conf.kafka.ssl-protocols", "ssl.protocol=TLSv1.1"),
            "ssl.protocol=TLS"
        );
        assert_eq!(
            after(
                "conf.kafka.ssl-protocols",
                "listener.name.internal.ssl.enabled.protocols=TLSv1.1, TLSv1.2"
            ),
            "listener.name.internal.ssl.enabled.protocols=TLSv1.2, TLSv1.3"
        );
        assert_eq!(
            after(
                "conf.elasticsearch.ssl-protocols",
                "server.ssl.supportedProtocols: [TLSv1.1, TLSv1.2]"
            ),
            "server.ssl.supportedProtocols: [TLSv1.2, TLSv1.3]"
        );
        assert_eq!(
            after(
                "conf.ciphers.legacy",
                "ssl-cipher=ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA"
            ),
            "ssl-cipher=ECDHE-RSA-AES128-GCM-SHA256"
        );
        assert!(
            manual_guidance("conf.postgresql.hba-md5", Lang::En)
                .is_some_and(|g| g.contains("scram-sha-256"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn backups_never_follow_symlinks_and_keep_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("my.cnf");
        std::fs::write(&conf, "password=secret\n").unwrap();
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Someone with write access to the directory planted links where the
        // backups go: one to a file, one dangling.
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let base = dir.path().join("my.cnf.pqtools.bak");
        symlink(&victim, &base).unwrap();
        symlink(
            dir.path().join("nowhere"),
            dir.path().join("my.cnf.pqtools.bak.1"),
        )
        .unwrap();
        let meta = std::fs::metadata(&conf).unwrap();
        let b = create_new_file(&base, b"password=secret\n", &meta).unwrap();
        assert_eq!(b, dir.path().join("my.cnf.pqtools.bak.2"));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert!(!dir.path().join("nowhere").exists());
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "password=secret\n");
        let mode = std::fs::metadata(&b).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
