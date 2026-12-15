//! Live endpoint probes (TLS, SSH). Only probe systems you own or are authorised to test.

pub mod ssh;
pub mod starttls;
pub mod tls;
pub mod tls13;

#[cfg(test)]
pub mod mock;

pub use starttls::StartTls;

use crate::i18n::Lang;
use crate::model::{
    Category, Confidence, Finding, Location, Operation, Primitive, QuantumStatus, ScanReport,
};
use crate::scan::finding::{Draft, assign_ids, finish};
use rayon::prelude::*;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// Parses `host`, `host:port`, `[v6]:port` or a URL.
    pub fn parse(s: &str, default_port: u16) -> anyhow::Result<Target> {
        let mut t = s.trim();
        if let Some((_, rest)) = t.split_once("://") {
            t = rest;
        }
        let t = t.split(['/', '?', '#']).next().unwrap_or(t);
        let t = t.rsplit_once('@').map(|(_, h)| h).unwrap_or(t);
        if t.is_empty() {
            anyhow::bail!("empty target");
        }
        if let Some(rest) = t.strip_prefix('[') {
            let (h, after) = rest
                .split_once(']')
                .ok_or_else(|| anyhow::anyhow!("invalid IPv6 target '{s}'"))?;
            if h.is_empty() {
                anyhow::bail!("empty target host in '{s}'");
            }
            let port = if after.is_empty() {
                default_port
            } else if let Some(p) = after.strip_prefix(':') {
                p.parse()?
            } else {
                anyhow::bail!("invalid target '{s}'");
            };
            return Ok(Target {
                host: h.to_string(),
                port,
            });
        }
        match t.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => {
                if h.is_empty() {
                    anyhow::bail!("empty target host in '{s}'");
                }
                Ok(Target {
                    host: h.to_string(),
                    port: p.parse()?,
                })
            }
            Some(_) => Ok(Target {
                host: t.to_string(),
                port: default_port,
            }), // bare IPv6
            None => Ok(Target {
                host: t.to_string(),
                port: default_port,
            }),
        }
    }

    pub fn display(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn connect(&self, timeout: Duration) -> std::io::Result<TcpStream> {
        let mut pinned = None;
        self.connect_pinned(&mut pinned, timeout)
    }

    pub(crate) fn connect_pinned(
        &self,
        pinned: &mut Option<SocketAddr>,
        timeout: Duration,
    ) -> std::io::Result<TcpStream> {
        let configure = |s: TcpStream| -> std::io::Result<TcpStream> {
            s.set_read_timeout(Some(timeout))?;
            s.set_write_timeout(Some(timeout))?;
            let _ = s.set_nodelay(true);
            Ok(s)
        };
        if let Some(a) = *pinned {
            return configure(TcpStream::connect_timeout(&a, timeout)?);
        }
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port).to_socket_addrs()?.collect();
        let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no address");
        for a in addrs {
            match TcpStream::connect_timeout(&a, timeout) {
                Ok(s) => {
                    *pinned = Some(a);
                    return configure(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tls,
    Ssh,
}

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub protocol: Protocol,
    pub targets: Vec<Target>,
    pub timeout: Duration,
    pub sni: Option<String>,
    pub lang: Lang,
    /// Plaintext protocol to upgrade with STARTTLS before the TLS handshake.
    pub starttls: Option<StartTls>,
    /// Endpoints probed in parallel (at least 1).
    pub concurrency: usize,
}

impl ProbeOptions {
    pub fn new(protocol: Protocol, targets: Vec<Target>, lang: Lang) -> Self {
        ProbeOptions {
            protocol,
            targets,
            timeout: Duration::from_secs(8),
            sni: None,
            lang,
            starttls: None,
            concurrency: DEFAULT_CONCURRENCY,
        }
    }

    /// Connects to `t` and runs the STARTTLS upgrade, if any.
    pub fn open(&self, t: &Target) -> std::io::Result<TcpStream> {
        let mut pinned = None;
        self.open_pinned(t, &mut pinned)
    }

    /// Connects to `t` reusing a resolved address across retries, and runs STARTTLS if configured.
    pub(crate) fn open_pinned(
        &self,
        t: &Target,
        pinned: &mut Option<SocketAddr>,
    ) -> std::io::Result<TcpStream> {
        let mut s = t.connect_pinned(pinned, self.timeout)?;
        if let Some(st) = self.starttls {
            st.upgrade(&mut s)?;
        }
        Ok(s)
    }
}

/// Default number of endpoints probed in parallel.
pub const DEFAULT_CONCURRENCY: usize = 16;

/// Builds a network finding.
#[allow(clippy::too_many_arguments)]
pub fn net_finding(
    rule: &str,
    endpoint: &str,
    alg_id: &str,
    param: Option<&str>,
    op: Operation,
    status: Option<QuantumStatus>,
    primitive: Option<Primitive>,
    ctx: &[(&str, String)],
    lang: Lang,
) -> Finding {
    net_finding_with_bits(
        rule, endpoint, alg_id, param, None, op, status, primitive, ctx, lang,
    )
}

/// Builds a network finding with an optional known key bit length.
#[allow(clippy::too_many_arguments)]
pub(crate) fn net_finding_with_bits(
    rule: &str,
    endpoint: &str,
    alg_id: &str,
    param: Option<&str>,
    bits: Option<u32>,
    op: Operation,
    status: Option<QuantumStatus>,
    primitive: Option<Primitive>,
    ctx: &[(&str, String)],
    lang: Lang,
) -> Finding {
    let k = crate::kb::kb();
    let mut d = Draft::new(
        rule,
        Category::Network,
        k.algorithm_ref(alg_id, param, bits),
        op,
    );
    d.status = status;
    d.primitive = primitive;
    d.confidence = Confidence::High;
    d.location = Location {
        endpoint: Some(endpoint.to_string()),
        ..Default::default()
    };
    d.context.insert("endpoint".into(), endpoint.to_string());
    for (k, v) in ctx {
        d.context.insert((*k).into(), v.clone());
    }
    let mut f = finish(d, lang);
    if f.replacement.is_some()
        && let Some(r) = protocol_replacement(rule, primitive)
    {
        f.replacement = Some(r.to_string());
    }
    f
}

/// The replacement a protocol finding needs where the algorithm's generic one
/// would mislead: SSH has its own hybrid key exchange names, and RSA key
/// transport in TLS is fixed by TLS 1.3 key exchange, not by ML-KEM-768
/// encryption.
fn protocol_replacement(rule: &str, primitive: Option<Primitive>) -> Option<&'static str> {
    match rule {
        "tls.static-rsa" | "net.static-rsa" | "net.legacy-tls" => Some("TLS 1.3 · X25519MLKEM768"),
        r if (r.starts_with("ssh.") || r.starts_with("net.ssh-"))
            && primitive == Some(Primitive::KeyAgree) =>
        {
            Some("mlkem768x25519-sha256 · sntrup761x25519-sha512")
        }
        _ => None,
    }
}

/// TLS ports of implicit-TLS URL schemes.
const TLS_SCHEME_PORTS: &[(&str, u16)] = &[
    ("https", 443),
    ("imaps", 993),
    ("pop3s", 995),
    ("smtps", 465),
    ("ldaps", 636),
    ("ftps", 990),
];

/// Parses target strings and groups them by STARTTLS protocol. For TLS, a URL
/// scheme naming a plaintext protocol (`smtp://mail.example.com`) selects
/// STARTTLS and its port unless `starttls` forces one protocol for all.
pub fn group_targets(
    raw: &[String],
    protocol: Protocol,
    starttls: Option<StartTls>,
) -> anyhow::Result<Vec<(Option<StartTls>, Vec<Target>)>> {
    let mut groups: Vec<(Option<StartTls>, Vec<Target>)> = Vec::new();
    for r in raw {
        let r = r.trim();
        let scheme = r.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
        let (st, port) = match protocol {
            Protocol::Ssh => (None, 22),
            Protocol::Tls => {
                let st = starttls.or_else(|| scheme.as_deref().and_then(|s| s.parse().ok()));
                let port = match (st, scheme.as_deref()) {
                    (Some(st), _) => st.default_port(),
                    (None, Some(s)) => TLS_SCHEME_PORTS
                        .iter()
                        .find(|(n, _)| *n == s)
                        .map(|(_, p)| *p)
                        .unwrap_or(443),
                    (None, None) => 443,
                };
                (st, port)
            }
        };
        let t = Target::parse(r, port)?;
        match groups.iter_mut().find(|(g, _)| *g == st) {
            Some((_, v)) => v.push(t),
            None => groups.push((st, vec![t])),
        }
    }
    Ok(groups)
}

/// Probes target strings (see [`group_targets`]) with the settings of `base`
/// and returns one combined report.
pub fn run_targets(
    raw: &[String],
    protocol: Protocol,
    base: &ProbeOptions,
) -> anyhow::Result<ScanReport> {
    let mut report = ScanReport::new();
    for (starttls, targets) in group_targets(raw, protocol, base.starttls)? {
        let opts = ProbeOptions {
            protocol,
            targets,
            starttls,
            ..base.clone()
        };
        report.merge(run(&opts));
    }
    report.scan.scanners.sort();
    Ok(report)
}

/// Runs probes against all targets.
pub fn run(opts: &ProbeOptions) -> ScanReport {
    let started = time::OffsetDateTime::now_utc();
    let work = || -> Vec<ScanReport> {
        opts.targets
            .par_iter()
            .map(|t| match opts.protocol {
                Protocol::Tls => tls::probe(t, opts),
                Protocol::Ssh => ssh::probe(t, opts),
            })
            .collect()
    };
    // Probes mostly wait on the network: a dedicated pool bounds the number of
    // endpoints contacted at once independently of the CPU count.
    let parts = match rayon::ThreadPoolBuilder::new()
        .num_threads(opts.concurrency.clamp(1, opts.targets.len().max(1)))
        .build()
    {
        Ok(pool) => pool.install(work),
        Err(_) => work(),
    };
    let mut report = ScanReport::new();
    for p in parts {
        report.merge(p);
    }
    assign_ids(&mut report.findings);
    let fmt = time::format_description::well_known::Rfc3339;
    report.scan.started_at = started.format(&fmt).unwrap_or_default();
    report.scan.finished_at = time::OffsetDateTime::now_utc()
        .format(&fmt)
        .unwrap_or_default();
    report.scan.duration_ms =
        (time::OffsetDateTime::now_utc() - started).whole_milliseconds() as u64;
    report.scan.scanners = vec![match opts.protocol {
        Protocol::Tls => "probe-tls".into(),
        Protocol::Ssh => "probe-ssh".into(),
    }];
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        let t = Target::parse("https://example.com:8443/path", 443).unwrap();
        assert_eq!((t.host.as_str(), t.port), ("example.com", 8443));
        let t = Target::parse("example.com", 443).unwrap();
        assert_eq!(t.port, 443);
        let t = Target::parse("[::1]:22", 22).unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 22));
        assert_eq!(t.display(), "[::1]:22");
        let t = Target::parse("git@github.com", 22).unwrap();
        assert_eq!(t.host, "github.com");
    }

    #[test]
    fn groups_targets_by_starttls_scheme() {
        let raw: Vec<String> = [
            "example.com",
            "smtp://mail.example.com",
            "imaps://mail.example.com",
            "ldap://dir.example.com:3389",
            "smtp://relay.example.com:587",
        ]
        .map(String::from)
        .to_vec();
        let g = group_targets(&raw, Protocol::Tls, None).unwrap();
        let ports = |st: Option<StartTls>| -> Vec<u16> {
            g.iter()
                .find(|(s, _)| *s == st)
                .map(|(_, v)| v.iter().map(|t| t.port).collect())
                .unwrap_or_default()
        };
        assert_eq!(g.len(), 3);
        assert_eq!(ports(None), [443, 993]);
        assert_eq!(ports(Some(StartTls::Smtp)), [25, 587]);
        assert_eq!(ports(Some(StartTls::Ldap)), [3389]);
        // An explicit --starttls applies to every target.
        let g = group_targets(&raw[..2], Protocol::Tls, Some(StartTls::Imap)).unwrap();
        assert_eq!(g.len(), 1);
        assert!(g[0].1.iter().all(|t| t.port == 143));
        let g = group_targets(&["host".to_string()], Protocol::Ssh, None).unwrap();
        assert_eq!(g[0].1[0].port, 22);
        assert!(group_targets(&["".to_string()], Protocol::Tls, None).is_err());
    }
}
