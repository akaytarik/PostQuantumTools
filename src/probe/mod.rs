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
            let port = after
                .strip_prefix(':')
                .map(|p| p.parse())
                .transpose()?
                .unwrap_or(default_port);
            return Ok(Target {
                host: h.to_string(),
                port,
            });
        }
        match t.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => Ok(Target {
                host: h.to_string(),
                port: p.parse()?,
            }),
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
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port).to_socket_addrs()?.collect();
        let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no address");
        for a in addrs {
            match TcpStream::connect_timeout(&a, timeout) {
                Ok(s) => {
                    s.set_read_timeout(Some(timeout))?;
                    s.set_write_timeout(Some(timeout))?;
                    let _ = s.set_nodelay(true);
                    return Ok(s);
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
        let mut s = t.connect(self.timeout)?;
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
    let k = crate::kb::kb();
    let mut d = Draft::new(
        rule,
        Category::Network,
        k.algorithm_ref(alg_id, param, None),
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
    finish(d, lang)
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
        .num_threads(opts.concurrency.max(1))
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
}
