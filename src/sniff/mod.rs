//! `pqtools sniff`: passive post-quantum visibility from captured traffic.
//!
//! Reads packet captures (pcap, pcapng, gzip-compressed or not) and Zeek logs
//! (ssl.log, ssh.log, conn.log) and measures what share of TLS, QUIC and SSH
//! sessions — and of their bytes — used post-quantum key exchange, which
//! traffic an adversary can record today and decrypt later, and whose fault a
//! classical session is: a server that declined the post-quantum group a
//! client offered (fixable on the server), or a client that never offered one.
//! Nothing is sent on the network.

pub mod capture;
pub mod flows;
pub mod hello;
pub mod packet;
pub mod quic;
pub mod sshwire;
pub mod zeek;

use crate::i18n::Lang;
use crate::model::{
    AlgorithmRef, EndpointAsset, EndpointTraffic, ExposedEndpoint, Finding, Operation, Primitive,
    QuantumStatus, ScanIssue, ScanReport, TrafficSummary,
};
use crate::probe::tls::{DRAFT_PQ_GROUPS, STANDARD_PQ_GROUPS};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Transport of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Tls,
    Quic,
    Ssh,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tls => "tls",
            Proto::Quic => "quic",
            Proto::Ssh => "ssh",
        }
    }
}

/// One observed handshake.
#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub proto: Proto,
    pub client: IpAddr,
    pub server: IpAddr,
    pub port: u16,
    pub sni: Option<String>,
    /// TLS: negotiated protocol version.
    pub version: Option<u16>,
    /// TLS: negotiated cipher suite (IANA name).
    pub cipher: Option<String>,
    /// TLS: negotiated key exchange group.
    pub group: Option<u16>,
    /// SSH: negotiated key exchange and host key algorithm.
    pub kex: Option<String>,
    pub host_key: Option<String>,
    /// TLS: supported_groups and supported_versions the client offered
    /// (`None`: not in the input).
    pub offered_groups: Option<Vec<u16>>,
    pub offered_versions: Option<Vec<u16>>,
    /// SSH: KEXINIT key exchange lists and identification strings.
    pub client_kex: Option<Vec<String>>,
    pub server_kex: Option<Vec<String>>,
    pub client_software: Option<String>,
    pub server_software: Option<String>,
    /// ClientHello size in bytes.
    pub hello_bytes: Option<usize>,
    pub hrr: bool,
    pub resumed: bool,
    /// The server's choice was observed.
    pub complete: bool,
    /// Payload bytes, both directions (`None`: not in the input).
    pub bytes: Option<u64>,
    /// Seconds since the Unix epoch.
    pub ts: Option<f64>,
}

impl Session {
    pub fn new(proto: Proto, client: IpAddr, server: IpAddr, port: u16) -> Self {
        Session {
            proto,
            client,
            server,
            port,
            sni: None,
            version: None,
            cipher: None,
            group: None,
            kex: None,
            host_key: None,
            offered_groups: None,
            offered_versions: None,
            client_kex: None,
            server_kex: None,
            client_software: None,
            server_software: None,
            hello_bytes: None,
            hrr: false,
            resumed: false,
            complete: false,
            bytes: None,
            ts: None,
        }
    }
}

/// Key exchange class of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kex {
    /// Standardised ML-KEM, alone or hybrid.
    Pq,
    /// Pre-standard Kyber drafts.
    Draft,
    Classical,
    /// TLS RSA key transport: no forward secrecy at all.
    StaticRsa,
    Unknown,
}

/// Who kept a classical session from being post-quantum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blame {
    /// The client offered post-quantum key exchange (or TLS 1.3); the server declined.
    Server,
    /// The client offered none.
    Client,
    Unknown,
}

/// Key exchange class, blame and the name of the negotiated key exchange.
pub fn classify(s: &Session) -> (Kex, Blame, Option<String>) {
    let ktls = crate::kb::tls::group_by_code;
    let gname = |g: u16| {
        ktls(g)
            .map(|x| x.name.to_string())
            .unwrap_or_else(|| format!("0x{g:04x}"))
    };
    if !s.complete {
        return (Kex::Unknown, Blame::Unknown, None);
    }
    if s.proto == Proto::Ssh {
        let Some(kex) = s.kex.clone() else {
            return (Kex::Unknown, Blame::Unknown, None);
        };
        if crate::kb::ssh::is_pq_kex(&kex) {
            return (Kex::Pq, Blame::Unknown, Some(kex));
        }
        let pq = |l: &Option<Vec<String>>| {
            l.as_ref()
                .map(|l| l.iter().any(|a| crate::kb::ssh::is_pq_kex(a)))
        };
        let old = |b: &Option<String>| {
            b.as_deref()
                .and_then(crate::kb::ssh::parse_openssh_version)
                .map(|(maj, min)| maj < 8 || (maj == 8 && min < 5))
        };
        let mutual_pq = match (&s.client_kex, &s.server_kex) {
            (Some(c), Some(sv)) => c
                .iter()
                .any(|a| crate::kb::ssh::is_pq_kex(a) && sv.contains(a)),
            _ => false,
        };
        let blame = match (pq(&s.client_kex), pq(&s.server_kex)) {
            _ if mutual_pq => Blame::Client,
            (Some(true), _) => Blame::Server,
            (Some(false), _) => Blame::Client,
            // Zeek's ssh.log has no algorithm lists: judge by OpenSSH versions
            // (hybrid key exchange exists since 8.5, default since 9.0).
            _ => match (old(&s.client_software), old(&s.server_software)) {
                (Some(false), Some(true)) => Blame::Server,
                (Some(true), _) => Blame::Client,
                _ => Blame::Unknown,
            },
        };
        return (Kex::Classical, blame, Some(kex));
    }
    let Some(version) = s.version else {
        return (Kex::Unknown, Blame::Unknown, None);
    };
    let offered_pq = s
        .offered_groups
        .as_ref()
        .map(|g| g.iter().any(|x| STANDARD_PQ_GROUPS.contains(x)));
    if version < 0x0304 {
        // A client that offered a post-quantum group was held back by a
        // server without TLS 1.3; one that cannot do TLS 1.3 offered none.
        let blame = match (offered_pq, &s.offered_versions) {
            (Some(true), _) => Blame::Server,
            (Some(false), _) => Blame::Client,
            (None, Some(v)) if !v.contains(&0x0304) => Blame::Client,
            _ => Blame::Unknown,
        };
        let suite = s.cipher.as_deref().map(crate::kb::tls::parse_suite);
        if suite
            .as_ref()
            .is_some_and(|x| x.kex == crate::kb::tls::Kex::Rsa)
        {
            return (Kex::StaticRsa, blame, Some("RSA".into()));
        }
        let name = s.group.map(gname).or_else(|| {
            suite
                .filter(|x| x.kex == crate::kb::tls::Kex::Dhe)
                .map(|_| "DHE".to_string())
        });
        return (Kex::Classical, blame, name);
    }
    let Some(g) = s.group else {
        // PSK-only resumption: no key exchange in this handshake.
        return (Kex::Unknown, Blame::Unknown, None);
    };
    let blame = match offered_pq {
        Some(true) => Blame::Server,
        Some(false) => Blame::Client,
        None => Blame::Unknown,
    };
    if STANDARD_PQ_GROUPS.contains(&g) {
        (Kex::Pq, Blame::Unknown, Some(gname(g)))
    } else if DRAFT_PQ_GROUPS.contains(&g) {
        (Kex::Draft, blame, Some(gname(g)))
    } else {
        (Kex::Classical, blame, Some(gname(g)))
    }
}

/// Options of a sniff run.
#[derive(Debug, Clone)]
pub struct SniffOptions {
    pub lang: Lang,
    /// Endpoints ranked in the summary.
    pub top: usize,
}

impl Default for SniffOptions {
    fn default() -> Self {
        SniffOptions {
            lang: Lang::En,
            top: 10,
        }
    }
}

/// Reads every input (files, or directories of them) and builds a report.
/// Captures and logs are streamed: memory use depends on the number of
/// endpoints and open connections, not on the size of the input.
pub fn run(inputs: &[PathBuf], opts: &SniffOptions) -> anyhow::Result<ScanReport> {
    let started = time::OffsetDateTime::now_utc();
    let mut files = Vec::new();
    for p in inputs {
        if !p.exists() {
            anyhow::bail!("{}: no such file or directory", p.display());
        }
        if p.is_dir() {
            let mut v: Vec<PathBuf> = std::fs::read_dir(p)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|f| f.is_file() && is_input_name(f))
                .collect();
            v.sort();
            files.extend(v);
        } else {
            files.push(p.clone());
        }
    }
    if files.is_empty() {
        anyhow::bail!("no capture files or Zeek logs found");
    }
    let mut report = ScanReport::new();
    let mut agg = Aggregator::default();
    let mut an = flows::Analyzer::default();
    let mut sources = Vec::new();
    let mut logs: Vec<(PathBuf, zeek::LogKind)> = Vec::new();
    let fail = |report: &mut ScanReport, name: String, e: &dyn std::fmt::Display| {
        report.scan.files_skipped += 1;
        report.issues.push(ScanIssue {
            target: name,
            message: e.to_string(),
        });
    };
    // Captures first; Zeek logs are sorted by kind.
    for f in &files {
        let name = f.display().to_string();
        report.scan.targets.push(name.clone());
        report.scan.bytes_scanned = report
            .scan
            .bytes_scanned
            .saturating_add(std::fs::metadata(f).map(|m| m.len()).unwrap_or(0));
        match capture::open(f) {
            Ok((r, capture::Kind::Pcap | capture::Kind::PcapNg)) => {
                match read_capture(r, &mut an, &mut agg) {
                    Ok((n, cut)) => {
                        report.scan.files_scanned += 1;
                        sources.push(name.clone());
                        // A capture copied while tcpdump was still writing, or
                        // damaged at the end, keeps the packets before the
                        // damage; the issue says where reading stopped.
                        if let Some(e) = cut {
                            report.issues.push(ScanIssue {
                                target: name,
                                message: crate::i18n::tf(
                                    opts.lang,
                                    "cli.sniff_cut_short",
                                    &[("n", &n.to_string()), ("error", &e.to_string())],
                                ),
                            });
                        }
                    }
                    Err(e) => fail(&mut report, name, &e),
                }
            }
            Ok((r, _)) => match zeek::peek(r) {
                Ok(zeek::LogKind::Other) => fail(
                    &mut report,
                    name,
                    &"not a packet capture or a Zeek ssl/ssh/conn log",
                ),
                Ok(kind) => logs.push((f.clone(), kind)),
                Err(e) => fail(&mut report, name, &e),
            },
            Err(e) => fail(&mut report, name, &e),
        }
    }
    an.finish();
    for s in an.sessions.drain(..) {
        agg.add(&s);
    }
    // conn.log: uid → (bytes, UDP), for joining ssl.log and ssh.log rows.
    let mut conn: HashMap<u64, (u64, bool)> = HashMap::new();
    for (f, _) in logs.iter().filter(|(_, k)| *k == zeek::LogKind::Conn) {
        let name = f.display().to_string();
        let r = capture::open(f)
            .map_err(anyhow::Error::from)
            .and_then(|(r, _)| {
                zeek::for_each_conn(r, |uid, bytes, udp| {
                    conn.insert(uid_key(&uid), (bytes, udp));
                })
                .map_err(anyhow::Error::from)
            });
        match r {
            Ok(_) => {
                report.scan.files_scanned += 1;
                sources.push(name);
            }
            Err(e) => fail(&mut report, name, &e),
        }
    }
    for (f, kind) in logs.iter().filter(|(_, k)| *k != zeek::LogKind::Conn) {
        let name = f.display().to_string();
        let r = capture::open(f)
            .map_err(anyhow::Error::from)
            .and_then(|(r, _)| {
                zeek::for_each_session(r, *kind, |uid, mut s| {
                    if let Some((bytes, udp)) = uid.and_then(|u| conn.get(&uid_key(&u))) {
                        s.bytes = Some(*bytes);
                        if *udp && s.proto == Proto::Tls {
                            s.proto = Proto::Quic;
                        }
                    }
                    agg.add(&s);
                })
                .map_err(anyhow::Error::from)
            });
        match r {
            Ok(_) => {
                report.scan.files_scanned += 1;
                sources.push(name);
            }
            Err(e) => fail(&mut report, name, &e),
        }
    }
    if report.scan.files_scanned == 0 {
        let why = report
            .issues
            .iter()
            .map(|i| format!("{}: {}", i.target, i.message))
            .collect::<Vec<_>>()
            .join("; ");
        anyhow::bail!("no input could be read ({why})");
    }
    let fmt = time::format_description::well_known::Rfc3339;
    let stamp = |ts: f64| {
        time::OffsetDateTime::from_unix_timestamp(ts as i64)
            .ok()
            .and_then(|d| d.format(&fmt).ok())
    };
    let first = an.first_ts.into_iter().chain(agg.first).reduce(f64::min);
    let last = an.last_ts.into_iter().chain(agg.last).reduce(f64::max);
    let mut t = agg.finish(opts, &mut report);
    t.sources = sources;
    t.packets = an.packets;
    t.other_bytes = an.other_bytes;
    t.first_seen = first.and_then(stamp);
    t.last_seen = last.and_then(stamp);
    report.traffic = Some(t);
    crate::scan::finding::assign_ids(&mut report.findings);
    report.scan.started_at = started.format(&fmt).unwrap_or_default();
    let now = time::OffsetDateTime::now_utc();
    report.scan.finished_at = now.format(&fmt).unwrap_or_default();
    report.scan.duration_ms = (now - started).whole_milliseconds() as u64;
    report.scan.scanners = vec!["sniff".into()];
    Ok(report)
}

/// A compact key for a Zeek connection uid.
fn uid_key(uid: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    uid.hash(&mut h);
    h.finish()
}

fn is_input_name(p: &Path) -> bool {
    let n = p
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let n = n.strip_suffix(".gz").unwrap_or(&n);
    [".pcap", ".pcapng", ".cap", ".log", ".json"]
        .iter()
        .any(|e| n.ends_with(e))
}

/// Streams a capture through the analyzer; finished sessions go to `agg`.
///
/// Returns the number of packets read and, when a damaged or cut-off record
/// stops reading after at least one packet, the error that stopped it: the
/// packets before it are kept, as Wireshark does. A capture whose header or
/// first record cannot be read is an error.
fn read_capture(
    r: Box<dyn std::io::BufRead>,
    an: &mut flows::Analyzer,
    agg: &mut Aggregator,
) -> std::io::Result<(u64, Option<std::io::Error>)> {
    let mut rd = capture::Reader::new(r)?;
    let mut n = 0u64;
    loop {
        let p = match rd.next_packet() {
            Ok(Some(p)) => p,
            Ok(None) => return Ok((n, None)),
            Err(e) if n > 0 => return Ok((n, Some(e))),
            Err(e) => return Err(e),
        };
        n += 1;
        if let Some(seg) = packet::decode(p.linktype, &p.data) {
            an.packet(p.ts, &seg);
        }
        for s in an.sessions.drain(..) {
            agg.add(&s);
        }
    }
}

#[derive(Default)]
struct Agg {
    sessions: u64,
    pq: u64,
    draft: u64,
    classical: u64,
    static_rsa: u64,
    legacy: u64,
    unknown: u64,
    bytes: u64,
    pq_bytes: u64,
    harvest: u64,
    declined: u64,
    declined_bytes: u64,
    client_no_pq: u64,
    /// Classical (not RSA key transport) sessions the server did not decline.
    rest: u64,
    rest_bytes: u64,
    clients: BTreeSet<IpAddr>,
    /// Clients of classical sessions they did not offer post-quantum key exchange in.
    classical_clients: BTreeMap<IpAddr, u64>,
    snis: BTreeMap<String, u64>,
    kex: BTreeMap<String, u64>,
    pq_kex: BTreeMap<String, u64>,
    classical_kex: BTreeMap<String, u64>,
    versions: BTreeSet<u16>,
    ciphers: BTreeSet<String>,
    rsa_ciphers: BTreeSet<String>,
    host_keys: BTreeSet<String>,
    software: BTreeSet<String>,
    largest_hello: usize,
}

fn top<K: Clone + Ord>(m: &BTreeMap<K, u64>) -> Option<K> {
    m.iter().max_by_key(|(_, v)| **v).map(|(k, _)| k.clone())
}

/// Human-readable byte count (B, KB, MB, GB, TB; powers of 1000), with the
/// decimal separator of `lang`.
pub fn human_bytes(n: u64, lang: Lang) -> String {
    let units = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u + 1 < units.len() {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        let v = format!("{v:.1}");
        let v = if lang == Lang::Tr {
            v.replace('.', ",")
        } else {
            v
        };
        format!("{v} {}", units[u])
    }
}

fn pct(a: u64, b: u64) -> u64 {
    let (a, b) = (a as u128, b as u128);
    (a * 100 + b / 2).checked_div(b).unwrap_or(0) as u64
}

fn endpoint_name(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        IpAddr::V4(v4) => format!("{v4}:{port}"),
    }
}

/// Aggregates sessions, one at a time, into endpoints and the traffic summary.
#[derive(Default)]
struct Aggregator {
    eps: BTreeMap<(Proto, IpAddr, u16), Agg>,
    t: TrafficSummary,
    first: Option<f64>,
    last: Option<f64>,
}

/// Distinct clients remembered per endpoint (counts above it are a floor).
const MAX_CLIENTS: usize = 65_536;

impl Aggregator {
    fn add(&mut self, s: &Session) {
        if let Some(ts) = s.ts.filter(|t| *t > 0.0) {
            self.first = Some(self.first.map_or(ts, |f| f.min(ts)));
            self.last = Some(self.last.map_or(ts, |l| l.max(ts)));
        }
        let (kex, blame, name) = classify(s);
        let bytes = s.bytes.unwrap_or(0);
        let a = self.eps.entry((s.proto, s.server, s.port)).or_default();
        a.sessions += 1;
        a.bytes = a.bytes.saturating_add(bytes);
        if a.clients.len() < MAX_CLIENTS {
            a.clients.insert(s.client);
        }
        if let Some(n) = s
            .sni
            .as_ref()
            .filter(|n| a.snis.len() < 1024 || a.snis.contains_key(*n))
        {
            *a.snis.entry(n.clone()).or_default() += 1;
        }
        if let Some(v) = s.version {
            a.versions.insert(v);
        }
        if let Some(c) = &s.cipher {
            a.ciphers.insert(c.clone());
        }
        if let Some(h) = &s.host_key {
            a.host_keys.insert(h.clone());
        }
        if let Some(b) = &s.server_software {
            a.software.insert(b.clone());
        }
        a.largest_hello = a.largest_hello.max(s.hello_bytes.unwrap_or(0));
        if let Some(n) = &name {
            *a.kex.entry(n.clone()).or_default() += 1;
            *self.t.key_exchange.entry(n.clone()).or_default() += 1;
        }
        let p = self.t.by_protocol.entry(s.proto.name().into()).or_default();
        p.sessions += 1;
        p.bytes = p.bytes.saturating_add(bytes);
        self.t.sessions += 1;
        self.t.bytes = self.t.bytes.saturating_add(bytes);
        match kex {
            Kex::Pq => {
                a.pq += 1;
                a.pq_bytes = a.pq_bytes.saturating_add(bytes);
                if let Some(n) = &name {
                    *a.pq_kex.entry(n.clone()).or_default() += 1;
                }
                p.pq_sessions += 1;
                p.pq_bytes = p.pq_bytes.saturating_add(bytes);
                self.t.pq_sessions += 1;
                self.t.pq_bytes = self.t.pq_bytes.saturating_add(bytes);
            }
            Kex::Unknown => {
                a.unknown += 1;
                self.t.unknown_sessions += 1;
            }
            // Round-3 Kyber is not known to be broken: draft sessions are not
            // harvestable, they need moving to the standard.
            Kex::Draft => {
                a.draft += 1;
                self.t.draft_sessions += 1;
            }
            Kex::Classical | Kex::StaticRsa => {
                if kex == Kex::StaticRsa {
                    a.static_rsa += 1;
                    self.t.static_rsa += 1;
                    if let Some(c) = &s.cipher {
                        a.rsa_ciphers.insert(c.clone());
                    }
                } else {
                    a.classical += 1;
                }
                self.t.classical_sessions += 1;
                if let Some(n) = name.as_ref().filter(|_| kex == Kex::Classical) {
                    *a.classical_kex.entry(n.clone()).or_default() += 1;
                }
                if s.proto != Proto::Ssh && s.version.is_some_and(|v| v < 0x0304) {
                    a.legacy += 1;
                    self.t.legacy_tls += 1;
                }
                a.harvest = a.harvest.saturating_add(bytes);
                self.t.harvestable_bytes = self.t.harvestable_bytes.saturating_add(bytes);
                match blame {
                    Blame::Server => {
                        a.declined += 1;
                        a.declined_bytes = a.declined_bytes.saturating_add(bytes);
                        self.t.server_declined += 1;
                    }
                    Blame::Client | Blame::Unknown => {
                        if blame == Blame::Client {
                            self.t.client_no_pq += 1;
                            a.client_no_pq += 1;
                        }
                        // RSA key transport has its own finding.
                        if kex == Kex::Classical {
                            a.rest += 1;
                            a.rest_bytes = a.rest_bytes.saturating_add(bytes);
                            if a.classical_clients.len() < MAX_CLIENTS
                                || a.classical_clients.contains_key(&s.client)
                            {
                                *a.classical_clients.entry(s.client).or_default() += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Endpoints and findings into `report`; returns the summary.
    fn finish(self, opts: &SniffOptions, report: &mut ScanReport) -> TrafficSummary {
        let lang = opts.lang;
        let mut ranked: Vec<ExposedEndpoint> = Vec::new();
        for ((proto, ip, port), a) in &self.eps {
            let ep_name = endpoint_name(*ip, *port);
            let mut snis: Vec<(&String, &u64)> = a.snis.iter().collect();
            snis.sort_by(|x, y| y.1.cmp(x.1).then(x.0.cmp(y.0)));
            let server_names: Vec<String> =
                snis.iter().take(5).map(|(k, _)| (*k).clone()).collect();
            let label = match server_names.first() {
                Some(n) => format!("{ep_name} ({n})"),
                None => ep_name.clone(),
            };
            let pq_groups: Vec<String> = a.pq_kex.keys().cloned().collect();
            let ep_id = format!("{}:{ep_name}", proto.name());
            let mut ep = EndpointAsset {
                id: ep_id.clone(),
                host: ip.to_string(),
                port: *port,
                protocol: proto.name().into(),
                reachable: true,
                versions: a
                    .versions
                    .iter()
                    .rev()
                    .map(|v| crate::kb::tls::version_name(*v).to_string())
                    .collect(),
                negotiated_group: top(&a.kex),
                groups: a.kex.keys().cloned().collect(),
                pq_groups: pq_groups.clone(),
                cipher_suites: a.ciphers.iter().cloned().collect(),
                host_key_algorithms: a.host_keys.iter().cloned().collect(),
                banner: a.software.iter().next().cloned(),
                pq_ready: a.pq > 0,
                traffic: Some(EndpointTraffic {
                    sessions: a.sessions,
                    pq_sessions: a.pq,
                    bytes: a.bytes,
                    pq_bytes: a.pq_bytes,
                    harvestable_bytes: a.harvest,
                    server_declined: a.declined,
                    client_no_pq: a.client_no_pq,
                    clients: a.clients.len() as u64,
                    server_names: server_names.clone(),
                }),
                ..Default::default()
            };
            ep.negotiated_version = ep.versions.first().cloned();
            report.endpoints.push(ep);
            if a.classical + a.static_rsa > 0 {
                ranked.push(ExposedEndpoint {
                    endpoint: ep_name.clone(),
                    protocol: proto.name().into(),
                    server_name: server_names.first().cloned(),
                    sessions: a.classical + a.static_rsa,
                    harvestable_bytes: a.harvest,
                });
            }
            let before = report.findings.len();
            findings_for(&mut report.findings, *proto, &label, a, lang);
            for f in &mut report.findings[before..] {
                f.asset = Some(ep_id.clone());
            }
        }
        ranked.sort_by(|a, b| {
            b.harvestable_bytes
                .cmp(&a.harvestable_bytes)
                .then(b.sessions.cmp(&a.sessions))
        });
        ranked.truncate(opts.top.max(1));
        let mut t = self.t;
        t.top_exposed = ranked;
        t
    }
}

/// Aggregates sessions into endpoints, findings and the traffic summary.
#[cfg(test)]
fn build(sessions: &[Session], opts: &SniffOptions, report: &mut ScanReport) -> TrafficSummary {
    let mut agg = Aggregator::default();
    for s in sessions {
        agg.add(s);
    }
    agg.finish(opts, report)
}

fn tls_alg(name: Option<&str>) -> AlgorithmRef {
    let k = crate::kb::kb();
    let g = name.and_then(crate::kb::tls::group_by_name);
    match g {
        Some(g) => k.algorithm_ref(g.algorithm, g.param, None),
        None if name == Some("RSA") => k.algorithm_ref("rsa", None, None),
        None if name == Some("DHE") => k.algorithm_ref("dh", None, None),
        None => k.algorithm_ref("ecdh", None, None),
    }
}

fn ssh_alg(name: Option<&str>) -> AlgorithmRef {
    let k = crate::kb::kb();
    match name.and_then(crate::kb::ssh::lookup) {
        Some(a) => k.algorithm_ref(a.algorithm, a.param, None),
        None => k.algorithm_ref("ecdh", None, None),
    }
}

fn finding(
    rule: &str,
    endpoint: &str,
    alg: AlgorithmRef,
    status: QuantumStatus,
    primitive: Primitive,
    ctx: &[(&str, String)],
    lang: Lang,
) -> Finding {
    let mut f = crate::probe::net_finding(
        rule,
        endpoint,
        &alg.id,
        alg.param.as_deref(),
        Operation::Negotiation,
        Some(status),
        Some(primitive),
        ctx,
        lang,
    );
    // Without byte counts (Zeek ssl.log without conn.log) the title must not
    // claim "0 B": use the `#nobytes` wording.
    if ctx.iter().any(|(k, v)| *k == "bytes" && v.is_empty()) {
        f.context.remove("bytes");
        f.title = crate::scan::finding::default_title(
            &format!("{rule}#nobytes"),
            &f.algorithm,
            f.operation,
            &f.context,
            lang,
        );
    }
    f.tags.push("passive".into());
    f
}

/// Byte count for a finding title; empty when the input had none.
fn bytes_ctx(n: u64, lang: Lang) -> String {
    if n == 0 {
        String::new()
    } else {
        human_bytes(n, lang)
    }
}

fn findings_for(out: &mut Vec<Finding>, proto: Proto, ep: &str, a: &Agg, lang: Lang) {
    let n = a.sessions;
    let clients = |m: &BTreeMap<IpAddr, u64>| {
        let mut v: Vec<(&IpAddr, &u64)> = m.iter().collect();
        v.sort_by(|x, y| y.1.cmp(x.1));
        v.iter()
            .take(5)
            .map(|(ip, c)| format!("{ip} ×{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let proto_name = match proto {
        Proto::Tls => "TLS",
        Proto::Quic => "QUIC",
        Proto::Ssh => "SSH",
    };
    let base = |extra: &[(&'static str, String)]| -> Vec<(&'static str, String)> {
        let mut v: Vec<(&'static str, String)> = vec![
            ("protocol", proto_name.to_string()),
            ("total", n.to_string()),
        ];
        v.extend_from_slice(extra);
        v
    };
    if proto == Proto::Ssh {
        if a.pq > 0 {
            let k = top(&a.pq_kex);
            out.push(finding(
                "net.ssh-pq-kex",
                ep,
                ssh_alg(k.as_deref()),
                QuantumStatus::Hybrid,
                Primitive::Kem,
                &base(&[
                    ("kex", k.unwrap_or_default()),
                    ("sessions", a.pq.to_string()),
                    ("percent", pct(a.pq, n).to_string()),
                ]),
                lang,
            ));
        }
        if a.declined > 0 {
            let k = top(&a.classical_kex);
            out.push(finding(
                "net.ssh-server-declined-pq",
                ep,
                ssh_alg(k.as_deref()),
                QuantumStatus::Vulnerable,
                Primitive::KeyAgree,
                &base(&[
                    ("kex", k.unwrap_or_default()),
                    ("sessions", a.declined.to_string()),
                    ("bytes", bytes_ctx(a.declined_bytes, lang)),
                    (
                        "software",
                        a.software.iter().next().cloned().unwrap_or_default(),
                    ),
                ]),
                lang,
            ));
        }
        if a.rest > 0 {
            let k = top(&a.classical_kex);
            out.push(finding(
                "net.ssh-classical-kex",
                ep,
                ssh_alg(k.as_deref()),
                QuantumStatus::Vulnerable,
                Primitive::KeyAgree,
                &base(&[
                    ("kex", k.unwrap_or_default()),
                    ("sessions", a.rest.to_string()),
                    ("bytes", bytes_ctx(a.rest_bytes, lang)),
                    ("clients", clients(&a.classical_clients)),
                ]),
                lang,
            ));
        }
        return;
    }
    if a.pq > 0 {
        let g = top(&a.pq_kex);
        let hybrid = g
            .as_deref()
            .and_then(crate::kb::tls::group_by_name)
            .is_none_or(|x| x.algorithm != "ml-kem");
        out.push(finding(
            "net.pq-kex",
            ep,
            tls_alg(g.as_deref()),
            if hybrid {
                QuantumStatus::Hybrid
            } else {
                QuantumStatus::Safe
            },
            Primitive::Kem,
            &base(&[
                ("group", g.unwrap_or_default()),
                ("sessions", a.pq.to_string()),
                ("percent", pct(a.pq, n).to_string()),
            ]),
            lang,
        ));
    }
    if a.static_rsa > 0 {
        out.push(finding(
            "net.static-rsa",
            ep,
            tls_alg(Some("RSA")),
            QuantumStatus::Vulnerable,
            Primitive::KeyAgree,
            &base(&[
                ("sessions", a.static_rsa.to_string()),
                (
                    "ciphers",
                    a.rsa_ciphers
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            ]),
            lang,
        ));
    }
    if a.legacy > 0 {
        let versions: Vec<&str> = a
            .versions
            .iter()
            .filter(|v| **v < 0x0304)
            .map(|v| crate::kb::tls::version_name(*v))
            .collect();
        out.push(finding(
            "net.legacy-tls",
            ep,
            tls_alg(
                top(&a.classical_kex)
                    .or_else(|| (a.static_rsa > 0).then(|| "RSA".to_string()))
                    .as_deref(),
            ),
            QuantumStatus::Vulnerable,
            Primitive::KeyAgree,
            &base(&[
                ("sessions", a.legacy.to_string()),
                ("versions", versions.join(", ")),
            ]),
            lang,
        ));
    }
    if a.draft > 0 {
        out.push(finding(
            "net.pq-kex-draft",
            ep,
            tls_alg(Some("X25519Kyber768Draft00")),
            QuantumStatus::Weak,
            Primitive::Kem,
            &base(&[("sessions", a.draft.to_string())]),
            lang,
        ));
    }
    if a.declined > 0 {
        let g = top(&a.classical_kex).or_else(|| (a.static_rsa > 0).then(|| "RSA".to_string()));
        out.push(finding(
            "net.server-declined-pq",
            ep,
            tls_alg(g.as_deref()),
            QuantumStatus::Vulnerable,
            Primitive::KeyAgree,
            &base(&[
                ("group", g.unwrap_or_default()),
                ("sessions", a.declined.to_string()),
                ("bytes", bytes_ctx(a.declined_bytes, lang)),
            ]),
            lang,
        ));
    }
    if a.rest > 0 {
        let g = top(&a.classical_kex);
        out.push(finding(
            "net.classical-kex",
            ep,
            tls_alg(g.as_deref()),
            QuantumStatus::Vulnerable,
            Primitive::KeyAgree,
            &base(&[
                ("group", g.unwrap_or_default()),
                ("sessions", a.rest.to_string()),
                ("bytes", bytes_ctx(a.rest_bytes, lang)),
                ("clients", clients(&a.classical_clients)),
            ]),
            lang,
        ));
    }
    let _ = a.largest_hello;
}

/// The figures reports show for captured traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficView {
    pub pq_sessions_pct: u64,
    pub pq_bytes_pct: u64,
    /// The input had byte counts.
    pub has_bytes: bool,
    /// Classical sessions whose cause (server or client) is not in the input.
    pub cause_unknown: u64,
    /// Servers that declined a post-quantum key exchange a client offered.
    pub servers_to_fix: usize,
    /// Share of post-quantum sessions once those servers accept it.
    pub pq_pct_after_fix: u64,
}

impl TrafficView {
    pub fn of(r: &ScanReport) -> Option<TrafficView> {
        let t = r.traffic.as_ref()?;
        let servers_to_fix = r
            .endpoints
            .iter()
            .filter(|e| e.traffic.as_ref().is_some_and(|x| x.server_declined > 0))
            .count();
        Some(TrafficView {
            pq_sessions_pct: pct(t.pq_sessions, t.sessions),
            pq_bytes_pct: pct(t.pq_bytes, t.bytes),
            has_bytes: t.bytes > 0,
            cause_unknown: t
                .classical_sessions
                .saturating_sub(t.server_declined + t.client_no_pq),
            servers_to_fix,
            pq_pct_after_fix: pct(t.pq_sessions + t.server_declined, t.sessions),
        })
    }
}

/// Rounded percentage (0 when the whole is 0).
pub fn percent(part: u64, whole: u64) -> u64 {
    pct(part, whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_counts_use_the_decimal_separator_of_the_language() {
        assert_eq!(human_bytes(999, Lang::En), "999 B");
        assert_eq!(human_bytes(57_160_000, Lang::En), "57.2 MB");
        assert_eq!(human_bytes(57_160_000, Lang::Tr), "57,2 MB");
        assert_eq!(human_bytes(111_600, Lang::Tr), "111,6 KB");
    }

    fn tls(version: u16, group: Option<u16>, offered: Option<Vec<u16>>) -> Session {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mut s = Session::new(Proto::Tls, ip, ip, 443);
        s.version = Some(version);
        s.group = group;
        s.offered_groups = offered;
        s.complete = true;
        s
    }

    #[test]
    fn classification_blames_the_side_that_lacked_post_quantum_support() {
        let pq = Some(vec![0x11ec, 0x001d]);
        let classic = Some(vec![0x001d, 0x0017]);
        let c = |s: &Session| {
            let (k, b, _) = classify(s);
            (k, b)
        };
        assert_eq!(c(&tls(0x0304, Some(0x11ec), pq.clone())).0, Kex::Pq);
        assert_eq!(
            c(&tls(0x0304, Some(0x001d), pq.clone())),
            (Kex::Classical, Blame::Server)
        );
        assert_eq!(
            c(&tls(0x0304, Some(0x001d), classic.clone())),
            (Kex::Classical, Blame::Client)
        );
        assert_eq!(
            c(&tls(0x0304, Some(0x001d), None)),
            (Kex::Classical, Blame::Unknown)
        );
        // TLS 1.2 server, post-quantum client: the server held it back.
        assert_eq!(
            c(&tls(0x0303, Some(0x001d), pq)),
            (Kex::Classical, Blame::Server)
        );
        let mut rsa = tls(0x0303, None, classic);
        rsa.cipher = Some("TLS_RSA_WITH_AES_128_GCM_SHA256".into());
        assert_eq!(c(&rsa), (Kex::StaticRsa, Blame::Client));
        assert_eq!(c(&tls(0x0304, Some(0x6399), None)).0, Kex::Draft);
        let mut half = tls(0x0304, None, None);
        half.complete = false;
        assert_eq!(c(&half).0, Kex::Unknown);
    }

    #[test]
    fn ssh_blame_falls_back_to_software_versions() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mut s = Session::new(Proto::Ssh, ip, ip, 22);
        s.complete = true;
        s.kex = Some("curve25519-sha256".into());
        s.client_software = Some("SSH-2.0-OpenSSH_10.0".into());
        s.server_software = Some("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13".into());
        assert_eq!(classify(&s).1, Blame::Server);
        s.client_kex = Some(vec!["curve25519-sha256".into()]);
        assert_eq!(classify(&s).1, Blame::Client, "lists beat versions");
        s.kex = Some("mlkem768x25519-sha256".into());
        assert_eq!(classify(&s).0, Kex::Pq);
    }

    /// A capture cut off in the middle of a record (copied while tcpdump was
    /// still writing) keeps every packet before the cut.
    #[test]
    fn cut_off_capture_keeps_the_packets_before_the_cut() {
        let gz = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sniff/lab.pcapng.gz"
        ))
        .unwrap();
        let clean = capture::gunzip(&gz, 1 << 24).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let whole = dir.path().join("whole.pcapng");
        std::fs::write(&whole, &clean).unwrap();
        let cut = dir.path().join("cut.pcapng");
        std::fs::write(&cut, &clean[..clean.len() - 5]).unwrap();
        let full = run(std::slice::from_ref(&whole), &SniffOptions::default()).unwrap();
        let part = run(std::slice::from_ref(&cut), &SniffOptions::default()).unwrap();
        assert!(full.issues.is_empty());
        assert_eq!(part.issues.len(), 1, "{:?}", part.issues);
        assert!(
            part.issues[0].message.contains("cut-off"),
            "{:?}",
            part.issues
        );
        let (f, p) = (full.traffic.unwrap(), part.traffic.unwrap());
        assert_eq!(p.sources.len(), 1);
        assert_eq!(p.packets + 1, f.packets);
        assert!(p.sessions > 0);
        // Nothing readable at all is still an error.
        std::fs::write(&cut, &clean[..40]).unwrap();
        assert!(run(std::slice::from_ref(&cut), &SniffOptions::default()).is_err());
    }

    /// Captures come from anywhere: no corruption of a real one may panic.
    #[test]
    fn corrupted_captures_never_panic() {
        let gz = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sniff/lab.pcapng.gz"
        ))
        .unwrap();
        let clean = capture::gunzip(&gz, 1 << 24).unwrap();
        let rounds: u64 = std::env::var("PQTOOLS_FUZZ_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..rounds {
            let mut d = clean.clone();
            for _ in 0..1 + next() % 64 {
                let i = (next() as usize) % d.len();
                match next() % 4 {
                    0 => d[i] ^= 1 << (next() % 8),
                    1 => d[i] = next() as u8,
                    2 => d[i] = [0x00, 0xff, 0x16, 0x03, 0x01, 0x02][next() as usize % 6],
                    _ => {
                        let end = (i + 1 + next() as usize % 64).min(d.len());
                        d[i..end].fill(0);
                    }
                }
            }
            if next() % 5 == 0 {
                d.truncate((next() as usize) % d.len());
            }
            let mut an = flows::Analyzer::default();
            if let Ok(mut rd) = capture::Reader::new(Box::new(std::io::Cursor::new(d))) {
                while let Ok(Some(p)) = rd.next_packet() {
                    if let Some(seg) = packet::decode(p.linktype, &p.data) {
                        an.packet(p.ts, &seg);
                    }
                }
            }
            an.finish();
            let mut report = ScanReport::new();
            build(&an.sessions, &SniffOptions::default(), &mut report);
        }
        // The same with intact capture framing and corrupted packets, which
        // reaches the IP, TCP, TLS, QUIC and SSH parsers.
        let mut rd = capture::Reader::new(Box::new(std::io::Cursor::new(clean))).unwrap();
        let mut packets = Vec::new();
        while let Some(p) = rd.next_packet().unwrap() {
            packets.push(p);
        }
        for _ in 0..rounds {
            let mut an = flows::Analyzer::default();
            for p in &packets {
                let mut data = p.data.clone();
                if !data.is_empty() && next() % 3 == 0 {
                    for _ in 0..1 + next() % 8 {
                        let i = (next() as usize) % data.len();
                        data[i] = match next() % 3 {
                            0 => data[i] ^ (1 << (next() % 8)),
                            1 => next() as u8,
                            _ => 0xff,
                        };
                    }
                    if next() % 4 == 0 {
                        data.truncate((next() as usize) % data.len());
                    }
                }
                if let Some(seg) = packet::decode(p.linktype, &data) {
                    an.packet(p.ts, &seg);
                }
            }
            an.finish();
            let mut report = ScanReport::new();
            build(&an.sessions, &SniffOptions::default(), &mut report);
        }
    }
}
