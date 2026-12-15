//! Turns decoded packets into handshake sessions: TCP streams are reassembled
//! far enough to read TLS hellos (also after STARTTLS) and SSH KEXINITs, QUIC
//! Initial packets are decrypted for their CRYPTO frames, and every flow's
//! payload bytes are counted.

use super::hello::{self, ClientHello, ServerHello};
use super::packet::{Segment, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, Transport};
use super::{Proto, Session, quic, sshwire};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

/// Bytes of each direction kept for handshake parsing.
const STREAM_CAP: usize = 64 * 1024;
/// Out-of-order segments kept per direction.
const MAX_PENDING: usize = 64;
/// Handshake parsing attempts per flow (one per data-carrying packet) before
/// it is given up: a real handshake needs a few, a crafted capture of
/// one-byte segments would otherwise cost quadratic time.
const MAX_ATTEMPTS: u32 = 512;
/// Capture seconds without a packet after which a flow is closed, and how
/// often (in packets) idle flows are looked for.
const IDLE_SECS: f64 = 300.0;
const SWEEP_EVERY: u64 = 1 << 16;
/// Largest run of missing payload (dropped by the capture) counted as sent.
const MAX_GAP: u64 = 256 * 1024 * 1024;
/// Where to look for a TLS hello after a plaintext STARTTLS exchange.
const STARTTLS_WINDOW: usize = 16 * 1024;

type Endpoint = (IpAddr, u16);

#[derive(Default)]
struct Stream {
    /// Sequence number of the first payload byte.
    start: Option<u32>,
    data: Vec<u8>,
    pending: BTreeMap<u32, Vec<u8>>,
    /// Highest sequence number seen, for counting each byte once. Bytes are
    /// counted in sequence space, so segments the capture dropped still count.
    high: Option<u32>,
    bytes: u64,
    fin: bool,
}

impl Stream {
    fn syn(&mut self, seq: u32) {
        let next = seq.wrapping_add(1);
        if self.start.is_none() {
            self.start = Some(next);
        }
        if self.high.is_none() {
            self.high = Some(next);
        }
    }

    fn push(&mut self, seq: u32, payload: &[u8], buffer: bool) {
        if payload.is_empty() {
            return;
        }
        let end = seq.wrapping_add(payload.len() as u32);
        match self.high {
            None => {
                self.bytes = self.bytes.saturating_add(payload.len() as u64);
                self.high = Some(end);
            }
            Some(h) => {
                let d = end.wrapping_sub(h) as i32;
                if d > 0 {
                    // A jump far beyond this segment is a bogus sequence
                    // number rather than data the capture missed.
                    let d = d as u64;
                    let n = if d <= payload.len() as u64 + MAX_GAP {
                        d
                    } else {
                        payload.len() as u64
                    };
                    self.bytes = self.bytes.saturating_add(n);
                    self.high = Some(end);
                }
            }
        }
        if !buffer {
            return;
        }
        let start = *self.start.get_or_insert(seq);
        let rel = seq.wrapping_sub(start) as i32;
        if rel < 0 {
            let skip = rel.unsigned_abs() as usize;
            if skip < payload.len() {
                self.place(0, &payload[skip..]);
            }
        } else {
            self.place(rel as usize, payload);
        }
    }

    fn place(&mut self, rel: usize, payload: &[u8]) {
        if rel > STREAM_CAP {
            return;
        }
        if rel > self.data.len() {
            let can_insert = self.pending.len() < MAX_PENDING;
            match self.pending.entry(rel as u32) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    if can_insert {
                        e.insert(payload.to_vec());
                    }
                }
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    if payload.len() > e.get().len() {
                        *e.get_mut() = payload.to_vec();
                    }
                }
            }
            return;
        }
        self.append(rel, payload);
        while let Some((&r, _)) = self.pending.iter().next() {
            if r as usize > self.data.len() {
                break;
            }
            let seg = self.pending.remove(&r).unwrap_or_default();
            self.append(r as usize, &seg);
        }
    }

    fn append(&mut self, rel: usize, payload: &[u8]) {
        let have = self.data.len() - rel;
        if payload.len() > have {
            let room = STREAM_CAP.saturating_sub(self.data.len());
            let take = (payload.len() - have).min(room);
            self.data.extend_from_slice(&payload[have..have + take]);
        }
    }

    fn free(&mut self) {
        self.data = Vec::new();
        self.pending.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Detecting,
    Tls,
    Ssh,
    /// Handshake parsed: only bytes are counted from now on.
    Done,
    /// Not TLS or SSH.
    Other,
}

struct TcpFlow {
    ends: [Endpoint; 2],
    dirs: [Stream; 2],
    scanned: [usize; 2],
    client: Option<usize>,
    state: State,
    /// TLS: where the handshake starts in each direction (STARTTLS).
    offset: [usize; 2],
    ch: Option<ClientHello>,
    sh: Option<ServerHello>,
    ske_group: Option<u16>,
    hrr: bool,
    complete: bool,
    ssh: [Option<sshwire::Side>; 2],
    ts: f64,
    /// Time of the latest packet.
    last: f64,
    rst: bool,
    attempts: u32,
}

impl TcpFlow {
    fn new(ends: [Endpoint; 2], ts: f64) -> Self {
        TcpFlow {
            ends,
            dirs: Default::default(),
            scanned: [0, 0],
            client: None,
            state: State::Detecting,
            offset: [0, 0],
            ch: None,
            sh: None,
            ske_group: None,
            hrr: false,
            complete: false,
            ssh: [None, None],
            ts,
            last: ts,
            rst: false,
            attempts: 0,
        }
    }

    fn buffering(&self) -> bool {
        matches!(self.state, State::Detecting | State::Tls | State::Ssh)
    }

    fn analyze(&mut self) {
        self.attempts += 1;
        if self.attempts > MAX_ATTEMPTS {
            // Keep what was parsed; count only bytes from now on.
            self.state = if self.ch.is_some() || self.ssh.iter().any(Option::is_some) {
                State::Done
            } else {
                State::Other
            };
            for d in &mut self.dirs {
                d.free();
            }
            return;
        }
        if self.state == State::Detecting {
            self.detect();
        }
        match self.state {
            State::Tls => self.tls(),
            State::Ssh => self.ssh(),
            _ => {}
        }
        if self.complete {
            self.state = State::Done;
            for d in &mut self.dirs {
                d.free();
            }
        }
    }

    fn detect(&mut self) {
        for i in 0..2 {
            let d = &self.dirs[i].data;
            if d.len() >= 6 && d[0] == 0x16 && d[1] == 3 && d[5] == 1 {
                self.state = State::Tls;
                self.client = Some(i);
                return;
            }
            if d.starts_with(b"SSH-") {
                self.state = State::Ssh;
                return;
            }
        }
        // STARTTLS (SMTP, IMAP, POP3, FTP, LDAP, XMPP) or a PostgreSQL SSLRequest.
        for i in 0..2 {
            let len = self.dirs[i].data.len();
            if len > self.scanned[i] && self.scanned[i] < STARTTLS_WINDOW {
                let from = self.scanned[i].saturating_sub(8);
                let limit = STARTTLS_WINDOW - from;
                if let Some(rel) = hello::find_handshake(&self.dirs[i].data[from..], 1, limit) {
                    self.state = State::Tls;
                    self.client = Some(i);
                    self.offset[i] = from + rel;
                    return;
                }
                self.scanned[i] = len.min(STARTTLS_WINDOW);
            }
        }
        let seen: usize = self.dirs.iter().map(|d| d.data.len()).sum();
        if seen > STARTTLS_WINDOW || self.dirs.iter().any(|d| d.data.len() >= STREAM_CAP) {
            self.state = State::Other;
            for d in &mut self.dirs {
                d.free();
            }
        }
    }

    fn tls(&mut self) {
        let Some(c) = self.client else { return };
        let s = 1 - c;
        if self.ch.is_none() {
            let msgs = hello::record_messages(&self.dirs[c].data[self.offset[c]..], false);
            self.ch = msgs.first().and_then(|m| hello::parse_client_hello(m));
        }
        if self.ch.is_none() {
            return;
        }
        let server = &self.dirs[s].data;
        if self.offset[s] == 0 && !server.first().is_some_and(|&b| b == 0x16) {
            if let Some(at) = hello::find_handshake(server, 2, STARTTLS_WINDOW) {
                self.offset[s] = at;
            } else {
                return;
            }
        }
        let stream = &server[self.offset[s]..];
        let (mut msgs, mut stop) = hello::record_messages_until(stream, false);
        let is_sh = |m: &Vec<u8>, retry: bool| {
            hello::parse_server_hello(m).is_some_and(|sh| sh.retry == retry)
        };
        // After a HelloRetryRequest a ChangeCipherSpec may precede the real
        // ServerHello; later records are encrypted, so only then skip it.
        if msgs.iter().any(|m| is_sh(m, true)) && !msgs.iter().any(|m| is_sh(m, false)) {
            (msgs, stop) = hello::record_messages_until(stream, true);
        }
        for m in &msgs {
            match m.first() {
                Some(2) => {
                    let Some(sh) = hello::parse_server_hello(m) else {
                        return;
                    };
                    if sh.retry {
                        self.hrr = true;
                        continue;
                    }
                    let tls13 = sh.version == 0x0304;
                    self.sh = Some(sh);
                    if tls13 {
                        self.complete = true;
                        return;
                    }
                }
                // TLS 1.2: ServerKeyExchange names the ECDHE group.
                Some(12) if self.sh.is_some() => {
                    if self
                        .sh
                        .as_ref()
                        .and_then(|sh| crate::kb::tls::suite_name(sh.cipher))
                        .is_some_and(|n| {
                            crate::kb::tls::parse_suite(n).kex == crate::kb::tls::Kex::Ecdhe
                        })
                    {
                        self.ske_group = hello::ske_group(m);
                    }
                    self.complete = true;
                    return;
                }
                // ServerHelloDone without a ServerKeyExchange: RSA key transport.
                Some(14) if self.sh.is_some() => {
                    self.complete = true;
                    return;
                }
                _ => {}
            }
        }
        // TLS 1.2 resumption: ServerHello, then ChangeCipherSpec at once.
        if self.sh.as_ref().is_some_and(|sh| sh.version < 0x0304) && stop == Some(0x14) {
            self.complete = true;
        }
    }

    fn ssh(&mut self) {
        for i in 0..2 {
            if self.ssh[i].is_none() {
                self.ssh[i] = sshwire::parse(&self.dirs[i].data);
            }
        }
        if self.ssh.iter().all(Option::is_some) {
            self.complete = true;
        }
        if self.client.is_none() {
            // Without the SYN: the server usually listens on the lower port.
            self.client = Some(if self.ends[0].1 > self.ends[1].1 {
                0
            } else {
                1
            });
        }
    }

    fn session(&self) -> Option<Session> {
        let c = self.client?;
        let s = 1 - c;
        let mut out = Session::new(Proto::Tls, self.ends[c].0, self.ends[s].0, self.ends[s].1);
        out.ts = Some(self.ts);
        out.bytes = Some(self.dirs[0].bytes.saturating_add(self.dirs[1].bytes));
        out.complete = self.complete;
        match self.state {
            State::Ssh | State::Done if self.ssh.iter().any(Option::is_some) => {
                out.proto = Proto::Ssh;
                let (cs, ss) = (&self.ssh[c], &self.ssh[s]);
                out.client_software = cs.as_ref().map(|x| x.banner.clone());
                out.server_software = ss.as_ref().map(|x| x.banner.clone());
                out.client_kex = cs.as_ref().map(|x| x.kex.clone());
                out.server_kex = ss.as_ref().map(|x| x.kex.clone());
                if let (Some(cs), Some(ss)) = (cs, ss) {
                    out.kex = sshwire::negotiate(&cs.kex, &ss.kex);
                    out.host_key = sshwire::negotiate(&cs.host_key, &ss.host_key);
                }
            }
            State::Tls | State::Done if self.ch.is_some() => {
                fill_tls(&mut out, self.ch.as_ref(), self.sh.as_ref(), self.hrr);
                if out.group.is_none() {
                    out.group = self.ske_group;
                }
            }
            _ => return None,
        }
        Some(out)
    }
}

/// Fills the TLS fields of a session from the hellos.
fn fill_tls(out: &mut Session, ch: Option<&ClientHello>, sh: Option<&ServerHello>, hrr: bool) {
    if let Some(ch) = ch {
        out.sni = ch.sni.clone();
        out.offered_groups = Some(ch.groups.clone());
        out.offered_versions = Some(if ch.versions.is_empty() {
            vec![ch.legacy_version]
        } else {
            ch.versions.clone()
        });
        out.hello_bytes = Some(ch.len);
    }
    out.hrr = hrr;
    if let Some(sh) = sh {
        out.version = Some(sh.version);
        out.cipher = crate::kb::tls::suite_name(sh.cipher)
            .map(str::to_string)
            .or_else(|| Some(format!("0x{:04x}", sh.cipher)));
        out.group = sh.group;
    }
}

struct QuicFlow {
    ends: [Endpoint; 2],
    client: Option<usize>,
    version: u32,
    /// Cached `(version, dcid, [client_keys, server_keys])` (a Retry adds one).
    dcids: Vec<(u32, Vec<u8>, [Option<quic::Keys>; 2])>,
    crypto: [BTreeMap<u64, Vec<u8>>; 2],
    crypto_bytes: usize,
    ch: Option<ClientHello>,
    sh: Option<ServerHello>,
    hrr: bool,
    bytes: [u64; 2],
    done: bool,
    ts: f64,
    last: f64,
    attempts: u32,
}

impl QuicFlow {
    fn datagram(&mut self, dir: usize, payload: &[u8]) {
        self.bytes[dir] = self.bytes[dir].saturating_add(payload.len() as u64);
        if self.done {
            return;
        }
        self.attempts += 1;
        if self.attempts > MAX_ATTEMPTS {
            self.done = true;
            self.crypto = Default::default();
            return;
        }
        let mut added_crypto = false;
        for pkt in quic::initials(payload) {
            self.version = pkt.version;
            let server = self.client.is_some_and(|c| c != dir);
            let mut frames = None;
            let mut used_known = false;
            for (ver, _, keys) in &self.dcids {
                if *ver == pkt.version
                    && let Some(k) = &keys[usize::from(server)]
                {
                    frames = quic::decrypt(&pkt, k);
                    if frames.is_some() {
                        used_known = true;
                        break;
                    }
                }
            }
            if frames.is_none()
                && !server
                && let Some(k_cli) = quic::initial_keys(pkt.version, pkt.dcid, false)
            {
                frames = quic::decrypt(&pkt, &k_cli);
                if frames.is_some() {
                    if !used_known
                        && !self.dcids.is_empty()
                        && !self
                            .dcids
                            .iter()
                            .any(|(v, d, _)| *v == pkt.version && d.as_slice() == pkt.dcid)
                    {
                        // Retry: client restarted Initial with server's new DCID.
                        let removed: usize = self.crypto[dir].values().map(Vec::len).sum();
                        self.crypto[dir].clear();
                        self.crypto_bytes = self.crypto_bytes.saturating_sub(removed);
                        self.ch = None;
                    }
                    let k_srv = quic::initial_keys(pkt.version, pkt.dcid, true);
                    self.dcids
                        .push((pkt.version, pkt.dcid.to_vec(), [Some(k_cli), k_srv]));
                    self.client = Some(dir);
                }
            }
            let Some(frames) = frames else { continue };
            for (off, data) in quic::crypto_frames(&frames) {
                match self.crypto[dir].entry(off) {
                    std::collections::btree_map::Entry::Vacant(e) => {
                        if self.crypto_bytes.saturating_add(data.len()) <= STREAM_CAP {
                            self.crypto_bytes += data.len();
                            e.insert(data.to_vec());
                            added_crypto = true;
                        }
                    }
                    std::collections::btree_map::Entry::Occupied(mut e) => {
                        if data.len() > e.get().len() {
                            let delta = data.len() - e.get().len();
                            if self.crypto_bytes.saturating_add(delta) <= STREAM_CAP {
                                self.crypto_bytes += delta;
                                *e.get_mut() = data.to_vec();
                                added_crypto = true;
                            }
                        }
                    }
                }
            }
        }
        if !added_crypto {
            return;
        }
        let Some(c) = self.client else { return };
        if self.ch.is_none() {
            let mut buf = quic::reassemble(&self.crypto[c]);
            self.ch = hello::take_messages(&mut buf)
                .first()
                .and_then(|m| hello::parse_client_hello(m));
        }
        if !self.crypto[1 - c].is_empty() {
            let mut buf = quic::reassemble(&self.crypto[1 - c]);
            for m in hello::take_messages(&mut buf) {
                if let Some(sh) = hello::parse_server_hello(&m) {
                    if sh.retry {
                        self.hrr = true;
                    } else {
                        self.sh = Some(sh);
                    }
                }
            }
        }
        if self.ch.is_some() && self.sh.is_some() {
            self.done = true;
            self.crypto = Default::default();
        }
    }

    fn session(&self) -> Option<Session> {
        let c = self.client?;
        let s = 1 - c;
        let mut out = Session::new(Proto::Quic, self.ends[c].0, self.ends[s].0, self.ends[s].1);
        out.ts = Some(self.ts);
        out.bytes = Some(self.bytes[0].saturating_add(self.bytes[1]));
        out.complete = self.sh.is_some();
        fill_tls(&mut out, self.ch.as_ref(), self.sh.as_ref(), self.hrr);
        Some(out)
    }
}

/// Collects sessions from packets.
#[derive(Default)]
pub struct Analyzer {
    tcp: HashMap<[Endpoint; 2], TcpFlow>,
    udp: HashMap<[Endpoint; 2], QuicFlow>,
    pub sessions: Vec<Session>,
    pub packets: u64,
    /// Payload bytes of flows that are neither TLS, QUIC nor SSH.
    pub other_bytes: u64,
    pub first_ts: Option<f64>,
    pub last_ts: Option<f64>,
}

fn key(seg: &Segment<'_>) -> ([Endpoint; 2], usize) {
    let a = (seg.src, seg.sport);
    let b = (seg.dst, seg.dport);
    if a <= b { ([a, b], 0) } else { ([b, a], 1) }
}

impl Analyzer {
    pub fn packet(&mut self, ts: f64, seg: &Segment<'_>) {
        self.packets += 1;
        if ts > 0.0 {
            self.first_ts = Some(self.first_ts.map_or(ts, |f| f.min(ts)));
            self.last_ts = Some(self.last_ts.map_or(ts, |l| l.max(ts)));
        }
        let (k, dir) = key(seg);
        match seg.transport {
            Transport::Tcp { seq, flags } => self.tcp(k, dir, ts, seq, flags, seg.payload),
            Transport::Udp => self.udp(k, dir, ts, seg.payload),
        }
        if self.packets.is_multiple_of(SWEEP_EVERY) && ts > IDLE_SECS {
            self.sweep(ts - IDLE_SECS);
        }
    }

    /// Closes flows without a packet since `before`.
    fn sweep(&mut self, before: f64) {
        let idle: Vec<_> = self
            .tcp
            .iter()
            .filter(|(_, f)| f.last < before)
            .map(|(k, _)| *k)
            .collect();
        for k in idle {
            if let Some(f) = self.tcp.remove(&k) {
                self.close_tcp(f);
            }
        }
        let idle: Vec<_> = self
            .udp
            .iter()
            .filter(|(_, f)| f.last < before)
            .map(|(k, _)| *k)
            .collect();
        for k in idle {
            if let Some(f) = self.udp.remove(&k) {
                self.close_udp(f);
            }
        }
    }

    fn tcp(&mut self, k: [Endpoint; 2], dir: usize, ts: f64, seq: u32, flags: u8, payload: &[u8]) {
        let syn = flags & TCP_SYN != 0;
        // A new connection on a reused 4-tuple: close the old one first.
        if syn
            && flags & TCP_ACK == 0
            && self.tcp.get(&k).is_some_and(|f| {
                f.dirs[dir].start != Some(seq.wrapping_add(1))
                    && (f.dirs.iter().any(|d| d.bytes > 0) || f.dirs.iter().any(|d| d.fin))
            })
            && let Some(old) = self.tcp.remove(&k)
        {
            self.close_tcp(old);
        }
        let f = self.tcp.entry(k).or_insert_with(|| TcpFlow::new(k, ts));
        f.last = f.last.max(ts);
        if syn {
            f.dirs[dir].syn(seq);
            f.client = Some(if flags & TCP_ACK == 0 { dir } else { 1 - dir });
        }
        let buffer = f.buffering();
        f.dirs[dir].push(if syn { seq.wrapping_add(1) } else { seq }, payload, buffer);
        if flags & TCP_FIN != 0 {
            f.dirs[dir].fin = true;
        }
        if flags & TCP_RST != 0 {
            f.rst = true;
        }
        if buffer && !payload.is_empty() {
            f.analyze();
        }
        if (f.rst || f.dirs.iter().all(|d| d.fin))
            && let Some(f) = self.tcp.remove(&k)
        {
            self.close_tcp(f);
        }
    }

    fn udp(&mut self, k: [Endpoint; 2], dir: usize, ts: f64, payload: &[u8]) {
        use std::collections::hash_map::Entry;
        let f = match self.udp.entry(k) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                let initial = quic::initials(payload);
                if initial.is_empty() {
                    self.other_bytes = self.other_bytes.saturating_add(payload.len() as u64);
                    return;
                }
                e.insert(QuicFlow {
                    ends: k,
                    client: None,
                    version: initial[0].version,
                    dcids: Vec::new(),
                    crypto: Default::default(),
                    crypto_bytes: 0,
                    ch: None,
                    sh: None,
                    hrr: false,
                    bytes: [0, 0],
                    done: false,
                    ts,
                    last: ts,
                    attempts: 0,
                })
            }
        };
        f.last = f.last.max(ts);
        f.datagram(dir, payload);
    }

    fn close_tcp(&mut self, f: TcpFlow) {
        match f.session() {
            Some(s) => self.sessions.push(s),
            None => {
                self.other_bytes = self
                    .other_bytes
                    .saturating_add(f.dirs[0].bytes.saturating_add(f.dirs[1].bytes));
            }
        }
    }

    fn close_udp(&mut self, f: QuicFlow) {
        match f.session() {
            Some(s) => self.sessions.push(s),
            None => {
                self.other_bytes = self
                    .other_bytes
                    .saturating_add(f.bytes[0].saturating_add(f.bytes[1]));
            }
        }
    }

    /// Flushes the flows still open at the end of the capture.
    pub fn finish(&mut self) {
        let tcp: Vec<TcpFlow> = self.tcp.drain().map(|(_, f)| f).collect();
        for f in tcp {
            self.close_tcp(f);
        }
        let udp: Vec<QuicFlow> = self.udp.drain().map(|(_, f)| f).collect();
        for f in udp {
            self.close_udp(f);
        }
        self.sessions
            .sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
    }
}
