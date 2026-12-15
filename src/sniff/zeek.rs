//! Zeek logs: ssl.log (with the optional `policy/protocols/ssl/ssl-log-ext`
//! fields `client_curves`, `client_supported_versions`,
//! `server_key_share_group`), ssh.log and conn.log (byte counts, transport),
//! as tab-separated logs with a `#fields` header or as JSON lines.

use super::{Proto, Session};
use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;
use std::net::IpAddr;

pub type Row = BTreeMap<String, String>;

/// Kind of a Zeek log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Ssl,
    Ssh,
    Conn,
    Other,
}

fn kind_of_fields<'a>(mut fields: impl Iterator<Item = &'a str>) -> LogKind {
    let mut kind = LogKind::Other;
    for f in &mut fields {
        match f {
            "curve" | "cipher" | "server_name" | "established" => return LogKind::Ssl,
            "kex_alg" | "host_key_alg" => return LogKind::Ssh,
            "orig_bytes" | "conn_state" => kind = LogKind::Conn,
            _ => {}
        }
    }
    kind
}

/// Reads a Zeek log (TSV or JSON lines): its kind and rows.
pub fn read(r: impl BufRead) -> std::io::Result<(LogKind, Vec<Row>)> {
    let mut rows = Vec::new();
    let kind = for_each(r, |_, row| rows.push(row))?;
    Ok((kind, rows))
}

/// The kind of a Zeek log from its header or first JSON line.
pub fn peek(r: impl BufRead) -> std::io::Result<LogKind> {
    let mut kind = LogKind::Other;
    let mut fields = false;
    for line in r.lines().take(64) {
        let line = line?;
        let line = line.trim_end_matches('\r');
        if let Some(h) = line.strip_prefix("#path") {
            kind = path_kind(h.trim());
        } else if let Some(h) = line.strip_prefix("#fields") {
            if kind == LogKind::Other {
                kind = kind_of_fields(h.split(['\t', ' ']).filter(|f| !f.is_empty()));
            }
            fields = true;
        } else if line.starts_with('{') {
            if let Ok(serde_json::Value::Object(o)) = serde_json::from_str(line) {
                return Ok(kind_of_fields(o.keys().map(String::as_str)));
            }
        } else if fields || !line.starts_with('#') && !line.is_empty() {
            break;
        }
    }
    Ok(kind)
}

fn path_kind(v: &str) -> LogKind {
    match v {
        "ssl" => LogKind::Ssl,
        "ssh" => LogKind::Ssh,
        "conn" => LogKind::Conn,
        _ => LogKind::Other,
    }
}

fn parse_json_val(v: &serde_json::Value) -> Option<String> {
    Some(match v {
        serde_json::Value::Null => return None,
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(a) => a
            .iter()
            .filter(|x| !x.is_null())
            .map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| x.to_string())
            })
            .collect::<Vec<_>>()
            .join(","),
        serde_json::Value::Bool(b) => if *b { "T" } else { "F" }.to_string(),
        other => other.to_string(),
    })
}

fn header_kv<'a>(h: &'a str, sep: &str) -> (&'a str, &'a str) {
    if h.starts_with("separator") {
        h.split_once([' ', '\t']).unwrap_or((h, ""))
    } else {
        h.split_once(sep)
            .or_else(|| h.split_once([' ', '\t']))
            .unwrap_or((h, ""))
    }
}

/// Streams the rows of a Zeek log (TSV or JSON lines) to `f`, one at a
/// time, with the log's kind as far as it is known; returns the kind.
pub fn for_each(r: impl BufRead, mut f: impl FnMut(LogKind, Row)) -> std::io::Result<LogKind> {
    let mut sep = "\t".to_string();
    let mut set_sep = ",".to_string();
    let mut unset = "-".to_string();
    let mut empty = "(empty)".to_string();
    let mut fields: Vec<String> = Vec::new();
    let mut kind = LogKind::Other;
    let mut path = None;
    for line in r.lines() {
        let line = line?;
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with('{') {
            let Ok(serde_json::Value::Object(o)) = serde_json::from_str(line) else {
                continue;
            };
            let row: Row = o
                .into_iter()
                .filter_map(|(k, v)| parse_json_val(&v).map(|s| (k, s)))
                .collect();
            if kind == LogKind::Other {
                kind = kind_of_fields(row.keys().map(String::as_str));
            }
            f(kind, row);
            continue;
        }
        if let Some(h) = line.strip_prefix('#') {
            let (k, v) = header_kv(h, &sep);
            match k {
                "separator" => sep = unescape(v),
                "set_separator" => set_sep = v.split(&sep).next().unwrap_or(",").to_string(),
                "unset_field" => unset = v.to_string(),
                "empty_field" => empty = v.to_string(),
                "path" => path = Some(path_kind(v)),
                "fields" => {
                    fields = v.split(&sep).map(str::to_string).collect();
                    kind =
                        path.unwrap_or_else(|| kind_of_fields(fields.iter().map(String::as_str)));
                }
                _ => {}
            }
            continue;
        }
        if fields.is_empty() {
            continue;
        }
        let row: Row = fields
            .iter()
            .zip(line.split(&sep))
            .filter(|(_, v)| *v != unset)
            .map(|(k, v)| {
                let v = if v == empty { "" } else { v };
                (k.clone(), v.replace(&set_sep, ","))
            })
            .collect();
        f(kind, row);
    }
    Ok(kind)
}

/// Zero-BTreeMap row accessor for hot TSV/JSON streaming paths.
struct FieldMap<'a> {
    idx: &'a HashMap<String, usize>,
    line: &'a str,
    spans: &'a [(usize, usize)],
    unset: &'a str,
    empty: &'a str,
    set_sep: &'a str,
}

impl<'a> FieldMap<'a> {
    fn get_cow(&self, name: &str) -> Option<std::borrow::Cow<'a, str>> {
        let &i = self.idx.get(name)?;
        let &(start, end) = self.spans.get(i)?;
        let raw = &self.line[start..end];
        if raw == self.unset {
            return None;
        }
        let raw = if raw == self.empty { "" } else { raw };
        if self.set_sep == "," || !raw.contains(self.set_sep) {
            Some(std::borrow::Cow::Borrowed(raw))
        } else {
            Some(std::borrow::Cow::Owned(raw.replace(self.set_sep, ",")))
        }
    }
}

enum FastRow<'a> {
    Tsv(FieldMap<'a>),
    Json(&'a serde_json::Map<String, serde_json::Value>),
}

impl FastRow<'_> {
    fn get(&self, name: &str) -> Option<String> {
        match self {
            FastRow::Tsv(m) => m.get_cow(name).map(|c| c.into_owned()),
            FastRow::Json(o) => o.get(name).and_then(parse_json_val),
        }
    }
}

fn stream_indexed(
    mut r: impl BufRead,
    mut on_row: impl FnMut(LogKind, &FastRow<'_>),
) -> std::io::Result<LogKind> {
    let mut sep = "\t".to_string();
    let mut set_sep = ",".to_string();
    let mut unset = "-".to_string();
    let mut empty = "(empty)".to_string();
    let mut col_idx: HashMap<String, usize> = HashMap::new();
    let mut kind = LogKind::Other;
    let mut path = None;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut line_buf = String::new();
    loop {
        line_buf.clear();
        if r.read_line(&mut line_buf)? == 0 {
            break;
        }
        let line = line_buf
            .strip_suffix('\n')
            .unwrap_or(&line_buf)
            .trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with('{') {
            let Ok(serde_json::Value::Object(o)) = serde_json::from_str(line) else {
                continue;
            };
            if kind == LogKind::Other {
                kind = kind_of_fields(o.keys().map(String::as_str));
            }
            on_row(kind, &FastRow::Json(&o));
            continue;
        }
        if let Some(h) = line.strip_prefix('#') {
            let (k, v) = header_kv(h, &sep);
            match k {
                "separator" => sep = unescape(v),
                "set_separator" => set_sep = v.split(&sep).next().unwrap_or(",").to_string(),
                "unset_field" => unset = v.to_string(),
                "empty_field" => empty = v.to_string(),
                "path" => path = Some(path_kind(v)),
                "fields" => {
                    col_idx.clear();
                    for (i, name) in v.split(&sep).enumerate() {
                        col_idx.insert(name.to_string(), i);
                    }
                    kind =
                        path.unwrap_or_else(|| kind_of_fields(col_idx.keys().map(String::as_str)));
                }
                _ => {}
            }
            continue;
        }
        if col_idx.is_empty() {
            continue;
        }
        spans.clear();
        if sep.is_empty() {
            spans.push((0, line.len()));
        } else {
            let mut start = 0;
            for (end, _) in line.match_indices(&sep) {
                spans.push((start, end));
                start = end + sep.len();
            }
            spans.push((start, line.len()));
        }
        let row = FastRow::Tsv(FieldMap {
            idx: &col_idx,
            line,
            spans: &spans,
            unset: &unset,
            empty: &empty,
            set_sep: &set_sep,
        });
        on_row(kind, &row);
    }
    Ok(kind)
}

/// Streams `(uid, session)` from an ssl.log / ssh.log without per-row BTreeMap allocation.
pub(crate) fn for_each_session(
    r: impl BufRead,
    kind: LogKind,
    mut f: impl FnMut(Option<String>, Session),
) -> std::io::Result<()> {
    stream_indexed(r, |_, row| {
        if let Some((uid, s)) = session_from(kind, |k| row.get(k)) {
            f(uid, s);
        }
    })?;
    Ok(())
}

/// Streams `(uid, bytes, is_udp)` from a conn.log without per-row BTreeMap allocation.
pub(crate) fn for_each_conn(
    r: impl BufRead,
    mut f: impl FnMut(String, u64, bool),
) -> std::io::Result<()> {
    stream_indexed(r, |_, row| {
        let get_str = |k: &str| row.get(k);
        let service = get_str("service").unwrap_or_default();
        if !service.is_empty()
            && !["ssl", "ssh", "quic", "tls"]
                .iter()
                .any(|s| service.split(',').any(|x| x.trim().eq_ignore_ascii_case(s)))
        {
            return;
        }
        let n = |k: &str| get_str(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let bytes = n("orig_bytes").saturating_add(n("resp_bytes"));
        let proto = get_str("proto").unwrap_or_default();
        if bytes == 0 && proto != "udp" {
            return;
        }
        if let Some(uid) = get_str("uid") {
            f(uid, bytes, proto == "udp");
        }
    })?;
    Ok(())
}

/// `\x09` style escapes of the `#separator` header.
fn unescape(v: &str) -> String {
    let mut out = String::new();
    let mut rest = v;
    while let Some(i) = rest.find("\\x") {
        out.push_str(&rest[..i]);
        match rest
            .get(i + 2..i + 4)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            Some(b) => {
                out.push(char::from(b));
                rest = &rest[i + 4..];
            }
            None => {
                out.push_str("\\x");
                rest = &rest[i + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn ip(r: &Row, k: &str) -> Option<IpAddr> {
    r.get(k)?.parse().ok()
}

fn counts_str(v: &str) -> Vec<u16> {
    v.split(',').filter_map(|x| x.trim().parse().ok()).collect()
}

/// Zeek's version string (`TLSv13`, `TLSv12`, `SSLv3`) as a protocol version.
fn version(v: &str) -> Option<u16> {
    Some(match v {
        "TLSv13" => 0x0304,
        "TLSv12" => 0x0303,
        "TLSv11" => 0x0302,
        "TLSv10" => 0x0301,
        "SSLv3" => 0x0300,
        "SSLv2" => 0x0200,
        _ => return None,
    })
}

/// A Zeek curve name (`x25519`, `secp256r1`, `X25519MLKEM768`,
/// `unknown-4588`) as a group code.
pub fn group(name: &str) -> Option<u16> {
    if let Some(n) = name.strip_prefix("unknown-") {
        return n.parse().ok();
    }
    crate::kb::tls::group_by_name(name).map(|g| g.code)
}

/// One session per ssl.log / ssh.log row, with the uid of its connection.
pub fn sessions(kind: LogKind, rows: &[Row]) -> Vec<(Option<String>, Session)> {
    rows.iter().filter_map(|r| session(kind, r)).collect()
}

fn session_from(
    kind: LogKind,
    get: impl Fn(&str) -> Option<String>,
) -> Option<(Option<String>, Session)> {
    let client: IpAddr = get("id.orig_h")?.parse().ok()?;
    let server: IpAddr = get("id.resp_h")?.parse().ok()?;
    let port: u16 = get("id.resp_p")?.parse().ok()?;
    let proto = if kind == LogKind::Ssh {
        Proto::Ssh
    } else {
        Proto::Tls
    };
    let mut s = Session::new(proto, client, server, port);
    s.ts = get("ts").and_then(|t| t.parse().ok());
    match kind {
        LogKind::Ssl => {
            s.version = get("version").and_then(|v| version(&v));
            s.cipher = get("cipher");
            s.sni = get("server_name").filter(|v| !v.is_empty());
            s.group = get("server_key_share_group")
                .and_then(|v| v.parse().ok())
                .or_else(|| get("curve").and_then(|c| group(&c)));
            s.offered_groups = get("client_curves").map(|v| counts_str(&v));
            s.offered_versions = get("client_supported_versions").map(|v| counts_str(&v));
            s.resumed = get("resumed").is_some_and(|v| v == "T");
            s.complete = s.version.is_some()
                && get("established").is_none_or(|v| v == "T" || s.group.is_some());
        }
        LogKind::Ssh => {
            s.kex = get("kex_alg");
            s.host_key = get("host_key_alg");
            s.client_software = get("client");
            s.server_software = get("server");
            s.complete = s.kex.is_some();
        }
        _ => return None,
    }
    Some((get("uid"), s))
}

/// The session of one ssl.log or ssh.log row, with the uid of its connection.
pub fn session(kind: LogKind, r: &Row) -> Option<(Option<String>, Session)> {
    session_from(kind, |k| r.get(k).cloned())
}

/// A conn.log row's uid, payload bytes (both directions) and transport,
/// for connections that can carry TLS, QUIC or SSH (or whose service Zeek
/// did not identify).
pub fn conn_entry(r: &Row) -> Option<(&str, u64, &str)> {
    let service = r.get("service").map(String::as_str).unwrap_or("");
    if !service.is_empty()
        && !["ssl", "ssh", "quic", "tls"]
            .iter()
            .any(|s| service.split(',').any(|x| x.trim().eq_ignore_ascii_case(s)))
    {
        return None;
    }
    let n = |k: &str| r.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let bytes = n("orig_bytes").saturating_add(n("resp_bytes"));
    let proto = r.get("proto").map(String::as_str).unwrap_or("");
    // A TCP row without payload (a scan, a refused or half-open connection)
    // adds nothing to a join: skip it so busy sensors' conn.log stays cheap.
    if bytes == 0 && proto != "udp" {
        return None;
    }
    let _ = ip(r, "id.orig_h");
    Some((r.get("uid")?.as_str(), bytes, proto))
}

/// conn.log: uid → (payload bytes in both directions, transport).
pub fn conn_bytes(rows: &[Row]) -> HashMap<String, (u64, String)> {
    rows.iter()
        .filter_map(conn_entry)
        .map(|(uid, n, p)| (uid.to_string(), (n, p.to_string())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSL_TSV: &str = "#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\tssl
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\tresumed\testablished\tclient_curves\tclient_supported_versions\tserver_key_share_group
#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring\tstring\tbool\tbool\tvector[count]\tvector[count]\tcount
1733700000.1\tC1\t10.0.0.7\t50001\t10.0.0.5\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\tunknown-4588\tapi.example.com\tF\tT\t4588,29,23\t772,771\t4588
1733700001.2\tC2\t10.0.0.8\t50002\t10.0.0.5\t443\tTLSv13\tTLS_AES_256_GCM_SHA384\tx25519\t-\tF\tT\t29,23\t772,771\t-
";

    #[test]
    fn reads_tsv_ssl_log_with_extension_fields() {
        let (kind, rows) = read(SSL_TSV.as_bytes()).unwrap();
        assert_eq!(kind, LogKind::Ssl);
        assert_eq!(rows.len(), 2);
        let s = sessions(kind, &rows);
        assert_eq!(s[0].0.as_deref(), Some("C1"));
        let a = &s[0].1;
        assert_eq!((a.version, a.group), (Some(0x0304), Some(0x11ec)));
        assert_eq!(a.offered_groups.as_deref(), Some(&[0x11ec, 29, 23][..]));
        assert_eq!(a.sni.as_deref(), Some("api.example.com"));
        let b = &s[1].1;
        assert_eq!(b.group, Some(0x001d));
        assert_eq!(b.sni, None, "unset field");
        assert!(a.complete && b.complete);
    }

    #[test]
    fn reads_json_ssh_and_conn_logs() {
        let ssh = r#"{"ts":1733700002.0,"uid":"S1","id.orig_h":"10.0.0.9","id.orig_p":40000,"id.resp_h":"10.0.0.22","id.resp_p":22,"client":"SSH-2.0-OpenSSH_9.6","server":"SSH-2.0-OpenSSH_8.2p1","kex_alg":"curve25519-sha256","host_key_alg":"ssh-ed25519"}"#;
        let (kind, rows) = read(ssh.as_bytes()).unwrap();
        assert_eq!(kind, LogKind::Ssh);
        let s = sessions(kind, &rows);
        assert_eq!(s[0].1.proto, Proto::Ssh);
        assert_eq!(s[0].1.kex.as_deref(), Some("curve25519-sha256"));
        assert_eq!(s[0].1.port, 22);
        let conn = concat!(
            r#"{"uid":"S1","proto":"tcp","orig_bytes":1200,"resp_bytes":3400,"conn_state":"SF"}"#,
            "\n",
            r#"{"uid":"S2","proto":"tcp","service":"dns","orig_bytes":60,"resp_bytes":90}"#,
            "\n",
            r#"{"uid":"S3","proto":"tcp","orig_bytes":0,"resp_bytes":0,"conn_state":"REJ"}"#,
            "\n",
            r#"{"uid":"S4","proto":"udp","service":"quic,ssl","orig_bytes":0,"resp_bytes":0}"#,
        );
        let (kind, rows) = read(conn.as_bytes()).unwrap();
        assert_eq!(kind, LogKind::Conn);
        let joined = conn_bytes(&rows);
        assert_eq!(joined["S1"], (4600, "tcp".to_string()));
        assert_eq!(
            joined["S4"],
            (0, "udp".to_string()),
            "QUIC keeps its transport"
        );
        assert!(!joined.contains_key("S2"), "other services are not joined");
        assert!(!joined.contains_key("S3"), "empty TCP rows are not kept");
        assert_eq!(group("unknown-4588"), Some(0x11ec));
        assert_eq!(group("secp256r1"), Some(0x0017));
    }
}
