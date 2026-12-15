//! STARTTLS upgrades: the plaintext preamble that switches a connection to TLS
//! (SMTP, IMAP, POP3, FTP, PostgreSQL, LDAP) before the ClientHello is sent.

use std::io::{self, Read, Write};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTls {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Postgres,
    Ldap,
}

impl FromStr for StartTls {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "smtp" => StartTls::Smtp,
            "imap" => StartTls::Imap,
            "pop3" | "pop" => StartTls::Pop3,
            "ftp" => StartTls::Ftp,
            "postgres" | "postgresql" | "pgsql" => StartTls::Postgres,
            "ldap" => StartTls::Ldap,
            other => {
                return Err(format!(
                    "unknown STARTTLS protocol '{other}' (smtp, imap, pop3, ftp, postgres, ldap)"
                ));
            }
        })
    }
}

impl StartTls {
    pub fn name(self) -> &'static str {
        match self {
            StartTls::Smtp => "smtp",
            StartTls::Imap => "imap",
            StartTls::Pop3 => "pop3",
            StartTls::Ftp => "ftp",
            StartTls::Postgres => "postgres",
            StartTls::Ldap => "ldap",
        }
    }

    /// Default port of the plaintext service.
    pub fn default_port(self) -> u16 {
        match self {
            StartTls::Smtp => 25,
            StartTls::Imap => 143,
            StartTls::Pop3 => 110,
            StartTls::Ftp => 21,
            StartTls::Postgres => 5432,
            StartTls::Ldap => 389,
        }
    }

    /// Runs the upgrade on `s`; afterwards the stream carries TLS.
    pub fn upgrade<S: Read + Write>(self, s: &mut S) -> io::Result<()> {
        match self {
            StartTls::Smtp => {
                expect_reply(s, "220")?;
                s.write_all(b"EHLO pqtools.invalid\r\n")?;
                expect_reply(s, "250")?;
                s.write_all(b"STARTTLS\r\n")?;
                expect_reply(s, "220")
            }
            StartTls::Ftp => {
                expect_reply(s, "220")?;
                s.write_all(b"AUTH TLS\r\n")?;
                expect_reply(s, "234")
            }
            StartTls::Pop3 => {
                expect_line(s, |l| l.starts_with("+OK"))?;
                s.write_all(b"STLS\r\n")?;
                expect_line(s, |l| l.starts_with("+OK"))
            }
            StartTls::Imap => {
                expect_line(s, |l| l.starts_with("* OK"))?;
                s.write_all(b"a1 STARTTLS\r\n")?;
                // Untagged lines may precede the tagged answer.
                for _ in 0..100 {
                    let l = read_line(s)?;
                    if l.starts_with("a1 ") {
                        return if l.starts_with("a1 OK") {
                            Ok(())
                        } else {
                            Err(refused(&l))
                        };
                    }
                }
                Err(refused("IMAP STARTTLS reply too long"))
            }
            StartTls::Postgres => {
                // SSLRequest: length 8, code 80877103.
                s.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])?;
                let mut b = [0u8; 1];
                read_exact_retry(s, &mut b)?;
                if b[0] == b'S' {
                    Ok(())
                } else {
                    Err(refused("server does not accept SSL"))
                }
            }
            StartTls::Ldap => {
                // ExtendedRequest { requestName "1.3.6.1.4.1.1466.20037" }, messageID 1.
                const OID: &[u8] = b"1.3.6.1.4.1.1466.20037";
                let mut req = vec![0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16];
                req.extend_from_slice(OID);
                s.write_all(&req)?;
                let resp = read_ber(s)?;
                // LDAPMessage { messageID, ExtendedResponse [APPLICATION 24] { resultCode, ... } }
                let ok = find_tag(&resp, 0x78)
                    .and_then(|r| r.get(..3))
                    .is_some_and(|rc| rc == [0x0a, 0x01, 0x00]);
                if ok {
                    Ok(())
                } else {
                    Err(refused("LDAP StartTLS was not accepted"))
                }
            }
        }
    }
}

fn refused(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        format!("STARTTLS refused: {}", msg.trim()),
    )
}

fn read_exact_retry<S: Read>(s: &mut S, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match s.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during STARTTLS",
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads one CRLF-terminated line byte by byte, so that no TLS bytes after it are
/// buffered away from the handshake.
fn read_line<S: Read>(s: &mut S) -> io::Result<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while line.len() < 4096 {
        match s.read(&mut b) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during STARTTLS",
                ));
            }
            Ok(_) => {
                line.push(b[0]);
                if b[0] == b'\n' {
                    return Ok(String::from_utf8_lossy(&line).into_owned());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Err(refused("STARTTLS line too long"))
}

fn expect_line<S: Read>(s: &mut S, ok: impl Fn(&str) -> bool) -> io::Result<()> {
    let l = read_line(s)?;
    if ok(&l) { Ok(()) } else { Err(refused(&l)) }
}

/// SMTP/FTP multi-line reply (`250-...` continuation lines, `250 ` last line).
fn expect_reply<S: Read>(s: &mut S, code: &str) -> io::Result<()> {
    let mut in_multiline = false;
    for _ in 0..100 {
        let l = read_line(s)?;
        if l.starts_with(code) && (l.as_bytes().get(3) == Some(&b' ') || l.trim_end().len() == 3) {
            return Ok(());
        }
        if l.starts_with(code) && l.as_bytes().get(3) == Some(&b'-') {
            in_multiline = true;
            continue;
        }
        if in_multiline {
            continue;
        }
        return Err(refused(&l));
    }
    Err(refused("reply too long"))
}

/// One BER element (definite length) from the stream.
fn read_ber<S: Read>(s: &mut S) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    read_exact_retry(s, &mut hdr)?;
    if hdr[0] != 0x30 {
        return Err(refused("unexpected LDAP response"));
    }
    let len = if hdr[1] < 0x80 {
        hdr[1] as usize
    } else {
        let n = (hdr[1] & 0x7f) as usize;
        if n == 0 || n > 3 {
            return Err(refused("unexpected LDAP response"));
        }
        let mut l = vec![0u8; n];
        read_exact_retry(s, &mut l)?;
        l.iter().fold(0usize, |a, &b| (a << 8) | b as usize)
    };
    if len > 65536 {
        return Err(refused("oversized LDAP response"));
    }
    let mut body = vec![0u8; len];
    read_exact_retry(s, &mut body)?;
    Ok(body)
}

/// Value of the first child with `tag` inside a BER SEQUENCE body.
fn find_tag(body: &[u8], tag: u8) -> Option<&[u8]> {
    let mut p = 0;
    while p + 2 <= body.len() {
        let t = body[p];
        let (len, hl) = if body[p + 1] < 0x80 {
            (body[p + 1] as usize, 2)
        } else {
            let n = (body[p + 1] & 0x7f) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            let l = body
                .get(p + 2..p.checked_add(2 + n)?)?
                .iter()
                .fold(0usize, |a, &b| (a << 8) | b as usize);
            (l, 2 + n)
        };
        let end = p.checked_add(hl)?.checked_add(len)?;
        let v = body.get(p + hl..end)?;
        if t == tag {
            return Some(v);
        }
        p = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A scripted peer: reads go to `input`, writes are collected.
    struct Peer {
        input: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl Read for Peer {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for Peer {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn peer(script: &[u8]) -> Peer {
        Peer {
            input: Cursor::new(script.to_vec()),
            written: Vec::new(),
        }
    }

    #[test]
    fn smtp_ftp_pop3_imap() {
        let mut p =
            peer(b"220-mx ESMTP\r\n220 ready\r\n250-mx\r\n250 STARTTLS\r\n220 go ahead\r\nTLS");
        StartTls::Smtp.upgrade(&mut p).unwrap();
        assert!(p.written.ends_with(b"STARTTLS\r\n"));
        let mut rest = Vec::new();
        p.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"TLS", "no TLS bytes consumed");
        let mut p = peer(b"220 ftp\r\n234 AUTH TLS ok\r\n");
        StartTls::Ftp.upgrade(&mut p).unwrap();
        let mut p = peer(b"+OK pop\r\n+OK begin\r\n");
        StartTls::Pop3.upgrade(&mut p).unwrap();
        let mut p = peer(b"* OK imap\r\n* CAPABILITY x\r\na1 OK begin\r\n");
        StartTls::Imap.upgrade(&mut p).unwrap();
        let mut p = peer(b"220 mx\r\n250 mx\r\n454 TLS not available\r\n");
        assert!(StartTls::Smtp.upgrade(&mut p).is_err());
    }

    #[test]
    fn postgres_and_ldap() {
        let mut p = peer(b"S");
        StartTls::Postgres.upgrade(&mut p).unwrap();
        assert_eq!(p.written, [0, 0, 0, 8, 4, 210, 22, 47]);
        assert!(StartTls::Postgres.upgrade(&mut peer(b"N")).is_err());
        // ExtendedResponse with resultCode success(0).
        let ok = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        StartTls::Ldap.upgrade(&mut peer(&ok)).unwrap();
        let mut denied = ok;
        denied[9] = 0x02;
        assert!(StartTls::Ldap.upgrade(&mut peer(&denied)).is_err());
        assert_eq!("PostgreSQL".parse::<StartTls>(), Ok(StartTls::Postgres));
        assert!("telnet".parse::<StartTls>().is_err());
    }
}
