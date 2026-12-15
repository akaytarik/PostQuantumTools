//! Passive parsing of the SSH transport handshake: the identification banner
//! and the first binary packet, SSH_MSG_KEXINIT (RFC 4253 §4.2, §7.1).

/// One side of an SSH connection as seen on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Side {
    /// Identification string without the line ending.
    pub banner: String,
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub cipher: Vec<String>,
}

/// Parses the banner and, once complete, the KEXINIT of one direction.
/// Returns `None` until both are available (or the data is not SSH).
pub fn parse(stream: &[u8]) -> Option<Side> {
    // Servers may send other lines before the identification string.
    let mut p = 0;
    let mut banner = None;
    for _ in 0..32 {
        let nl = stream.get(p..)?.iter().position(|&b| b == b'\n')?;
        let line = &stream[p..p + nl];
        p += nl + 1;
        if line.starts_with(b"SSH-") {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            banner = Some(String::from_utf8_lossy(line).into_owned());
            break;
        }
        if nl > 255 {
            return None;
        }
    }
    let banner = banner?;
    // SSH_MSG_IGNORE / SSH_MSG_DEBUG may precede KEXINIT.
    let mut payload = &[][..];
    for _ in 0..8 {
        let start = p.checked_add(4)?;
        let len = u32::from_be_bytes(stream.get(p..start)?.try_into().ok()?) as usize;
        if !(5..=35_000).contains(&len) {
            return None;
        }
        let pad = usize::from(*stream.get(start)?);
        let payload_len = len.checked_sub(1)?.checked_sub(pad)?;
        let body_start = start.checked_add(1)?;
        payload = stream.get(body_start..body_start.checked_add(payload_len)?)?;
        match payload.first()? {
            20 => break,
            2 | 4 => p = start.checked_add(len)?,
            _ => return None,
        }
    }
    if *payload.first()? != 20 {
        return None;
    }
    let mut q = 17usize; // message type, 16-byte cookie
    let mut lists: Vec<Vec<String>> = Vec::with_capacity(4);
    for _ in 0..4 {
        let start = q.checked_add(4)?;
        let n = u32::from_be_bytes(payload.get(q..start)?.try_into().ok()?) as usize;
        let end = start.checked_add(n)?;
        let s = payload.get(start..end)?;
        lists.push(
            String::from_utf8_lossy(s)
                .split(',')
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect(),
        );
        q = end;
    }
    Some(Side {
        banner,
        kex: lists[0].clone(),
        host_key: lists[1].clone(),
        cipher: lists[2].clone(),
    })
}

/// The algorithm both sides agree on: the first of the client's list that
/// the server also supports, pseudo-algorithms excluded (RFC 4253 §7.1).
pub fn negotiate(client: &[String], server: &[String]) -> Option<String> {
    client
        .iter()
        .filter(|a| !crate::kb::ssh::is_pseudo(a))
        .find(|a| server.contains(a))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::mock::{SshPersona, kexinit_payload, ssh_packet};

    #[test]
    fn parses_banner_and_kexinit_and_negotiates() {
        let p = SshPersona {
            banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
            kex: "sntrup761x25519-sha512@openssh.com,curve25519-sha256,ext-info-s",
            host_keys: "ssh-ed25519",
            ciphers_c2s: "aes128-ctr",
            ..Default::default()
        };
        let mut s = b"some pre-banner text\r\n".to_vec();
        s.extend(format!("{}\r\n", p.banner).as_bytes());
        s.extend(ssh_packet(&[2, 0, 0, 0, 0])); // SSH_MSG_IGNORE
        s.extend(ssh_packet(&kexinit_payload(&p)));
        let side = parse(&s).unwrap();
        assert_eq!(side.banner, p.banner);
        assert_eq!(side.kex[0], "sntrup761x25519-sha512@openssh.com");
        assert!(parse(&s[..s.len() - 40]).is_none(), "incomplete packet");
        let client: Vec<String> = ["ext-info-c", "mlkem768x25519-sha256", "curve25519-sha256"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            negotiate(&client, &side.kex).as_deref(),
            Some("curve25519-sha256")
        );
        assert!(parse(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }
}
