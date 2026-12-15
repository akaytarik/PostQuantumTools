//! Packet capture files: classic pcap (micro- and nanosecond, either byte
//! order) and pcapng (multiple sections and interfaces, enhanced, simple and
//! obsolete packet blocks, `if_tsresol`), optionally gzip-compressed.

use std::io::{self, BufRead, BufReader, Read};

/// Largest packet accepted from a capture (the usual snaplen is 262144).
const MAX_PACKET: usize = 1 << 20;
/// Largest pcapng block accepted.
const MAX_BLOCK: usize = 16 << 20;

/// One captured frame.
#[derive(Debug, Clone)]
pub struct Packet {
    /// Seconds since the Unix epoch.
    pub ts: f64,
    /// Link-layer header type (LINKTYPE_*).
    pub linktype: u32,
    pub data: Vec<u8>,
}

/// What kind of input a file holds, from its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Pcap,
    PcapNg,
    Gzip,
    /// Anything else (Zeek logs are text).
    Other,
}

pub fn sniff_kind(head: &[u8]) -> Kind {
    match head {
        [0xd4, 0xc3, 0xb2, 0xa1, ..]
        | [0xa1, 0xb2, 0xc3, 0xd4, ..]
        | [0x4d, 0x3c, 0xb2, 0xa1, ..]
        | [0xa1, 0xb2, 0x3c, 0x4d, ..] => Kind::Pcap,
        [0x0a, 0x0d, 0x0d, 0x0a, ..] => Kind::PcapNg,
        [0x1f, 0x8b, ..] => Kind::Gzip,
        _ => Kind::Other,
    }
}

/// Streaming gzip decoder (RFC 1952; every member of a multi-member file,
/// as `cat a.gz b.gz` and rotated Zeek logs produce). Memory use does not
/// depend on the size of the input. CRC32 trailers are not verified.
pub struct GzReader<R> {
    inner: R,
    state: Box<miniz_oxide::inflate::stream::InflateState>,
    /// Inside a member's deflate stream.
    member: bool,
    /// No member has been read yet.
    first: bool,
    done: bool,
}

fn bad_gzip(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("gzip: {m}"))
}

impl<R: BufRead> GzReader<R> {
    pub fn new(inner: R) -> Self {
        GzReader {
            inner,
            state: miniz_oxide::inflate::stream::InflateState::new_boxed(
                miniz_oxide::DataFormat::Raw,
            ),
            member: false,
            first: true,
            done: false,
        }
    }

    fn skip(&mut self, n: u64) -> io::Result<()> {
        let got = io::copy(&mut (&mut self.inner).take(n), &mut io::sink())?;
        if got < n {
            return Err(bad_gzip("truncated header"));
        }
        Ok(())
    }

    /// Skips a NUL-terminated header field without buffering it.
    fn skip_zstring(&mut self) -> io::Result<()> {
        loop {
            let buf = self.inner.fill_buf()?;
            if buf.is_empty() {
                return Err(bad_gzip("truncated header"));
            }
            if let Some(i) = buf.iter().position(|&b| b == 0) {
                self.inner.consume(i + 1);
                return Ok(());
            }
            let n = buf.len();
            self.inner.consume(n);
        }
    }

    /// Reads the next member header; false at the end of the input.
    fn header(&mut self) -> io::Result<bool> {
        if self.inner.fill_buf()?.is_empty() {
            return Ok(false);
        }
        let mut h = [0u8; 10];
        if let Err(e) = self.inner.read_exact(&mut h) {
            return if !self.first && e.kind() == io::ErrorKind::UnexpectedEof {
                // Trailing padding after the last member, as gzip(1) allows.
                Ok(false)
            } else {
                Err(e)
            };
        }
        if h[..2] != [0x1f, 0x8b] {
            return if self.first {
                Err(bad_gzip("not gzip data"))
            } else {
                Ok(false)
            };
        }
        if h[2] != 8 {
            return Err(bad_gzip("unsupported compression method"));
        }
        let flags = h[3];
        if flags & 0x04 != 0 {
            let mut x = [0u8; 2];
            self.inner
                .read_exact(&mut x)
                .map_err(|_| bad_gzip("truncated header"))?;
            self.skip(u64::from(u16::from_le_bytes(x)))?;
        }
        for bit in [0x08, 0x10] {
            if flags & bit != 0 {
                self.skip_zstring()?;
            }
        }
        if flags & 0x02 != 0 {
            self.skip(2)?;
        }
        self.state.reset(miniz_oxide::DataFormat::Raw);
        self.first = false;
        Ok(true)
    }
}

impl<R: BufRead> Read for GzReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        use miniz_oxide::{MZError, MZFlush, MZStatus, inflate::stream::inflate};
        if out.is_empty() || self.done {
            return Ok(0);
        }
        loop {
            if !self.member {
                if !self.header()? {
                    self.done = true;
                    return Ok(0);
                }
                self.member = true;
            }
            let input = self.inner.fill_buf()?;
            let at_end = input.is_empty();
            let r = inflate(&mut self.state, input, out, MZFlush::None);
            self.inner.consume(r.bytes_consumed);
            match r.status {
                Ok(MZStatus::StreamEnd) => {
                    let mut trailer = [0u8; 8];
                    self.inner
                        .read_exact(&mut trailer)
                        .map_err(|_| bad_gzip("truncated trailer"))?;
                    self.member = false;
                    if r.bytes_written > 0 {
                        return Ok(r.bytes_written);
                    }
                }
                Ok(_) | Err(MZError::Buf) => {
                    if r.bytes_written > 0 {
                        return Ok(r.bytes_written);
                    }
                    if at_end {
                        return Err(bad_gzip("truncated stream"));
                    }
                    if r.bytes_consumed == 0 {
                        return Err(bad_gzip("corrupt stream"));
                    }
                }
                Err(_) => return Err(bad_gzip("corrupt stream")),
            }
        }
    }
}

/// Decompresses gzip data (all members), up to `limit` bytes of output.
pub fn gunzip(data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    GzReader::new(data)
        .take(limit as u64 + 1)
        .read_to_end(&mut out)?;
    if out.len() > limit {
        return Err(bad_gzip("output too large"));
    }
    Ok(out)
}

/// Opens a file for reading, decompressing it on the fly when it is gzip.
/// Returns the reader and the kind of its (decompressed) content.
pub fn open(path: &std::path::Path) -> io::Result<(Box<dyn BufRead>, Kind)> {
    let mut r = BufReader::with_capacity(256 * 1024, std::fs::File::open(path)?);
    let kind = sniff_kind(r.fill_buf()?);
    if kind != Kind::Gzip {
        return Ok((Box::new(r), kind));
    }
    let mut z = BufReader::with_capacity(256 * 1024, GzReader::new(r));
    let kind = sniff_kind(z.fill_buf()?);
    Ok((Box::new(z), kind))
}

struct Iface {
    linktype: u32,
    /// Seconds per timestamp unit.
    tsres: f64,
    snaplen: u32,
}

enum State {
    Pcap {
        le: bool,
        nanos: bool,
        linktype: u32,
    },
    Ng {
        le: bool,
        ifaces: Vec<Iface>,
    },
}

/// Streaming reader over a pcap or pcapng file.
pub struct Reader<R: Read> {
    r: R,
    state: State,
    scratch: Vec<u8>,
}

fn invalid(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

fn u16_at(b: &[u8], p: usize, le: bool) -> u16 {
    let v = [b[p], b[p + 1]];
    if le {
        u16::from_le_bytes(v)
    } else {
        u16::from_be_bytes(v)
    }
}

fn u32_at(b: &[u8], p: usize, le: bool) -> u32 {
    let v = [b[p], b[p + 1], b[p + 2], b[p + 3]];
    if le {
        u32::from_le_bytes(v)
    } else {
        u32::from_be_bytes(v)
    }
}

/// Reads exactly `buf.len()` bytes; `Ok(false)` at a clean end of file.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) if n == 0 => return Ok(false),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated capture",
                ));
            }
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

impl<R: Read> Reader<R> {
    pub fn new(mut r: R) -> io::Result<Self> {
        let mut magic = [0u8; 4];
        if !read_full(&mut r, &mut magic)? {
            return Err(invalid("empty capture"));
        }
        let state = match magic {
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                let mut rest = [0u8; 8];
                if !read_full(&mut r, &mut rest)? {
                    return Err(invalid("truncated pcapng header"));
                }
                let le = match rest[4..8] {
                    [0x4d, 0x3c, 0x2b, 0x1a] => true,
                    [0x1a, 0x2b, 0x3c, 0x4d] => false,
                    _ => return Err(invalid("bad pcapng byte-order magic")),
                };
                let total = u32_at(&rest, 0, le) as usize;
                if !(28..=MAX_BLOCK).contains(&total) || !total.is_multiple_of(4) {
                    return Err(invalid("bad pcapng section header"));
                }
                // Skip the rest of the section header block.
                let mut skip = vec![0u8; total - 12];
                if !read_full(&mut r, &mut skip)? {
                    return Err(invalid("truncated pcapng header"));
                }
                State::Ng {
                    le,
                    ifaces: Vec::new(),
                }
            }
            m => {
                let (le, nanos) = match m {
                    [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
                    [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
                    [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
                    [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
                    _ => return Err(invalid("not a pcap or pcapng file")),
                };
                let mut h = [0u8; 20];
                if !read_full(&mut r, &mut h)? {
                    return Err(invalid("truncated pcap header"));
                }
                State::Pcap {
                    le,
                    nanos,
                    // The upper bits may carry FCS information (pcap-savefile(5)).
                    linktype: u32_at(&h, 16, le) & 0x0fff_ffff,
                }
            }
        };
        Ok(Reader {
            r,
            state,
            scratch: Vec::new(),
        })
    }

    /// The next packet, or `None` at the end of the capture.
    pub fn next_packet(&mut self) -> io::Result<Option<Packet>> {
        match &mut self.state {
            State::Pcap {
                le,
                nanos,
                linktype,
            } => {
                let mut h = [0u8; 16];
                if !read_full(&mut self.r, &mut h)? {
                    return Ok(None);
                }
                let (le, nanos, linktype) = (*le, *nanos, *linktype);
                let caplen = u32_at(&h, 8, le) as usize;
                if caplen > MAX_PACKET {
                    return Err(invalid("oversized pcap record"));
                }
                let mut data = vec![0u8; caplen];
                if !read_full(&mut self.r, &mut data)? && caplen > 0 {
                    return Err(invalid("truncated pcap record"));
                }
                let frac = u32_at(&h, 4, le) as f64 / if nanos { 1e9 } else { 1e6 };
                Ok(Some(Packet {
                    ts: u32_at(&h, 0, le) as f64 + frac,
                    linktype,
                    data,
                }))
            }
            State::Ng { .. } => self.next_ng(),
        }
    }

    fn next_ng(&mut self) -> io::Result<Option<Packet>> {
        loop {
            let State::Ng { le, .. } = self.state else {
                unreachable!()
            };
            let mut h = [0u8; 8];
            if !read_full(&mut self.r, &mut h)? {
                return Ok(None);
            }
            if h[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
                // A new section: byte order and interfaces start over.
                let mut bom = [0u8; 4];
                if !read_full(&mut self.r, &mut bom)? {
                    return Err(invalid("truncated pcapng section header"));
                }
                let le = match bom {
                    [0x4d, 0x3c, 0x2b, 0x1a] => true,
                    [0x1a, 0x2b, 0x3c, 0x4d] => false,
                    _ => return Err(invalid("bad pcapng byte-order magic")),
                };
                let total = u32_at(&h, 4, le) as usize;
                if !(28..=MAX_BLOCK).contains(&total) || !total.is_multiple_of(4) {
                    return Err(invalid("bad pcapng section header"));
                }
                self.scratch.resize(total - 12, 0);
                if !read_full(&mut self.r, &mut self.scratch)? {
                    return Err(invalid("truncated pcapng section header"));
                }
                self.state = State::Ng {
                    le,
                    ifaces: Vec::new(),
                };
                continue;
            }
            let typ = u32_at(&h, 0, le);
            let total = u32_at(&h, 4, le) as usize;
            if !(12..=MAX_BLOCK).contains(&total) || !total.is_multiple_of(4) {
                return Err(invalid("bad pcapng block length"));
            }
            self.scratch.resize(total - 8, 0);
            if !read_full(&mut self.r, &mut self.scratch)? {
                return Err(invalid("truncated pcapng block"));
            }
            let body = &self.scratch[..total - 12];
            let State::Ng { ifaces, .. } = &mut self.state else {
                unreachable!()
            };
            match typ {
                // Interface Description Block.
                1 if body.len() >= 8 => {
                    let mut tsres = 1e-6;
                    let mut p = 8;
                    while p + 4 <= body.len() {
                        let code = u16_at(body, p, le);
                        let len = u16_at(body, p + 2, le) as usize;
                        if code == 0 {
                            break;
                        }
                        if code == 9 && len == 1 && p + 4 < body.len() {
                            let v = body[p + 4];
                            tsres = if v & 0x80 == 0 {
                                10f64.powi(-i32::from(v))
                            } else {
                                2f64.powi(-i32::from(v & 0x7f))
                            };
                        }
                        p += 4 + len.div_ceil(4) * 4;
                    }
                    ifaces.push(Iface {
                        linktype: u32::from(u16_at(body, 0, le)),
                        tsres,
                        snaplen: u32_at(body, 4, le),
                    });
                }
                // Enhanced Packet Block, and the obsolete Packet Block.
                6 | 2 if body.len() >= 20 => {
                    let (iface, ts_at) = if typ == 6 {
                        (u32_at(body, 0, le) as usize, 4)
                    } else {
                        (u16_at(body, 0, le) as usize, 4)
                    };
                    let Some(i) = ifaces.get(iface) else {
                        continue;
                    };
                    let ts = (u64::from(u32_at(body, ts_at, le)) << 32)
                        | u64::from(u32_at(body, ts_at + 4, le));
                    let caplen = (u32_at(body, 12, le) as usize).min(body.len() - 20);
                    return Ok(Some(Packet {
                        ts: ts as f64 * i.tsres,
                        linktype: i.linktype,
                        data: body[20..20 + caplen].to_vec(),
                    }));
                }
                // Simple Packet Block: interface 0, no timestamp.
                3 if body.len() >= 4 => {
                    let Some(i) = ifaces.first() else {
                        continue;
                    };
                    let orig = u32_at(body, 0, le) as usize;
                    let mut caplen = orig.min(body.len() - 4);
                    if i.snaplen > 0 {
                        caplen = caplen.min(i.snaplen as usize);
                    }
                    return Ok(Some(Packet {
                        ts: 0.0,
                        linktype: i.linktype,
                        data: body[4..4 + caplen].to_vec(),
                    }));
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A little-endian microsecond pcap with the given link type and frames.
    pub fn pcap(linktype: u32, frames: &[(f64, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        out.extend([0u8; 8]);
        out.extend(262_144u32.to_le_bytes());
        out.extend(linktype.to_le_bytes());
        for (ts, f) in frames {
            out.extend((*ts as u32).to_le_bytes());
            out.extend((((ts.fract()) * 1e6).round() as u32).to_le_bytes());
            out.extend((f.len() as u32).to_le_bytes());
            out.extend((f.len() as u32).to_le_bytes());
            out.extend(f);
        }
        out
    }

    /// A big-endian pcapng with one interface (nanosecond resolution) and
    /// enhanced packet blocks.
    pub fn pcapng(linktype: u16, frames: &[(f64, Vec<u8>)]) -> Vec<u8> {
        let block = |typ: u32, body: &[u8]| {
            let mut b = body.to_vec();
            while !b.len().is_multiple_of(4) {
                b.push(0);
            }
            let total = (b.len() + 12) as u32;
            let mut out = typ.to_be_bytes().to_vec();
            out.extend(total.to_be_bytes());
            out.extend(b);
            out.extend(total.to_be_bytes());
            out
        };
        let mut shb = 0x1a2b_3c4du32.to_be_bytes().to_vec();
        shb.extend([0, 1, 0, 0]);
        shb.extend((-1i64).to_be_bytes());
        let mut out = block(0x0a0d_0d0a, &shb);
        let mut idb = linktype.to_be_bytes().to_vec();
        idb.extend([0, 0]);
        idb.extend(0u32.to_be_bytes());
        idb.extend([0, 9, 0, 1, 9, 0, 0, 0]); // if_tsresol = 10^-9
        idb.extend([0, 0, 0, 0]);
        out.extend(block(1, &idb));
        for (ts, f) in frames {
            let ns = (ts * 1e9).round() as u64;
            let mut epb = 0u32.to_be_bytes().to_vec();
            epb.extend(((ns >> 32) as u32).to_be_bytes());
            epb.extend((ns as u32).to_be_bytes());
            epb.extend((f.len() as u32).to_be_bytes());
            epb.extend((f.len() as u32).to_be_bytes());
            epb.extend(f);
            out.extend(block(6, &epb));
        }
        out
    }

    fn all(data: Vec<u8>) -> Vec<Packet> {
        let mut r = Reader::new(io::Cursor::new(data)).unwrap();
        let mut v = Vec::new();
        while let Some(p) = r.next_packet().unwrap() {
            v.push(p);
        }
        v
    }

    #[test]
    fn reads_pcap_and_pcapng() {
        let frames = vec![
            (1_700_000_000.25, vec![1, 2, 3]),
            (1_700_000_001.5, vec![4; 70]),
        ];
        for (data, lt) in [(pcap(1, &frames), 1), (pcapng(113, &frames), 113)] {
            assert_eq!(
                sniff_kind(&data),
                if lt == 1 { Kind::Pcap } else { Kind::PcapNg }
            );
            let p = all(data);
            assert_eq!(p.len(), 2);
            assert_eq!(p[0].data, [1, 2, 3]);
            assert_eq!(p[1].data.len(), 70);
            assert_eq!(p[0].linktype, lt);
            assert!((p[1].ts - 1_700_000_001.5).abs() < 1e-3, "{}", p[1].ts);
        }
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(Reader::new(io::Cursor::new(b"hello world".to_vec())).is_err());
        let mut d = pcap(1, &[(1.0, vec![9; 40])]);
        d.truncate(d.len() - 10);
        let mut r = Reader::new(io::Cursor::new(d)).unwrap();
        assert!(r.next_packet().is_err());
    }

    #[test]
    fn gunzips_multi_member_streams() {
        // Two gzip members of stored (uncompressed) deflate blocks.
        let member = |payload: &[u8]| {
            let mut g = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
            g.push(1); // final stored block
            g.extend((payload.len() as u16).to_le_bytes());
            g.extend((!(payload.len() as u16)).to_le_bytes());
            g.extend(payload);
            g.extend([0u8; 8]); // CRC32 + ISIZE (not checked)
            g
        };
        let data = [member(b"#separator \\x09\n"), member(b"#path\tssl\n")].concat();
        assert_eq!(sniff_kind(&data), Kind::Gzip);
        let out = gunzip(&data, 1 << 20).unwrap();
        assert_eq!(out, b"#separator \\x09\n#path\tssl\n");
        assert!(gunzip(&data[..20], 1 << 20).is_err());
    }
}
