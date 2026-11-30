//! `--net-unix PATH`: guest TCP connects and DNS lookups go to a Unix socket (docs/usage.md).

use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

pub const ACCEPT: u8 = b'+';
pub const MAX_ANSWER: usize = 1024;

pub const RCODE_OK: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;

pub fn connect(path: &Path, ip: Ipv4Addr, port: u16) -> io::Result<UnixStream> {
    request(path, format!("connect {ip} {port}\n").as_bytes())
}

pub fn lookup(path: &Path, name: &str) -> io::Result<UnixStream> {
    request(path, format!("lookup {name}\n").as_bytes())
}

fn request(path: &Path, line: &[u8]) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() || CString::new(bytes).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path too long",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    if unsafe { libc::connect(fd, &addr as *const _ as *const libc::sockaddr, len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let sent = unsafe { libc::send(fd, line.as_ptr().cast(), line.len(), libc::MSG_NOSIGNAL) };
    if sent != line.len() as isize {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "request not sent",
        ));
    }
    Ok(stream)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Query {
    pub end: usize,
    pub name: Option<String>,
    pub rcode: u8,
}

/// None for a packet to drop: a response, or a compressed or cut-off question.
pub fn parse_query(q: &[u8]) -> Option<Query> {
    if q.len() < 12 || q[2] & 0x80 != 0 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut i = 12;
    while i < q.len() && q[i] != 0 {
        if q[i] & 0xc0 != 0 {
            return None;
        }
        let len = q[i] as usize;
        labels.push(q.get(i + 1..i + 1 + len)?);
        i += 1 + len;
    }
    if i + 5 > q.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
    let qclass = u16::from_be_bytes([q[i + 3], q[i + 4]]);
    let end = i + 5;
    if qtype != 1 || qclass != 1 {
        return Some(Query {
            end,
            name: None,
            rcode: RCODE_OK,
        });
    }
    let plain = labels
        .iter()
        .all(|l| l.iter().all(|&b| (b'!'..=b'~').contains(&b) && b != b'.'));
    if labels.is_empty() || !plain {
        return Some(Query {
            end,
            name: None,
            rcode: RCODE_SERVFAIL,
        });
    }
    let name = labels
        .iter()
        .map(|l| String::from_utf8_lossy(l))
        .collect::<Vec<_>>()
        .join(".");
    Some(Query {
        end,
        name: Some(name),
        rcode: RCODE_OK,
    })
}

pub fn parse_answer(line: &[u8]) -> Option<Vec<Ipv4Addr>> {
    let text = std::str::from_utf8(line).ok()?;
    text.split_ascii_whitespace()
        .map(|a| a.parse().ok())
        .collect()
}

pub fn reply(q: &[u8], end: usize, rcode: u8, addrs: &[Ipv4Addr]) -> Vec<u8> {
    let addrs = if rcode == RCODE_OK { addrs } else { &[] };
    let mut r = Vec::with_capacity(end + addrs.len() * 16);
    r.extend_from_slice(&q[..end]);
    let flags = ((q[2] as u16 & 1) << 8) | 0x8080 | rcode as u16;
    r[2..4].copy_from_slice(&flags.to_be_bytes());
    r[6..8].copy_from_slice(&(addrs.len() as u16).to_be_bytes());
    r[8..12].fill(0);
    for ip in addrs {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r.extend_from_slice(&ip.octets());
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    #[test]
    fn parses_a_queries_and_answers_others_without_lookup() {
        let q = query("c2.example.test", 1);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("c2.example.test"));
        assert_eq!(parsed.end, q.len());

        let aaaa = parse_query(&query("c2.example.test", 28)).unwrap();
        assert_eq!((aaaa.name, aaaa.rcode), (None, RCODE_OK));

        let odd = parse_query(&query("a b.example", 1)).unwrap();
        assert_eq!((odd.name, odd.rcode), (None, RCODE_SERVFAIL));

        let mut response = query("x.example", 1);
        response[2] |= 0x80;
        assert_eq!(parse_query(&response), None);
        assert_eq!(parse_query(&q[..q.len() - 2]), None);
    }

    #[test]
    fn builds_replies_like_a_resolver() {
        let q = query("x.example", 1);
        let r = reply(&q, q.len(), RCODE_OK, &[Ipv4Addr::new(198, 18, 0, 1)]);
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([r[2], r[3]]), 0x8180);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
        assert_eq!(&r[r.len() - 4..], &[198, 18, 0, 1]);

        let nx = reply(&q, q.len(), RCODE_NXDOMAIN, &[Ipv4Addr::new(1, 2, 3, 4)]);
        assert_eq!(u16::from_be_bytes([nx[2], nx[3]]), 0x8183);
        assert_eq!(nx.len(), q.len());
    }

    #[test]
    fn reads_answer_lines() {
        assert_eq!(parse_answer(b""), Some(vec![]));
        assert_eq!(
            parse_answer(b"198.18.0.1 198.18.0.2"),
            Some(vec![
                Ipv4Addr::new(198, 18, 0, 1),
                Ipv4Addr::new(198, 18, 0, 2)
            ])
        );
        assert_eq!(parse_answer(b"::1"), None);
    }

    #[test]
    fn sends_one_line_per_request() {
        let dir = std::env::temp_dir().join(format!("kido-net-unix-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("net.sock");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();

        let mut stream = connect(&path, Ipv4Addr::new(93, 184, 216, 34), 443).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&peer).read_line(&mut line).unwrap();
        assert_eq!(line, "connect 93.184.216.34 443\n");
        (&peer).write_all(b"+").unwrap();
        stream.set_nonblocking(false).unwrap();
        let mut verdict = [0u8; 1];
        stream.read_exact(&mut verdict).unwrap();
        assert_eq!(verdict[0], ACCEPT);

        let _lookup = lookup(&path, "c2.example.test").unwrap();
        let (peer, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&peer).read_line(&mut line).unwrap();
        assert_eq!(line, "lookup c2.example.test\n");

        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(connect(&path, Ipv4Addr::LOCALHOST, 1).is_err());
    }
}
