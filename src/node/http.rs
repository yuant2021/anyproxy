//! HTTP proxy: `CONNECT` tunnels and absolute-form plain-HTTP requests.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

use super::dial::TargetAddr;
use super::{Ctx, relay};

const MAX_HEAD: usize = 16 * 1024;

/// Hop-by-hop headers dropped when forwarding plain HTTP.
const HOP_HEADERS: &[&str] =
    &["connection", "proxy-connection", "keep-alive", "proxy-authorization", "te", "trailer", "upgrade"];

pub async fn serve(ctx: Arc<Ctx>, mut client: TcpStream, peer: SocketAddr) -> io::Result<()> {
    let (head, rest) = match tokio::time::timeout(ctx.handshake_timeout, read_head(&mut client)).await {
        Ok(Ok(Some(parts))) => parts,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
            return respond(&mut client, "431 Request Header Fields Too Large").await;
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => return respond(&mut client, "408 Request Timeout").await,
    };
    let Some(req) = Request::parse(&head) else { return respond(&mut client, "400 Bad Request").await };
    if !ctx.users.is_empty() && !authorized(&ctx, &req) {
        return client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"anyproxy\"\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
    }

    if req.method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = parse_authority(req.target, None) else {
            return respond(&mut client, "400 Bad Request").await;
        };
        let (mut upstream, claim) = match ctx.dialer.connect_tcp(peer.ip(), &target).await {
            Ok(conn) => conn,
            Err(e) => return fail(&mut client, peer, &target, &e).await,
        };
        debug!(%peer, %target, egress = %upstream.local_addr()?, "http connect");
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        if !rest.is_empty() {
            upstream.write_all(&rest).await?;
        }
        return relay(client, upstream, claim).await;
    }

    let Some((authority, path)) = split_absolute(req.target) else {
        return respond(&mut client, "400 Bad Request").await;
    };
    let Some(target) = parse_authority(authority, Some(80)) else {
        return respond(&mut client, "400 Bad Request").await;
    };
    let (mut upstream, claim) = match ctx.dialer.connect_tcp(peer.ip(), &target).await {
        Ok(conn) => conn,
        Err(e) => return fail(&mut client, peer, &target, &e).await,
    };
    debug!(%peer, %target, egress = %upstream.local_addr()?, method = req.method, "http forward");
    // One request per upstream connection: the client's next request may be
    // for another host, so ask the origin to close after responding.
    let mut out = format!("{} {} {}\r\n", req.method, path, req.version);
    for (name, value) in &req.headers {
        if !HOP_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    upstream.write_all(out.as_bytes()).await?;
    if !rest.is_empty() {
        upstream.write_all(&rest).await?;
    }
    relay(client, upstream, claim).await
}

struct Request<'a> {
    method: &'a str,
    target: &'a str,
    version: &'a str,
    headers: Vec<(&'a str, &'a str)>,
}

impl<'a> Request<'a> {
    fn parse(head: &'a [u8]) -> Option<Self> {
        let text = std::str::from_utf8(head).ok()?;
        let mut lines = text.split("\r\n");
        let mut parts = lines.next()?.split(' ');
        let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || !version.starts_with("HTTP/1.") {
            return None;
        }
        let mut headers = Vec::new();
        for line in lines.take_while(|l| !l.is_empty()) {
            let (name, value) = line.split_once(':')?;
            headers.push((name.trim(), value.trim()));
        }
        Some(Self { method, target, version, headers })
    }

    fn header(&self, name: &str) -> Option<&'a str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| *v)
    }
}

/// Reads up to and including the blank line. Returns `(head, bytes after it)`,
/// or `None` if the client closed first.
async fn read_head(s: &mut TcpStream) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        let scan_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(scan_from + pos + 4);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "request head too large"));
        }
    }
}

fn authorized(ctx: &Ctx, req: &Request) -> bool {
    let Some(value) = req.header("proxy-authorization") else { return false };
    let Some((scheme, encoded)) = value.split_once(' ') else { return false };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(raw) = BASE64.decode(encoded.trim()) else { return false };
    let Some(colon) = raw.iter().position(|&b| b == b':') else { return false };
    ctx.check_user(&raw[..colon], &raw[colon + 1..])
}

/// Splits `http://authority/path?query` into `(authority, origin-form target)`.
fn split_absolute(target: &str) -> Option<(&str, String)> {
    let scheme_end = target.find("://")?;
    if !target[..scheme_end].eq_ignore_ascii_case("http") {
        return None;
    }
    let rest = &target[scheme_end + 3..];
    match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => Some((&rest[..i], rest[i..].to_owned())),
        Some(i) => Some((&rest[..i], format!("/{}", &rest[i..]))),
        None => Some((rest, "/".to_owned())),
    }
}

/// Parses `host:port`, `[v6]:port`, or a bare host when `default_port` is given.
fn parse_authority(s: &str, default_port: Option<u16>) -> Option<TargetAddr> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port?,
            None => return None,
        };
        (host, port)
    } else {
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (s, default_port?),
        };
        if host.contains(':') {
            return None;
        }
        (host, port)
    };
    TargetAddr::from_host(host, port).ok()
}

async fn fail(client: &mut TcpStream, peer: SocketAddr, target: &TargetAddr, e: &io::Error) -> io::Result<()> {
    debug!(%peer, %target, error = %e, "http dial failed");
    let status = match e.kind() {
        io::ErrorKind::PermissionDenied => "403 Forbidden",
        io::ErrorKind::TimedOut => "504 Gateway Timeout",
        io::ErrorKind::AddrNotAvailable => "503 Service Unavailable",
        _ => "502 Bad Gateway",
    };
    respond(client, status).await
}

async fn respond(client: &mut TcpStream, status: &str) -> io::Result<()> {
    let msg = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    client.write_all(msg.as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_forms() {
        let ip = |s: &str| Some(TargetAddr::Ip(s.parse().unwrap()));
        assert_eq!(parse_authority("example.com:443", None), Some(TargetAddr::Domain("example.com".into(), 443)));
        assert_eq!(parse_authority("example.com", Some(80)), Some(TargetAddr::Domain("example.com".into(), 80)));
        assert_eq!(parse_authority("example.com", None), None);
        assert_eq!(parse_authority("1.2.3.4:8080", None), ip("1.2.3.4:8080"));
        assert_eq!(parse_authority("[2001:db8::1]:443", None), ip("[2001:db8::1]:443"));
        assert_eq!(parse_authority("[2001:db8::1]", Some(80)), ip("[2001:db8::1]:80"));
        assert_eq!(parse_authority("2001:db8::1", Some(80)), None);
        assert_eq!(parse_authority("host:notaport", None), None);
    }

    #[test]
    fn absolute_form_targets() {
        assert_eq!(split_absolute("http://a.com/x?y=1"), Some(("a.com", "/x?y=1".into())));
        assert_eq!(split_absolute("http://a.com:8080"), Some(("a.com:8080", "/".into())));
        assert_eq!(split_absolute("HTTP://a.com?q"), Some(("a.com", "/?q".into())));
        assert_eq!(split_absolute("https://a.com/"), None);
        assert_eq!(split_absolute("/relative"), None);
    }

    #[test]
    fn request_head_parses() {
        let head = b"GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nProxy-Authorization: Basic eDp5\r\n\r\n";
        let req = Request::parse(head).unwrap();
        assert_eq!((req.method, req.target, req.version), ("GET", "http://a.com/", "HTTP/1.1"));
        assert_eq!(req.header("proxy-authorization"), Some("Basic eDp5"));
        assert!(Request::parse(b"GET / HTTP/2\r\n\r\n").is_none());
    }
}
