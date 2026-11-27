//! SOCKS5 (RFC 1928) with username/password auth (RFC 1929): CONNECT and UDP ASSOCIATE.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

use super::dial::TargetAddr;
use super::{Ctx, relay, udp};

const VERSION: u8 = 5;
const METHOD_NONE: u8 = 0x00;
const METHOD_USERPASS: u8 = 0x02;
const METHOD_UNACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const REP_OK: u8 = 0x00;
const REP_CMD_UNSUPPORTED: u8 = 0x07;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub async fn serve(ctx: Arc<Ctx>, mut stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
    let request = tokio::time::timeout(ctx.handshake_timeout, handshake(&ctx, &mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))??;
    let Some((cmd, target)) = request else { return Ok(()) };
    match cmd {
        CMD_CONNECT => connect(ctx, stream, peer, target).await,
        CMD_UDP_ASSOCIATE => udp::associate(ctx, stream, peer).await,
        _ => reply(&mut stream, REP_CMD_UNSUPPORTED, None).await,
    }
}

/// Negotiates auth and reads the request. `None`: refused, already answered.
async fn handshake(ctx: &Ctx, s: &mut TcpStream) -> io::Result<Option<(u8, TargetAddr)>> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(invalid("not a SOCKS5 client"));
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    s.read_exact(&mut methods).await?;
    let method = if ctx.users.is_empty() { METHOD_NONE } else { METHOD_USERPASS };
    if !methods.contains(&method) {
        s.write_all(&[VERSION, METHOD_UNACCEPTABLE]).await?;
        return Ok(None);
    }
    s.write_all(&[VERSION, method]).await?;

    if method == METHOD_USERPASS {
        let mut v = [0u8; 2];
        s.read_exact(&mut v).await?;
        if v[0] != 1 {
            return Err(invalid("bad auth sub-negotiation version"));
        }
        let mut user = vec![0u8; usize::from(v[1])];
        s.read_exact(&mut user).await?;
        let mut pass = vec![0u8; usize::from(s.read_u8().await?)];
        s.read_exact(&mut pass).await?;
        let ok = ctx.check_user(&user, &pass);
        s.write_all(&[1, if ok { 0 } else { 1 }]).await?;
        if !ok {
            return Ok(None);
        }
    }

    let mut req = [0u8; 3];
    s.read_exact(&mut req).await?;
    if req[0] != VERSION {
        return Err(invalid("bad request version"));
    }
    Ok(Some((req[1], read_addr(s).await?)))
}

async fn connect(ctx: Arc<Ctx>, mut client: TcpStream, peer: SocketAddr, target: TargetAddr) -> io::Result<()> {
    match ctx.dialer.connect_tcp(peer.ip(), &target).await {
        Ok((upstream, claim)) => {
            let egress = upstream.local_addr()?;
            debug!(%peer, %target, %egress, "socks5 connect");
            reply(&mut client, REP_OK, Some(egress)).await?;
            relay(client, upstream, claim).await
        }
        Err(e) => {
            debug!(%peer, %target, error = %e, "socks5 connect failed");
            reply(&mut client, reply_code(&e), None).await
        }
    }
}

fn reply_code(e: &io::Error) -> u8 {
    use io::ErrorKind::*;
    match e.kind() {
        PermissionDenied => 0x02,
        NetworkUnreachable => 0x03,
        HostUnreachable | TimedOut | NotFound => 0x04,
        ConnectionRefused => 0x05,
        _ => 0x01,
    }
}

pub async fn reply(s: &mut TcpStream, code: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    let mut buf = Vec::with_capacity(22);
    buf.extend_from_slice(&[VERSION, code, 0]);
    encode_addr(&mut buf, bound.unwrap_or(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))));
    s.write_all(&buf).await
}

async fn read_addr<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<TargetAddr> {
    let mut buf = [0u8; 1 + 1 + 255 + 2];
    r.read_exact(&mut buf[..2]).await?;
    let len = match buf[0] {
        1 => 1 + 4 + 2,
        3 => 1 + 1 + usize::from(buf[1]) + 2,
        4 => 1 + 16 + 2,
        _ => return Err(invalid("unknown address type")),
    };
    r.read_exact(&mut buf[2..len]).await?;
    parse_addr(&buf[..len]).map(|(addr, _)| addr)
}

/// Parses `ATYP ADDR PORT`; returns the address and the bytes consumed.
pub fn parse_addr(b: &[u8]) -> io::Result<(TargetAddr, usize)> {
    let short = || invalid("truncated address");
    match *b.first().ok_or_else(short)? {
        1 => {
            let b = b.get(..7).ok_or_else(short)?;
            let ip = Ipv4Addr::new(b[1], b[2], b[3], b[4]);
            Ok((TargetAddr::Ip(SocketAddr::new(ip.into(), u16::from_be_bytes([b[5], b[6]]))), 7))
        }
        4 => {
            let b = b.get(..19).ok_or_else(short)?;
            let octets: [u8; 16] = b[1..17].try_into().unwrap();
            let port = u16::from_be_bytes([b[17], b[18]]);
            Ok((TargetAddr::Ip(SocketAddr::new(Ipv6Addr::from(octets).into(), port)), 19))
        }
        3 => {
            let len = usize::from(*b.get(1).ok_or_else(short)?);
            let end = 2 + len + 2;
            let b = b.get(..end).ok_or_else(short)?;
            let host = std::str::from_utf8(&b[2..2 + len]).map_err(|_| invalid("domain is not UTF-8"))?;
            let port = u16::from_be_bytes([b[end - 2], b[end - 1]]);
            Ok((TargetAddr::from_host(host, port)?, end))
        }
        _ => Err(invalid("unknown address type")),
    }
}

pub fn encode_addr(out: &mut Vec<u8>, a: SocketAddr) {
    match a.ip() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&a.port().to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_round_trip() {
        for a in ["1.2.3.4:443", "[2001:db8::1]:53"] {
            let a: SocketAddr = a.parse().unwrap();
            let mut buf = Vec::new();
            encode_addr(&mut buf, a);
            buf.extend_from_slice(b"payload");
            let (parsed, used) = parse_addr(&buf).unwrap();
            assert_eq!(parsed, TargetAddr::Ip(a));
            assert_eq!(&buf[used..], b"payload");
        }
    }

    #[test]
    fn domain_addresses_parse() {
        let mut buf = vec![3, 11];
        buf.extend_from_slice(b"example.com");
        buf.extend_from_slice(&80u16.to_be_bytes());
        assert_eq!(parse_addr(&buf).unwrap(), (TargetAddr::Domain("example.com".into(), 80), 15));
        assert!(parse_addr(&buf[..10]).is_err());
    }
}
