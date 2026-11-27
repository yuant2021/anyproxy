//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};

use anyproxy::proto::Route;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub fn owned_by(routes: &[Route], node: &str, egress: SocketAddr) -> bool {
    routes.iter().any(|r| r.node == node && r.ip == egress.ip() && r.range.contains(egress.port()) && !r.draining)
}

/// TCP server answering each connection with the peer address it saw.
pub async fn tcp_peer_echo(bind: &str) -> SocketAddr {
    let listener = TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, peer) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = s.write_all(peer.to_string().as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

/// UDP server answering each datagram with the peer address it saw.
pub async fn udp_peer_echo(bind: &str) -> SocketAddr {
    let sock = UdpSocket::bind(bind).await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let (_, from) = sock.recv_from(&mut buf).await.unwrap();
            sock.send_to(from.to_string().as_bytes(), from).await.unwrap();
        }
    });
    addr
}

pub async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

/// SOCKS5 `ATYP ADDR PORT` for an IPv4 address.
pub fn v4_addr(a: SocketAddr) -> Vec<u8> {
    let IpAddr::V4(ip) = a.ip() else { panic!("IPv4 only") };
    let mut out = vec![1];
    out.extend_from_slice(&ip.octets());
    out.extend_from_slice(&a.port().to_be_bytes());
    out
}

/// SOCKS5 request without auth; returns the stream, reply code and BND.ADDR.
pub async fn socks5_request(proxy: SocketAddr, cmd: u8, target: SocketAddr) -> (TcpStream, u8, SocketAddr) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut req = vec![5, cmd, 0];
    req.extend(v4_addr(target));
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    let bound = SocketAddr::from(([rep[4], rep[5], rep[6], rep[7]], u16::from_be_bytes([rep[8], rep[9]])));
    (s, rep[1], bound)
}

/// CONNECTs through the proxy to a [`tcp_peer_echo`] server; returns the
/// egress address the server saw.
pub async fn socks5_peer(proxy: SocketAddr, target: SocketAddr) -> SocketAddr {
    let (mut s, code, bound) = socks5_request(proxy, 1, target).await;
    assert_eq!(code, 0);
    let mut seen = String::new();
    s.read_to_string(&mut seen).await.unwrap();
    let seen: SocketAddr = seen.parse().unwrap();
    assert_eq!(seen, bound, "BND.ADDR is the egress address");
    seen
}

/// UDP ASSOCIATE through the proxy, one datagram to a [`udp_peer_echo`]
/// server; returns the egress address the server saw.
pub async fn socks5_udp_peer(proxy: SocketAddr, target: SocketAddr) -> SocketAddr {
    let (_ctrl, code, relay) = socks5_request(proxy, 3, SocketAddr::from(([0, 0, 0, 0], 0))).await;
    assert_eq!(code, 0);
    let client = UdpSocket::bind(SocketAddr::new(relay.ip(), 0)).await.unwrap();
    let mut pkt = vec![0, 0, 0];
    pkt.extend(v4_addr(target));
    pkt.extend_from_slice(b"ping");
    client.send_to(&pkt, relay).await.unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut buf))
        .await
        .expect("no UDP reply")
        .unwrap();
    assert_eq!(&buf[..3], &[0, 0, 0]);
    assert_eq!(&buf[3..10], v4_addr(target).as_slice(), "reply carries the remote's address");
    std::str::from_utf8(&buf[10..n]).unwrap().parse().unwrap()
}
