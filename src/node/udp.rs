//! SOCKS5 UDP ASSOCIATE relay. Each association gets its own egress socket
//! per address family, bound to a port from this node's slice.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;
use tracing::debug;

use super::Ctx;
use super::dial::{TargetAddr, unmap};
use super::egress::Claim;
use super::socks5;

const DNS_CACHE_MAX: usize = 256;

struct Egress {
    sock: UdpSocket,
    claim: Claim,
}

struct Assoc {
    ctx: Arc<Ctx>,
    client_ip: IpAddr,
    /// Where replies go: source of the client's latest datagram.
    client: Option<SocketAddr>,
    v4: Option<Egress>,
    v6: Option<Egress>,
    dns: HashMap<String, IpAddr>,
}

enum Event {
    Close,
    Ignore,
    FromClient(usize, SocketAddr),
    FromRemote { ipv4: bool, len: usize, from: SocketAddr },
}

pub async fn associate(ctx: Arc<Ctx>, mut ctrl: TcpStream, peer: SocketAddr) -> io::Result<()> {
    let relay = UdpSocket::bind(SocketAddr::new(ctrl.local_addr()?.ip(), 0)).await?;
    socks5::reply(&mut ctrl, socks5::REP_OK, Some(relay.local_addr()?)).await?;
    debug!(%peer, relay = %relay.local_addr()?, "udp associate");

    let idle = ctx.udp_idle;
    let mut assoc = Assoc { ctx, client_ip: peer.ip(), client: None, v4: None, v6: None, dns: HashMap::new() };
    let mut from_client = vec![0u8; 65536];
    let mut from_v4 = vec![0u8; 65536];
    let mut from_v6 = vec![0u8; 65536];
    let mut ctrl_buf = [0u8; 64];
    let timer = tokio::time::sleep(idle);
    tokio::pin!(timer);

    loop {
        // The association lives as long as its TCP control connection.
        let event = tokio::select! {
            r = ctrl.read(&mut ctrl_buf) => match r {
                Ok(n) if n > 0 => Event::Ignore,
                _ => Event::Close,
            },
            r = relay.recv_from(&mut from_client) => {
                let (len, from) = r?;
                Event::FromClient(len, from)
            }
            r = recv(assoc.v4.as_ref(), &mut from_v4) => {
                let (len, from) = r?;
                Event::FromRemote { ipv4: true, len, from }
            }
            r = recv(assoc.v6.as_ref(), &mut from_v6) => {
                let (len, from) = r?;
                Event::FromRemote { ipv4: false, len, from }
            }
            () = &mut timer => Event::Close,
        };
        match event {
            Event::Close => break,
            Event::Ignore => {}
            Event::FromClient(len, from) => {
                // Only the client that opened the association may use it.
                if from.ip() != assoc.client_ip {
                    continue;
                }
                assoc.client = Some(from);
                if let Err(e) = assoc.forward(&from_client[..len]).await {
                    debug!(%peer, error = %e, "udp datagram dropped");
                }
                timer.as_mut().reset(Instant::now() + idle);
            }
            Event::FromRemote { ipv4, len, from } => {
                let data = if ipv4 { &from_v4[..len] } else { &from_v6[..len] };
                if let Err(e) = assoc.back(&relay, ipv4, from, data).await {
                    debug!(%peer, error = %e, "udp reply dropped");
                }
                timer.as_mut().reset(Instant::now() + idle);
            }
        }
    }
    Ok(())
}

async fn recv(egress: Option<&Egress>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match egress {
        Some(e) => e.sock.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

impl Assoc {
    /// Client → destination: strips the SOCKS5 UDP header and sends the payload.
    async fn forward(&mut self, pkt: &[u8]) -> io::Result<()> {
        // RSV(2) FRAG(1) ADDR... ; fragmentation is not supported.
        if pkt.len() < 4 || pkt[2] != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short or fragmented datagram"));
        }
        let (target, used) = socks5::parse_addr(&pkt[3..])?;
        let payload = &pkt[3 + used..];
        let dst = self.resolve(&target).await?;
        let ipv4 = dst.is_ipv4();
        let slot = if ipv4 { &mut self.v4 } else { &mut self.v6 };
        if slot.is_none() {
            let (sock, claim) = self.ctx.dialer.bind_udp(self.client_ip, ipv4)?;
            debug!(client = %self.client_ip, egress = %sock.local_addr()?, "udp egress bound");
            *slot = Some(Egress { sock, claim });
        }
        let egress = slot.as_ref().unwrap();
        egress.sock.send_to(payload, dst).await?;
        egress.claim.add_traffic(payload.len() as u64, 0);
        Ok(())
    }

    /// Destination → client: prepends the SOCKS5 UDP header.
    async fn back(&self, relay: &UdpSocket, ipv4: bool, from: SocketAddr, data: &[u8]) -> io::Result<()> {
        let Some(client) = self.client else { return Ok(()) };
        let mut pkt = Vec::with_capacity(3 + 19 + data.len());
        pkt.extend_from_slice(&[0, 0, 0]);
        socks5::encode_addr(&mut pkt, from);
        pkt.extend_from_slice(data);
        relay.send_to(&pkt, client).await?;
        if let Some(e) = if ipv4 { &self.v4 } else { &self.v6 } {
            e.claim.add_traffic(0, data.len() as u64);
        }
        Ok(())
    }

    async fn resolve(&mut self, target: &TargetAddr) -> io::Result<SocketAddr> {
        let dialer = &self.ctx.dialer;
        match target {
            TargetAddr::Ip(a) => {
                let a = unmap(*a);
                if !dialer.allowed(a.ip()) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "destination not allowed"));
                }
                Ok(a)
            }
            TargetAddr::Domain(host, port) => {
                if let Some(ip) = self.dns.get(host) {
                    return Ok(SocketAddr::new(*ip, *port));
                }
                let addrs = dialer.resolve(target).await?;
                let pick = addrs.iter().find(|a| dialer.has_egress(a.is_ipv4())).unwrap_or(&addrs[0]);
                if self.dns.len() >= DNS_CACHE_MAX {
                    self.dns.clear();
                }
                self.dns.insert(host.clone(), pick.ip());
                Ok(*pick)
            }
        }
    }
}
