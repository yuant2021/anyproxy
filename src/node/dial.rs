//! Outbound sockets sourced from a leased egress IP and port slice.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use super::balance::{Balance, Balancer};
use super::egress::{Claim, EgressSlot, EgressTable, Transport};
use crate::proto::PortRange;

/// Ports tried per egress IP before falling back to the next IP.
const ATTEMPTS_PER_SLOT: usize = 8;
/// Destination addresses tried per connect.
const MAX_DESTINATIONS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn from_host(host: &str, port: u16) -> io::Result<Self> {
        if host.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty host"));
        }
        Ok(match host.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
            Err(_) => TargetAddr::Domain(host.to_owned(), port),
        })
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddr::Ip(a) => a.fmt(f),
            TargetAddr::Domain(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

pub fn no_egress() -> io::Error {
    io::Error::new(io::ErrorKind::AddrNotAvailable, "no egress capacity (lease expired or ports exhausted)")
}

pub struct Dialer {
    table: Arc<EgressTable>,
    balancer: Balancer,
    /// `Some(netns ephemeral range)` when the kernel picks ports (IP_LOCAL_PORT_RANGE).
    kernel: Option<PortRange>,
    deny_private: bool,
    connect_timeout: Duration,
    tcp_mss: Option<u32>,
}

impl Dialer {
    pub fn new(
        table: Arc<EgressTable>,
        balance: Balance,
        kernel: Option<PortRange>,
        deny_private: bool,
        connect_timeout: Duration,
        tcp_mss: Option<u32>,
    ) -> Self {
        Self { table, balancer: Balancer::new(balance), kernel, deny_private, connect_timeout, tcp_mss }
    }

    pub fn allowed(&self, ip: IpAddr) -> bool {
        !self.deny_private || is_public(ip)
    }

    pub fn has_egress(&self, ipv4: bool) -> bool {
        !self.table.candidates(ipv4).is_empty()
    }

    /// Resolves `target` to the destination addresses policy allows.
    pub async fn resolve(&self, target: &TargetAddr) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = match target {
            TargetAddr::Ip(a) => vec![*a],
            TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), *port)).await?.collect(),
        };
        if addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "name resolved to no addresses"));
        }
        let allowed: Vec<SocketAddr> = addrs.into_iter().map(unmap).filter(|a| self.allowed(a.ip())).collect();
        if allowed.is_empty() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "destination not allowed"));
        }
        Ok(allowed)
    }

    /// Connects to `target` from an egress IP chosen for `client`.
    pub async fn connect_tcp(&self, client: IpAddr, target: &TargetAddr) -> io::Result<(TcpStream, Claim)> {
        let mut last = no_egress();
        let mut tried = 0;
        for dst in self.resolve(target).await? {
            let cands = self.table.candidates(dst.is_ipv4());
            if cands.is_empty() {
                continue;
            }
            match self.connect_via(self.balancer.order(cands, client), dst).await {
                Ok(r) => return Ok(r),
                Err(e) => last = e,
            }
            tried += 1;
            if tried == MAX_DESTINATIONS {
                break;
            }
        }
        Err(last)
    }

    /// Tries egress IPs in order; port exhaustion moves to the next IP, a
    /// destination error is final.
    async fn connect_via(&self, slots: Vec<Arc<EgressSlot>>, dst: SocketAddr) -> io::Result<(TcpStream, Claim)> {
        for slot in slots {
            match self.try_slot(&slot, dst).await {
                Ok(Some((stream, claim))) => {
                    claim.established();
                    return Ok((stream, claim));
                }
                Ok(None) => continue,
                Err(e) => {
                    slot.note_failure();
                    return Err(e);
                }
            }
        }
        Err(no_egress())
    }

    async fn try_slot(&self, slot: &Arc<EgressSlot>, dst: SocketAddr) -> io::Result<Option<(TcpStream, Claim)>> {
        if let Some(sys) = self.kernel
            && let Some(r) = self.connect_kernel(slot, dst, sys).await?
        {
            return Ok(Some(r));
        }
        self.connect_exclusive(slot, dst).await
    }

    /// Userspace allocation: one port per flow, tracked in the slot's bitmap.
    async fn connect_exclusive(
        &self,
        slot: &Arc<EgressSlot>,
        dst: SocketAddr,
    ) -> io::Result<Option<(TcpStream, Claim)>> {
        for _ in 0..ATTEMPTS_PER_SLOT {
            let Some(port) = slot.acquire(Transport::Tcp) else { return Ok(None) };
            let claim = Claim::new(slot.clone(), Transport::Tcp, Some(port));
            let sock = self.tcp_socket(slot.ip)?;
            match sock.bind(&SocketAddr::new(slot.ip, port).into()) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                Err(e) => return Err(e),
            }
            match self.connect(sock, dst).await {
                Ok(s) => return Ok(Some((s, claim))),
                Err(e) if is_port_conflict(&e) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    /// Kernel allocation: the kernel picks a port inside one active range at
    /// connect time and may share it across different destinations (4-tuple).
    async fn connect_kernel(
        &self,
        slot: &Arc<EgressSlot>,
        dst: SocketAddr,
        sys: PortRange,
    ) -> io::Result<Option<(TcpStream, Claim)>> {
        // The kernel clamps per-socket ranges to the netns range; only the
        // intersection is honoured on both ends.
        let mut ranges: Vec<PortRange> = slot.active_ranges().iter().filter_map(|r| r.intersect(&sys)).collect();
        while !ranges.is_empty() {
            let r = ranges.swap_remove(weighted_index(&ranges));
            let claim = Claim::new(slot.clone(), Transport::Tcp, None);
            let sock = self.tcp_socket(slot.ip)?;
            set_kernel_port_range(&sock, r)?;
            sock.bind(&SocketAddr::new(slot.ip, 0).into())?;
            match self.connect(sock, dst).await {
                Ok(s) => {
                    let port = s.local_addr()?.port();
                    if !r.contains(port) {
                        return Err(io::Error::other(format!("kernel chose port {port} outside {r:?}")));
                    }
                    return Ok(Some((s, claim)));
                }
                Err(e) if is_port_conflict(&e) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    async fn connect(&self, sock: Socket, dst: SocketAddr) -> io::Result<TcpStream> {
        let sock = TcpSocket::from_std_stream(sock.into());
        match tokio::time::timeout(self.connect_timeout, sock.connect(dst)).await {
            Ok(res) => {
                let stream = res?;
                stream.set_nodelay(true)?;
                Ok(stream)
            }
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")),
        }
    }

    fn tcp_socket(&self, ip: IpAddr) -> io::Result<Socket> {
        let s = new_socket(ip, Type::STREAM, Protocol::TCP)?;
        // Lets a port whose previous flow is in TIME_WAIT be reused.
        s.set_reuse_address(true)?;
        s.set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(60)))?;
        if let Some(mss) = self.tcp_mss {
            s.set_tcp_mss(mss)?;
        }
        Ok(s)
    }

    /// Binds a UDP socket on an egress IP and a port from its slice.
    pub fn bind_udp(&self, client: IpAddr, ipv4: bool) -> io::Result<(UdpSocket, Claim)> {
        for slot in self.balancer.order(self.table.candidates(ipv4), client) {
            for _ in 0..ATTEMPTS_PER_SLOT {
                let Some(port) = slot.acquire(Transport::Udp) else { break };
                let claim = Claim::new(slot.clone(), Transport::Udp, Some(port));
                let sock = new_socket(slot.ip, Type::DGRAM, Protocol::UDP)?;
                match sock.bind(&SocketAddr::new(slot.ip, port).into()) {
                    Ok(()) => return Ok((UdpSocket::from_std(sock.into())?, claim)),
                    Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        Err(no_egress())
    }
}

fn is_port_conflict(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::AddrNotAvailable)
}

fn weighted_index(ranges: &[PortRange]) -> usize {
    let total: u32 = ranges.iter().map(PortRange::size).sum();
    let mut x = fastrand::u32(..total);
    for (i, r) in ranges.iter().enumerate() {
        if x < r.size() {
            return i;
        }
        x -= r.size();
    }
    ranges.len() - 1
}

/// Maps `::ffff:a.b.c.d` to `a.b.c.d` so family selection and policy see IPv4.
pub fn unmap(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(v4.into(), a.port()),
            None => a,
        },
        IpAddr::V4(_) => a,
    }
}

/// Globally routable unicast (no loopback, private, link-local, CGNAT, ULA,
/// multicast, documentation or reserved ranges).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_documentation()
                || a.is_unspecified()
                || a.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && o[1] & 0xc0 == 64)
                || (o[0] == 198 && o[1] & 0xfe == 18))
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_public(v4.into());
            }
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || s[0] & 0xfe00 == 0xfc00
                || s[0] & 0xffc0 == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

fn new_socket(ip: IpAddr, ty: Type, proto: Protocol) -> io::Result<Socket> {
    let s = Socket::new(Domain::for_address(SocketAddr::new(ip, 0)), ty, Some(proto))?;
    s.set_nonblocking(true)?;
    // Anycast egress IPs are often routed to the host rather than configured
    // on an interface; freebind lets us bind them regardless.
    #[cfg(target_os = "linux")]
    linux::setsockopt_u32(&s, libc::SOL_IP, linux::IP_FREEBIND, 1)?;
    Ok(s)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::os::fd::AsRawFd;

    pub const IP_FREEBIND: libc::c_int = 15;
    pub const IP_BIND_ADDRESS_NO_PORT: libc::c_int = 24;
    pub const IP_LOCAL_PORT_RANGE: libc::c_int = 51;

    pub fn setsockopt_u32(s: &socket2::Socket, level: libc::c_int, name: libc::c_int, value: u32) -> io::Result<()> {
        // SAFETY: valid fd, pointer to a live u32 with matching length.
        let rc = unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }
}

fn set_kernel_port_range(s: &Socket, r: PortRange) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::setsockopt_u32(s, libc::SOL_IP, linux::IP_BIND_ADDRESS_NO_PORT, 1)?;
        linux::setsockopt_u32(
            s,
            libc::SOL_IP,
            linux::IP_LOCAL_PORT_RANGE,
            (u32::from(r.end) << 16) | u32::from(r.start),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (s, r);
        Err(io::Error::new(io::ErrorKind::Unsupported, "IP_LOCAL_PORT_RANGE is Linux-only"))
    }
}

/// Checks that the kernel supports IP_LOCAL_PORT_RANGE (Linux 6.3+) and
/// returns the netns ephemeral range it clamps per-socket ranges to.
pub fn kernel_port_range() -> io::Result<PortRange> {
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    set_kernel_port_range(&s, PortRange { start: 40000, end: 40001 })?;
    let text = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")?;
    let mut it = text.split_whitespace().map(str::parse::<u16>);
    match (it.next(), it.next()) {
        (Some(Ok(start)), Some(Ok(end))) => Ok(PortRange { start, end }),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unparsable ip_local_port_range")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_address_policy() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "0.1.2.3",
            "224.0.0.1", "255.255.255.255", "198.18.0.1", "::1", "fe80::1", "fd00::1", "2001:db8::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn mapped_addresses_are_unmapped() {
        let a: SocketAddr = "[::ffff:1.2.3.4]:80".parse().unwrap();
        assert_eq!(unmap(a), "1.2.3.4:80".parse().unwrap());
    }
}
