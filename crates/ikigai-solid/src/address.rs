//! Which addresses the outbound fetcher may connect to: public ones only.
//!
//! The rule is the Solid host note's, section 3, "Outbound fetches": "refuses every address that
//! is not public: loopback, private (RFC 1918, `fc00::/7`), link-local (`169.254.0.0/16`,
//! `fe80::/10`), unspecified, multicast, broadcast, shared address space (`100.64.0.0/10`),
//! documentation and benchmarking ranges, IPv4-mapped and IPv4-compatible IPv6 forms of any of
//! these, and this host's own addresses."
//!
//! It fails closed: an IPv4 address is public only outside every special-purpose range below,
//! and an IPv6 address only inside global unicast (`2000::/3`) and outside the special ranges
//! there. An IPv6 form that carries an IPv4 address (mapped, compatible, NAT64) is judged by the
//! IPv4 address it carries.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Why an address is not public.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotPublic {
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) and unique local `fc00::/7`.
    Private,
    /// `169.254.0.0/16`, `fe80::/10`.
    LinkLocal,
    /// `0.0.0.0/8` ("this network"), `::`.
    Unspecified,
    /// `224.0.0.0/4`, `ff00::/8`.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// `100.64.0.0/10`.
    SharedAddressSpace,
    /// `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`.
    Documentation,
    /// `198.18.0.0/15`, `2001:2::/48`.
    Benchmarking,
    /// Any other range set aside from the public internet: `192.0.0.0/24`, `192.88.99.0/24`,
    /// `240.0.0.0/4`, and every IPv6 address outside `2000::/3` or in a special range there.
    Reserved,
    /// One of this host's own addresses.
    OwnAddress,
}

impl fmt::Display for NotPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Loopback => "a loopback address",
            Self::Private => "a private address",
            Self::LinkLocal => "a link-local address",
            Self::Unspecified => "an unspecified address",
            Self::Multicast => "a multicast address",
            Self::Broadcast => "the broadcast address",
            Self::SharedAddressSpace => "a shared address space address",
            Self::Documentation => "a documentation address",
            Self::Benchmarking => "a benchmarking address",
            Self::Reserved => "a reserved address",
            Self::OwnAddress => "this host's own address",
        })
    }
}

/// Checks one address: `Ok` when it is public and not one of `own`, this host's addresses.
pub fn check(ip: IpAddr, own: &[IpAddr]) -> Result<(), NotPublic> {
    let ip = canonical(ip);
    if own.iter().any(|o| canonical(*o) == ip) {
        return Err(NotPublic::OwnAddress);
    }
    match ip {
        IpAddr::V4(v4) => check_v4(v4),
        IpAddr::V6(v6) => check_v6(v6),
    }
}

/// An IPv6 address that carries an IPv4 address, as that IPv4 address; anything else as is.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => embedded_v4(v6).map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The IPv4 address inside an IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`) or
/// NAT64 well-known-prefix (`64:ff9b::/96`) IPv6 address.
fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let low = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    match s[..6] {
        [0, 0, 0, 0, 0, 0xffff] | [0x64, 0xff9b, 0, 0, 0, 0] => Some(low),
        // `::` and `::1` are IPv6's own unspecified and loopback addresses, judged as IPv6.
        [0, 0, 0, 0, 0, 0] if s[6] != 0 => Some(low),
        _ => None,
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn check_v4(ip: Ipv4Addr) -> Result<(), NotPublic> {
    use NotPublic::*;
    const RANGES: &[([u8; 4], u32, NotPublic)] = &[
        ([0, 0, 0, 0], 8, Unspecified),
        ([10, 0, 0, 0], 8, Private),
        ([100, 64, 0, 0], 10, SharedAddressSpace),
        ([127, 0, 0, 0], 8, Loopback),
        ([169, 254, 0, 0], 16, LinkLocal),
        ([172, 16, 0, 0], 12, Private),
        ([192, 0, 0, 0], 24, Reserved),
        ([192, 0, 2, 0], 24, Documentation),
        ([192, 88, 99, 0], 24, Reserved),
        ([192, 168, 0, 0], 16, Private),
        ([198, 18, 0, 0], 15, Benchmarking),
        ([198, 51, 100, 0], 24, Documentation),
        ([203, 0, 113, 0], 24, Documentation),
        ([224, 0, 0, 0], 4, Multicast),
        ([255, 255, 255, 255], 32, Broadcast),
        ([240, 0, 0, 0], 4, Reserved),
    ];
    match RANGES.iter().find(|(net, len, _)| in_v4(ip, *net, *len)) {
        Some((_, _, why)) => Err(*why),
        None => Ok(()),
    }
}

fn in_v6(ip: Ipv6Addr, net: Ipv6Addr, len: u32) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    u128::from(ip) & mask == u128::from(net) & mask
}

fn check_v6(ip: Ipv6Addr) -> Result<(), NotPublic> {
    use NotPublic::*;
    let v6 = |s: &str| s.parse::<Ipv6Addr>().expect("a constant IPv6 network");
    if ip.is_unspecified() {
        return Err(Unspecified);
    }
    if ip.is_loopback() {
        return Err(Loopback);
    }
    // Outside global unicast: multicast, unique local, link-local and everything reserved.
    let outside: &[(&str, u32, NotPublic)] = &[
        ("ff00::", 8, Multicast),
        ("fc00::", 7, Private),
        ("fe80::", 10, LinkLocal),
    ];
    if let Some((_, _, why)) = outside.iter().find(|(n, l, _)| in_v6(ip, v6(n), *l)) {
        return Err(*why);
    }
    if !in_v6(ip, v6("2000::"), 3) {
        return Err(Reserved);
    }
    // Inside global unicast, the ranges set aside. Order matters: the narrower first.
    let inside: &[(&str, u32, NotPublic)] = &[
        ("2001:2::", 48, Benchmarking),
        ("2001:db8::", 32, Documentation),
        // IETF protocol assignments, Teredo included: they tunnel to addresses not checked here.
        ("2001::", 23, Reserved),
        // 6to4 tunnels to an IPv4 address not checked here.
        ("2002::", 16, Reserved),
        ("3fff::", 20, Documentation),
    ];
    match inside.iter().find(|(n, l, _)| in_v6(ip, v6(n), *l)) {
        Some((_, _, why)) => Err(*why),
        None => Ok(()),
    }
}
