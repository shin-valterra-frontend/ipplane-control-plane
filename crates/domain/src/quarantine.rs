//! #13 quarantine scope: only the Account plane may be quarantined; Control and Media are protected.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::accounts_loader::AccountId;
use crate::error::DomainError;

/// Plane a quarantine request targets.
#[derive(Debug, Clone, Copy)]
pub enum QuarantineScope {
    Account,
    Media,
    Control,
}

/// Why a quarantine request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuarantineError {
    #[error("control and media planes are never quarantined")]
    ProtectedPlane,
}

/// An accepted quarantine of one account's plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineOrder {
    pub account: AccountId,
}

/// Quarantine `account` on the given plane.
///
/// # Errors
/// Returns [`QuarantineError::ProtectedPlane`] for `Media` or `Control`.
pub fn quarantine(
    scope: QuarantineScope,
    account: &AccountId,
) -> Result<QuarantineOrder, QuarantineError> {
    match scope {
        QuarantineScope::Account => Ok(QuarantineOrder {
            account: account.clone(),
        }),
        QuarantineScope::Media | QuarantineScope::Control => Err(QuarantineError::ProtectedPlane),
    }
}

/// Traffic plane a flow belongs to (#13 split-plane).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Plane {
    /// Control traffic (Tailscale, LAN): never quarantined, never counted by the blast cap.
    Control,
    /// Broadcast media (OBS/SRT ports): never quarantined, never counted by the blast cap.
    Media,
    /// Per-account traffic: the only plane quarantine and the blast cap act on.
    Account,
}

/// Transport protocol of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// IPv4 or IPv6 network in CIDR form (host bits always cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub net: IpAddr,
    pub prefix: u8,
}

fn mask_bits(prefix: u8, width: u32) -> u128 {
    if prefix == 0 {
        0
    } else {
        let full = if width == 128 {
            u128::MAX
        } else {
            (1u128 << width) - 1
        };
        (full << (width - u32::from(prefix))) & full
    }
}

impl Cidr {
    /// Parse `a.b.c.d/n` (n ≤ 32) or `x:y::z/n` (n ≤ 128) and clear the host bits.
    ///
    /// # Errors
    /// [`DomainError::Parse`] for a missing prefix, a prefix too large for the family, or a bad address.
    pub fn parse(s: &str) -> Result<Self, DomainError> {
        let bad = || DomainError::Parse(format!("invalid CIDR: {s}"));
        let (addr, len) = s.split_once('/').ok_or_else(bad)?;
        let ip: IpAddr = addr.parse().map_err(|_| bad())?;
        let prefix: u8 = len.parse().map_err(|_| bad())?;
        let net = match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(bad());
                }
                // The mask fits in 32 bits for a v4 width, so the narrowing is exact.
                #[allow(clippy::cast_possible_truncation)]
                let m = mask_bits(prefix, 32) as u32;
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & m))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(bad());
                }
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_bits(prefix, 128)))
            }
        };
        Ok(Self { net, prefix })
    }

    /// Whether this is an IPv6 network.
    #[must_use]
    pub fn is_v6(self) -> bool {
        self.net.is_ipv6()
    }

    /// Whether `ip` lies inside this network. IPv4-mapped IPv6 (`::ffff:a.b.c.d`, as reported by
    /// dual-stack sockets) is treated as IPv4; families never cross-match otherwise.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(v4)) => {
                let m = mask_bits(self.prefix, 32);
                (u128::from(u32::from(v4)) & m) == (u128::from(u32::from(net)) & m)
            }
            (IpAddr::V6(net), IpAddr::V6(v6)) => {
                let m = mask_bits(self.prefix, 128);
                (u128::from(v6) & m) == (u128::from(net) & m)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

/// Bypass set from `[bypass]` in `policy.toml`: which flows stay off the Account plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassSet {
    cidrs: Vec<Cidr>,
    media_udp_ports: Vec<u16>,
    media_tcp_ports: Vec<u16>,
}

impl BypassSet {
    /// Build from the raw policy values.
    ///
    /// # Errors
    /// [`DomainError::Parse`] if any CIDR is invalid.
    pub fn from_policy(
        cidrs: &[String],
        media_udp_ports: &[u16],
        media_tcp_ports: &[u16],
    ) -> Result<Self, DomainError> {
        Ok(Self {
            cidrs: cidrs
                .iter()
                .map(|c| Cidr::parse(c))
                .collect::<Result<_, _>>()?,
            media_udp_ports: media_udp_ports.to_vec(),
            media_tcp_ports: media_tcp_ports.to_vec(),
        })
    }

    /// Bypass networks, in policy order.
    #[must_use]
    pub fn cidrs(&self) -> &[Cidr] {
        &self.cidrs
    }

    /// Media UDP ports.
    #[must_use]
    pub fn media_udp_ports(&self) -> &[u16] {
        &self.media_udp_ports
    }

    /// Media TCP ports.
    #[must_use]
    pub fn media_tcp_ports(&self) -> &[u16] {
        &self.media_tcp_ports
    }

    /// Classify a flow: bypass CIDR → Control, else media port → Media, else Account.
    #[must_use]
    pub fn plane_of(&self, dst: IpAddr, proto: Proto, port: u16) -> Plane {
        if self.cidrs.iter().any(|c| c.contains(dst)) {
            return Plane::Control;
        }
        let media = match proto {
            Proto::Udp => &self.media_udp_ports,
            Proto::Tcp => &self.media_tcp_ports,
        };
        if media.contains(&port) {
            Plane::Media
        } else {
            Plane::Account
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc() -> AccountId {
        AccountId("acc_us_01".into())
    }

    #[test]
    fn quarantine_account_ok() {
        let o = quarantine(QuarantineScope::Account, &acc()).unwrap();
        assert_eq!(o.account, acc());
    }

    #[test]
    fn quarantine_control_err() {
        assert_eq!(
            quarantine(QuarantineScope::Control, &acc()).unwrap_err(),
            QuarantineError::ProtectedPlane
        );
    }

    #[test]
    fn quarantine_media_err() {
        assert_eq!(
            quarantine(QuarantineScope::Media, &acc()).unwrap_err(),
            QuarantineError::ProtectedPlane
        );
    }

    use std::net::IpAddr;

    fn set() -> BypassSet {
        BypassSet::from_policy(
            &[
                "100.64.0.0/10".into(),
                "192.168.0.0/16".into(),
                "10.0.0.0/8".into(),
            ],
            &[9000],
            &[1935],
        )
        .unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn tailscale_cidr_is_control() {
        assert_eq!(
            set().plane_of(ip("100.101.102.103"), Proto::Tcp, 443),
            Plane::Control
        );
        assert_eq!(
            set().plane_of(ip("100.128.0.1"), Proto::Tcp, 443),
            Plane::Account
        );
    }

    #[test]
    fn lan_cidrs_are_control() {
        assert_eq!(
            set().plane_of(ip("192.168.1.10"), Proto::Udp, 53),
            Plane::Control
        );
        assert_eq!(
            set().plane_of(ip("10.255.0.1"), Proto::Tcp, 22),
            Plane::Control
        );
    }

    #[test]
    fn media_ports_are_media() {
        assert_eq!(
            set().plane_of(ip("8.8.8.8"), Proto::Udp, 9000),
            Plane::Media
        );
        assert_eq!(
            set().plane_of(ip("8.8.8.8"), Proto::Tcp, 1935),
            Plane::Media
        );
        assert_eq!(
            set().plane_of(ip("8.8.8.8"), Proto::Tcp, 9000),
            Plane::Account
        );
    }

    #[test]
    fn other_traffic_is_account() {
        assert_eq!(
            set().plane_of(ip("1.1.1.1"), Proto::Tcp, 443),
            Plane::Account
        );
        assert_eq!(
            set().plane_of(ip("2606:4700::1111"), Proto::Udp, 9000),
            Plane::Media
        );
    }

    #[test]
    fn cidr_wins_over_media_port() {
        assert_eq!(
            set().plane_of(ip("192.168.0.5"), Proto::Udp, 9000),
            Plane::Control
        );
    }

    #[test]
    fn bad_cidr_is_err() {
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "300.0.0.0/8",
            "fe80::/129",
            "fd7a::",
        ] {
            assert!(
                BypassSet::from_policy(&[bad.to_string()], &[], &[]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn cidr_display_roundtrip() {
        assert_eq!(set().cidrs()[0].to_string(), "100.64.0.0/10");
    }

    #[test]
    fn ipv4_mapped_v6_is_classified_as_v4() {
        assert_eq!(
            set().plane_of(ip("::ffff:10.0.0.5"), Proto::Tcp, 443),
            Plane::Control
        );
        assert_eq!(
            set().plane_of(ip("::ffff:100.64.1.2"), Proto::Tcp, 443),
            Plane::Control
        );
        assert_eq!(
            set().plane_of(ip("::ffff:8.8.8.8"), Proto::Tcp, 443),
            Plane::Account
        );
    }

    #[test]
    fn host_bits_are_normalised() {
        assert_eq!(Cidr::parse("10.0.0.5/8").unwrap().to_string(), "10.0.0.0/8");
    }

    #[test]
    fn tailscale_v6_is_control() {
        let b = BypassSet::from_policy(&["fd7a:115c:a1e0::/48".into()], &[], &[]).unwrap();
        assert_eq!(
            b.plane_of(ip("fd7a:115c:a1e0:1234::1"), Proto::Udp, 41641),
            Plane::Control
        );
        assert_eq!(
            b.plane_of(ip("fd7a:115c:a1e1::1"), Proto::Udp, 41641),
            Plane::Account
        );
        assert_eq!(b.plane_of(ip("10.0.0.1"), Proto::Tcp, 1), Plane::Account);
    }

    #[test]
    fn v6_host_bits_normalised() {
        let c = Cidr::parse("fd7a:115c:a1e0:ab::1/48").unwrap();
        assert_eq!(c.to_string(), "fd7a:115c:a1e0::/48");
        assert!(c.is_v6());
        assert!(!Cidr::parse("10.0.0.0/8").unwrap().is_v6());
    }

    #[test]
    fn v4_cidr_never_matches_plain_v6() {
        let b = BypassSet::from_policy(&["10.0.0.0/8".into()], &[], &[]).unwrap();
        assert_eq!(b.plane_of(ip("a00::1"), Proto::Tcp, 1), Plane::Account);
    }
}
