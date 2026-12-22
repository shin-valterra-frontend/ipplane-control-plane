//! #8 Kill Switch planning (fail-closed per lane). Pure logic: no OS calls, fully testable.
//!
//! A *lane* is the egress endpoint of one account (`proxy_url` host:port). Killing a lane means
//! BLOCKing traffic to that endpoint; bypass PERMITs (Control/Media) always outrank such blocks.

use std::net::{IpAddr, SocketAddr};

use crate::accounts_loader::{Account, AccountId};
use crate::quarantine::{BypassSet, Plane, Proto};

/// Weight of lane BLOCK filters: strictly below the Account-plane ceiling (8), so every bypass
/// PERMIT (14–15) outranks them inside the IppLane sublayer.
pub const LANE_BLOCK_WEIGHT: u8 = 4;

/// The egress endpoint of one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lane {
    pub account: AccountId,
    pub ip: IpAddr,
    pub port: u16,
    /// `locked_region` account (F4): its lane is quarantined in place, never rerouted.
    pub locked: bool,
}

/// One BLOCK to install for a lane (TCP and UDP to `ip:port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneBlock {
    pub account: AccountId,
    pub ip: IpAddr,
    pub port: u16,
    pub weight: u8,
    pub locked: bool,
}

/// A validated set of lane blocks plus the dead-man TTL that guards them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillPlan {
    pub blocks: Vec<LaneBlock>,
    pub ttl_ms: u64,
}

/// Why a kill plan was refused. Every variant is a safety rail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KillError {
    #[error("proxy_url `{0}` is not scheme://host:port with a port in 1..=65535")]
    BadUrl(String),
    #[error("proxy host `{0}` là tên miền và chưa có IP: thêm `resolved_ip: \"<IP>\"` cho tài khoản này trong accounts.yaml (hoặc nút bút chì trong GUI); IppLane không tự tra DNS")]
    Unresolved(String),
    #[error("lane of `{}` ({ip}) lies inside a bypass CIDR; blocking it would cut Control traffic", account.0)]
    OverlapsBypass { account: AccountId, ip: IpAddr },
    #[error("lane of `{}` uses media port {port}; a media PERMIT would hide the block", account.0)]
    HiddenByMediaPort { account: AccountId, port: u16 },
    #[error("accounts `{}` and `{}` share one lane; killing one would kill both", a.0, b.0)]
    SharedLane { a: AccountId, b: AccountId },
    #[error("no lanes to kill")]
    NothingToKill,
    #[error("dead-man TTL must be greater than zero")]
    ZeroTtl,
}

/// Derive the lane of `acc`. The host must be an IP literal unless `resolved` is supplied.
///
/// # Errors
/// [`KillError::BadUrl`] for a malformed URL or port, [`KillError::Unresolved`] for a hostname
/// with no resolved address.
pub fn lane_of(acc: &Account, resolved: Option<IpAddr>) -> Result<Lane, KillError> {
    let bad = || KillError::BadUrl(redact_proxy_url(&acc.proxy_url));
    let hostport = proxy_authority(&acc.proxy_url).ok_or_else(bad)?;
    let (ip, port) = if let Ok(sock) = hostport.parse::<SocketAddr>() {
        (Some(sock.ip()), sock.port())
    } else {
        let (host, port) = hostport.rsplit_once(':').ok_or_else(bad)?;
        let port: u16 = port.parse().map_err(|_| bad())?;
        if host.is_empty() {
            return Err(bad());
        }
        match host.parse::<IpAddr>() {
            Ok(ip) => (Some(ip), port),
            Err(_) => match resolved {
                Some(ip) => (Some(ip), port),
                None => return Err(KillError::Unresolved(host.to_owned())),
            },
        }
    };
    if port == 0 {
        return Err(bad());
    }
    Ok(Lane {
        account: acc.id.clone(),
        ip: ip.ok_or_else(bad)?.to_canonical(),
        port,
        locked: acc.locked_region,
    })
}

/// `host:port` of a proxy URL: after `://`, before any path, with `user:pass@` removed.
#[must_use]
pub fn proxy_authority(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    Some(authority.rsplit_once('@').map_or(authority, |x| x.1))
}

/// The URL with any credentials replaced by `***`, safe to show or log.
#[must_use]
pub fn redact_proxy_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url
            .rsplit_once('@')
            .map_or_else(|| url.to_owned(), |x| format!("***@{}", x.1));
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    match rest[..end].rsplit_once('@') {
        Some((_, host)) => format!("{scheme}://***@{host}{}", &rest[end..]),
        None => url.to_owned(),
    }
}

/// Build a kill plan for `lanes`, refusing anything that could cut bypass traffic, hide behind a
/// media PERMIT, or hit two accounts at once.
///
/// # Errors
/// See [`KillError`]; any refused lane aborts the whole plan (all-or-nothing).
pub fn plan_lane_kill(
    bypass: &BypassSet,
    lanes: &[Lane],
    ttl_ms: u64,
) -> Result<KillPlan, KillError> {
    if lanes.is_empty() {
        return Err(KillError::NothingToKill);
    }
    if ttl_ms == 0 {
        return Err(KillError::ZeroTtl);
    }
    let mut blocks: Vec<LaneBlock> = Vec::with_capacity(lanes.len());
    for l in lanes {
        // The endpoint is reached over TCP or UDP; if either would be classified as bypass, refuse.
        let tcp = bypass.plane_of(l.ip, Proto::Tcp, l.port);
        let udp = bypass.plane_of(l.ip, Proto::Udp, l.port);
        if tcp == Plane::Control || udp == Plane::Control {
            return Err(KillError::OverlapsBypass {
                account: l.account.clone(),
                ip: l.ip,
            });
        }
        if tcp == Plane::Media || udp == Plane::Media {
            return Err(KillError::HiddenByMediaPort {
                account: l.account.clone(),
                port: l.port,
            });
        }
        if let Some(prev) = blocks.iter().find(|b| b.ip == l.ip && b.port == l.port) {
            return Err(KillError::SharedLane {
                a: prev.account.clone(),
                b: l.account.clone(),
            });
        }
        blocks.push(LaneBlock {
            account: l.account.clone(),
            ip: l.ip,
            port: l.port,
            weight: LANE_BLOCK_WEIGHT,
            locked: l.locked,
        });
    }
    Ok(KillPlan { blocks, ttl_ms })
}

/// Dead-man lease for an armed kill switch: if the control plane stops sending heartbeats, the
/// blocks must be removed (a frozen process can never strand a block).
#[derive(Debug, Clone)]
pub struct DeadMan {
    ttl_ms: u64,
    last_beat_ms: Option<u64>,
}

impl DeadMan {
    /// New, disarmed dead-man with the given TTL.
    #[must_use]
    pub fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms,
            last_beat_ms: None,
        }
    }

    /// Start the countdown at `now_ms`.
    pub fn arm(&mut self, now_ms: u64) {
        self.last_beat_ms = Some(now_ms);
    }

    /// Renew the lease; ignored while disarmed.
    pub fn heartbeat(&mut self, now_ms: u64) {
        if self.last_beat_ms.is_some() {
            self.last_beat_ms = Some(now_ms);
        }
    }

    /// Stop the countdown.
    pub fn disarm(&mut self) {
        self.last_beat_ms = None;
    }

    /// Whether the countdown is running.
    #[must_use]
    pub fn is_armed(&self) -> bool {
        self.last_beat_ms.is_some()
    }

    /// True once `ttl_ms` has passed since the last heartbeat; a disarmed dead-man never expires.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.last_beat_ms
            .is_some_and(|t| now_ms.saturating_sub(t) >= self.ttl_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts_loader::{Account, AccountId, Asn, Region};
    use crate::quarantine::BypassSet;
    use std::net::IpAddr;

    fn acc(id: &str, url: &str, locked: bool) -> Account {
        Account {
            id: AccountId(id.into()),
            region: Region::Us,
            locked_region: locked,
            asn: Asn(1),
            proxy_url: url.into(),
            note: None,
            group: None,
            resolved_ip: None,
            pool: None,
            sample: false,
            exclude: false,
        }
    }

    fn bypass() -> BypassSet {
        BypassSet::from_policy(
            &[
                "100.64.0.0/10".into(),
                "192.168.0.0/16".into(),
                "10.0.0.0/8".into(),
                "fd7a:115c:a1e0::/48".into(),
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
    fn proxy_credentials_are_ignored_for_the_lane_and_never_echoed_in_errors() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let l = lane_of(
            &acc("a", "socks5://user:s3cret@203.0.113.7:1080", false),
            None,
        )
        .unwrap();
        assert_eq!((l.ip, l.port), (ip("203.0.113.7"), 1080));
        let l = lane_of(
            &acc("a", "socks5://user:p%40ss@[2001:db8::1]:1080/x", false),
            None,
        )
        .unwrap();
        assert_eq!((l.ip, l.port), (ip("2001:db8::1"), 1080));
        let l = lane_of(
            &acc("a", "socks5://user:s3cret@proxy.example:1080", false),
            Some(ip("203.0.113.9")),
        )
        .unwrap();
        assert_eq!(l.ip, ip("203.0.113.9"));
        for url in [
            "socks5://user:s3cret@proxy.example:1080",
            "socks5://user:s3cret@host:notaport",
            "user:s3cret@host",
        ] {
            let e = lane_of(&acc("a", url, false), None)
                .unwrap_err()
                .to_string();
            assert!(!e.contains("s3cret"), "{e}");
        }
        assert_eq!(redact_proxy_url("socks5://u:p@h:1"), "socks5://***@h:1");
        assert_eq!(redact_proxy_url("socks5://h:1"), "socks5://h:1");
        assert_eq!(proxy_authority("socks5://u:p@h:1/x"), Some("h:1"));
    }

    #[test]
    fn ipv4_mapped_ipv6_lane_is_canonicalized_to_v4() {
        let l = lane_of(&acc("a", "socks5://[::ffff:203.0.113.7]:1080", false), None).unwrap();
        assert_eq!(l.ip, "203.0.113.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn lane_from_ip_literal_url() {
        let l = lane_of(&acc("a", "socks5://203.0.113.7:1080", false), None).unwrap();
        assert_eq!((l.ip, l.port), (ip("203.0.113.7"), 1080));
        assert!(!l.locked);
    }

    #[test]
    fn lane_from_bracketed_v6() {
        let l = lane_of(&acc("a", "socks5://[2001:db8::1]:1080", false), None).unwrap();
        assert_eq!(l.ip, ip("2001:db8::1"));
    }

    #[test]
    fn lane_hostname_needs_resolution() {
        let a = acc("a", "socks5://residential-us.example:1080", false);
        assert!(matches!(lane_of(&a, None), Err(KillError::Unresolved(_))));
        assert_eq!(
            lane_of(&a, Some(ip("198.51.100.9"))).unwrap().ip,
            ip("198.51.100.9")
        );
    }

    #[test]
    fn lane_bad_urls_rejected() {
        for bad in [
            "socks5://1.2.3.4",
            "1.2.3.4:1080",
            "socks5://1.2.3.4:0",
            "socks5://1.2.3.4:99999",
            "",
        ] {
            assert!(lane_of(&acc("a", bad, false), None).is_err(), "{bad}");
        }
    }

    #[test]
    fn plan_blocks_each_lane() {
        let lanes = vec![
            lane_of(&acc("a", "socks5://203.0.113.7:1080", false), None).unwrap(),
            lane_of(&acc("b", "socks5://203.0.113.8:1080", false), None).unwrap(),
        ];
        let plan = plan_lane_kill(&bypass(), &lanes, 30_000).unwrap();
        assert_eq!(plan.blocks.len(), 2);
        assert_eq!(plan.ttl_ms, 30_000);
        assert!(plan.blocks.iter().all(|b| b.weight < 9));
    }

    #[test]
    fn lane_inside_bypass_cidr_refused() {
        for url in [
            "socks5://100.64.1.1:1080",
            "socks5://192.168.1.5:1080",
            "socks5://[fd7a:115c:a1e0::9]:1080",
        ] {
            let l = lane_of(&acc("a", url, false), None).unwrap();
            assert!(
                matches!(
                    plan_lane_kill(&bypass(), &[l], 30_000),
                    Err(KillError::OverlapsBypass { .. })
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn lane_on_media_port_refused() {
        let l = lane_of(&acc("a", "socks5://203.0.113.7:9000", false), None).unwrap();
        assert!(matches!(
            plan_lane_kill(&bypass(), &[l], 30_000),
            Err(KillError::HiddenByMediaPort { .. })
        ));
    }

    #[test]
    fn shared_lane_refused() {
        let a = lane_of(&acc("a", "socks5://203.0.113.7:1080", false), None).unwrap();
        let b = lane_of(&acc("b", "http://203.0.113.7:1080", false), None).unwrap();
        assert!(matches!(
            plan_lane_kill(&bypass(), &[a, b], 30_000),
            Err(KillError::SharedLane { .. })
        ));
    }

    #[test]
    fn empty_plan_and_zero_ttl_refused() {
        assert!(matches!(
            plan_lane_kill(&bypass(), &[], 30_000),
            Err(KillError::NothingToKill)
        ));
        let l = lane_of(&acc("a", "socks5://203.0.113.7:1080", false), None).unwrap();
        assert!(matches!(
            plan_lane_kill(&bypass(), &[l], 0),
            Err(KillError::ZeroTtl)
        ));
    }

    #[test]
    fn locked_lane_is_quarantined_not_failed_over() {
        let l = lane_of(&acc("uk", "socks5://203.0.113.7:1080", true), None).unwrap();
        let plan = plan_lane_kill(&bypass(), &[l], 30_000).unwrap();
        assert!(
            plan.blocks[0].locked,
            "locked lane keeps its block; it is never rerouted"
        );
    }

    #[test]
    fn dead_man_expires_without_heartbeat() {
        let mut d = DeadMan::new(30_000);
        assert!(!d.is_expired(0), "disarmed never expires");
        d.arm(1_000);
        assert!(!d.is_expired(30_999));
        assert!(d.is_expired(31_000));
    }

    #[test]
    fn dead_man_heartbeat_extends() {
        let mut d = DeadMan::new(30_000);
        d.arm(0);
        d.heartbeat(20_000);
        assert!(!d.is_expired(49_999));
        assert!(d.is_expired(50_000));
    }

    #[test]
    fn dead_man_heartbeat_ignored_when_disarmed() {
        let mut d = DeadMan::new(30_000);
        d.heartbeat(5);
        assert!(!d.is_armed());
        d.arm(10);
        d.disarm();
        assert!(!d.is_armed() && !d.is_expired(1_000_000));
    }
}
