//! WFP (Windows Filtering Platform) backend for the bypass plane (Wave 2, step 2).
//!
//! Safety model: only PERMIT filters are installed, inside a *dynamic* WFP session, so they can
//! never cut connectivity and Windows removes them when the session handle closes (also on crash).

use std::net::IpAddr;

use ipplane_domain::killswitch::{KillPlan, LaneBlock, LANE_BLOCK_WEIGHT};
use ipplane_domain::quarantine::{BypassSet, Plane};
use ipplane_domain::snapshot::RuleDescriptor;

use crate::win::filters::FilterPriority;

/// Fixed GUID of the IppLane sublayer; every IppLane filter lives here.
pub const IPPLANE_SUBLAYER_GUID: u128 = 0x6c1b_2f0e_7a44_4f3e_9d2a_1f3b_5e8c_9a01;
/// Weight of the IppLane sublayer among all sublayers.
pub const IPPLANE_SUBLAYER_WEIGHT: u16 = 0x8000;

/// WFP layer a filter is attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpLayer {
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V4` (outbound connections).
    AuthConnectV4,
    /// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` (inbound connections).
    AuthRecvAcceptV4,
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V6`.
    AuthConnectV6,
    /// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6`.
    AuthRecvAcceptV6,
}

impl WfpLayer {
    pub(crate) fn is_accept(self) -> bool {
        matches!(self, Self::AuthRecvAcceptV4 | Self::AuthRecvAcceptV6)
    }

    pub(crate) fn is_v6(self) -> bool {
        matches!(self, Self::AuthConnectV6 | Self::AuthRecvAcceptV6)
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::AuthConnectV4 => "connect",
            Self::AuthRecvAcceptV4 => "accept",
            Self::AuthConnectV6 => "connect6",
            Self::AuthRecvAcceptV6 => "accept6",
        }
    }
}

/// Which end of the connection a port condition looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortSide {
    /// Peer's port: outbound connections to a media server (connect layer).
    Remote,
    /// Our port: inbound connections to a local media listener (accept layer).
    Local,
}

/// What a filter matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpMatch {
    /// Remote IPv4 address under a mask (host byte order).
    RemoteV4 { addr: u32, mask: u32 },
    /// Remote IPv6 network (address bytes in network order, prefix length).
    RemoteV6 { addr: [u8; 16], prefix: u8 },
    /// IP protocol number (6 = TCP, 17 = UDP) and a port on the given side.
    ProtoPort {
        proto: u8,
        port: u16,
        side: PortSide,
    },
    /// Exact IPv4 endpoint (remote address /32 and remote port, any protocol): one account lane.
    LaneV4 { addr: u32, port: u16 },
    /// Exact IPv6 endpoint (remote address /128 and remote port, any protocol).
    LaneV6 { addr: [u8; 16], port: u16 },
    /// Any remote address in [`LAN_V4`] or [`LAN_V6`], whichever the layer's family is.
    Lan,
    /// Everything that leaves the machine (not loopback), optionally only one IP protocol.
    OffLoopback { proto: Option<u8> },
}

/// What a matching connection gets. Bypass planning only ever produces `Permit`; `Block` exists
/// for #8 Kill Switch and for the real-traffic smoke test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpAction {
    Permit,
    Block,
}

/// One filter to install. Pure data: built and tested on every platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilterSpec {
    /// Display name: `<ipplane tag>@<connect|accept>`.
    pub name: String,
    pub layer: WfpLayer,
    pub matcher: WfpMatch,
    /// `FWP_UINT8` weight inside the IppLane sublayer (0..=15, higher wins).
    pub weight: u8,
    pub action: WfpAction,
    /// Full paths of the only programs the filter applies to; empty = every program.
    pub apps: Vec<String>,
}

/// IPv4 ranges a guarded program may always reach directly: Tailscale, LAN, link-local and
/// local multicast (mDNS, SSDP), whatever `[bypass]` says.
pub const LAN_V4: [(u32, u8); 7] = [
    (0x6440_0000, 10), // 100.64.0.0/10
    (0x0A00_0000, 8),  // 10.0.0.0/8
    (0xAC10_0000, 12), // 172.16.0.0/12
    (0xC0A8_0000, 16), // 192.168.0.0/16
    (0xA9FE_0000, 16), // 169.254.0.0/16
    (0xE000_0000, 24), // 224.0.0.0/24
    (0xEFFF_0000, 16), // 239.255.0.0/16
];
/// IPv6 ranges a guarded program may always reach directly: unique local (Tailscale's
/// `fd7a:115c:a1e0::/48` included), link-local, link-local multicast.
pub const LAN_V6: [(u128, u8); 3] = [(0xfc00 << 112, 7), (0xfe80 << 112, 10), (0xff02 << 112, 16)];

/// Programs whose traffic must never be blocked by application: the Tailscale, streaming and
/// `IppLane` lanes.
const PROTECTED_APPS: [&str; 7] = [
    "tailscale",
    "obs64",
    "obs32",
    "obs-",
    "ffmpeg",
    "srt-",
    "ipplane",
];

/// Whether `path` names a program of the Tailscale, OBS/SRT or `IppLane` lanes.
#[must_use]
pub fn is_protected_app(path: &str) -> bool {
    let name = path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_lowercase();
    PROTECTED_APPS.iter().any(|p| name.starts_with(p))
}

fn weight_of(p: FilterPriority) -> u8 {
    match p {
        FilterPriority::Control => 15,
        FilterPriority::Media => 14,
        FilterPriority::Account => 8,
    }
}

pub(crate) fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

const V4_LAYERS: [WfpLayer; 2] = [WfpLayer::AuthConnectV4, WfpLayer::AuthRecvAcceptV4];
const V6_LAYERS: [WfpLayer; 2] = [WfpLayer::AuthConnectV6, WfpLayer::AuthRecvAcceptV6];
const ALL_LAYERS: [WfpLayer; 4] = [
    WfpLayer::AuthConnectV4,
    WfpLayer::AuthRecvAcceptV4,
    WfpLayer::AuthConnectV6,
    WfpLayer::AuthRecvAcceptV6,
];

/// PERMIT filters for the bypass set. IPv4 CIDRs go on the V4 connect/accept layers, IPv6 CIDRs
/// on the V6 layers, media ports on all four (accept layers match the local port). Ordered by
/// layer, then in [`plan_bypass_filters`](crate::win::filters::plan_bypass_filters) order.
#[must_use]
pub fn filter_specs(bypass: &BypassSet) -> Vec<WfpFilterSpec> {
    let ctl = FilterPriority::from_plane(Plane::Control);
    let media = FilterPriority::from_plane(Plane::Media);
    let mut rules: Vec<(String, WfpMatch, u8, &'static [WfpLayer])> = Vec::new();
    for c in bypass.cidrs() {
        let (matcher, layers): (WfpMatch, &'static [WfpLayer]) = match c.net {
            IpAddr::V4(v4) => {
                let mask = v4_mask(c.prefix);
                (
                    WfpMatch::RemoteV4 {
                        addr: u32::from(v4) & mask,
                        mask,
                    },
                    &V4_LAYERS,
                )
            }
            IpAddr::V6(v6) => (
                WfpMatch::RemoteV6 {
                    addr: v6.octets(),
                    prefix: c.prefix,
                },
                &V6_LAYERS,
            ),
        };
        rules.push((ctl.tag(&c.to_string()), matcher, weight_of(ctl), layers));
    }
    for (proto, name, ports) in [
        (17u8, "udp", bypass.media_udp_ports()),
        (6u8, "tcp", bypass.media_tcp_ports()),
    ] {
        for &port in ports {
            rules.push((
                media.tag(&format!("{name}-{port}")),
                WfpMatch::ProtoPort {
                    proto,
                    port,
                    side: PortSide::Remote,
                },
                weight_of(media),
                &ALL_LAYERS,
            ));
        }
    }
    let mut out = Vec::new();
    for layer in ALL_LAYERS {
        for (tag, matcher, weight, layers) in &rules {
            if !layers.contains(&layer) {
                continue;
            }
            // Inbound media arrives on our listening port, so accept layers match the local port.
            let matcher = match *matcher {
                WfpMatch::ProtoPort { proto, port, .. } if layer.is_accept() => {
                    WfpMatch::ProtoPort {
                        proto,
                        port,
                        side: PortSide::Local,
                    }
                }
                m => m,
            };
            out.push(WfpFilterSpec {
                name: format!("{tag}@{}", layer.suffix()),
                layer,
                matcher,
                weight: *weight,
                action: WfpAction::Permit,
                apps: Vec::new(),
            });
        }
    }
    out
}

/// Safety rail violated by a filter list; `install` refuses such lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailError {
    /// A PERMIT appears after a BLOCK: the bypass must be in place before anything is blocked.
    BlockBeforePermit,
    /// A BLOCK has no address-based (Control) PERMIT on its layer to protect Tailscale/LAN.
    NoControlPermit,
    /// A BLOCK is at least as heavy as the lightest PERMIT and could override the bypass.
    BlockOutranksPermit,
    /// A BLOCK of all outbound traffic that is not limited to named programs.
    BlockWithoutTarget,
    /// A BLOCK aimed at a Tailscale, OBS/SRT or `IppLane` program.
    ProtectedApp,
}

impl RailError {
    #[cfg_attr(not(windows), allow(dead_code))]
    fn op(self) -> &'static str {
        match self {
            Self::BlockBeforePermit => "rail: PERMIT must precede every BLOCK",
            Self::NoControlPermit => "rail: every BLOCK needs a Control PERMIT on its layer",
            Self::BlockOutranksPermit => "rail: BLOCK weight must be below every PERMIT",
            Self::BlockWithoutTarget => "rail: a wide BLOCK must name its programs",
            Self::ProtectedApp => {
                "rail: Tailscale, OBS/SRT and IppLane are never blocked by program"
            }
        }
    }
}

/// Check the kill-switch safety rails. A permit-only list is always fine.
///
/// # Errors
/// The first violated [`RailError`].
pub fn validate_rails(specs: &[WfpFilterSpec]) -> Result<(), RailError> {
    let Some(first_block) = specs.iter().position(|s| s.action == WfpAction::Block) else {
        return Ok(());
    };
    if specs[first_block..]
        .iter()
        .any(|s| s.action == WfpAction::Permit)
    {
        return Err(RailError::BlockBeforePermit);
    }
    let min_permit = specs
        .iter()
        .filter(|s| s.action == WfpAction::Permit)
        .map(|s| s.weight)
        .min();
    for b in specs.iter().filter(|s| s.action == WfpAction::Block) {
        if b.apps.is_empty() && matches!(b.matcher, WfpMatch::OffLoopback { .. }) {
            return Err(RailError::BlockWithoutTarget);
        }
        if b.apps.iter().any(|a| is_protected_app(a)) {
            return Err(RailError::ProtectedApp);
        }
        let covered = specs.iter().any(|p| {
            p.action == WfpAction::Permit
                && p.layer == b.layer
                && (p.apps.is_empty() || p.apps == b.apps)
                && matches!(
                    p.matcher,
                    WfpMatch::RemoteV4 { .. } | WfpMatch::RemoteV6 { .. } | WfpMatch::Lan
                )
        });
        if !covered {
            return Err(RailError::NoControlPermit);
        }
        if min_permit.is_some_and(|m| b.weight >= m) {
            return Err(RailError::BlockOutranksPermit);
        }
    }
    Ok(())
}

/// Bypass PERMITs first, then one outbound BLOCK per lane (V4 or V6 connect layer).
#[must_use]
pub fn kill_specs(bypass: &BypassSet, plan: &KillPlan) -> Vec<WfpFilterSpec> {
    fleet_specs(bypass, &[], &plan.blocks)
}

/// The whole filter set of a running fleet: PERMITs first (bypass, then the LAN of the guarded
/// programs `apps`), then the BLOCKs. A guarded program may not send UDP (QUIC, WebRTC, DNS) or
/// any IPv6 off the machine, except to the LAN and the bypass; its loopback traffic, and so
/// its local proxy port, is never touched. IPv4 TCP stays open: the check is per program, and
/// blocking it would cut the operator's ordinary browsing.
#[must_use]
pub fn fleet_specs(bypass: &BypassSet, apps: &[String], lanes: &[LaneBlock]) -> Vec<WfpFilterSpec> {
    let mut out = filter_specs(bypass);
    out.extend(guard_specs(apps));
    let acct = FilterPriority::Account;
    for b in lanes {
        let tag = acct.tag(&format!("kill-{}", b.account.0));
        let (layer, matcher) = match b.ip {
            IpAddr::V4(v4) => (
                WfpLayer::AuthConnectV4,
                WfpMatch::LaneV4 {
                    addr: u32::from(v4),
                    port: b.port,
                },
            ),
            IpAddr::V6(v6) => (
                WfpLayer::AuthConnectV6,
                WfpMatch::LaneV6 {
                    addr: v6.octets(),
                    port: b.port,
                },
            ),
        };
        out.push(WfpFilterSpec {
            name: format!("{tag}@{}", layer.suffix()),
            layer,
            matcher,
            weight: b.weight,
            action: WfpAction::Block,
            apps: Vec::new(),
        });
    }
    out
}

fn guard_specs(apps: &[String]) -> Vec<WfpFilterSpec> {
    if apps.is_empty() {
        return Vec::new();
    }
    let ctl = FilterPriority::Control;
    let acct = FilterPriority::Account;
    let spec = |tag: String, layer: WfpLayer, matcher, weight, action| WfpFilterSpec {
        name: format!("{tag}@{}", layer.suffix()),
        layer,
        matcher,
        weight,
        action,
        apps: apps.to_vec(),
    };
    let permits = ALL_LAYERS.map(|l| {
        spec(
            ctl.tag("leak-lan"),
            l,
            WfpMatch::Lan,
            weight_of(ctl),
            WfpAction::Permit,
        )
    });
    let blocks = [V4_LAYERS, V6_LAYERS].concat().into_iter().map(|l| {
        let proto = if l.is_v6() { None } else { Some(17) };
        spec(
            acct.tag("leak-direct"),
            l,
            WfpMatch::OffLoopback { proto },
            LANE_BLOCK_WEIGHT,
            WfpAction::Block,
        )
    });
    permits.into_iter().chain(blocks).collect()
}

/// The smallest change that turns the installed filters into the wanted ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    /// Ids of installed filters that are no longer wanted.
    pub delete: Vec<u64>,
    /// One entry per wanted filter: the id it already has, or `None` when it must be added.
    pub keep: Vec<Option<u64>>,
}

/// Compare `live` with `want`. Filters that stay are never touched, so blocking a lane leaves the
/// Tailscale, LAN and media PERMITs alone.
#[must_use]
pub fn plan_swap(live: &[(u64, WfpFilterSpec)], want: &[WfpFilterSpec]) -> Swap {
    let mut left: Vec<&(u64, WfpFilterSpec)> = live.iter().collect();
    let keep = want
        .iter()
        .map(|w| {
            let at = left.iter().position(|(_, have)| have == w)?;
            Some(left.remove(at).0)
        })
        .collect();
    Swap {
        delete: left.into_iter().map(|(id, _)| *id).collect(),
        keep,
    }
}

/// Recover the rule a filter name was built from; `None` for filters IppLane does not own.
#[must_use]
pub fn rule_of(name: &str) -> Option<RuleDescriptor> {
    let (tag, _) = name.rsplit_once('@')?;
    ["ipplane-ctl-", "ipplane-media-", "ipplane-acct-"]
        .iter()
        .find_map(|p| {
            tag.strip_prefix(p).map(|id| RuleDescriptor {
                id: id.to_owned(),
                tag: tag.to_owned(),
            })
        })
}

/// Rules behind a list of filter names, one per rule (layers collapsed), first-seen order.
#[must_use]
pub fn rules_from_names(names: &[String]) -> Vec<RuleDescriptor> {
    let mut out: Vec<RuleDescriptor> = Vec::new();
    for r in names.iter().filter_map(|n| rule_of(n)) {
        if !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

#[cfg(windows)]
pub use sys::{WfpBackend, WfpEngine, WfpError, WfpKill};

#[cfg(windows)]
#[allow(unsafe_code)] // the only FFI module; every block below carries `// SAFETY:`
mod sys {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use ipplane_domain::clock::Clock;
    use ipplane_domain::killswitch::DeadMan;

    use ipplane_domain::snapshot::{RuleDescriptor, Snapshot, SnapshotStore};
    use parking_lot::Mutex;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
        FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
        FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
        FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT8,
        FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
    };
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmProviderCreateEnumHandle0, FwpmProviderDestroyEnumHandle0, FwpmProviderEnum0,
        FwpmSubLayerCreateEnumHandle0, FwpmSubLayerDestroyEnumHandle0, FwpmSubLayerEnum0,
        FWPM_CONDITION_FLAGS, FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_DISABLED, FWPM_PROVIDER0,
        FWP_ACTION_CALLOUT_INSPECTION, FWP_ACTION_FLAG_CALLOUT, FWP_BYTE_ARRAY16_TYPE,
        FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_FLAGS_ANY_SET,
        FWP_MATCH_FLAGS_NONE_SET, FWP_MATCH_NOT_EQUAL, FWP_MATCH_RANGE, FWP_RANGE_TYPE, FWP_UINT32,
        FWP_UINT64, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
    };
    use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

    use super::{
        plan_swap, rules_from_names, v4_mask, validate_rails, PortSide, Swap, WfpAction,
        WfpFilterSpec, WfpLayer, WfpMatch, IPPLANE_SUBLAYER_GUID, IPPLANE_SUBLAYER_WEIGHT, LAN_V4,
        LAN_V6,
    };
    use crate::win::conflict::{
        complement, v4_range, v6_range, Cond, Field, FilterAction, InstalledFilter, Provider,
        Range, Sublayer, WfpState,
    };
    use crate::PlatformBackend;
    use std::sync::atomic::{AtomicBool, Ordering};

    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
    const FWP_E_NOT_FOUND: u32 = 0x8032_0008;
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

    /// A failed WFP call (with its Win32/WFP error code) or a refused operation (`code == 0`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WfpError {
        pub op: &'static str,
        pub code: u32,
    }

    fn refused(op: &'static str) -> WfpError {
        WfpError { op, code: 0 }
    }

    impl std::fmt::Display for WfpError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            if self.code == 0 {
                write!(f, "{} refused", self.op)
            } else {
                write!(f, "{} failed: 0x{:08X}", self.op, self.code)
            }
        }
    }

    impl std::error::Error for WfpError {}

    fn check(op: &'static str, code: u32) -> Result<(), WfpError> {
        if code == 0 {
            Ok(())
        } else {
            Err(WfpError { op, code })
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn sublayer_key() -> GUID {
        GUID::from_u128(IPPLANE_SUBLAYER_GUID)
    }

    /// Text of a WFP string; empty when null.
    fn text(p: PWSTR) -> String {
        if p.is_null() {
            return String::new();
        }
        // SAFETY: a non-null string from WFP is NUL-terminated UTF-16 and alive while its
        // enumeration page is.
        unsafe { p.to_string() }.unwrap_or_default()
    }

    fn guid_at(p: *const GUID) -> Option<u128> {
        // SAFETY: a provider key inside an enumerated object is null or points to a live GUID.
        unsafe { p.as_ref() }.map(GUID::to_u128)
    }

    fn layer_of(key: &GUID) -> Option<WfpLayer> {
        if *key == FWPM_LAYER_ALE_AUTH_CONNECT_V4 {
            Some(WfpLayer::AuthConnectV4)
        } else if *key == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 {
            Some(WfpLayer::AuthRecvAcceptV4)
        } else if *key == FWPM_LAYER_ALE_AUTH_CONNECT_V6 {
            Some(WfpLayer::AuthConnectV6)
        } else if *key == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 {
            Some(WfpLayer::AuthRecvAcceptV6)
        } else {
            None
        }
    }

    /// A plain number (port, protocol, IPv4/IPv6 address, weight); `None` for any other type.
    fn number(v: &FWP_VALUE0) -> Option<u128> {
        let u = &v.Anonymous;
        // SAFETY: the union member read is the one `type` names; the pointer members point to
        // values owned by the same enumeration page and are null-checked by `as_ref`.
        unsafe {
            match v.r#type {
                FWP_UINT8 => Some(u.uint8.into()),
                FWP_UINT16 => Some(u.uint16.into()),
                FWP_UINT32 => Some(u.uint32.into()),
                FWP_UINT64 => u.uint64.as_ref().map(|n| u128::from(*n)),
                FWP_BYTE_ARRAY16_TYPE => u
                    .byteArray16
                    .as_ref()
                    .map(|b| u128::from_be_bytes(b.byteArray16)),
                _ => None,
            }
        }
    }

    fn range_of(v: &FWP_CONDITION_VALUE0) -> Option<Range> {
        let u = &v.Anonymous;
        // SAFETY: the union member read is the one `type` names; its pointer refers to a value
        // owned by the same enumeration page and is null-checked by `as_ref`.
        unsafe {
            match v.r#type {
                FWP_V4_ADDR_MASK => u.v4AddrMask.as_ref().map(|a| v4_range(a.addr, a.mask)),
                FWP_V6_ADDR_MASK => u
                    .v6AddrMask
                    .as_ref()
                    .map(|a| v6_range(a.addr, a.prefixLength)),
                FWP_RANGE_TYPE => {
                    let r = u.rangeValue.as_ref()?;
                    Some((number(&r.valueLow)?, number(&r.valueHigh)?))
                }
                FWP_UINT8 => Some((u.uint8.into(), u.uint8.into())),
                FWP_UINT16 => Some((u.uint16.into(), u.uint16.into())),
                FWP_UINT32 => Some((u.uint32.into(), u.uint32.into())),
                FWP_BYTE_ARRAY16_TYPE => {
                    let n = u128::from_be_bytes(u.byteArray16.as_ref()?.byteArray16);
                    Some((n, n))
                }
                _ => None,
            }
        }
    }

    fn cond_of(c: &FWPM_FILTER_CONDITION0, layer: WfpLayer) -> Cond {
        if c.fieldKey == FWPM_CONDITION_FLAGS {
            if range_of(&c.conditionValue).map(|r| r.0)
                != Some(u128::from(FWP_CONDITION_FLAG_IS_LOOPBACK))
            {
                return Cond::Other;
            }
            return match c.matchType {
                FWP_MATCH_FLAGS_NONE_SET => Cond::NonLoopback,
                FWP_MATCH_FLAGS_ALL_SET | FWP_MATCH_FLAGS_ANY_SET => Cond::LoopbackOnly,
                _ => Cond::Other,
            };
        }
        let (field, max) = if c.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS {
            let max = if layer.is_v6() {
                u128::MAX
            } else {
                u32::MAX.into()
            };
            (Field::RemoteAddr, max)
        } else if c.fieldKey == FWPM_CONDITION_IP_PROTOCOL {
            (Field::Proto, u8::MAX.into())
        } else if c.fieldKey == FWPM_CONDITION_IP_REMOTE_PORT {
            (Field::RemotePort, u16::MAX.into())
        } else if c.fieldKey == FWPM_CONDITION_IP_LOCAL_PORT {
            (Field::LocalPort, u16::MAX.into())
        } else {
            return Cond::Other;
        };
        match (range_of(&c.conditionValue), c.matchType) {
            (Some(r), FWP_MATCH_EQUAL | FWP_MATCH_RANGE) => Cond::In(field, vec![r]),
            (Some(r), FWP_MATCH_NOT_EQUAL) => Cond::In(field, complement(vec![r], max)),
            _ => Cond::Other,
        }
    }

    /// Plain-data copy of an enumerated filter; `None` when it is irrelevant to the conflict
    /// check (other layers, disabled or boot-time only, or an action that never decides).
    fn installed_filter(f: &FWPM_FILTER0) -> Option<InstalledFilter> {
        let layer = layer_of(&f.layerKey)?;
        if f.flags.0 & (FWPM_FILTER_FLAG_BOOTTIME.0 | FWPM_FILTER_FLAG_DISABLED.0) != 0 {
            return None;
        }
        let action = match f.action.r#type {
            FWP_ACTION_PERMIT => FilterAction::Permit,
            FWP_ACTION_BLOCK => FilterAction::Block,
            t if t.0 & FWP_ACTION_FLAG_CALLOUT != 0 && t != FWP_ACTION_CALLOUT_INSPECTION => {
                FilterAction::Callout
            }
            _ => return None,
        };
        let conds = if f.filterCondition.is_null() {
            Vec::new()
        } else {
            // SAFETY: WFP reports `numFilterConditions` valid conditions at `filterCondition`,
            // alive as long as the enumeration page.
            unsafe { std::slice::from_raw_parts(f.filterCondition, f.numFilterConditions as usize) }
                .iter()
                .map(|c| cond_of(c, layer))
                .collect()
        };
        Some(InstalledFilter {
            id: f.filterId,
            name: text(f.displayData.name),
            layer,
            sublayer: f.subLayerKey.to_u128(),
            provider: guid_at(f.providerKey),
            action,
            weight: number(&f.effectiveWeight)
                .and_then(|w| u64::try_from(w).ok())
                .unwrap_or(0),
            conds,
        })
    }

    /// Walk a WFP enumeration page by page and call `each` on every object. `next` fills a page
    /// and its size; the page is freed here before the next one is fetched.
    fn walk<T>(
        op: &'static str,
        mut next: impl FnMut(&mut *mut *mut T, &mut u32) -> u32,
        mut each: impl FnMut(&T),
    ) -> Result<(), WfpError> {
        loop {
            let mut entries: *mut *mut T = std::ptr::null_mut();
            let mut n = 0u32;
            check(op, next(&mut entries, &mut n))?;
            for i in 0..n as usize {
                // SAFETY: WFP returned `n` valid object pointers in `entries`.
                each(unsafe { &**entries.add(i) });
            }
            if !entries.is_null() {
                let mut p = entries.cast::<c_void>();
                // SAFETY: `entries` was allocated by the enumeration and is freed exactly once.
                unsafe { FwpmFreeMemory0(&mut p) };
            }
            if n < PAGE {
                return Ok(());
            }
        }
    }

    const PAGE: u32 = 256;

    /// Open handle to the WFP engine; closing it (on drop) ends the session.
    ///
    /// Deliberately `Send` but not `Sync`: concurrent transactions on one session would
    /// interleave, so shared use must go through a `Mutex` (as [`WfpBackend`] does).
    pub struct WfpEngine {
        handle: HANDLE,
        dynamic: bool,
        installed: AtomicBool,
        /// WFP ids of the guarded programs. Kept, because a browser update may have its file
        /// missing for a moment, and that must not make a lane block fail.
        app_ids: RefCell<HashMap<String, Vec<u8>>>,
        /// What this session installed last, by filter id.
        live: RefCell<Vec<(u64, WfpFilterSpec)>>,
    }

    // SAFETY: a WFP engine handle is a process-wide RPC binding usable from any thread; moving the
    // owner to another thread is fine. Not `Sync`, so no two threads use it at once.
    unsafe impl Send for WfpEngine {}

    impl WfpEngine {
        fn open(flags: u32) -> Result<Self, WfpError> {
            let mut name = wide("IppLane control plane");
            let session = FWPM_SESSION0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                flags,
                ..Default::default()
            };
            let mut handle = HANDLE::default();
            // SAFETY: `session` and the `name` buffer it points to outlive the call; `handle` is a
            // valid out-pointer; a null server name means the local machine.
            let code = unsafe {
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_WINNT,
                    None,
                    Some(&session),
                    &mut handle,
                )
            };
            check("FwpmEngineOpen0", code)?;
            Ok(Self {
                handle,
                dynamic: flags & FWPM_SESSION_FLAG_DYNAMIC != 0,
                installed: AtomicBool::new(false),
                app_ids: RefCell::default(),
                live: RefCell::default(),
            })
        }

        /// Run `f` in one WFP transaction: everything it did takes effect at once, or, after any
        /// error (the commit included), nothing.
        fn transaction<T>(&self, f: impl FnOnce() -> Result<T, WfpError>) -> Result<T, WfpError> {
            // SAFETY: valid engine handle owned by `self`.
            check("FwpmTransactionBegin0", unsafe {
                FwpmTransactionBegin0(self.handle, 0)
            })?;
            let r = f().and_then(|v| {
                // SAFETY: valid engine handle with an open transaction.
                check("FwpmTransactionCommit0", unsafe {
                    FwpmTransactionCommit0(self.handle)
                })
                .map(|()| v)
            });
            if r.is_err() {
                // SAFETY: valid engine handle; aborting a transaction that a failed commit already
                // ended is a harmless error, and the original error is the one to report.
                let _ = unsafe { FwpmTransactionAbort0(self.handle) };
            }
            r
        }

        fn remember(&self, ids: &[u64], specs: &[WfpFilterSpec]) {
            *self.live.borrow_mut() = ids.iter().copied().zip(specs.iter().cloned()).collect();
        }

        /// Open a dynamic session: every object it creates is deleted when it closes or the
        /// process dies.
        ///
        /// # Errors
        /// [`WfpError`] if the Base Filtering Engine refuses the session (e.g. not elevated).
        pub fn open_dynamic() -> Result<Self, WfpError> {
            Self::open(FWPM_SESSION_FLAG_DYNAMIC)
        }

        /// Open a normal session, used only by emergency cleanup of leftovers.
        ///
        /// # Errors
        /// [`WfpError`] if the Base Filtering Engine refuses the session.
        pub fn open_static() -> Result<Self, WfpError> {
            Self::open(0)
        }

        /// Install `specs` in a new IppLane sublayer, atomically. The kill-switch rails
        /// ([`validate_rails`]) are enforced here, not left to callers. Allowed once
        /// per session, only on a dynamic session, and only while no other session owns the
        /// IppLane sublayer, so filters can never outlive their owner or be duplicated.
        ///
        /// # Errors
        /// [`WfpError`] (refused) on a static session, a rail violation, a second call, or when another session
        /// owns the sublayer; otherwise any WFP failure, after which the transaction is aborted.
        pub fn install(&self, specs: &[WfpFilterSpec]) -> Result<Vec<u64>, WfpError> {
            if !self.dynamic {
                return Err(refused("install on a static session"));
            }
            validate_rails(specs).map_err(|e| refused(e.op()))?;
            if self.installed.swap(true, Ordering::SeqCst) {
                return Err(refused("second install on the same session"));
            }
            let r: Result<Vec<u64>, WfpError> = self.transaction(|| {
                self.add_sublayer()?;
                specs.iter().map(|s| self.add_filter(s)).collect()
            });
            match &r {
                Ok(ids) => self.remember(ids, specs),
                Err(_) => self.installed.store(false, Ordering::SeqCst),
            }
            r
        }

        fn add_sublayer_code(&self) -> u32 {
            let mut sl_name = wide("IppLane bypass");
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: sublayer_key(),
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(sl_name.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                weight: IPPLANE_SUBLAYER_WEIGHT,
                ..Default::default()
            };
            // SAFETY: `sublayer` and its name buffer outlive the call; no security descriptor.
            unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, None) }
        }

        fn add_sublayer(&self) -> Result<(), WfpError> {
            let code = self.add_sublayer_code();
            if code == FWP_E_ALREADY_EXISTS {
                return Err(refused(
                    "install while another session owns the IppLane sublayer",
                ));
            }
            check("FwpmSubLayerAdd0", code)
        }

        /// Make sure the sublayer exists for a session that already owns it (an external cleanup
        /// may have deleted it under a running engine).
        fn ensure_sublayer(&self) -> Result<(), WfpError> {
            let code = self.add_sublayer_code();
            if code == FWP_E_ALREADY_EXISTS {
                return Ok(()); // this session owns it
            }
            check("FwpmSubLayerAdd0", code)
        }

        /// Make `specs` this session's IppLane filter set, in one transaction. Only the difference
        /// is written: a filter that stays keeps its id and is never touched, so blocking or
        /// releasing any number of lanes leaves the bypass PERMITs alone. If somebody else changed
        /// our filters meanwhile, the whole set is rebuilt. The first call creates the sublayer;
        /// it is refused on a static session, for a rail violation, or when another session owns
        /// the sublayer.
        ///
        /// # Errors
        /// [`WfpError`] (refused) as above, otherwise any WFP failure; the transaction is aborted
        /// and the previous filter set stays in force.
        pub fn replace(&self, specs: &[WfpFilterSpec]) -> Result<Vec<u64>, WfpError> {
            if !self.dynamic {
                return Err(refused("replace on a static session"));
            }
            validate_rails(specs).map_err(|e| refused(e.op()))?;
            let owner = self.installed.load(Ordering::SeqCst);
            let ids = self.transaction(|| self.replace_in_txn(specs, owner))?;
            self.installed.store(true, Ordering::SeqCst);
            self.remember(&ids, specs);
            Ok(ids)
        }

        fn replace_in_txn(
            &self,
            specs: &[WfpFilterSpec],
            owner: bool,
        ) -> Result<Vec<u64>, WfpError> {
            let swap = if owner {
                let mut found: Vec<u64> = self
                    .list_ipplane_filters()?
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect();
                let live = self.live.borrow();
                let mut ours: Vec<u64> = live.iter().map(|(id, _)| *id).collect();
                found.sort_unstable();
                ours.sort_unstable();
                self.ensure_sublayer()?;
                if found == ours {
                    plan_swap(&live, specs)
                } else {
                    Swap {
                        delete: found,
                        keep: vec![None; specs.len()],
                    }
                }
            } else {
                self.add_sublayer()?;
                plan_swap(&[], specs)
            };
            for id in swap.delete {
                // SAFETY: valid engine handle; `id` came from enumeration in this transaction.
                let code = unsafe { FwpmFilterDeleteById0(self.handle, id) };
                if code != FWP_E_NOT_FOUND {
                    check("FwpmFilterDeleteById0", code)?;
                }
            }
            specs
                .iter()
                .zip(swap.keep)
                .map(|(s, kept)| kept.map_or_else(|| self.add_filter(s), Ok))
                .collect()
        }

        /// The id WFP uses for the program at `path`; the file must exist the first time.
        fn app_id(&self, path: &str) -> Result<Vec<u8>, WfpError> {
            if let Some(id) = self.app_ids.borrow().get(path) {
                return Ok(id.clone());
            }
            let file = wide(path);
            let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            // SAFETY: `file` is NUL-terminated and outlives the call; `blob` is a valid out-pointer.
            check("FwpmGetAppIdFromFileName0", unsafe {
                FwpmGetAppIdFromFileName0(PCWSTR(file.as_ptr()), &mut blob)
            })?;
            // SAFETY: on success `blob` points to a blob whose `data` holds `size` bytes.
            let id = unsafe {
                let b = &*blob;
                std::slice::from_raw_parts(b.data, b.size as usize).to_vec()
            };
            let mut p = blob.cast::<c_void>();
            // SAFETY: allocated by the call above and freed exactly once.
            unsafe { FwpmFreeMemory0(&mut p) };
            self.app_ids
                .borrow_mut()
                .insert(path.to_owned(), id.clone());
            Ok(id)
        }

        fn add_filter(&self, spec: &WfpFilterSpec) -> Result<u64, WfpError> {
            // Several conditions on one field are OR-ed by WFP, different fields are AND-ed.
            let mut ids = spec
                .apps
                .iter()
                .map(|a| self.app_id(a))
                .collect::<Result<Vec<_>, _>>()?;
            let mut blobs: Vec<FWP_BYTE_BLOB> = ids
                .iter_mut()
                .map(|id| FWP_BYTE_BLOB {
                    size: u32::try_from(id.len()).expect("a program id is a short path"),
                    data: id.as_mut_ptr(),
                })
                .collect();
            let mut lan4 = LAN_V4.map(|(addr, p)| FWP_V4_ADDR_AND_MASK {
                addr,
                mask: v4_mask(p),
            });
            let mut lan6 = LAN_V6.map(|(addr, p)| FWP_V6_ADDR_AND_MASK {
                addr: addr.to_be_bytes(),
                prefixLength: p,
            });
            let mut name = wide(&spec.name);
            let mut addr_mask = match spec.matcher {
                WfpMatch::RemoteV4 { addr, mask } => FWP_V4_ADDR_AND_MASK { addr, mask },
                WfpMatch::LaneV4 { addr, .. } => FWP_V4_ADDR_AND_MASK {
                    addr,
                    mask: u32::MAX,
                },
                _ => FWP_V4_ADDR_AND_MASK { addr: 0, mask: 0 },
            };
            let mut addr6 = match spec.matcher {
                WfpMatch::RemoteV6 { addr, prefix } => FWP_V6_ADDR_AND_MASK {
                    addr,
                    prefixLength: prefix,
                },
                WfpMatch::LaneV6 { addr, .. } => FWP_V6_ADDR_AND_MASK {
                    addr,
                    prefixLength: 128,
                },
                _ => FWP_V6_ADDR_AND_MASK {
                    addr: [0; 16],
                    prefixLength: 0,
                },
            };
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = match spec.matcher {
                WfpMatch::RemoteV4 { .. } => {
                    vec![FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v4AddrMask: std::ptr::addr_of_mut!(addr_mask),
                            },
                        },
                    }]
                }
                WfpMatch::RemoteV6 { .. } => {
                    vec![FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: std::ptr::addr_of_mut!(addr6),
                            },
                        },
                    }]
                }
                WfpMatch::LaneV4 { port, .. } => vec![
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v4AddrMask: std::ptr::addr_of_mut!(addr_mask),
                            },
                        },
                    },
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT16,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                        },
                    },
                ],
                WfpMatch::LaneV6 { port, .. } => vec![
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: std::ptr::addr_of_mut!(addr6),
                            },
                        },
                    },
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT16,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                        },
                    },
                ],
                WfpMatch::ProtoPort { proto, port, side } => vec![
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                        },
                    },
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: match side {
                            PortSide::Remote => FWPM_CONDITION_IP_REMOTE_PORT,
                            PortSide::Local => FWPM_CONDITION_IP_LOCAL_PORT,
                        },
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT16,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                        },
                    },
                ],
                WfpMatch::Lan if spec.layer.is_v6() => lan6
                    .iter_mut()
                    .map(|a| FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: a },
                        },
                    })
                    .collect(),
                WfpMatch::Lan => lan4
                    .iter_mut()
                    .map(|a| FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: a },
                        },
                    })
                    .collect(),
                WfpMatch::OffLoopback { proto } => {
                    let mut v = vec![FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_FLAGS,
                        matchType: FWP_MATCH_FLAGS_NONE_SET,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                            },
                        },
                    }];
                    v.extend(proto.map(|p| FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: p },
                        },
                    }));
                    v
                }
            };
            conds.extend(blobs.iter_mut().map(|b| FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: b },
                },
            }));
            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                layerKey: match spec.layer {
                    WfpLayer::AuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    WfpLayer::AuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    WfpLayer::AuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    WfpLayer::AuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                },
                subLayerKey: sublayer_key(),
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: spec.weight },
                },
                numFilterConditions: u32::try_from(conds.len()).expect("a handful of conditions"),
                filterCondition: conds.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: match spec.action {
                        WfpAction::Permit => FWP_ACTION_PERMIT,
                        WfpAction::Block => FWP_ACTION_BLOCK,
                    },
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut id = 0u64;
            // SAFETY: `filter`, `conds`, `addr_mask`, `addr6`, `lan4`, `lan6`, `blobs`, `ids` and `name`
            // are all alive until after the call
            // and the pointers inside `filter` point into them; WFP copies what it keeps.
            let code = unsafe { FwpmFilterAdd0(self.handle, &filter, None, Some(&mut id)) };
            check("FwpmFilterAdd0", code)?;
            Ok(id)
        }

        /// `(filter id, display name)` of every filter in the IppLane sublayer.
        ///
        /// # Errors
        /// [`WfpError`] if enumeration fails.
        pub fn list_ipplane_filters(&self) -> Result<Vec<(u64, String)>, WfpError> {
            let mut enum_handle = HANDLE::default();
            // SAFETY: valid engine handle; no template means "all filters"; valid out-pointer.
            check("FwpmFilterCreateEnumHandle0", unsafe {
                FwpmFilterCreateEnumHandle0(self.handle, None, &mut enum_handle)
            })?;
            let mut out = Vec::new();
            let result = loop {
                let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                let mut n = 0u32;
                // SAFETY: valid engine and enum handles; WFP allocates `entries` (freed below).
                let code =
                    unsafe { FwpmFilterEnum0(self.handle, enum_handle, 256, &mut entries, &mut n) };
                if let Err(e) = check("FwpmFilterEnum0", code) {
                    break Err(e);
                }
                for i in 0..n as usize {
                    // SAFETY: WFP returned `n` valid filter pointers in `entries`.
                    let f = unsafe { &**entries.add(i) };
                    if f.subLayerKey == sublayer_key() {
                        let name = if f.displayData.name.is_null() {
                            String::new()
                        } else {
                            // SAFETY: a non-null display name from WFP is a NUL-terminated UTF-16 string.
                            unsafe { f.displayData.name.to_string() }.unwrap_or_default()
                        };
                        out.push((f.filterId, name));
                    }
                }
                if !entries.is_null() {
                    let mut p = entries.cast::<c_void>();
                    // SAFETY: `entries` was allocated by FwpmFilterEnum0 and is freed exactly once.
                    unsafe { FwpmFreeMemory0(&mut p) };
                }
                if n < 256 {
                    break Ok(());
                }
            };
            // SAFETY: valid engine and enum handles; destroyed exactly once.
            let _ = unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
            result.map(|()| out)
        }

        /// Providers, sublayers and the filters on the four ALE authorization layers, of every
        /// product on the machine. Read-only: input of the conflict check.
        ///
        /// # Errors
        /// [`WfpError`] if an enumeration fails (e.g. not elevated).
        pub fn read_state(&self) -> Result<WfpState, WfpError> {
            let h = self.handle;
            let mut st = WfpState::default();
            let mut e = HANDLE::default();

            // SAFETY: valid engine handle; no template means "everything"; valid out-pointer.
            check("FwpmProviderCreateEnumHandle0", unsafe {
                FwpmProviderCreateEnumHandle0(h, None, &mut e)
            })?;
            let r = walk(
                "FwpmProviderEnum0",
                // SAFETY: valid engine and enum handles and out-pointers.
                |page, n| unsafe { FwpmProviderEnum0(h, e, PAGE, page, n) },
                |p: &FWPM_PROVIDER0| {
                    st.providers.push(Provider {
                        key: p.providerKey.to_u128(),
                        name: text(p.displayData.name),
                        service: text(p.serviceName),
                    });
                },
            );
            // SAFETY: valid engine and enum handles; destroyed exactly once.
            let _ = unsafe { FwpmProviderDestroyEnumHandle0(h, e) };
            r?;

            // SAFETY: valid engine handle; no template means "everything"; valid out-pointer.
            check("FwpmSubLayerCreateEnumHandle0", unsafe {
                FwpmSubLayerCreateEnumHandle0(h, None, &mut e)
            })?;
            let r = walk(
                "FwpmSubLayerEnum0",
                // SAFETY: valid engine and enum handles and out-pointers.
                |page, n| unsafe { FwpmSubLayerEnum0(h, e, PAGE, page, n) },
                |s: &FWPM_SUBLAYER0| {
                    st.sublayers.push(Sublayer {
                        key: s.subLayerKey.to_u128(),
                        name: text(s.displayData.name),
                        weight: s.weight,
                    });
                },
            );
            // SAFETY: valid engine and enum handles; destroyed exactly once.
            let _ = unsafe { FwpmSubLayerDestroyEnumHandle0(h, e) };
            r?;

            // SAFETY: valid engine handle; no template means "everything"; valid out-pointer.
            check("FwpmFilterCreateEnumHandle0", unsafe {
                FwpmFilterCreateEnumHandle0(h, None, &mut e)
            })?;
            let r = walk(
                "FwpmFilterEnum0",
                // SAFETY: valid engine and enum handles and out-pointers.
                |page, n| unsafe { FwpmFilterEnum0(h, e, PAGE, page, n) },
                |f: &FWPM_FILTER0| st.filters.extend(installed_filter(f)),
            );
            // SAFETY: valid engine and enum handles; destroyed exactly once.
            let _ = unsafe { FwpmFilterDestroyEnumHandle0(h, e) };
            r?;
            Ok(st)
        }

        /// Delete every filter in the IppLane sublayer and the sublayer itself; returns how many
        /// filters were deleted. Emergency path for leftovers; dynamic sessions never need it.
        ///
        /// # Errors
        /// [`WfpError`] if enumeration or deletion fails.
        pub fn remove_all_ipplane(&self) -> Result<usize, WfpError> {
            let n = self.transaction(|| self.remove_all_txn())?;
            self.installed.store(false, Ordering::SeqCst);
            self.live.borrow_mut().clear();
            Ok(n)
        }

        fn remove_all_txn(&self) -> Result<usize, WfpError> {
            let filters = self.list_ipplane_filters()?;
            let mut removed = 0;
            for (id, _) in &filters {
                // SAFETY: valid engine handle; `id` came from enumeration.
                let code = unsafe { FwpmFilterDeleteById0(self.handle, *id) };
                if code != FWP_E_NOT_FOUND {
                    check("FwpmFilterDeleteById0", code)?;
                    removed += 1;
                }
            }
            let key = sublayer_key();
            // SAFETY: valid engine handle; `key` lives for the call.
            let code = unsafe { FwpmSubLayerDeleteByKey0(self.handle, &key) };
            if code != FWP_E_SUBLAYER_NOT_FOUND {
                check("FwpmSubLayerDeleteByKey0", code)?;
            }
            Ok(removed)
        }
    }

    impl Drop for WfpEngine {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by `open` and is closed exactly once, here.
            let _ = unsafe { FwpmEngineClose0(self.handle) };
        }
    }

    /// An armed kill switch: rail-checked filters installed in a dynamic session, guarded by a
    /// dead-man lease. A watchdog thread removes every IppLane filter once heartbeats stop for the
    /// TTL (retrying until removal succeeds), and dropping the value closes the session, which
    /// Windows answers by deleting whatever is left. A frozen control plane cannot strand a block.
    pub struct WfpKill {
        engine: Arc<Mutex<WfpEngine>>,
        deadman: Arc<Mutex<DeadMan>>,
        clock: Arc<dyn Clock>,
        stop: Arc<AtomicBool>,
        watchdog: Option<JoinHandle<()>>,
    }

    impl WfpKill {
        /// Install `specs` on `engine` (rails enforced) and start the dead-man countdown.
        ///
        /// # Errors
        /// [`WfpError`] if `ttl_ms` is zero, the rails refuse the list, or any WFP call fails
        /// (nothing is left installed in that case).
        pub fn arm(
            engine: WfpEngine,
            specs: &[WfpFilterSpec],
            ttl_ms: u64,
            clock: Arc<dyn Clock>,
        ) -> Result<Self, WfpError> {
            if ttl_ms == 0 {
                return Err(refused("dead-man TTL must be greater than zero"));
            }
            engine.install(specs)?;
            let mut dm = DeadMan::new(ttl_ms);
            dm.arm(clock.now_unix_ms());
            let engine = Arc::new(Mutex::new(engine));
            let deadman = Arc::new(Mutex::new(dm));
            let stop = Arc::new(AtomicBool::new(false));
            let watchdog = {
                let (engine, deadman, clock, stop) =
                    (engine.clone(), deadman.clone(), clock.clone(), stop.clone());
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(100));
                        // Lock order is always engine -> deadman, and the lock is held across
                        // check, remove and disarm so `update` cannot interleave (review C1).
                        let eng = engine.lock();
                        let expired = deadman.lock().is_expired(clock.now_unix_ms());
                        if expired && eng.remove_all_ipplane().is_ok() {
                            deadman.lock().disarm();
                        }
                    }
                })
            };
            Ok(Self {
                engine,
                deadman,
                clock,
                stop,
                watchdog: Some(watchdog),
            })
        }

        /// Atomically swap the installed filter set (rails enforced) and restart the countdown.
        ///
        /// # Errors
        /// [`WfpError`] from [`WfpEngine::replace`]; the previous set stays in force.
        pub fn update(&self, specs: &[WfpFilterSpec]) -> Result<(), WfpError> {
            let eng = self.engine.lock();
            eng.replace(specs)?;
            self.deadman.lock().arm(self.clock.now_unix_ms());
            drop(eng);
            Ok(())
        }

        /// Renew the lease.
        pub fn heartbeat(&self) {
            self.deadman.lock().heartbeat(self.clock.now_unix_ms());
        }

        /// Whether the blocks are still armed (false after expiry or [`disarm`](Self::disarm)).
        #[must_use]
        pub fn is_armed(&self) -> bool {
            self.deadman.lock().is_armed()
        }

        /// Remove every IppLane filter now.
        ///
        /// # Errors
        /// [`WfpError`] if removal fails; the switch stays armed and the watchdog keeps retrying
        /// only after expiry, so callers should retry or drop the value.
        pub fn disarm(&self) -> Result<usize, WfpError> {
            let eng = self.engine.lock();
            let n = eng.remove_all_ipplane()?;
            self.deadman.lock().disarm();
            drop(eng);
            Ok(n)
        }
    }

    impl Drop for WfpKill {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(h) = self.watchdog.take() {
                let _ = h.join();
            }
            // `engine` drops after this: closing the dynamic session removes any remaining filters.
        }
    }

    /// [`PlatformBackend`] over a live WFP engine.
    pub struct WfpBackend {
        engine: Mutex<WfpEngine>,
    }

    impl WfpBackend {
        /// Backend owning `engine` (normally a dynamic session). Enumeration is sorted by tag.
        #[must_use]
        pub fn new(engine: WfpEngine) -> Self {
            Self {
                engine: Mutex::new(engine),
            }
        }

        /// Install filters through the owned engine.
        ///
        /// # Errors
        /// [`WfpError`] from [`WfpEngine::install`].
        pub fn install(&self, specs: &[WfpFilterSpec]) -> Result<Vec<u64>, WfpError> {
            self.engine.lock().install(specs)
        }

        fn rules(&self) -> Result<Vec<RuleDescriptor>, String> {
            let names: Vec<String> = self
                .engine
                .lock()
                .list_ipplane_filters()
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(_, n)| n)
                .collect();
            // WFP enumerates in its own (layer/weight) order; sort so callers get a stable list.
            let mut rules = rules_from_names(&names);
            rules.sort_by(|a, b| a.tag.cmp(&b.tag));
            Ok(rules)
        }
    }

    impl PlatformBackend for WfpBackend {
        fn enumerate_tagged(&self, prefix: &str) -> Result<Vec<RuleDescriptor>, String> {
            Ok(self
                .rules()?
                .into_iter()
                .filter(|r| r.tag.starts_with(prefix))
                .collect())
        }

        fn verify_clean(&self, baseline_hash: [u8; 32]) -> Result<bool, String> {
            let snap = Snapshot {
                version: 0,
                hash: [0; 32],
                rules: self.rules()?,
            };
            Ok(SnapshotStore.compute_hash(&snap) == baseline_hash)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipplane_domain::quarantine::BypassSet;

    fn bypass() -> BypassSet {
        BypassSet::from_policy(
            &["100.64.0.0/10".into(), "10.0.0.0/8".into()],
            &[9000],
            &[1935],
        )
        .unwrap()
    }

    #[test]
    fn layers_per_rule_by_family() {
        // Two v4 CIDRs on 2 layers each, plus two media ports (udp, tcp) on all 4 layers.
        let specs = filter_specs(&bypass());
        assert_eq!(specs.len(), 2 * 2 + 2 * 4);
        let on = |l: WfpLayer| specs.iter().filter(|s| s.layer == l).count();
        assert_eq!(on(WfpLayer::AuthConnectV4), 4);
        assert_eq!(on(WfpLayer::AuthRecvAcceptV4), 4);
        assert_eq!(on(WfpLayer::AuthConnectV6), 2);
        assert_eq!(on(WfpLayer::AuthRecvAcceptV6), 2);
    }

    #[test]
    fn cidr_becomes_addr_and_mask() {
        let s = &filter_specs(&bypass())[0];
        assert_eq!(s.name, "ipplane-ctl-100.64.0.0/10@connect");
        assert_eq!(
            s.matcher,
            WfpMatch::RemoteV4 {
                addr: 0x6440_0000,
                mask: 0xFFC0_0000
            }
        );
    }

    #[test]
    fn media_ports_become_proto_and_port() {
        let specs = filter_specs(&bypass());
        let udp = specs
            .iter()
            .find(|s| s.name == "ipplane-media-udp-9000@connect")
            .unwrap();
        assert_eq!(
            udp.matcher,
            WfpMatch::ProtoPort {
                proto: 17,
                port: 9000,
                side: PortSide::Remote
            }
        );
        let tcp = specs
            .iter()
            .find(|s| s.name == "ipplane-media-tcp-1935@accept")
            .unwrap();
        assert_eq!(
            tcp.matcher,
            WfpMatch::ProtoPort {
                proto: 6,
                port: 1935,
                side: PortSide::Local
            }
        );
    }

    #[test]
    fn control_outranks_media() {
        let specs = filter_specs(&bypass());
        let ctl = specs
            .iter()
            .find(|s| s.name.starts_with("ipplane-ctl-"))
            .unwrap();
        let media = specs
            .iter()
            .find(|s| s.name.starts_with("ipplane-media-"))
            .unwrap();
        assert!(ctl.weight > media.weight);
        assert!(specs.iter().all(|s| s.weight <= 15));
    }

    #[test]
    fn every_filter_name_is_ipplane_tagged() {
        assert!(filter_specs(&bypass())
            .iter()
            .all(|s| s.name.starts_with(ipplane_domain::sweep::TAG_PREFIX)));
    }

    #[test]
    fn rule_of_inverts_filter_name() {
        let r = rule_of("ipplane-ctl-10.0.0.0/8@accept").unwrap();
        assert_eq!(
            (r.id.as_str(), r.tag.as_str()),
            ("10.0.0.0/8", "ipplane-ctl-10.0.0.0/8")
        );
        let r = rule_of("ipplane-media-udp-9000@connect").unwrap();
        assert_eq!(
            (r.id.as_str(), r.tag.as_str()),
            ("udp-9000", "ipplane-media-udp-9000")
        );
        assert!(rule_of("Windows Defender rule").is_none());
    }

    #[test]
    fn rules_from_names_dedupes_layers() {
        let names: Vec<String> = filter_specs(&bypass())
            .into_iter()
            .map(|s| s.name)
            .collect();
        let rules = rules_from_names(&names);
        assert_eq!(rules, crate::win::filters::plan_bypass_filters(&bypass()));
    }

    #[test]
    fn sublayer_guid_is_fixed() {
        assert_eq!(
            IPPLANE_SUBLAYER_GUID,
            0x6c1b_2f0e_7a44_4f3e_9d2a_1f3b_5e8c_9a01
        );
    }

    fn bypass_v6() -> BypassSet {
        BypassSet::from_policy(
            &["10.0.0.0/8".into(), "fd7a:115c:a1e0::/48".into()],
            &[9000],
            &[],
        )
        .unwrap()
    }

    #[test]
    fn v6_cidr_uses_v6_layers_only() {
        let specs = filter_specs(&bypass_v6());
        let v6: Vec<_> = specs
            .iter()
            .filter(|s| s.name.starts_with("ipplane-ctl-fd7a"))
            .collect();
        assert_eq!(v6.len(), 2);
        assert!(v6.iter().all(|s| matches!(
            s.layer,
            WfpLayer::AuthConnectV6 | WfpLayer::AuthRecvAcceptV6
        )));
        let mut want = [0u8; 16];
        want[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
        assert_eq!(
            v6[0].matcher,
            WfpMatch::RemoteV6 {
                addr: want,
                prefix: 48
            }
        );
        let v4: Vec<_> = specs
            .iter()
            .filter(|s| s.name.starts_with("ipplane-ctl-10."))
            .collect();
        assert!(v4.iter().all(|s| matches!(
            s.layer,
            WfpLayer::AuthConnectV4 | WfpLayer::AuthRecvAcceptV4
        )));
    }

    #[test]
    fn media_ports_cover_v4_and_v6() {
        let specs = filter_specs(&bypass_v6());
        let media: Vec<_> = specs
            .iter()
            .filter(|s| s.name.starts_with("ipplane-media-udp-9000"))
            .collect();
        assert_eq!(media.len(), 4);
        let names: Vec<_> = media.iter().map(|s| s.name.as_str()).collect();
        for n in ["@connect", "@accept", "@connect6", "@accept6"] {
            assert!(names.iter().any(|x| x.ends_with(n)), "{n} in {names:?}");
        }
    }

    #[test]
    fn rules_from_names_collapse_v6_layers() {
        let names: Vec<String> = filter_specs(&bypass_v6())
            .into_iter()
            .map(|s| s.name)
            .collect();
        let mut got = rules_from_names(&names);
        let mut want = crate::win::filters::plan_bypass_filters(&bypass_v6());
        got.sort_by(|a, b| a.tag.cmp(&b.tag));
        want.sort_by(|a, b| a.tag.cmp(&b.tag));
        assert_eq!(got, want);
    }

    #[test]
    fn bypass_specs_are_all_permit() {
        assert!(filter_specs(&bypass_v6())
            .iter()
            .all(|s| s.action == WfpAction::Permit));
    }

    #[test]
    fn permit_outweighs_account_block() {
        // #8 relies on this: Account-plane blocks must sit below every bypass PERMIT.
        let max_block = weight_of(FilterPriority::Account);
        assert!(filter_specs(&bypass_v6())
            .iter()
            .all(|s| s.weight > max_block));
    }

    fn lane_plan() -> ipplane_domain::killswitch::KillPlan {
        use ipplane_domain::accounts_loader::AccountId;
        use ipplane_domain::killswitch::{KillPlan, LaneBlock, LANE_BLOCK_WEIGHT};
        KillPlan {
            blocks: vec![
                LaneBlock {
                    account: AccountId("a".into()),
                    ip: "203.0.113.7".parse().unwrap(),
                    port: 1080,
                    weight: LANE_BLOCK_WEIGHT,
                    locked: false,
                },
                LaneBlock {
                    account: AccountId("b".into()),
                    ip: "2001:db8::1".parse().unwrap(),
                    port: 1080,
                    weight: LANE_BLOCK_WEIGHT,
                    locked: false,
                },
            ],
            ttl_ms: 30_000,
        }
    }

    #[test]
    fn kill_specs_put_every_permit_before_every_block() {
        let specs = kill_specs(&bypass_v6(), &lane_plan());
        let first_block = specs
            .iter()
            .position(|s| s.action == WfpAction::Block)
            .unwrap();
        assert!(specs[..first_block]
            .iter()
            .all(|s| s.action == WfpAction::Permit));
        assert!(specs[first_block..]
            .iter()
            .all(|s| s.action == WfpAction::Block));
        assert_eq!(
            specs
                .iter()
                .filter(|s| s.action == WfpAction::Block)
                .count(),
            2
        );
    }

    #[test]
    fn kill_specs_block_on_connect_layer_of_the_right_family() {
        let specs = kill_specs(&bypass_v6(), &lane_plan());
        let b4 = specs
            .iter()
            .find(|s| s.name == "ipplane-acct-kill-a@connect")
            .unwrap();
        assert_eq!(b4.layer, WfpLayer::AuthConnectV4);
        assert_eq!(
            b4.matcher,
            WfpMatch::LaneV4 {
                addr: 0xCB00_7107,
                port: 1080
            }
        );
        let b6 = specs
            .iter()
            .find(|s| s.name == "ipplane-acct-kill-b@connect6")
            .unwrap();
        assert_eq!(b6.layer, WfpLayer::AuthConnectV6);
        assert!(matches!(b6.matcher, WfpMatch::LaneV6 { port: 1080, .. }));
        assert!(specs
            .iter()
            .filter(|s| s.action == WfpAction::Block)
            .all(|s| s.weight < 8));
    }

    fn numbered(specs: &[WfpFilterSpec]) -> Vec<(u64, WfpFilterSpec)> {
        (1..).zip(specs.iter().cloned()).collect()
    }

    #[test]
    fn a_swap_touches_only_the_lanes_that_change() {
        let bypass = bypass_v6();
        let blocks = lane_plan().blocks;
        let (one, all) = (
            fleet_specs(&bypass, &[], &blocks[..1]),
            fleet_specs(&bypass, &[], &blocks),
        );
        assert!(all.len() > one.len(), "the plan has several lanes");

        let up = plan_swap(&numbered(&one), &all);
        assert!(
            up.delete.is_empty(),
            "nothing goes away when lanes are added"
        );
        let added = up.keep.iter().filter(|k| k.is_none()).count();
        assert_eq!(added, all.len() - one.len());

        let down = plan_swap(&numbered(&all), &one);
        assert!(down.keep.iter().all(Option::is_some), "nothing is re-added");
        assert_eq!(down.delete.len(), all.len() - one.len());
        for id in down.delete {
            assert_eq!(all[id as usize - 1].action, WfpAction::Block);
        }

        let same = plan_swap(&numbered(&all), &all);
        assert!(same.delete.is_empty() && same.keep.iter().all(Option::is_some));
    }

    #[test]
    fn a_swap_counts_equal_filters_one_by_one() {
        let f = filter_specs(&bypass_v6())[0].clone();
        let two = [f.clone(), f.clone()];
        let s = plan_swap(&numbered(&two), std::slice::from_ref(&f));
        assert_eq!((s.delete, s.keep), (vec![2], vec![Some(1)]));
        let s = plan_swap(&numbered(&[f]), &two);
        assert_eq!((s.delete, s.keep), (vec![], vec![Some(1), None]));
    }

    #[test]
    fn kill_specs_pass_the_rails() {
        assert_eq!(
            validate_rails(&kill_specs(&bypass_v6(), &lane_plan())),
            Ok(())
        );
        assert_eq!(validate_rails(&filter_specs(&bypass_v6())), Ok(()));
    }

    #[test]
    fn rails_reject_block_before_permit() {
        let mut specs = kill_specs(&bypass_v6(), &lane_plan());
        let first_block = specs
            .iter()
            .position(|s| s.action == WfpAction::Block)
            .unwrap();
        specs.rotate_left(first_block);
        assert_eq!(validate_rails(&specs), Err(RailError::BlockBeforePermit));
    }

    #[test]
    fn rails_reject_block_without_covering_control_permit() {
        let only_blocks: Vec<_> = kill_specs(&bypass_v6(), &lane_plan())
            .into_iter()
            .filter(|s| s.action == WfpAction::Block)
            .collect();
        assert_eq!(
            validate_rails(&only_blocks),
            Err(RailError::NoControlPermit)
        );
        // v4-only bypass cannot cover a v6 block.
        let v4_only = BypassSet::from_policy(&["10.0.0.0/8".into()], &[], &[]).unwrap();
        assert_eq!(
            validate_rails(&kill_specs(&v4_only, &lane_plan())),
            Err(RailError::NoControlPermit)
        );
    }

    #[test]
    fn rails_reject_block_outranking_a_permit() {
        let mut specs = kill_specs(&bypass_v6(), &lane_plan());
        for s in specs.iter_mut().filter(|s| s.action == WfpAction::Block) {
            s.weight = 15;
        }
        assert_eq!(validate_rails(&specs), Err(RailError::BlockOutranksPermit));
    }

    // ---------- leak guard (per program) ----------

    const CHROME: &str = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";

    fn guarded() -> Vec<WfpFilterSpec> {
        fleet_specs(&bypass_v6(), &[CHROME.into()], &lane_plan().blocks)
    }

    #[test]
    fn a_guarded_browser_loses_udp_on_v4_and_everything_on_v6() {
        let blocks: Vec<(WfpLayer, WfpMatch)> = guarded()
            .into_iter()
            .filter(|s| s.action == WfpAction::Block && !s.apps.is_empty())
            .map(|s| (s.layer, s.matcher))
            .collect();
        let udp = WfpMatch::OffLoopback { proto: Some(17) };
        let all = WfpMatch::OffLoopback { proto: None };
        assert_eq!(
            blocks,
            [
                (WfpLayer::AuthConnectV4, udp),
                (WfpLayer::AuthRecvAcceptV4, udp),
                (WfpLayer::AuthConnectV6, all),
                (WfpLayer::AuthRecvAcceptV6, all),
            ]
        );
    }

    #[test]
    fn the_guard_only_ever_names_the_given_programs_and_keeps_their_lan() {
        let specs = guarded();
        assert_eq!(validate_rails(&specs), Ok(()));
        for b in specs
            .iter()
            .filter(|s| matches!(s.matcher, WfpMatch::OffLoopback { .. }))
        {
            assert_eq!(b.apps, [CHROME]);
            assert!(b.weight < 8);
            assert!(
                specs.iter().any(|p| p.action == WfpAction::Permit
                    && p.layer == b.layer
                    && p.matcher == WfpMatch::Lan
                    && p.apps == b.apps),
                "LAN stays open on {:?}",
                b.layer
            );
        }
        // the lane kill still applies to every program, the engine included
        assert!(specs
            .iter()
            .filter(|s| matches!(s.matcher, WfpMatch::LaneV4 { .. } | WfpMatch::LaneV6 { .. }))
            .all(|s| s.apps.is_empty()));
    }

    #[test]
    fn no_guarded_program_means_no_guard_filter() {
        assert_eq!(
            fleet_specs(&bypass_v6(), &[], &[]),
            filter_specs(&bypass_v6())
        );
    }

    #[test]
    fn lan_ranges_cover_tailscale_and_private_networks_and_no_public_address() {
        let v4 = |ip: &str| {
            let ip = u32::from(ip.parse::<std::net::Ipv4Addr>().unwrap());
            LAN_V4.iter().any(|(a, p)| ip & v4_mask(*p) == *a)
        };
        for lan in [
            "100.64.0.1",
            "100.127.255.254",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.1",
            "192.168.1.9",
            "169.254.1.1",
            "224.0.0.251",
            "239.255.255.250",
        ] {
            assert!(v4(lan), "{lan}");
        }
        for public in [
            "8.8.8.8",
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "74.125.250.129",
        ] {
            assert!(!v4(public), "{public}");
        }
        let v6 = |ip: &str| {
            let ip = u128::from(ip.parse::<std::net::Ipv6Addr>().unwrap());
            LAN_V6
                .iter()
                .any(|(a, p)| ip & (u128::MAX << (128 - u32::from(*p))) == *a)
        };
        for lan in ["fd7a:115c:a1e0::1", "fe80::1", "ff02::fb"] {
            assert!(v6(lan), "{lan}");
        }
        for public in ["2001:4860:4860::8888", "2606:4700::1111", "ff0e::1"] {
            assert!(!v6(public), "{public}");
        }
    }

    #[test]
    fn rails_refuse_a_wide_block_for_every_program_or_for_a_protected_one() {
        let with_apps = |apps: Vec<String>| {
            let mut specs = guarded();
            for s in &mut specs {
                if matches!(s.matcher, WfpMatch::OffLoopback { .. }) {
                    s.apps.clone_from(&apps);
                }
            }
            validate_rails(&specs)
        };
        assert_eq!(with_apps(vec![]), Err(RailError::BlockWithoutTarget));
        for app in [
            "C:\\Program Files\\Tailscale\\tailscaled.exe",
            "C:\\Program Files\\obs-studio\\bin\\64bit\\OBS64.exe",
            "D:/tools/ffmpeg.exe",
            "D:/tools/srt-live-transmit.exe",
            "ipplane.exe",
        ] {
            assert_eq!(
                with_apps(vec![CHROME.into(), app.into()]),
                Err(RailError::ProtectedApp),
                "{app}"
            );
        }
        assert!(!is_protected_app(CHROME));
    }

    #[test]
    fn a_permit_for_another_program_does_not_cover_a_block() {
        let mut specs: Vec<WfpFilterSpec> = guard_specs(&[CHROME.into()]);
        assert!(!specs.is_empty());
        assert_eq!(validate_rails(&specs), Ok(()));
        for s in specs.iter_mut().filter(|s| s.action == WfpAction::Permit) {
            s.apps = vec!["C:/other.exe".into()];
        }
        assert_eq!(validate_rails(&specs), Err(RailError::NoControlPermit));
    }
}
