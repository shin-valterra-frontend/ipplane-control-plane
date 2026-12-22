//! WFP (Windows Filtering Platform) backend for the bypass plane (Wave 2, step 2).
//!
//! Safety model: only PERMIT filters are installed, inside a *dynamic* WFP session, so they can
//! never cut connectivity and Windows removes them when the session handle closes (also on crash).

use std::net::IpAddr;

use ipplane_domain::quarantine::{BypassSet, Plane};
use ipplane_domain::snapshot::RuleDescriptor;

use crate::win::filters::FilterPriority;

/// Fixed GUID of the IppLane sublayer; every IppLane filter lives here.
pub const IPPLANE_SUBLAYER_GUID: u128 = 0x6c1b_2f0e_7a44_4f3e_9d2a_1f3b_5e8c_9a01;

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
    fn is_accept(self) -> bool {
        matches!(self, Self::AuthRecvAcceptV4 | Self::AuthRecvAcceptV6)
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
}

fn weight_of(p: FilterPriority) -> u8 {
    match p {
        FilterPriority::Control => 15,
        FilterPriority::Media => 14,
        FilterPriority::Account => 8,
    }
}

fn v4_mask(prefix: u8) -> u32 {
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
            });
        }
    }
    out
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
pub use sys::{WfpBackend, WfpEngine, WfpError};

#[cfg(windows)]
#[allow(unsafe_code)] // the only FFI module; every block below carries `// SAFETY:`
mod sys {
    use std::ffi::c_void;

    use ipplane_domain::snapshot::{RuleDescriptor, Snapshot, SnapshotStore};
    use parking_lot::Mutex;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
        FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
        FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0,
        FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_IP_LOCAL_PORT,
        FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
        FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
        FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT8,
        FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
    };
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
    };
    use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

    use super::{
        rules_from_names, PortSide, WfpAction, WfpFilterSpec, WfpLayer, WfpMatch,
        IPPLANE_SUBLAYER_GUID,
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

    /// Open handle to the WFP engine; closing it (on drop) ends the session.
    ///
    /// Deliberately `Send` but not `Sync`: concurrent transactions on one session would
    /// interleave, so shared use must go through a `Mutex` (as [`WfpBackend`] does).
    pub struct WfpEngine {
        handle: HANDLE,
        dynamic: bool,
        installed: AtomicBool,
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
            })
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

        /// Install `specs` in a new IppLane sublayer, atomically. Allowed once
        /// per session, only on a dynamic session, and only while no other session owns the
        /// IppLane sublayer, so filters can never outlive their owner or be duplicated.
        ///
        /// # Errors
        /// [`WfpError`] (refused) on a static session, on a second call, or when another session
        /// owns the sublayer; otherwise any WFP failure, after which the transaction is aborted.
        pub fn install(&self, specs: &[WfpFilterSpec]) -> Result<Vec<u64>, WfpError> {
            if !self.dynamic {
                return Err(refused("install on a static session"));
            }
            if self.installed.swap(true, Ordering::SeqCst) {
                return Err(refused("second install on the same session"));
            }
            let r = self.install_txn(specs);
            if r.is_err() {
                self.installed.store(false, Ordering::SeqCst);
            }
            r
        }

        fn install_txn(&self, specs: &[WfpFilterSpec]) -> Result<Vec<u64>, WfpError> {
            // SAFETY: valid engine handle owned by `self`.
            check("FwpmTransactionBegin0", unsafe {
                FwpmTransactionBegin0(self.handle, 0)
            })?;
            match self.install_in_txn(specs) {
                Ok(ids) => {
                    // SAFETY: valid engine handle with an open transaction.
                    check("FwpmTransactionCommit0", unsafe {
                        FwpmTransactionCommit0(self.handle)
                    })?;
                    Ok(ids)
                }
                Err(e) => {
                    // SAFETY: valid engine handle with an open transaction; abort result is
                    // irrelevant because the original error is reported.
                    let _ = unsafe { FwpmTransactionAbort0(self.handle) };
                    Err(e)
                }
            }
        }

        fn install_in_txn(&self, specs: &[WfpFilterSpec]) -> Result<Vec<u64>, WfpError> {
            let mut sl_name = wide("IppLane bypass");
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: sublayer_key(),
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(sl_name.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                weight: 0x8000,
                ..Default::default()
            };
            // SAFETY: `sublayer` and its name buffer outlive the call; no security descriptor.
            let code = unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, None) };
            if code == FWP_E_ALREADY_EXISTS {
                return Err(refused(
                    "install while another session owns the IppLane sublayer",
                ));
            }
            check("FwpmSubLayerAdd0", code)?;
            specs.iter().map(|s| self.add_filter(s)).collect()
        }

        fn add_filter(&self, spec: &WfpFilterSpec) -> Result<u64, WfpError> {
            let mut name = wide(&spec.name);
            let mut addr_mask = match spec.matcher {
                WfpMatch::RemoteV4 { addr, mask } => FWP_V4_ADDR_AND_MASK { addr, mask },
                _ => FWP_V4_ADDR_AND_MASK { addr: 0, mask: 0 },
            };
            let mut addr6 = match spec.matcher {
                WfpMatch::RemoteV6 { addr, prefix } => FWP_V6_ADDR_AND_MASK {
                    addr,
                    prefixLength: prefix,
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
            };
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
                numFilterConditions: u32::try_from(conds.len()).expect("1 or 2 conditions"),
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
            // SAFETY: `filter`, `conds`, `addr_mask`, `addr6` and `name` are all alive until after the call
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

        /// Delete every filter in the IppLane sublayer and the sublayer itself; returns how many
        /// filters were deleted. Emergency path for leftovers; dynamic sessions never need it.
        ///
        /// # Errors
        /// [`WfpError`] if enumeration or deletion fails.
        pub fn remove_all_ipplane(&self) -> Result<usize, WfpError> {
            // SAFETY: valid engine handle owned by `self`.
            check("FwpmTransactionBegin0", unsafe {
                FwpmTransactionBegin0(self.handle, 0)
            })?;
            match self.remove_all_txn() {
                Ok(n) => {
                    // SAFETY: valid engine handle with an open transaction.
                    check("FwpmTransactionCommit0", unsafe {
                        FwpmTransactionCommit0(self.handle)
                    })?;
                    Ok(n)
                }
                Err(e) => {
                    // SAFETY: valid engine handle with an open transaction; the original error wins.
                    let _ = unsafe { FwpmTransactionAbort0(self.handle) };
                    Err(e)
                }
            }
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
}
