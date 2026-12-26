//! WFP conflict check: can a filter owned by another product (`ExpressVPN` Network Lock,
//! `Tailscale`, Windows Firewall, ...) override `IppLane`'s soft PERMITs?
//!
//! Pure analysis over plain data, so it is built and tested on every platform; the read-only
//! enumeration that feeds it is `WfpEngine::read_state` in [`crate::win::wfp`].
//!
//! Arbitration rule this encodes: inside one sublayer the heaviest matching filter wins, but
//! *across* sublayers a BLOCK beats a PERMIT whatever the sublayer weights. `IppLane` PERMITs do
//! not set `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`, so any other sublayer's BLOCK wins.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::win::wfp::{
    v4_mask, PortSide, WfpAction, WfpFilterSpec, WfpLayer, WfpMatch, IPPLANE_SUBLAYER_GUID,
    IPPLANE_SUBLAYER_WEIGHT, LAN_V4, LAN_V6,
};

/// Inclusive range over addresses, ports or protocol numbers.
pub type Range = (u128, u128);

/// Connection property a condition can restrict and this check understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    RemoteAddr,
    Proto,
    RemotePort,
    LocalPort,
}

const FIELDS: [Field; 4] = [
    Field::RemoteAddr,
    Field::Proto,
    Field::RemotePort,
    Field::LocalPort,
];

/// One filter condition, reduced to what the check can reason about. Conditions on the same
/// field are OR-ed, different fields are AND-ed (WFP semantics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    /// The field must fall in one of the ranges.
    In(Field, Vec<Range>),
    /// Matches only non-loopback traffic; always true for the ranges `IppLane` protects.
    NonLoopback,
    /// Matches only loopback traffic; never true for the ranges `IppLane` protects.
    LoopbackOnly,
    /// Anything else (application, user, interface, ...): cannot be evaluated offline.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Permit,
    Block,
    /// A driver decides at run time.
    Callout,
}

/// A filter installed on one of the four ALE authorization layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledFilter {
    pub id: u64,
    pub name: String,
    pub layer: WfpLayer,
    pub sublayer: u128,
    pub provider: Option<u128>,
    pub action: FilterAction,
    /// Effective weight inside its sublayer.
    pub weight: u64,
    pub conds: Vec<Cond>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sublayer {
    pub key: u128,
    pub name: String,
    pub weight: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub key: u128,
    pub name: String,
    pub service: String,
}

/// Everything the check reads from WFP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WfpState {
    pub providers: Vec<Provider>,
    pub sublayers: Vec<Sublayer>,
    pub filters: Vec<InstalledFilter>,
}

/// Overall result and severity of a finding, mildest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
}

impl Verdict {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }

    /// Process exit code (1 is kept for "could not check").
    #[must_use]
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Pass => 0,
            Self::Warn => 2,
            Self::Fail => 3,
        }
    }
}

/// Who installed a filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Owner {
    ExpressVpn,
    Tailscale,
    Windows,
    Other,
}

impl Owner {
    fn label(self) -> &'static str {
        match self {
            Self::ExpressVpn => "ExpressVPN / Network Lock",
            Self::Tailscale => "Tailscale",
            Self::Windows => "Windows Firewall",
            Self::Other => "phần mềm khác",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::ExpressVpn => {
                "tắt Network Lock, hoặc bật cho phép mạng LAN và cho Tailscale/OBS đi ngoài VPN \
                 (split tunneling) trong ExpressVPN, rồi chạy lại kiểm tra"
            }
            Self::Tailscale => {
                "nếu đang dùng exit node: bật \"Allow local network access\" \
                 (tailscale set --exit-node-allow-lan-access=true) hoặc bỏ exit node"
            }
            Self::Windows => {
                "sửa hoặc tắt luật chặn chiều đi đó trong Windows Defender Firewall (wf.msc); \
                 thêm luật Allow không thắng được luật Block"
            }
            Self::Other => "tắt hoặc thêm ngoại lệ trong phần mềm sở hữu filter này",
        }
    }
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub verdict: Verdict,
    pub text: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
}

// Fixed GUIDs from fwpmu.h: the firewall components that ship with Windows.
const WINDOWS_PROVIDERS: [u128; 6] = [
    0xdecc_16ca_3f33_4346_be1e_8fb4_ae0f_3d62, // MPSSVC_WF
    0x4b15_3735_1049_4480_aab4_d1b9_bdc0_3710, // MPSSVC_WSH
    0x3cc2_631f_2d5d_43a0_b174_6148_37d8_63a1, // MPSSVC_APP_ISOLATION
    0xa902_96f7_46b8_4457_8f84_b05e_05d3_c622, // MPSSVC_EDP
    0xd071_8ff9_44da_4f50_9dc2_c963_a424_7613, // MPSSVC_TENANT_RESTRICTIONS
    0x10ad_9216_ccde_456c_8b16_e9f0_4e60_a90b, // IKEEXT
];
const WINDOWS_SUBLAYERS: [u128; 6] = [
    0xb3cd_d441_af90_41ba_a745_7c60_08ff_2300, // MPSSVC_WSH
    0xb3cd_d441_af90_41ba_a745_7c60_08ff_2301, // MPSSVC_WF
    0xb3cd_d441_af90_41ba_a745_7c60_08ff_2302, // MPSSVC_QUARANTINE
    0xffe2_21c3_92a8_4564_a59f_dafb_7075_6020, // MPSSVC_APP_ISOLATION
    0x09a4_7e38_fa97_471b_b123_18bc_d7e6_5071, // MPSSVC_EDP
    0x1ec6_c7e1_fdd9_478a_b55f_ff8b_a1d2_c17d, // MPSSVC_TENANT_RESTRICTIONS
];

fn vendor_of(text: &str) -> Option<Owner> {
    let t = text.to_lowercase();
    if ["expressvpn", "express vpn", "network lock", "networklock"]
        .iter()
        .any(|k| t.contains(k))
    {
        Some(Owner::ExpressVpn)
    } else if t.contains("tailscale") {
        Some(Owner::Tailscale)
    } else {
        None
    }
}

fn normalize(mut r: Vec<Range>) -> Vec<Range> {
    r.sort_unstable();
    let mut out: Vec<Range> = Vec::new();
    for (lo, hi) in r {
        match out.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    out
}

fn field_max(field: Field, layer: WfpLayer) -> u128 {
    match field {
        Field::RemoteAddr if layer.is_v6() => u128::MAX,
        Field::RemoteAddr => u128::from(u32::MAX),
        Field::Proto => u128::from(u8::MAX),
        Field::RemotePort | Field::LocalPort => u128::from(u16::MAX),
    }
}

/// Everything in the field's value space that is outside `r` (for NOT EQUAL conditions).
#[must_use]
pub fn complement(r: Vec<Range>, max: u128) -> Vec<Range> {
    let mut out = Vec::new();
    let mut next = 0u128;
    for (lo, hi) in normalize(r) {
        if lo > next {
            out.push((next, lo - 1));
        }
        if hi >= max {
            return out;
        }
        next = hi + 1;
    }
    out.push((next, max));
    out
}

/// Range of an IPv4 address and mask (host byte order).
#[must_use]
pub fn v4_range(addr: u32, mask: u32) -> Range {
    let lo = addr & mask;
    (u128::from(lo), u128::from(lo | !mask))
}

/// Range of an IPv6 network.
#[must_use]
pub fn v6_range(addr: [u8; 16], prefix: u8) -> Range {
    let mask = match prefix {
        0 => 0,
        p => u128::MAX << (128 - u32::from(p.min(128))),
    };
    let lo = u128::from_be_bytes(addr) & mask;
    (lo, lo | !mask)
}

/// Allowed values per field; `None` = unrestricted.
type Dims = [Option<Vec<Range>>; 4];

fn dims_of(layer: WfpLayer, conds: &[Cond]) -> Dims {
    FIELDS.map(|field| {
        let mut all = Vec::new();
        let mut restricted = false;
        for c in conds {
            if let Cond::In(f, r) = c {
                if *f == field {
                    restricted = true;
                    all.extend_from_slice(r);
                }
            }
        }
        let all = normalize(all);
        (restricted && all != [(0, field_max(field, layer))]).then_some(all)
    })
}

fn spec_conds(spec: &WfpFilterSpec) -> Vec<Cond> {
    let one = |f, v: u128| Cond::In(f, vec![(v, v)]);
    match spec.matcher {
        WfpMatch::RemoteV4 { addr, mask } => {
            vec![Cond::In(Field::RemoteAddr, vec![v4_range(addr, mask)])]
        }
        WfpMatch::RemoteV6 { addr, prefix } => {
            vec![Cond::In(Field::RemoteAddr, vec![v6_range(addr, prefix)])]
        }
        WfpMatch::ProtoPort { proto, port, side } => vec![
            one(Field::Proto, proto.into()),
            one(
                match side {
                    PortSide::Remote => Field::RemotePort,
                    PortSide::Local => Field::LocalPort,
                },
                port.into(),
            ),
        ],
        WfpMatch::LaneV4 { addr, port } => vec![
            one(Field::RemoteAddr, addr.into()),
            one(Field::RemotePort, port.into()),
        ],
        WfpMatch::LaneV6 { addr, port } => vec![
            one(Field::RemoteAddr, u128::from_be_bytes(addr)),
            one(Field::RemotePort, port.into()),
        ],
        WfpMatch::Lan if spec.layer.is_v6() => vec![Cond::In(
            Field::RemoteAddr,
            LAN_V6
                .iter()
                .map(|(a, p)| v6_range(a.to_be_bytes(), *p))
                .collect(),
        )],
        WfpMatch::Lan => vec![Cond::In(
            Field::RemoteAddr,
            LAN_V4
                .iter()
                .map(|(a, p)| v4_range(*a, v4_mask(*p)))
                .collect(),
        )],
        WfpMatch::OffLoopback { proto } => {
            let mut v = vec![Cond::NonLoopback];
            v.extend(proto.map(|p| one(Field::Proto, p.into())));
            v
        }
    }
}

fn intersect(a: &[Range], b: &[Range]) -> Vec<Range> {
    let mut out = Vec::new();
    for &(al, ah) in a {
        for &(bl, bh) in b {
            if al <= bh && bl <= ah {
                out.push((al.max(bl), ah.min(bh)));
            }
        }
    }
    normalize(out)
}

/// Traffic matched by both; `None` when there is none.
fn overlap(a: &Dims, b: &Dims) -> Option<Dims> {
    let mut out: Dims = [const { None }; 4];
    for i in 0..4 {
        out[i] = match (&a[i], &b[i]) {
            (Some(x), Some(y)) => {
                let both = intersect(x, y);
                if both.is_empty() {
                    return None;
                }
                Some(both)
            }
            (Some(x), None) | (None, Some(x)) => Some(x.clone()),
            (None, None) => None,
        };
    }
    Some(out)
}

fn contains(outer: &Dims, inner: &Dims) -> bool {
    outer.iter().zip(inner).all(|(o, i)| match (o, i) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(o), Some(i)) => intersect(o, i) == *i,
    })
}

/// How much of an `IppLane` PERMIT a foreign filter hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hit {
    /// Only a slice: extra port/address restriction, or a condition we cannot evaluate.
    Partial,
    /// Whole addresses or the whole media port are cut, whatever the application.
    Total,
}

struct Prepared<'a> {
    f: &'a InstalledFilter,
    dims: Dims,
    opaque: bool,
}

fn hit(b: &Prepared<'_>, permit: &Dims) -> Option<(Hit, Dims)> {
    let addr = Field::RemoteAddr as usize;
    if permit[addr].is_none() && b.dims[addr].is_some() {
        // Media PERMITs apply to any address; blocking some public host is not a conflict, and
        // blocking a protected range already shows up on that range's own PERMIT.
        return None;
    }
    let shared = overlap(&b.dims, permit)?;
    // A protocol-only restriction ("all TCP") still counts as total: it cuts whole addresses.
    let narrower = [Field::RemotePort, Field::LocalPort]
        .into_iter()
        .any(|f| b.dims[f as usize].is_some() && permit[f as usize].is_none());
    let h = if b.opaque || narrower {
        Hit::Partial
    } else {
        Hit::Total
    };
    Some((h, shared))
}

/// Provider, service and sublayer names around a filter.
struct Names<'a> {
    providers: BTreeMap<u128, &'a Provider>,
    sublayers: BTreeMap<u128, &'a Sublayer>,
    /// Weight of the `IppLane` sublayer. Windows keeps weights unique and moves a new sublayer to
    /// the next free value (0x8001, ...), so the installed weight wins over the requested one.
    own_weight: u16,
}

impl Names<'_> {
    fn owner(&self, f: &InstalledFilter) -> Owner {
        let provider = f.provider.and_then(|k| self.providers.get(&k));
        let sub = self.sublayers.get(&f.sublayer);
        let texts = [
            provider.map_or("", |p| &p.name),
            provider.map_or("", |p| &p.service),
            sub.map_or("", |s| &s.name),
            &f.name,
        ];
        if f.provider.is_some_and(|p| WINDOWS_PROVIDERS.contains(&p)) {
            // User firewall rules may be *named* after a VPN; the provider key is authoritative.
            return Owner::Windows;
        }
        if let Some(v) = texts.iter().find_map(|t| vendor_of(t)) {
            return v;
        }
        if f.provider.is_none() && WINDOWS_SUBLAYERS.contains(&f.sublayer) {
            return Owner::Windows;
        }
        Owner::Other
    }

    fn describe(&self, f: &InstalledFilter) -> String {
        let provider = f
            .provider
            .and_then(|k| self.providers.get(&k))
            .map_or("không khai báo", |p| p.name.as_str());
        match self.sublayers.get(&f.sublayer) {
            Some(s) => format!(
                "provider \"{provider}\", sublayer \"{}\" trọng số 0x{:04X} ({} IppLane)",
                s.name,
                s.weight,
                match s.weight.cmp(&self.own_weight) {
                    std::cmp::Ordering::Greater => "đứng trước",
                    std::cmp::Ordering::Equal => "ngang",
                    std::cmp::Ordering::Less => "đứng sau",
                }
            ),
            None => format!("provider \"{provider}\", sublayer {:032x}", f.sublayer),
        }
    }
}

#[derive(Default)]
struct Group {
    description: String,
    filters: BTreeSet<(u64, String)>,
    permits: BTreeSet<String>,
}

const MAX_NAMES: usize = 5;

fn sample(items: impl ExactSizeIterator<Item = String>) -> String {
    let n = items.len();
    let mut s = items.take(MAX_NAMES).collect::<Vec<_>>().join(", ");
    if n > MAX_NAMES {
        let _ = write!(s, " (và {} mục nữa)", n - MAX_NAMES);
    }
    s
}

const CLEANUP: &str = "ipplane-diag --wfp-cleanup --force";

/// State of `IppLane`'s own sublayer compared with the PERMITs `expected` from the policy.
fn own_state(state: &WfpState, expected: &[WfpFilterSpec]) -> Finding {
    let sub = state
        .sublayers
        .iter()
        .find(|s| s.key == IPPLANE_SUBLAYER_GUID);
    let own: Vec<&InstalledFilter> = state
        .filters
        .iter()
        .filter(|f| f.sublayer == IPPLANE_SUBLAYER_GUID)
        .collect();
    let Some(sub) = sub else {
        return Finding {
            verdict: Verdict::Pass,
            text: "IppLane chưa chạy (không có sublayer): kết quả dưới đây là dự báo khi bật"
                .into(),
            hint: None,
        };
    };
    let missing: Vec<String> = expected
        .iter()
        .filter(|s| s.action == WfpAction::Permit)
        .filter(|s| {
            !own.iter()
                .any(|f| f.action == FilterAction::Permit && f.layer == s.layer && f.name == s.name)
        })
        .map(|s| s.name.clone())
        .collect();
    if !missing.is_empty() {
        let text = format!(
            "sublayer IppLane thiếu {} PERMIT so với policy: {}",
            missing.len(),
            sample(missing.into_iter())
        );
        return Finding {
            verdict: Verdict::Warn,
            text,
            hint: Some(format!("tắt IppLane, chạy `{CLEANUP}`, rồi bật lại")),
        };
    }
    let blocks = own
        .iter()
        .filter(|f| f.action == FilterAction::Block)
        .count();
    Finding {
        verdict: Verdict::Pass,
        text: format!(
            "sublayer IppLane có đủ PERMIT ({} filter, trong đó {blocks} BLOCK khóa làn hoặc chống rò rỉ), \
             trọng số thật 0x{:04X}",
            own.len(),
            sub.weight
        ),
        hint: Some(format!(
            "nếu IppLane đã tắt thì đây là filter sót: chạy `{CLEANUP}`"
        )),
    }
}

/// Which vendors are visible in WFP at all, with or without conflicts.
fn vendor_presence(state: &WfpState, names: &Names<'_>) -> Vec<Finding> {
    [Owner::ExpressVpn, Owner::Tailscale]
        .into_iter()
        .map(|v| {
            let registered = state
                .providers
                .iter()
                .any(|p| vendor_of(&p.name).or_else(|| vendor_of(&p.service)) == Some(v))
                || state
                    .sublayers
                    .iter()
                    .any(|s| vendor_of(&s.name) == Some(v));
            let mine = |a| {
                state
                    .filters
                    .iter()
                    .filter(|f| f.action == a && names.owner(f) == v)
                    .count()
            };
            let (p, b, c) = (
                mine(FilterAction::Permit),
                mine(FilterAction::Block),
                mine(FilterAction::Callout),
            );
            let text = if registered || p + b + c > 0 {
                format!(
                    "{}: có trong WFP, {p} PERMIT, {b} BLOCK, {c} callout ở lớp ALE",
                    v.label()
                )
            } else {
                format!("{}: không thấy trong WFP", v.label())
            };
            Finding {
                verdict: Verdict::Pass,
                text,
                hint: None,
            }
        })
        .collect()
}

/// Compare every foreign filter with the PERMITs `IppLane` installs (`expected`, from
/// [`filter_specs`](crate::win::wfp::filter_specs)).
#[must_use]
pub fn analyze(state: &WfpState, expected: &[WfpFilterSpec]) -> Report {
    let names = Names {
        providers: state.providers.iter().map(|p| (p.key, p)).collect(),
        sublayers: state.sublayers.iter().map(|s| (s.key, s)).collect(),
        own_weight: state
            .sublayers
            .iter()
            .find(|s| s.key == IPPLANE_SUBLAYER_GUID)
            .map_or(IPPLANE_SUBLAYER_WEIGHT, |s| s.weight),
    };
    let foreign: Vec<Prepared<'_>> = state
        .filters
        .iter()
        .filter(|f| f.sublayer != IPPLANE_SUBLAYER_GUID && !f.conds.contains(&Cond::LoopbackOnly))
        .map(|f| Prepared {
            f,
            dims: dims_of(f.layer, &f.conds),
            opaque: f.conds.contains(&Cond::Other),
        })
        .collect();
    let mut groups: BTreeMap<(std::cmp::Reverse<Verdict>, Owner, u128, bool), Group> =
        BTreeMap::new();
    let mut windows_routine: BTreeSet<u64> = BTreeSet::new();
    let mut other_callouts: BTreeSet<u64> = BTreeSet::new();
    for spec in expected.iter().filter(|s| s.action == WfpAction::Permit) {
        let permit = dims_of(spec.layer, &spec_conds(spec));
        for b in foreign.iter().filter(|p| p.f.layer == spec.layer) {
            if b.f.action == FilterAction::Permit {
                continue;
            }
            let Some((h, shared)) = hit(b, &permit) else {
                continue;
            };
            // A heavier PERMIT of the same sublayer that surely matches all of it wins first.
            let shadowed = foreign.iter().any(|p| {
                p.f.action == FilterAction::Permit
                    && !p.opaque
                    && p.f.layer == b.f.layer
                    && p.f.sublayer == b.f.sublayer
                    && p.f.weight > b.f.weight
                    && contains(&p.dims, &shared)
            });
            if shadowed {
                continue;
            }
            let owner = names.owner(b.f);
            let callout = b.f.action == FilterAction::Callout;
            if owner == Owner::Windows && (callout || h == Hit::Partial || spec.layer.is_accept()) {
                // Every Windows PC has these: service hardening and "block inbound by default".
                windows_routine.insert(b.f.id);
                continue;
            }
            if callout && owner == Owner::Other {
                other_callouts.insert(b.f.id);
                continue;
            }
            let verdict = if h == Hit::Total && !callout {
                Verdict::Fail
            } else {
                Verdict::Warn
            };
            let g = groups
                .entry((std::cmp::Reverse(verdict), owner, b.f.sublayer, callout))
                .or_default();
            if g.description.is_empty() {
                g.description = names.describe(b.f);
            }
            g.filters.insert((b.f.id, b.f.name.clone()));
            g.permits.insert(spec.name.clone());
        }
    }

    let mut findings = vec![own_state(state, expected)];
    findings.extend(vendor_presence(state, &names));
    for ((std::cmp::Reverse(verdict), owner, _, callout), g) in groups {
        let what = match (verdict, callout) {
            (_, true) => "callout (driver tự quyết lúc chạy, không đoán được) chạm",
            (Verdict::Fail, _) => "BLOCK đè PERMIT mềm của IppLane:",
            _ => "BLOCK có điều kiện (ứng dụng, cổng, card mạng...) có thể đè một phần",
        };
        let filters = sample(g.filters.iter().map(|(id, n)| format!("#{id} \"{n}\"")));
        findings.push(Finding {
            verdict,
            text: format!(
                "{}: {what} {}. {}. Filter: {filters}",
                owner.label(),
                sample(g.permits.into_iter()),
                g.description,
            ),
            hint: Some(format!(
                "{}. `{CLEANUP}` chỉ xóa filter của IppLane, không gỡ được filter này",
                owner.hint()
            )),
        });
    }
    if !windows_routine.is_empty() {
        findings.push(Finding {
            verdict: Verdict::Pass,
            text: format!(
                "Windows Firewall: {} filter chặn mặc định/theo ứng dụng. Bình thường, nhưng \
                 OBS/SRT nhận kết nối đến vẫn cần luật Allow Inbound của Windows",
                windows_routine.len()
            ),
            hint: None,
        });
    }
    if !other_callouts.is_empty() {
        findings.push(Finding {
            verdict: Verdict::Pass,
            text: format!(
                "{} callout của phần mềm khác (thường là antivirus): không đánh giá được từ xa",
                other_callouts.len()
            ),
            hint: None,
        });
    }
    let verdict = findings
        .iter()
        .map(|f| f.verdict)
        .max()
        .unwrap_or(Verdict::Pass);
    Report { verdict, findings }
}

impl Report {
    /// Text for the terminal; the last line is `KẾT QUẢ WFP: PASS|WARN|FAIL`.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for f in &self.findings {
            let tag = match f.verdict {
                Verdict::Pass => "INFO",
                v => v.label(),
            };
            let _ = writeln!(out, "[{tag}] {}", f.text);
            if let Some(h) = &f.hint {
                let _ = writeln!(out, "       -> {h}");
            }
        }
        let why = match self.verdict {
            Verdict::Pass => "không thấy BLOCK nào đè PERMIT của IppLane",
            Verdict::Warn => "có điểm cần xem, chưa chắc bị chặn",
            Verdict::Fail => "có BLOCK chắc chắn đè PERMIT của IppLane",
        };
        let _ = writeln!(out, "KẾT QUẢ WFP: {} ({why})", self.verdict.label());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win::wfp::filter_specs;
    use ipplane_domain::quarantine::BypassSet;

    const VPN_SUB: u128 = 0x11;
    const VPN: u128 = 0x22;
    const TS_SUB: u128 = 0x33;
    const WF: u128 = WINDOWS_PROVIDERS[0];
    const WF_SUB: u128 = WINDOWS_SUBLAYERS[1];

    fn expected() -> Vec<WfpFilterSpec> {
        filter_specs(
            &BypassSet::from_policy(
                &[
                    "100.64.0.0/10".into(),
                    "192.168.0.0/16".into(),
                    "fd7a:115c:a1e0::/48".into(),
                ],
                &[9000],
                &[1935],
            )
            .unwrap(),
        )
    }

    fn filter(id: u64, action: FilterAction, conds: Vec<Cond>) -> InstalledFilter {
        InstalledFilter {
            id,
            name: format!("f{id}"),
            layer: WfpLayer::AuthConnectV4,
            sublayer: VPN_SUB,
            provider: Some(VPN),
            action,
            weight: id,
            conds,
        }
    }

    fn state(filters: Vec<InstalledFilter>) -> WfpState {
        WfpState {
            providers: vec![Provider {
                key: VPN,
                name: "ExpressVPN".into(),
                service: String::new(),
            }],
            sublayers: vec![
                Sublayer {
                    key: VPN_SUB,
                    name: "Network Lock".into(),
                    weight: 0xFFFF,
                },
                Sublayer {
                    key: TS_SUB,
                    name: "Tailscale permissive and blocking filters".into(),
                    weight: 0xFFFF,
                },
                Sublayer {
                    key: WF_SUB,
                    name: "Windows Firewall".into(),
                    weight: 0x2000,
                },
            ],
            filters,
        }
    }

    fn check(filters: Vec<InstalledFilter>) -> Report {
        analyze(&state(filters), &expected())
    }

    fn addr(a: [u8; 4], prefix: u32) -> Cond {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Cond::In(
            Field::RemoteAddr,
            vec![v4_range(u32::from_be_bytes(a), mask)],
        )
    }

    #[test]
    fn clean_machine_passes_and_says_ipplane_is_not_running() {
        let r = check(vec![]);
        assert_eq!(r.verdict, Verdict::Pass);
        let t = r.render();
        assert!(t.contains("IppLane chưa chạy"), "{t}");
        assert!(t.trim_end().lines().last().unwrap().contains("PASS"), "{t}");
    }

    #[test]
    fn network_lock_catch_all_block_fails_and_names_the_owner() {
        let r = check(vec![filter(1, FilterAction::Block, vec![])]);
        assert_eq!(r.verdict, Verdict::Fail);
        let t = r.render();
        assert!(t.contains("[FAIL] ExpressVPN / Network Lock"), "{t}");
        assert!(t.contains("ipplane-ctl-100.64.0.0/10@connect"), "{t}");
        assert!(t.contains("đứng trước IppLane"), "{t}");
        assert!(t.contains("không gỡ được filter này"), "{t}");
    }

    #[test]
    fn a_lighter_sublayer_block_still_fails_because_permits_are_soft() {
        let mut s = state(vec![filter(1, FilterAction::Block, vec![])]);
        s.sublayers[0].weight = 1;
        let r = analyze(&s, &expected());
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.render().contains("đứng sau IppLane"));
    }

    #[test]
    fn block_all_written_as_halves_or_non_loopback_or_not_equal_is_still_total() {
        for conds in [
            vec![addr([0, 0, 0, 0], 1), addr([128, 0, 0, 0], 1)],
            vec![Cond::NonLoopback],
            vec![Cond::In(
                Field::RemoteAddr,
                complement(vec![v4_range(0x0102_0304, u32::MAX)], u32::MAX.into()),
            )],
            vec![Cond::In(Field::Proto, vec![(6, 6)])],
        ] {
            let r = check(vec![filter(1, FilterAction::Block, conds.clone())]);
            assert_eq!(r.verdict, Verdict::Fail, "{conds:?}");
        }
    }

    #[test]
    fn unrelated_or_loopback_blocks_pass() {
        for conds in [
            vec![addr([8, 8, 8, 8], 32)],
            vec![Cond::LoopbackOnly],
            vec![
                addr([8, 8, 8, 8], 32),
                Cond::In(Field::RemotePort, vec![(1935, 1935)]),
            ],
        ] {
            let r = check(vec![filter(1, FilterAction::Block, conds.clone())]);
            assert_eq!(r.verdict, Verdict::Pass, "{conds:?}");
        }
    }

    #[test]
    fn heavier_covering_permit_in_the_same_sublayer_hides_the_block() {
        let block = filter(
            1,
            FilterAction::Block,
            vec![addr([100, 64, 0, 0], 10)], // hits the Tailscale range
        );
        let allow = filter(9, FilterAction::Permit, vec![addr([100, 0, 0, 0], 8)]);
        assert_eq!(
            check(vec![block.clone(), allow.clone()]).verdict,
            Verdict::Pass
        );
        // too light, conditional, or in another sublayer: does not help
        let mut light = allow.clone();
        light.weight = 0;
        let mut app = allow.clone();
        app.conds.push(Cond::Other);
        let mut elsewhere = allow;
        elsewhere.sublayer = TS_SUB;
        for p in [light, app, elsewhere] {
            assert_eq!(check(vec![block.clone(), p]).verdict, Verdict::Fail);
        }
    }

    #[test]
    fn conditional_and_port_only_blocks_warn() {
        for conds in [
            vec![Cond::Other],
            vec![Cond::In(Field::RemotePort, vec![(53, 53)])],
        ] {
            let r = check(vec![filter(1, FilterAction::Block, conds)]);
            assert_eq!(r.verdict, Verdict::Warn);
        }
        let r = check(vec![filter(1, FilterAction::Callout, vec![])]);
        assert_eq!(r.verdict, Verdict::Warn);
        assert!(r.render().contains("callout"));
    }

    #[test]
    fn tailscale_and_unknown_products_are_recognized() {
        let mut ts = filter(1, FilterAction::Block, vec![]);
        ts.provider = None;
        ts.sublayer = TS_SUB;
        let t = check(vec![ts]).render();
        assert!(t.contains("[FAIL] Tailscale"), "{t}");
        assert!(t.contains("exit-node-allow-lan-access"), "{t}");

        let mut x = filter(1, FilterAction::Block, vec![]);
        x.provider = None;
        x.sublayer = 0x99;
        let t = check(vec![x]).render();
        assert!(t.contains("[FAIL] phần mềm khác"), "{t}");
    }

    #[test]
    fn stock_windows_firewall_is_not_a_conflict_but_an_outbound_block_is() {
        let win = |id, layer, conds| {
            let mut f = filter(id, FilterAction::Block, conds);
            f.provider = Some(WF);
            f.sublayer = WF_SUB;
            f.layer = layer;
            f
        };
        let stock = vec![
            win(1, WfpLayer::AuthRecvAcceptV4, vec![]),
            win(2, WfpLayer::AuthConnectV4, vec![Cond::Other]),
        ];
        let r = check(stock);
        assert_eq!(r.verdict, Verdict::Pass);
        assert!(r.render().contains("Allow Inbound"));
        let r = check(vec![win(
            3,
            WfpLayer::AuthConnectV4,
            vec![addr([192, 168, 1, 0], 24)],
        )]);
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.render().contains("Windows Firewall"));
    }

    #[test]
    fn own_sublayer_is_compared_with_the_policy_and_never_reported_as_foreign() {
        let specs = expected();
        let mut own: Vec<InstalledFilter> = specs
            .iter()
            .zip(1..)
            .map(|(s, id)| InstalledFilter {
                id,
                name: s.name.clone(),
                layer: s.layer,
                sublayer: IPPLANE_SUBLAYER_GUID,
                provider: None,
                action: FilterAction::Permit,
                weight: s.weight.into(),
                conds: spec_conds(s),
            })
            .collect();
        own.push(InstalledFilter {
            id: 99,
            name: "ipplane-acct-kill-a@connect".into(),
            action: FilterAction::Block,
            ..own[0].clone()
        });
        let mut s = state(own);
        s.sublayers.push(Sublayer {
            key: IPPLANE_SUBLAYER_GUID,
            name: "IppLane bypass".into(),
            weight: IPPLANE_SUBLAYER_WEIGHT + 1, // what Windows does when 0x8000 is taken
        });
        let r = analyze(&s, &specs);
        assert_eq!(r.verdict, Verdict::Pass, "{}", r.render());
        assert!(r.render().contains("1 BLOCK khóa làn"));
        assert!(r.render().contains("0x8001"));

        s.filters.remove(0);
        let r = analyze(&s, &specs);
        assert_eq!(r.verdict, Verdict::Warn);
        assert!(r.render().contains("--wfp-cleanup --force"));
    }

    #[test]
    fn range_helpers() {
        assert_eq!(complement(vec![(0, 9)], 20), [(10, 20)]);
        assert_eq!(complement(vec![(5, 9), (3, 6)], 20), [(0, 2), (10, 20)]);
        assert_eq!(complement(vec![(5, 20)], 20), [(0, 4)]);
        assert_eq!(
            v4_range(0x0A01_0203, 0xFF00_0000),
            (0x0A00_0000, 0x0AFF_FFFF)
        );
        assert_eq!(v6_range([0xFF; 16], 0), (0, u128::MAX));
        assert_eq!(v6_range([0; 16], 128), (0, 0));
    }

    #[test]
    fn exit_codes_are_distinct_from_errors() {
        assert_eq!(
            [Verdict::Pass, Verdict::Warn, Verdict::Fail].map(Verdict::exit_code),
            [0, 2, 3]
        );
    }
}
