//! Pure mapping from backend group counts to the UI snapshot (testable without a window).

use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub accounts: u32,
    pub active: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRow {
    pub id: String,
    pub group: String,
    pub region: String,
    pub endpoint: String,
    pub ip: Option<String>,
    pub state: String,
    pub blocked: bool,
    pub locked: bool,
    /// Country the offline database (or a probe) reports for the proxy IP.
    pub detected: Option<String>,
    /// `match`, `mismatch` or `unknown`.
    pub verdict: String,
    /// `db` or `probe`.
    pub source: String,
    pub asn: Option<String>,
    /// `active`, `excluded` (left out of the run) or `sample` (template, not counted).
    pub plan_state: String,
    pub exclude_reason: Option<String>,
}

pub struct Inputs<'a> {
    pub accounts: &'a [AccountRow],
    /// Median TCP-connect time to the proxies, if measurable.
    pub ping_ms: Option<u32>,
    pub running: bool,
    pub armed: bool,
    pub paused: bool,
    pub groups: &'a [Group],
    pub rules_total: u32,
    /// `loaded`, `missing` or `broken`.
    pub geo_db: &'a str,
}

fn title(s: &str) -> String {
    match s {
        "ungrouped" => return "Chưa phân nhóm".to_owned(),
        "ig" => return "Instagram".to_owned(),
        "yt" => return "YouTube".to_owned(),
        "x" => return "X/Twitter".to_owned(),
        "tt" => return "TikTok".to_owned(),
        "fb" => return "Facebook".to_owned(),
        _ => {}
    }
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

pub fn to_ui(i: &Inputs) -> Value {
    let total: u32 = i.groups.iter().map(|g| g.accounts).sum();
    let active: u32 = i.groups.iter().map(|g| g.active).sum();
    let muse = i.groups.iter().find(|g| g.name == "muse");
    let (m_ok, m_total) = muse.map_or((active, total), |g| (g.active, g.accounts));
    let networks: Vec<Value> = i
        .groups
        .iter()
        .filter(|g| g.name != "muse")
        .map(|g| {
            json!({
                "id": g.name,
                "code": if g.name == "ungrouped" { "··".to_owned() }
                        else { g.name.chars().take(2).collect::<String>().to_uppercase() },
                "name": title(&g.name),
                "accounts": g.accounts,
                "healthy": g.active,
                "quarantined": g.accounts - g.active,
            })
        })
        .collect();
    let ok_dots = if total == 0 {
        0
    } else {
        ((96 * u64::from(active) + u64::from(total) / 2) / u64::from(total)) as usize
    };
    let matrix: Vec<&str> = (0..96)
        .map(|n| if n < ok_dots { "ok" } else { "warn" })
        .collect();
    json!({
        "fleetOn": i.running && !i.paused,
        "activeSessions": total,
        "online": active,
        "quarantined": total - active,
        "pingMs": i.ping_ms,
        "geoDb": i.geo_db,
        "accountList": i.accounts.iter().map(|a| json!({
            "id": a.id, "group": a.group, "region": a.region, "endpoint": a.endpoint,
            "ip": a.ip, "state": a.state, "blocked": a.blocked, "locked": a.locked,
            "detected": a.detected, "verdict": a.verdict, "source": a.source, "asn": a.asn,
            "planState": a.plan_state, "excludeReason": a.exclude_reason,
        })).collect::<Vec<_>>(),
        "rulesApplied": if i.running { i.rules_total } else { 0 },
        "rulesTotal": i.rules_total,
        "badges": { "backend": if cfg!(target_os = "macos") { "PF" } else { "WFP" }, "f4Island": true, "wfpActive": i.running && i.armed, "tailscaleV6": true,
                    "tailscalePrefix": "fd7a:115c:a1e0::/48" },
        "muse": { "healthy": m_ok, "total": m_total, "batch": "Muse-100-Batch",
                  "batches": ["Muse-100-Batch"] },
        "social": { "preset": "ULTRA-PROMPT-100", "throughputPerMin": Value::Null, "maxConcurrency": 64,
                    "networks": networks, "matrix": matrix,
                    "latencyHistory": [], "throughputHistory": [] },
        "killSwitch": { "armed": i.running && i.armed, "blockAccountTraffic": false,
                        "hardPermit": true, "mediaUdp": 9000, "mediaTcp": 1935, "ipv6Bypass": true },
        "systemHealthPct": if total == 0 { 100 } else { 100 * active / total },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(n: &str, a: u32, ok: u32) -> Group {
        Group {
            name: n.into(),
            accounts: a,
            active: ok,
        }
    }

    #[test]
    fn groups_become_networks_and_muse_is_split_out() {
        let groups = [g("muse", 100, 100), g("ig", 42, 42), g("fb", 12, 10)];
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &[],
            ping_ms: None,
            running: true,
            armed: true,
            paused: false,
            groups: &groups,
            rules_total: 154,
        });
        assert_eq!(v["muse"]["total"], 100);
        assert_eq!(v["social"]["networks"].as_array().unwrap().len(), 2);
        assert_eq!(v["social"]["networks"][1]["code"], "FB");
        assert_eq!(v["social"]["networks"][1]["quarantined"], 2);
        assert_eq!(v["activeSessions"], 154);
        assert_eq!(v["quarantined"], 2);
    }

    #[test]
    fn dot_matrix_scales_with_health_and_has_96_dots() {
        let groups = [g("ig", 100, 50)];
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &[],
            ping_ms: None,
            running: true,
            armed: true,
            paused: false,
            groups: &groups,
            rules_total: 0,
        });
        let m = v["social"]["matrix"].as_array().unwrap();
        assert_eq!(m.len(), 96);
        assert_eq!(m.iter().filter(|d| *d == "ok").count(), 48);
    }

    #[test]
    fn stopped_engine_shows_fleet_off_and_wfp_inactive() {
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &[],
            ping_ms: None,
            running: false,
            armed: true,
            paused: false,
            groups: &[g("ig", 2, 2)],
            rules_total: 2,
        });
        assert_eq!(v["fleetOn"], false);
        assert_eq!(v["badges"]["wfpActive"], false);
        assert_eq!(v["rulesApplied"], 0);
    }

    #[test]
    fn known_social_groups_get_proper_names_and_codes() {
        let groups = [
            g("ig", 1, 1),
            g("yt", 1, 1),
            g("x", 1, 1),
            g("tt", 1, 1),
            g("fb", 1, 1),
            g("threads", 1, 1),
        ];
        let v = to_ui(&Inputs {
            geo_db: "loaded",
            accounts: &[],
            ping_ms: None,
            running: true,
            armed: true,
            paused: false,
            groups: &groups,
            rules_total: 0,
        });
        let n = |i: usize, f: &str| v["social"]["networks"][i][f].as_str().unwrap().to_owned();
        assert_eq!(
            (n(0, "name"), n(0, "code")),
            ("Instagram".into(), "IG".into())
        );
        assert_eq!(n(1, "name"), "YouTube");
        assert_eq!(n(2, "name"), "X/Twitter");
        assert_eq!(n(3, "name"), "TikTok");
        assert_eq!(n(4, "name"), "Facebook");
        assert_eq!(
            (n(5, "name"), n(5, "code")),
            ("Threads".into(), "TH".into()),
            "unknown groups are Title-cased"
        );
    }

    #[test]
    fn ungrouped_is_shown_in_vietnamese_and_ping_is_null_when_unmeasured() {
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &[],
            ping_ms: None,
            running: false,
            armed: false,
            paused: false,
            groups: &[g("ungrouped", 1, 1)],
            rules_total: 0,
        });
        assert_eq!(v["social"]["networks"][0]["name"], "Chưa phân nhóm");
        assert_eq!(v["social"]["networks"][0]["code"], "··");
        assert!(v["pingMs"].is_null());
        assert!(v["social"]["throughputPerMin"].is_null());
    }

    #[test]
    fn account_rows_are_passed_through_for_the_detail_list() {
        let acc = [AccountRow {
            id: "ig_1".into(),
            group: "ig".into(),
            region: "US".into(),
            endpoint: "203.0.113.12:1080".into(),
            ip: Some("203.0.113.12".into()),
            state: "Active".into(),
            blocked: false,
            locked: false,
            detected: Some("CA".into()),
            verdict: "mismatch".into(),
            source: "db".into(),
            asn: None,
            plan_state: "active".into(),
            exclude_reason: None,
        }];
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &acc,
            ping_ms: Some(31),
            running: true,
            armed: true,
            paused: false,
            groups: &[g("ig", 1, 1)],
            rules_total: 1,
        });
        assert_eq!(v["accountList"][0]["region"], "US");
        assert_eq!(v["accountList"][0]["endpoint"], "203.0.113.12:1080");
        assert_eq!(v["pingMs"], 31);
        assert_eq!(v["accountList"][0]["detected"], "CA");
        assert_eq!(v["accountList"][0]["verdict"], "mismatch");
        assert_eq!(v["geoDb"], "missing");
    }

    #[test]
    fn empty_fleet_does_not_divide_by_zero() {
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &[],
            ping_ms: None,
            running: false,
            armed: false,
            paused: false,
            groups: &[],
            rules_total: 0,
        });
        assert_eq!(v["systemHealthPct"], 100);
    }
}
