//! Pure mapping from backend group counts to the UI snapshot (testable without a window).

use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub accounts: u32,
    /// In service according to the engine (says nothing about the proxy).
    pub active: u32,
    /// In service and recently proven to reach the Internet through its proxy.
    pub verified: u32,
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
    /// `passed`, `failed` or `unknown`: did traffic recently pass through this proxy?
    pub proof: String,
}

/// The one light of the app. Green has a single cause: traffic went through a real proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Light {
    Off,
    Checking,
    Green,
    Red,
}

impl Light {
    fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Checking => "checking",
            Self::Green => "green",
            Self::Red => "red",
        }
    }
}

pub struct Inputs<'a> {
    pub accounts: &'a [AccountRow],
    /// Median TCP-connect time to the proxies, if measurable.
    pub ping_ms: Option<u32>,
    /// The engine process answers.
    pub running: bool,
    /// The operator wants the fleet on but the engine is down and will be restarted.
    pub restarting: bool,
    /// Why the fleet is down for good although the operator turned it on.
    pub fault: Option<&'a str>,
    pub armed: bool,
    pub paused: bool,
    pub groups: &'a [Group],
    pub rules_total: u32,
    /// `loaded`, `missing` or `broken`.
    pub geo_db: &'a str,
}

fn light(i: &Inputs) -> Light {
    if i.fault.is_some() {
        Light::Red
    } else if i.restarting {
        Light::Checking
    } else if !i.running || i.paused {
        Light::Off
    } else if i.groups.iter().any(|g| g.verified > 0) {
        Light::Green
    } else if i
        .accounts
        .iter()
        .any(|a| a.state == "Active" && a.proof == "unknown")
    {
        Light::Checking
    } else {
        Light::Red
    }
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
    let verified: u32 = i.groups.iter().map(|g| g.verified).sum();
    let muse = i.groups.iter().find(|g| g.name == "muse");
    let (m_ok, m_total) = muse.map_or((verified, total), |g| (g.verified, g.accounts));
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
                "healthy": g.verified,
                "quarantined": g.accounts - g.active,
            })
        })
        .collect();
    let dots = |n: u32| {
        if total == 0 {
            0
        } else {
            ((96 * u64::from(n) + u64::from(total) / 2) / u64::from(total)) as usize
        }
    };
    let (ok_dots, warn_dots) = (dots(verified), dots(total - active));
    let matrix: Vec<&str> = (0..96)
        .map(|n| match n {
            n if n < ok_dots => "ok",
            n if n >= 96 - warn_dots => "warn",
            _ => "idle",
        })
        .collect();
    json!({
        "fleetOn": (i.running || i.restarting) && !i.paused,
        "light": light(i).name(),
        "engineNote": match i.fault {
            Some(f) => Some(f.to_owned()),
            None if i.restarting => Some("Engine vừa dừng, đang tự bật lại…".to_owned()),
            None => None,
        },
        "activeSessions": total,
        "online": verified,
        "quarantined": total - active,
        "pingMs": i.ping_ms,
        "geoDb": i.geo_db,
        "accountList": i.accounts.iter().map(|a| json!({
            "id": a.id, "group": a.group, "region": a.region, "endpoint": a.endpoint,
            "ip": a.ip, "state": a.state, "blocked": a.blocked, "locked": a.locked,
            "detected": a.detected, "verdict": a.verdict, "source": a.source, "asn": a.asn,
            "planState": a.plan_state, "excludeReason": a.exclude_reason, "proof": a.proof,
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
                        "hardPermit": false, "mediaUdp": 9000, "mediaTcp": 1935, "ipv6Bypass": true },
        "systemHealthPct": (100 * verified).checked_div(total).unwrap_or(0),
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
            verified: ok,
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
            restarting: false,
            fault: None,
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
            restarting: false,
            fault: None,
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
            restarting: false,
            fault: None,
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
            restarting: false,
            fault: None,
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
            restarting: false,
            fault: None,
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
            proof: "passed".into(),
        }];
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &acc,
            ping_ms: Some(31),
            running: true,
            restarting: false,
            fault: None,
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
            restarting: false,
            fault: None,
            armed: false,
            paused: false,
            groups: &[],
            rules_total: 0,
        });
        assert_eq!(
            v["systemHealthPct"], 0,
            "an empty fleet is not a healthy one"
        );
    }

    fn row(state: &str, proof: &str) -> AccountRow {
        AccountRow {
            id: "a".into(),
            group: "ig".into(),
            region: "US".into(),
            endpoint: "203.0.113.12:1080".into(),
            ip: None,
            state: state.into(),
            blocked: false,
            locked: false,
            detected: None,
            verdict: "unknown".into(),
            source: "db".into(),
            asn: None,
            plan_state: "active".into(),
            exclude_reason: None,
            proof: proof.into(),
        }
    }

    /// `(light, online, health)` of a one-account fleet.
    fn lamp(running: bool, restarting: bool, fault: Option<&str>, proof: &str) -> (String, u64) {
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &[row("Active", proof)],
            ping_ms: Some(20),
            running,
            restarting,
            fault,
            armed: true,
            paused: false,
            groups: &[Group {
                name: "ig".into(),
                accounts: 1,
                active: 1,
                verified: u32::from(proof == "passed"),
            }],
            rules_total: 1,
        });
        (
            v["light"].as_str().unwrap().to_owned(),
            v["online"].as_u64().unwrap(),
        )
    }

    #[test]
    fn a_running_engine_alone_is_never_green() {
        assert_eq!(lamp(true, false, None, "unknown"), ("checking".into(), 0));
        assert_eq!(lamp(true, false, None, "failed"), ("red".into(), 0));
        assert_eq!(lamp(true, false, None, "passed"), ("green".into(), 1));
    }

    #[test]
    fn a_lost_engine_is_never_green_whatever_was_proven_before() {
        assert_eq!(lamp(false, true, None, "passed").0, "checking");
        assert_eq!(lamp(false, false, Some("x"), "passed").0, "red");
        assert_eq!(lamp(false, false, None, "passed").0, "off");
    }

    #[test]
    fn a_restart_keeps_the_switch_on_and_a_fault_turns_it_off_with_the_reason() {
        let base = |restarting, fault| {
            to_ui(&Inputs {
                geo_db: "missing",
                accounts: &[],
                ping_ms: None,
                running: false,
                restarting,
                fault,
                armed: false,
                paused: false,
                groups: &[],
                rules_total: 0,
            })
        };
        let v = base(true, None);
        assert_eq!(v["fleetOn"], true);
        assert!(v["engineNote"].as_str().unwrap().contains("tự bật lại"));
        let v = base(false, Some("dừng 6 lần"));
        assert_eq!(v["fleetOn"], false);
        assert_eq!(v["engineNote"], "dừng 6 lần");
        assert!(base(false, None)["engineNote"].is_null());
    }

    #[test]
    fn permits_are_reported_as_soft() {
        // no WFP filter sets FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
        let v = to_ui(&Inputs {
            geo_db: "missing",
            accounts: &[],
            ping_ms: None,
            running: true,
            restarting: false,
            fault: None,
            armed: true,
            paused: false,
            groups: &[],
            rules_total: 0,
        });
        assert_eq!(v["killSwitch"]["hardPermit"], false);
    }
}
