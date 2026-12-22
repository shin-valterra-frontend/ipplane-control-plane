//! Adding pools and syncing a preset into `geo_pools:` of the accounts file.
//!
//! Rules: never overwrite what exists (a pool whose `pool_id` is already present is kept as is),
//! validate the pools being added (BLOCK refuses the write), back the file up first, write
//! atomically, and append one audit line that names pools but never proxy URLs or credentials.

use std::path::{Path, PathBuf};

use ipplane_domain::geo_pools::{parse_pools, validate_pools, GeoPool, PoolIssue, Severity};

use crate::accounts_edit::save_with_backup;

/// What an add / sync would do, computed without touching the disk.
#[derive(Debug)]
pub struct PoolPlan {
    /// Pools that would be written.
    pub added: Vec<GeoPool>,
    /// `pool_id`s already present: left exactly as they are.
    pub kept: Vec<String>,
    /// Findings about the pools being added (BLOCK stops the write).
    pub issues: Vec<PoolIssue>,
    /// Pool count after the merge.
    pub total_after: usize,
    /// The whole new file text.
    pub new_text: String,
}

impl PoolPlan {
    #[must_use]
    pub fn blocked(&self) -> bool {
        self.issues.iter().any(|i| i.severity == Severity::Block)
    }
}

/// Insert the YAML of `added` into the top-level `geo_pools:` section of `text` (creating it when
/// missing). Everything else in the file, comments included, is left byte for byte.
///
/// # Errors
/// A message when the pools cannot be serialised.
pub fn insert_pools(text: &str, added: &[GeoPool]) -> Result<String, String> {
    if added.is_empty() {
        return Ok(text.to_owned());
    }
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let norm = text.replace("\r\n", "\n");
    let body = serde_yaml::to_string(added).map_err(|e| e.to_string())?;
    let items: String = body.lines().map(|l| format!("  {l}\n")).collect();
    let mut lines: Vec<String> = norm.lines().map(str::to_owned).collect();
    let out = if let Some(i) = lines.iter().position(|l| l.starts_with("geo_pools:")) {
        // `geo_pools: []` becomes a block list; the section ends at the next top-level line
        lines[i] = "geo_pools:".to_owned();
        let mut end = lines.len();
        for (j, l) in lines.iter().enumerate().skip(i + 1) {
            if !l.is_empty() && !l.starts_with([' ', '\t', '#', '-']) {
                end = j;
                break;
            }
        }
        while end > i + 1 && {
            let t = lines[end - 1].trim();
            t.is_empty() || t.starts_with('#')
        } {
            end -= 1;
        }
        let tail = lines.split_off(end);
        let mut v = lines.join("\n");
        v.push('\n');
        v.push_str(&items);
        if !tail.is_empty() {
            v.push_str(&tail.join("\n"));
            v.push('\n');
        }
        v
    } else {
        let mut v = norm.trim_end_matches('\n').to_owned();
        v.push_str("\ngeo_pools:\n");
        v.push_str(&items);
        v
    };
    Ok(if nl == "\r\n" {
        out.replace('\n', "\r\n")
    } else {
        out
    })
}

/// Merge `incoming` into the pools of `text`: existing ids are kept, new ones are validated.
///
/// # Errors
/// A message when `text` is not valid YAML or the insertion cannot be produced.
pub fn plan_merge(text: &str, incoming: &[GeoPool]) -> Result<PoolPlan, String> {
    let existing = parse_pools(text)?;
    let mut added: Vec<GeoPool> = Vec::new();
    let mut kept = Vec::new();
    for p in incoming {
        if existing.iter().any(|e| e.pool_id == p.pool_id)
            || added.iter().any(|a| a.pool_id == p.pool_id)
        {
            kept.push(p.pool_id.clone());
        } else {
            added.push(p.clone());
        }
    }
    let mut all = existing.clone();
    all.extend(added.clone());
    let ids: Vec<&str> = added.iter().map(|a| a.pool_id.as_str()).collect();
    let issues: Vec<PoolIssue> = validate_pools(&all)
        .into_iter()
        .filter(|i| ids.contains(&i.pool_id.as_str()))
        .collect();
    let new_text = insert_pools(text, &added)?;
    // the result must still parse and hold exactly existing + added
    let back = parse_pools(&new_text).map_err(|e| format!("kết quả không hợp lệ: {e}"))?;
    if back.len() != existing.len() + added.len() {
        return Err("kết quả sau khi gộp không khớp số pool mong đợi; không ghi".into());
    }
    Ok(PoolPlan {
        total_after: back.len(),
        added,
        kept,
        issues,
        new_text,
    })
}

/// Append one JSON line to `docs/audit.log` under `root` (pool ids only, never proxies).
///
/// # Errors
/// A message when the log cannot be written.
pub fn audit(
    root: &Path,
    action: &str,
    file: &Path,
    backup: Option<&Path>,
    plan: &PoolPlan,
    now_ms: u64,
) -> Result<(), String> {
    use std::io::Write;
    let dir = root.join("docs");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let line = serde_json::json!({
        "ts_ms": now_ms,
        "action": action,
        "file": file.display().to_string(),
        "backup": backup.map(|b| b.display().to_string()),
        "added": plan.added.iter().map(|p| p.pool_id.clone()).collect::<Vec<_>>(),
        "kept": plan.kept,
        "total_after": plan.total_after,
    });
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("audit.log"))
        .map_err(|e| e.to_string())?;
    writeln!(f, "{line}").map_err(|e| e.to_string())
}

/// Write the plan: refuse when blocked, back up, write atomically, audit. Returns the backup.
///
/// # Errors
/// A message when the plan is blocked, empty, or the file cannot be backed up or written.
pub fn apply(
    root: &Path,
    file: &Path,
    action: &str,
    plan: &PoolPlan,
    now_ms: u64,
) -> Result<PathBuf, String> {
    if plan.blocked() {
        return Err("có lỗi CHẶN trong pool sắp thêm; không ghi".into());
    }
    if plan.added.is_empty() {
        return Err("không có pool mới để thêm".into());
    }
    let backup = save_with_backup(file, &plan.new_text, now_ms).map_err(|e| e.to_string())?;
    audit(root, action, file, Some(&backup), plan, now_ms)?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(id: &str, country: &str) -> GeoPool {
        GeoPool {
            pool_id: id.into(),
            country: country.into(),
            subdivision: None,
            city: None,
            asn: None,
            cidrs: vec![],
            proxies: vec![],
        }
    }

    const BASE: &str = "# fleet\naccounts:\n  - {id: a, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.1:1\"}\n";

    #[test]
    fn adds_a_section_when_missing_and_keeps_everything_else() {
        let plan = plan_merge(BASE, &[p("us-x", "US")]).unwrap();
        assert!(plan.new_text.starts_with(BASE.trim_end()));
        assert_eq!(parse_pools(&plan.new_text).unwrap().len(), 1);
        assert_eq!(plan.total_after, 1);
    }

    #[test]
    fn inserts_into_an_existing_section_before_the_next_top_level_key() {
        let t = "geo_pools:\n  - {pool_id: old, country: CA}\n\n# tail\nother: 1\n";
        let plan = plan_merge(t, &[p("new", "US")]).unwrap();
        let ids: Vec<String> = parse_pools(&plan.new_text)
            .unwrap()
            .into_iter()
            .map(|x| x.pool_id)
            .collect();
        assert_eq!(ids, ["old", "new"]);
        assert!(plan.new_text.contains("# tail\nother: 1"));
    }

    #[test]
    fn empty_flow_list_becomes_a_block_list() {
        let plan = plan_merge("geo_pools: []\n", &[p("n", "US")]).unwrap();
        assert_eq!(parse_pools(&plan.new_text).unwrap().len(), 1);
    }

    #[test]
    fn existing_ids_are_kept_not_overwritten_and_crlf_is_preserved() {
        let t = "geo_pools:\r\n  - {pool_id: us-x, country: CA}\r\n";
        let plan = plan_merge(t, &[p("us-x", "US"), p("us-y", "US")]).unwrap();
        assert_eq!(plan.kept, ["us-x"]);
        assert_eq!(plan.added.len(), 1);
        let back = parse_pools(&plan.new_text).unwrap();
        assert_eq!(back[0].country, "CA");
        assert!(
            plan.new_text.contains("\r\n") && !plan.new_text.replace("\r\n", "").contains('\n')
        );
    }

    #[test]
    fn blocked_plan_is_refused_and_nothing_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("accounts.yaml");
        std::fs::write(&f, BASE).unwrap();
        let plan = plan_merge(BASE, &[p("bad", "UK")]).unwrap();
        assert!(plan.blocked());
        assert!(apply(dir.path(), &f, "pool.add", &plan, 1).is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), BASE);
        assert!(!dir.path().join("docs/audit.log").exists());
    }

    #[test]
    fn apply_backs_up_writes_and_audits_without_proxies() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("accounts.yaml");
        std::fs::write(&f, BASE).unwrap();
        let mut np = p("us-x", "US");
        np.proxies = vec![ipplane_domain::geo_pools::PoolProxy {
            proxy: "http://user:secret@198.51.100.9:8080".into(),
            resolved_ip: None,
        }];
        let plan = plan_merge(BASE, &[np]).unwrap();
        let backup = apply(dir.path(), &f, "pool.add", &plan, 42).unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), BASE);
        assert_eq!(
            parse_pools(&std::fs::read_to_string(&f).unwrap())
                .unwrap()
                .len(),
            1
        );
        let log = std::fs::read_to_string(dir.path().join("docs/audit.log")).unwrap();
        assert!(log.contains("\"action\":\"pool.add\"") && log.contains("us-x"));
        assert!(!log.contains("secret") && !log.contains("198.51.100.9"));
    }
}
