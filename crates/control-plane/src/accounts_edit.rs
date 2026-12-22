//! Edit one account's `proxy_url` / `region` in `docs/accounts.yaml`.
//!
//! A targeted text edit, not a parse-and-rewrite: comments, ordering, quoting style, other
//! accounts and line endings stay byte-for-byte. The result is re-parsed and checked so that only
//! the requested account changed. Saving is atomic, UTF-8 without BOM, and always keeps a
//! timestamped backup so the change can be undone in one step.

use std::path::{Path, PathBuf};

use ipplane_domain::accounts_loader::{parse_accounts, Region};
use ipplane_domain::killswitch::{proxy_authority, redact_proxy_url};

const MAX_BACKUPS: usize = 20;

/// What to change for one account. `None` leaves a field as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditRequest {
    pub id: String,
    pub proxy_url: Option<String>,
    pub region: Option<Region>,
    /// Explicit IP for a host-name `proxy_url` (audit trail; never resolved implicitly).
    pub resolved_ip: Option<String>,
    /// The operator confirmed changing an `IMMUTABLE_ISLAND` (`locked_region`) account.
    pub confirm_locked: bool,
}

/// Why an edit was refused or failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    UnknownAccount(String),
    NothingToChange,
    InvalidProxyUrl(String),
    /// The account is an F4 island: needs explicit confirmation.
    LockedNeedsConfirm,
    /// The entry's text layout is not one this editor understands; edit the file by hand.
    CannotEditText(String),
    Yaml(String),
    Io(String),
    /// The previewed config is unsafe (no safe lane, or it harms another account).
    Blocked(Vec<String>),
}

impl std::fmt::Display for EditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownAccount(id) => write!(f, "không có tài khoản `{id}`"),
            Self::NothingToChange => write!(f, "không có gì thay đổi"),
            Self::InvalidProxyUrl(m) => write!(f, "proxy_url không hợp lệ: {m}"),
            Self::LockedNeedsConfirm => write!(
                f,
                "tài khoản khóa vùng (đảo F4): cần xác nhận riêng trước khi đổi proxy/region"
            ),
            Self::CannotEditText(m) => write!(f, "không sửa được văn bản accounts.yaml: {m}"),
            Self::Yaml(m) => write!(f, "accounts.yaml sau khi sửa không hợp lệ: {m}"),
            Self::Io(m) => write!(f, "lỗi ghi file: {m}"),
            Self::Blocked(m) => write!(
                f,
                "cấu hình mới không an toàn, không áp dụng: {}",
                m.join("; ")
            ),
        }
    }
}

impl std::error::Error for EditError {}

/// `scheme://[user:pass@]host:port[/path]` with a proxy scheme and a real port.
///
/// # Errors
/// A message (never containing credentials) describing what is wrong.
pub fn validate_proxy_url(url: &str) -> Result<(), String> {
    let shown = redact_proxy_url(url);
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\')
    {
        return Err(format!(
            "`{shown}` chứa khoảng trắng hoặc ký tự điều khiển/ngoặc kép"
        ));
    }
    let scheme = url.split_once("://").map(|x| x.0).unwrap_or("");
    if !["socks5", "socks5h", "socks4", "http", "https"].contains(&scheme) {
        return Err(format!(
            "`{shown}`: scheme phải là socks5, socks5h, socks4, http hoặc https"
        ));
    }
    let auth = proxy_authority(url).ok_or_else(|| format!("`{shown}`: thiếu host:port"))?;
    let (host, port) = auth
        .rsplit_once(':')
        .ok_or_else(|| format!("`{shown}`: thiếu :port"))?;
    if host.is_empty() {
        return Err(format!("`{shown}`: thiếu host"));
    }
    match port.parse::<u16>() {
        Ok(p) if p > 0 => Ok(()),
        _ => Err(format!("`{shown}`: port không hợp lệ")),
    }
}

fn is_boundary(prev: Option<char>) -> bool {
    prev.is_none_or(|c| matches!(c, ' ' | '\t' | '{' | ',' | '-'))
}

/// Byte range of the value for `key:` in `line`, and whether it was quoted.
fn value_span(line: &str, key: &str, flow: bool) -> Option<(usize, usize, Option<char>)> {
    let pat = format!("{key}:");
    let mut from = 0;
    while let Some(rel) = line[from..].find(&pat) {
        let at = from + rel;
        let prev = line[..at].chars().next_back();
        if is_boundary(prev) {
            let mut start = at + pat.len();
            while line[start..].starts_with([' ', '\t']) {
                start += 1;
            }
            let rest = &line[start..];
            if let Some(q) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
                let mut i = 1;
                let b = rest.as_bytes();
                while i < b.len() {
                    if q == '"' && b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q as u8 {
                        return Some((start, start + i + 1, Some(q)));
                    }
                    i += 1;
                }
                return None;
            }
            let end = if flow {
                rest.find([',', '}']).unwrap_or(rest.len())
            } else {
                rest.find(" #").unwrap_or(rest.trim_end().len())
            };
            let trimmed = rest[..end].trim_end().len();
            return Some((start, start + trimmed, None));
        }
        from = at + pat.len();
    }
    None
}

fn line_has_id(line: &str, id: &str) -> bool {
    value_span(line, "id", line.contains('{')).is_some_and(|(s, e, q)| {
        let raw = &line[s..e];
        let v = if q.is_some() {
            &raw[1..raw.len() - 1]
        } else {
            raw
        };
        v == id
    })
}

fn quote(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Replace the value of `key` in `line`, keeping the quoting style for unquoted-or-quoted bare
/// values; `force_quote` always writes a double-quoted value.
fn set_key(line: &str, key: &str, new: &str, force_quote: bool, flow: bool) -> Option<String> {
    let (s, e, q) = value_span(line, key, flow)?;
    let value = if force_quote || q.is_some() {
        quote(new)
    } else {
        new.to_owned()
    };
    Some(format!("{}{}{}", &line[..s], value, &line[e..]))
}

/// Apply `req` to `text` and return the new text.
///
/// # Errors
/// [`EditError`] when the account is unknown, nothing changes, the proxy URL is invalid, the
/// account is a locked island without confirmation, or the entry's layout cannot be edited.
pub fn apply_edit(text: &str, req: &EditRequest) -> Result<String, EditError> {
    let text = text.trim_start_matches('\u{feff}');
    let accounts = parse_accounts(text).map_err(|e| EditError::Yaml(e.to_string()))?;
    let acc = accounts
        .iter()
        .find(|a| a.id.0 == req.id)
        .ok_or_else(|| EditError::UnknownAccount(req.id.clone()))?;
    let new_proxy = req.proxy_url.as_ref().filter(|p| **p != acc.proxy_url);
    let new_region = req.region.filter(|r| *r != acc.region);
    let new_ip = req
        .resolved_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter(|s| Some(*s) != acc.resolved_ip.as_deref());
    if new_proxy.is_none() && new_region.is_none() && new_ip.is_none() {
        return Err(EditError::NothingToChange);
    }
    if let Some(ip) = new_ip {
        if ip.parse::<std::net::IpAddr>().is_err() {
            return Err(EditError::InvalidProxyUrl(format!(
                "resolved_ip `{ip}` không phải địa chỉ IP"
            )));
        }
    }
    if acc.locked_region && !req.confirm_locked {
        return Err(EditError::LockedNeedsConfirm);
    }
    if let Some(p) = new_proxy {
        validate_proxy_url(p).map_err(EditError::InvalidProxyUrl)?;
    }

    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let hit = lines
        .iter()
        .position(|l| line_has_id(l, &req.id))
        .ok_or_else(|| EditError::CannotEditText(format!("không tìm thấy dòng id: {}", req.id)))?;
    let flow = lines[hit].contains('{') && lines[hit].contains('}');
    let (start, end) = if flow {
        (hit, hit + 1)
    } else {
        let start = (0..=hit)
            .rev()
            .find(|&i| lines[i].trim_start().starts_with("- "))
            .ok_or_else(|| EditError::CannotEditText("không thấy dấu '- ' của mục".into()))?;
        let ind = indent_of(lines[start]);
        let end = (start + 1..lines.len())
            .find(|&j| !lines[j].trim().is_empty() && indent_of(lines[j]) <= ind)
            .unwrap_or(lines.len());
        (start, end)
    };

    let mut out: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
    for (key, value, force) in [
        ("proxy_url", new_proxy.cloned(), true),
        ("region", new_region.map(|r| format!("{r:?}")), false),
    ] {
        let Some(value) = value else { continue };
        let done = (start..end).any(|i| {
            set_key(&out[i], key, &value, force, flow).is_some_and(|new_line| {
                out[i] = new_line;
                true
            })
        });
        if !done {
            return Err(EditError::CannotEditText(format!(
                "không thấy khóa `{key}` của {}",
                req.id
            )));
        }
    }
    if let Some(ip) = new_ip {
        let existing = (start..end).any(|i| {
            set_key(&out[i], "resolved_ip", ip, true, flow).is_some_and(|l| {
                out[i] = l;
                true
            })
        });
        if !existing {
            if flow {
                let line = &out[hit];
                let cut = line.find(" #").unwrap_or(line.len());
                let close = line[..cut]
                    .rfind('}')
                    .ok_or_else(|| EditError::CannotEditText("không thấy '}' cuối dòng".into()))?;
                out[hit] = format!(
                    "{}, resolved_ip: {}{}",
                    &line[..close],
                    quote(ip),
                    &line[close..]
                );
            } else {
                let at = (start..end)
                    .find(|&i| value_span(&out[i], "proxy_url", false).is_some())
                    .ok_or_else(|| {
                        EditError::CannotEditText(format!("không thấy `proxy_url` của {}", req.id))
                    })?;
                let pad = " ".repeat(indent_of(&out[at]));
                let eol = if out[at].ends_with("\r\n") {
                    "\r\n"
                } else {
                    "\n"
                };
                if !out[at].ends_with('\n') {
                    out[at].push_str(eol);
                }
                out.insert(at + 1, format!("{pad}resolved_ip: {}{eol}", quote(ip)));
            }
        }
    }
    let new_text = out.concat();

    // Only the requested account may differ.
    let after = parse_accounts(&new_text).map_err(|e| EditError::Yaml(e.to_string()))?;
    let json =
        |a: &ipplane_domain::accounts_loader::Account| serde_json::to_value(a).unwrap_or_default();
    let ok = after.len() == accounts.len()
        && accounts.iter().zip(&after).all(|(o, n)| {
            if o.id.0 == req.id {
                n.id == o.id
                    && n.proxy_url == *new_proxy.unwrap_or(&o.proxy_url)
                    && n.region == new_region.unwrap_or(o.region)
                    && n.locked_region == o.locked_region
                    && n.asn == o.asn
                    && n.resolved_ip.as_deref() == new_ip.or(o.resolved_ip.as_deref())
            } else {
                json(o) == json(n)
            }
        });
    if ok {
        Ok(new_text)
    } else {
        Err(EditError::CannotEditText(
            "kết quả sửa không khớp dự kiến, đã hủy".into(),
        ))
    }
}

/// Credentials in a diff line replaced by `***`.
#[must_use]
pub fn redact_line(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(p) = rest.find("://") {
        out.push_str(&rest[..p + 3]);
        rest = &rest[p + 3..];
        let end = rest
            .find(['/', '?', '"', '\'', ' ', ',', '}'])
            .unwrap_or(rest.len());
        match rest[..end].rfind('@') {
            Some(at) => {
                out.push_str("***");
                out.push_str(&rest[at..end]);
            }
            None => out.push_str(&rest[..end]),
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Changed lines as `(-, old)` / `(+, new)` pairs, credentials hidden. The edit never changes the
/// line count, so lines are compared pairwise.
#[must_use]
pub fn entry_diff(old: &str, new: &str) -> Vec<(char, String)> {
    let (o, n): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let mut out = Vec::new();
    if o.len() != n.len() {
        // a key was inserted: show the lines that left and the lines that arrived
        for a in o.iter().filter(|a| !n.contains(a)) {
            out.push(('-', redact_line(a.trim_end())));
        }
        for b in n.iter().filter(|b| !o.contains(b)) {
            out.push(('+', redact_line(b.trim_end())));
        }
        return out;
    }
    for (a, b) in o.iter().zip(&n) {
        if a != b {
            out.push(('-', redact_line(a.trim_end())));
            out.push(('+', redact_line(b.trim_end())));
        }
    }
    out
}

fn io(e: impl std::fmt::Display) -> EditError {
    EditError::Io(e.to_string())
}

fn write_atomic(file: &Path, text: &str) -> Result<(), EditError> {
    let tmp = file.with_extension("yaml.tmp");
    std::fs::write(&tmp, text.as_bytes()).map_err(io)?; // UTF-8, no BOM
    std::fs::rename(&tmp, file).map_err(io)
}

/// A rehearsal `accounts.yaml` with `count` (1..=500) sample accounts: unique TEST-NET IPs in
/// `resolved_ip` (so nothing is UNPROTECTED and no DNS is needed), regions rotating over
/// Us/Ca/Sg/Jp/Kr (never the UK island) and groups ig/yt/x/tt/fb. Meant for trying the
/// "Đồng bộ preset cho 100 TK" flow; replace the IPs with real ones before running for real.
///
/// # Errors
/// A message when `count` is 0 or above 500.
pub fn sample_accounts_yaml(count: usize) -> Result<String, String> {
    if count == 0 || count > 500 {
        return Err("--count phải từ 1 đến 500".into());
    }
    let regions = ["Us", "Ca", "Sg", "Jp", "Kr"];
    let groups = ["ig", "yt", "x", "tt", "fb"];
    let mut s = String::from(
        "# MẪU DIỄN TẬP do `ipplane accounts sample` sinh ra: IP TEST-NET, không phải proxy thật.\naccounts:\n",
    );
    for i in 0..count {
        let r = regions[i % regions.len()];
        let (net, host) = if i < 254 {
            ("198.51.100", i + 1)
        } else {
            ("203.0.113", i - 253)
        };
        s.push_str(&format!(
            "  - {{id: \"acc_{}_{:03}\", region: {r}, locked_region: false, asn: {}, proxy_url: \"socks5://res-{}-{:03}.example:1080\", resolved_ip: \"{net}.{host}\", group: {}}}\n",
            r.to_lowercase(),
            i + 1,
            1000 + i,
            r.to_lowercase(),
            i + 1,
            groups[i % groups.len()],
        ));
    }
    Ok(s)
}

/// Folder holding the backups of `file`.
#[must_use]
pub fn backup_dir(file: &Path) -> PathBuf {
    file.parent()
        .unwrap_or(Path::new("."))
        .join("accounts.backups")
}

/// Back the current file up, then write `new_text` atomically (UTF-8, no BOM). Returns the backup
/// path for one-touch undo. Keeps the newest 20 backups.
///
/// # Errors
/// [`EditError::Io`] when the backup or the write fails (the original file is then untouched).
pub fn save_with_backup(file: &Path, new_text: &str, now_ms: u64) -> Result<PathBuf, EditError> {
    let dir = backup_dir(file);
    std::fs::create_dir_all(&dir).map_err(io)?;
    let mut backup = dir.join(format!("accounts-{now_ms:020}.yaml"));
    let mut n = 0;
    while backup.exists() {
        n += 1;
        backup = dir.join(format!("accounts-{now_ms:020}-{n}.yaml"));
    }
    std::fs::copy(file, &backup).map_err(io)?;
    write_atomic(file, new_text)?;
    let mut all: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(io)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    all.sort();
    while all.len() > MAX_BACKUPS {
        let _ = std::fs::remove_file(all.remove(0));
    }
    Ok(backup)
}

/// Put a backup back as the current file (atomic, UTF-8 without BOM).
///
/// # Errors
/// [`EditError::Io`] when the backup cannot be read or the file cannot be written.
pub fn restore_backup(file: &Path, backup: &Path) -> Result<(), EditError> {
    let text = std::fs::read_to_string(backup).map_err(io)?;
    write_atomic(file, text.trim_start_matches('\u{feff}'))
}

// ---------------------------------------------------------------------------------------------
// Preview / apply on disk
// ---------------------------------------------------------------------------------------------

use std::net::IpAddr;

use crate::cli::build_fleet_config;
use crate::fleet::FleetPlan;
use crate::geo::{mismatch_label, normalize, verdict, CountryLookup, GeoVerdict};

/// Everything the operator sees before confirming an edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditPreview {
    /// The whole new `accounts.yaml` text (not yet written).
    pub new_text: String,
    /// Changed lines, credentials hidden.
    pub diff: Vec<(char, String)>,
    /// Reasons the edit cannot be applied (empty = safe).
    pub blocking: Vec<String>,
    /// Things worth a look but not blocking (country mismatch, island account).
    pub warnings: Vec<String>,
    /// `ip:port` of the lane that would be blocked for this account.
    pub new_lane: Option<String>,
    /// Country of the new proxy IP according to the offline database, if known.
    pub detected: Option<String>,
    pub verdict: GeoVerdict,
    pub locked: bool,
}

fn accounts_file(root: &Path) -> PathBuf {
    root.join("docs/accounts.yaml")
}

/// Compute the effect of `req` without writing anything.
///
/// # Errors
/// [`EditError`] when the request itself is refused (unknown account, bad URL, locked island
/// without confirmation, nothing to change, unreadable file).
pub fn preview_edit(
    root: &Path,
    req: &EditRequest,
    geo: &dyn CountryLookup,
    resolve: &dyn Fn(&str, u16) -> Option<IpAddr>,
) -> Result<EditPreview, EditError> {
    let old_text = std::fs::read_to_string(accounts_file(root)).map_err(io)?;
    let new_text = apply_edit(&old_text, req)?;
    let build = |text: &str| -> Result<FleetPlan, EditError> {
        let accounts = parse_accounts(text).map_err(|e| EditError::Yaml(e.to_string()))?;
        let cfg = build_fleet_config(root, accounts, resolve).map_err(EditError::Yaml)?;
        FleetPlan::build(&cfg).map_err(|e| EditError::Yaml(e.to_string()))
    };
    let (old_plan, new_plan) = (build(&old_text)?, build(&new_text)?);
    let entry = new_plan
        .entries
        .iter()
        .find(|e| e.id.0 == req.id)
        .ok_or_else(|| EditError::UnknownAccount(req.id.clone()))?;

    let mut blocking = Vec::new();
    if entry.lane.is_none() {
        blocking.push(if entry.issues.is_empty() {
            format!("{}: không có làn an toàn", req.id)
        } else {
            format!("{}: UNPROTECTED ({})", req.id, entry.issues.join("; "))
        });
    }
    for old in old_plan.entries.iter().filter(|e| e.id.0 != req.id) {
        let worse = new_plan
            .entries
            .iter()
            .find(|n| n.id == old.id)
            .is_some_and(|n| n.issues.len() > old.issues.len());
        if worse {
            blocking.push(format!(
                "{}: bị ảnh hưởng xấu (ví dụ trùng làn với tài khoản này)",
                old.id.0
            ));
        }
    }

    let ip = entry.lane.as_ref().map(|l| l.ip);
    let detected = ip.and_then(|ip| geo.country(ip)).map(|c| normalize(&c));
    let declared = entry.account.region.code().to_owned();
    let v = verdict(&declared, detected.as_deref());
    let mut warnings = Vec::new();
    if let GeoVerdict::Mismatch { declared, detected } = &v {
        warnings.push(format!(
            "GeoIP lệch quốc gia {}",
            mismatch_label(declared, detected)
        ));
    }
    if entry.account.locked_region {
        warnings.push("tài khoản khóa vùng (đảo F4): đã được xác nhận riêng".to_owned());
    }
    Ok(EditPreview {
        diff: entry_diff(&old_text, &new_text),
        new_text,
        blocking,
        warnings,
        new_lane: entry.lane.as_ref().map(|l| format!("{}:{}", l.ip, l.port)),
        detected,
        verdict: v,
        locked: entry.account.locked_region,
    })
}

/// A saved edit that can be undone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub id: String,
    pub backup: PathBuf,
}

/// Preview, refuse if unsafe, then back up and write the new `accounts.yaml`.
///
/// # Errors
/// [`EditError::Blocked`] if the preview has blocking problems, otherwise as [`preview_edit`] and
/// [`save_with_backup`].
pub fn apply_to_disk(
    root: &Path,
    req: &EditRequest,
    geo: &dyn CountryLookup,
    resolve: &dyn Fn(&str, u16) -> Option<IpAddr>,
    now_ms: u64,
) -> Result<Applied, EditError> {
    let p = preview_edit(root, req, geo, resolve)?;
    if !p.blocking.is_empty() {
        return Err(EditError::Blocked(p.blocking));
    }
    let backup = save_with_backup(&accounts_file(root), &p.new_text, now_ms)?;
    Ok(Applied {
        id: req.id.clone(),
        backup,
    })
}

/// Undo an [`Applied`] edit: put the backed-up file back.
///
/// # Errors
/// [`EditError::Io`] when the backup cannot be read or the file written.
pub fn undo(root: &Path, applied: &Applied) -> Result<(), EditError> {
    restore_backup(&accounts_file(root), &applied.backup)
}

/// One saved proxy the operator can pick from (`docs/proxy-pool.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct PoolEntry {
    pub name: String,
    pub proxy_url: String,
    #[serde(default)]
    pub region: Option<Region>,
}

#[derive(serde::Deserialize)]
struct PoolFile {
    #[serde(default)]
    pool: Vec<PoolEntry>,
}

/// Read `docs/proxy-pool.yaml`; a missing file is an empty pool.
///
/// # Errors
/// [`EditError::Yaml`] if the file exists but is malformed.
pub fn load_pool(root: &Path) -> Result<Vec<PoolEntry>, EditError> {
    let file = root.join("docs/proxy-pool.yaml");
    if !file.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&file).map_err(io)?;
    serde_yaml::from_str::<PoolFile>(text.trim_start_matches('\u{feff}'))
        .map(|f| f.pool)
        .map_err(|e| EditError::Yaml(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLOW: &str = "# fleet\naccounts:\n  - {id: ig_1, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.1:1080\", group: ig}  # keep me\n  - {id: acc_uk_01, region: \"Uk\", locked_region: true, asn: 5089, proxy_url: \"socks5://203.0.113.2:1080\"}\n  - {id: fb_1, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.3:1080\", group: fb}\n";

    const BLOCK: &str = "accounts:\n  - id: \"a_us\"\n    region: \"Us\"\n    locked_region: false\n    asn: 7922\n    proxy_url: \"socks5://203.0.113.5:1080\"\n    note: \"hello # not a comment\"\n  - id: \"b_uk\"\n    region: \"Uk\"\n    locked_region: true\n    asn: 5089\n    proxy_url: \"socks5://203.0.113.6:1080\"\n";

    fn req(id: &str, proxy: Option<&str>, region: Option<Region>) -> EditRequest {
        EditRequest {
            id: id.into(),
            proxy_url: proxy.map(str::to_owned),
            region,
            resolved_ip: None,
            confirm_locked: false,
        }
    }

    fn ip_req(id: &str, ip: &str) -> EditRequest {
        EditRequest {
            id: id.into(),
            proxy_url: None,
            region: None,
            resolved_ip: Some(ip.into()),
            confirm_locked: false,
        }
    }

    #[test]
    fn resolved_ip_is_inserted_into_a_flow_entry_and_replaced_when_present() {
        let one = apply_edit(FLOW, &ip_req("ig_1", "198.51.100.7")).unwrap();
        assert!(
            one.contains("group: ig, resolved_ip: \"198.51.100.7\"}  # keep me"),
            "{one}"
        );
        assert_eq!(one.lines().count(), FLOW.lines().count());
        let two = apply_edit(&one, &ip_req("ig_1", "198.51.100.8")).unwrap();
        assert!(two.contains("resolved_ip: \"198.51.100.8\"") && !two.contains(".7\""));
        // other accounts are untouched
        assert!(two.contains("acc_uk_01") && two.contains("fb_1"));
    }

    #[test]
    fn resolved_ip_gets_its_own_line_in_a_block_entry_after_proxy_url() {
        let new = apply_edit(BLOCK, &ip_req("a_us", "2001:db8::5")).unwrap();
        assert!(new.contains("    proxy_url: \"socks5://203.0.113.5:1080\"\n    resolved_ip: \"2001:db8::5\"\n    note:"), "{new}");
        let d = entry_diff(BLOCK, &new);
        assert_eq!(d.iter().filter(|(c, _)| *c == '+').count(), 1);
        assert!(d.iter().all(|(c, _)| *c == '+'), "{d:?}");
    }

    #[test]
    fn invalid_resolved_ip_is_refused_and_same_value_is_nothing_to_change() {
        assert!(matches!(
            apply_edit(FLOW, &ip_req("ig_1", "not-an-ip")),
            Err(EditError::InvalidProxyUrl(_))
        ));
        let one = apply_edit(FLOW, &ip_req("ig_1", "198.51.100.7")).unwrap();
        assert_eq!(
            apply_edit(&one, &ip_req("ig_1", "198.51.100.7")),
            Err(EditError::NothingToChange)
        );
    }

    #[test]
    fn sample_accounts_are_valid_unique_and_fully_protected() {
        let y = sample_accounts_yaml(100).unwrap();
        let accs = parse_accounts(&y).unwrap();
        assert_eq!(accs.len(), 100);
        let ips: std::collections::HashSet<_> = accs
            .iter()
            .map(|a| a.resolved_ip.clone().unwrap())
            .collect();
        assert_eq!(ips.len(), 100);
        assert!(accs
            .iter()
            .all(|a| a.region != Region::Uk && !a.locked_region));
        assert!(sample_accounts_yaml(0).is_err() && sample_accounts_yaml(501).is_err());
        assert_eq!(
            parse_accounts(&sample_accounts_yaml(500).unwrap())
                .unwrap()
                .len(),
            500
        );
    }

    #[test]
    fn a_geo_pools_section_with_the_same_id_text_is_never_edited() {
        let text = format!("{FLOW}geo_pools:\n  - {{pool_id: ig_1, country: US, proxies: [{{proxy: \"http://203.0.113.9:1\"}}]}}\n");
        let new = apply_edit(
            &text,
            &req("ig_1", Some("socks5://198.51.100.7:2080"), None),
        )
        .unwrap();
        assert!(new.contains("pool_id: ig_1, country: US"));
        assert!(new.contains("203.0.113.9:1"));
        assert!(new.contains("198.51.100.7:2080"));
    }

    #[test]
    fn flow_style_edit_changes_only_that_account_and_keeps_comments() {
        let new = apply_edit(
            FLOW,
            &req(
                "ig_1",
                Some("socks5://user:p%40ss@198.51.100.7:2080"),
                Some(Region::Ca),
            ),
        )
        .unwrap();
        assert!(new.contains("# fleet\n"));
        assert!(new.contains("{id: ig_1, region: Ca, locked_region: false, asn: 1, proxy_url: \"socks5://user:p%40ss@198.51.100.7:2080\", group: ig}  # keep me"), "{new}");
        let (a, b): (Vec<_>, Vec<_>) = (FLOW.lines().collect(), new.lines().collect());
        assert_eq!(a.len(), b.len());
        assert_eq!(
            a.iter().zip(&b).filter(|(x, y)| x != y).count(),
            1,
            "exactly one line changed"
        );
        let acc = parse_accounts(&new).unwrap();
        assert_eq!(acc[0].region, Region::Ca);
        assert_eq!(acc[2].proxy_url, "socks5://203.0.113.3:1080");
    }

    #[test]
    fn block_style_edit_keeps_quoting_and_neighbouring_entries() {
        let new = apply_edit(
            BLOCK,
            &req("a_us", Some("socks5://203.0.113.50:1081"), Some(Region::Sg)),
        )
        .unwrap();
        assert!(
            new.contains("    region: \"Sg\"\n"),
            "quoted region stays quoted: {new}"
        );
        assert!(new.contains("    proxy_url: \"socks5://203.0.113.50:1081\"\n"));
        assert!(new.contains("    note: \"hello # not a comment\"\n"));
        assert!(new.contains("  - id: \"b_uk\"\n    region: \"Uk\"\n"));
        let acc = parse_accounts(&new).unwrap();
        assert_eq!((acc[0].region, acc[1].region), (Region::Sg, Region::Uk));
    }

    #[test]
    fn crlf_files_stay_crlf() {
        let crlf = FLOW.replace('\n', "\r\n");
        let new = apply_edit(
            &crlf,
            &req("fb_1", Some("socks5://203.0.113.99:1080"), None),
        )
        .unwrap();
        assert_eq!(new.matches("\r\n").count(), crlf.matches("\r\n").count());
        assert_eq!(new.matches('\n').count(), new.matches("\r\n").count());
        assert!(new.contains("203.0.113.99"));
    }

    #[test]
    fn bom_is_stripped_from_the_result() {
        let new = apply_edit(
            &format!("\u{feff}{FLOW}"),
            &req("fb_1", Some("socks5://203.0.113.99:1080"), None),
        )
        .unwrap();
        assert!(!new.starts_with('\u{feff}'));
    }

    #[test]
    fn locked_islands_need_explicit_confirmation() {
        let r = req("acc_uk_01", Some("socks5://203.0.113.77:1080"), None);
        assert_eq!(apply_edit(FLOW, &r), Err(EditError::LockedNeedsConfirm));
        let new = apply_edit(
            FLOW,
            &EditRequest {
                confirm_locked: true,
                ..r
            },
        )
        .unwrap();
        assert!(new.contains("203.0.113.77"));
        assert!(
            new.contains("locked_region: true"),
            "the lock itself is never changed"
        );
    }

    #[test]
    fn refusals() {
        assert!(matches!(
            apply_edit(FLOW, &req("nope", Some("socks5://1.2.3.4:1"), None)),
            Err(EditError::UnknownAccount(_))
        ));
        assert_eq!(
            apply_edit(
                FLOW,
                &req("ig_1", Some("socks5://203.0.113.1:1080"), Some(Region::Us))
            ),
            Err(EditError::NothingToChange)
        );
        assert_eq!(
            apply_edit(FLOW, &req("ig_1", None, None)),
            Err(EditError::NothingToChange)
        );
        for bad in [
            "1.2.3.4:1080",
            "ftp://1.2.3.4:1",
            "socks5://1.2.3.4",
            "socks5://1.2.3.4:0",
            "socks5://:80",
            "socks5://1.2.3.4:80\"x",
            "socks5://a b:80",
        ] {
            assert!(
                matches!(
                    apply_edit(FLOW, &req("ig_1", Some(bad), None)),
                    Err(EditError::InvalidProxyUrl(_))
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn validation_messages_never_contain_credentials() {
        let e = validate_proxy_url("ftp://user:s3cret@h:1").unwrap_err();
        assert!(!e.contains("s3cret"), "{e}");
        let e = validate_proxy_url("socks5://user:s3cret@h").unwrap_err();
        assert!(!e.contains("s3cret"), "{e}");
        assert!(validate_proxy_url("socks5://user:s3cret@h.example:1080").is_ok());
        assert!(validate_proxy_url("http://[2001:db8::1]:8080").is_ok());
    }

    #[test]
    fn diff_hides_credentials() {
        let new = apply_edit(
            FLOW,
            &req("ig_1", Some("socks5://user:s3cret@198.51.100.7:2080"), None),
        )
        .unwrap();
        let d = entry_diff(FLOW, &new);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].0, '-');
        assert_eq!(d[1].0, '+');
        assert!(d[1].1.contains("socks5://***@198.51.100.7:2080"), "{:?}", d);
        assert!(!d.iter().any(|(_, l)| l.contains("s3cret")));
    }

    #[test]
    fn save_backup_undo_roundtrip_without_bom() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("accounts.yaml");
        std::fs::write(&f, format!("\u{feff}{FLOW}")).unwrap();
        let new = apply_edit(FLOW, &req("fb_1", Some("socks5://203.0.113.99:1080"), None)).unwrap();
        let backup = save_with_backup(&f, &new, 1_000).unwrap();
        let on_disk = std::fs::read(&f).unwrap();
        assert!(!on_disk.starts_with(&[0xEF, 0xBB, 0xBF]), "no BOM written");
        assert_eq!(String::from_utf8(on_disk).unwrap(), new);
        assert!(
            std::fs::read_to_string(&backup)
                .unwrap()
                .contains("203.0.113.3"),
            "backup is the old file"
        );
        restore_backup(&f, &backup).unwrap();
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            FLOW,
            "undo restores the old content (BOM dropped)"
        );
        assert!(!f.with_extension("yaml.tmp").exists());
    }

    #[test]
    fn only_the_newest_backups_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("accounts.yaml");
        std::fs::write(&f, FLOW).unwrap();
        for i in 0..25 {
            save_with_backup(&f, FLOW, 1_000 + i).unwrap();
        }
        assert_eq!(
            std::fs::read_dir(backup_dir(&f)).unwrap().count(),
            MAX_BACKUPS
        );
    }

    #[test]
    fn failed_backup_leaves_the_file_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("missing.yaml"); // nothing to back up
        assert!(save_with_backup(&f, "x", 1).is_err());
        assert!(!f.exists());
    }

    #[test]
    fn redact_line_handles_several_urls_and_plain_text() {
        assert_eq!(
            redact_line("a: socks5://u:p@h:1 b: http://x:2"),
            "a: socks5://***@h:1 b: http://x:2"
        );
        assert_eq!(redact_line("no url"), "no url");
    }

    // ---- preview / apply on disk ----

    use std::collections::HashMap;

    struct MapGeo(HashMap<IpAddr, String>);
    impl CountryLookup for MapGeo {
        fn country(&self, ip: IpAddr) -> Option<String> {
            self.0.get(&ip).cloned()
        }
    }

    fn no_resolve(_: &str, _: u16) -> Option<IpAddr> {
        None
    }

    fn root_with(accounts: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        std::fs::write(
            dir.path().join("policy.toml"),
            include_str!("../../../policy.toml"),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("presets.toml"),
            include_str!("../../../presets.toml"),
        )
        .unwrap();
        std::fs::write(dir.path().join("docs/accounts.yaml"), accounts).unwrap();
        dir
    }

    fn geo() -> MapGeo {
        MapGeo(HashMap::from([
            ("198.51.100.7".parse().unwrap(), "CA".to_owned()),
            ("203.0.113.1".parse().unwrap(), "US".to_owned()),
        ]))
    }

    #[test]
    fn preview_shows_diff_lane_and_country_mismatch_without_writing() {
        let dir = root_with(FLOW);
        let r = req("ig_1", Some("socks5://user:s3cret@198.51.100.7:2080"), None);
        let p = preview_edit(dir.path(), &r, &geo(), &no_resolve).unwrap();
        assert!(p.blocking.is_empty(), "{:?}", p.blocking);
        assert_eq!(p.new_lane.as_deref(), Some("198.51.100.7:2080"));
        assert_eq!(p.detected.as_deref(), Some("CA"));
        assert_eq!(
            p.verdict,
            GeoVerdict::Mismatch {
                declared: "US".into(),
                detected: "CA".into()
            }
        );
        assert!(
            p.warnings
                .iter()
                .any(|w| w.contains("[Khai: US | Thực: CA]")),
            "{:?}",
            p.warnings
        );
        assert!(p.diff.iter().all(|(_, l)| !l.contains("s3cret")));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("docs/accounts.yaml")).unwrap(),
            FLOW,
            "nothing written"
        );
    }

    #[test]
    fn changing_the_region_to_match_clears_the_warning() {
        let dir = root_with(FLOW);
        let r = req("ig_1", Some("socks5://198.51.100.7:2080"), Some(Region::Ca));
        let p = preview_edit(dir.path(), &r, &geo(), &no_resolve).unwrap();
        assert_eq!(p.verdict, GeoVerdict::Match);
        assert!(p.warnings.is_empty());
    }

    #[test]
    fn unsafe_edits_are_blocked_in_the_preview_and_refused_on_apply() {
        let dir = root_with(FLOW);
        // another account's lane
        let r = req("ig_1", Some("socks5://203.0.113.3:1080"), None);
        let p = preview_edit(dir.path(), &r, &geo(), &no_resolve).unwrap();
        assert!(!p.blocking.is_empty(), "shared lane must block: {p:?}");
        assert!(matches!(
            apply_to_disk(dir.path(), &r, &geo(), &no_resolve, 1),
            Err(EditError::Blocked(_))
        ));
        // Tailscale address
        let r = req("ig_1", Some("socks5://100.64.1.1:1080"), None);
        assert!(!preview_edit(dir.path(), &r, &geo(), &no_resolve)
            .unwrap()
            .blocking
            .is_empty());
        // hostname that does not resolve
        let r = req("ig_1", Some("socks5://nowhere.example:1080"), None);
        let p = preview_edit(dir.path(), &r, &geo(), &no_resolve).unwrap();
        assert!(
            p.blocking.iter().any(|b| b.contains("UNPROTECTED")),
            "{p:?}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("docs/accounts.yaml")).unwrap(),
            FLOW
        );
        assert!(
            !backup_dir(&dir.path().join("docs/accounts.yaml")).exists(),
            "no backup for a refused edit"
        );
    }

    #[test]
    fn hostname_that_resolves_to_one_address_is_accepted() {
        let dir = root_with(FLOW);
        let r = req("ig_1", Some("socks5://proxy.example:1080"), None);
        let resolve =
            |h: &str, _: u16| (h == "proxy.example").then(|| "198.51.100.7".parse().unwrap());
        let p = preview_edit(dir.path(), &r, &geo(), &resolve).unwrap();
        assert!(p.blocking.is_empty(), "{:?}", p.blocking);
        assert_eq!(p.new_lane.as_deref(), Some("198.51.100.7:1080"));
    }

    #[test]
    fn apply_then_undo_restores_the_file_exactly() {
        let dir = root_with(FLOW);
        let r = req("ig_1", Some("socks5://198.51.100.7:2080"), Some(Region::Ca));
        let applied = apply_to_disk(dir.path(), &r, &geo(), &no_resolve, 5_000).unwrap();
        let now = std::fs::read_to_string(dir.path().join("docs/accounts.yaml")).unwrap();
        assert!(now.contains("198.51.100.7:2080") && now.contains("region: Ca"));
        undo(dir.path(), &applied).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("docs/accounts.yaml")).unwrap(),
            FLOW
        );
    }

    #[test]
    fn locked_island_edit_needs_confirmation_and_is_flagged() {
        let dir = root_with(FLOW);
        let mut r = req("acc_uk_01", Some("socks5://203.0.113.77:1080"), None);
        assert_eq!(
            preview_edit(dir.path(), &r, &geo(), &no_resolve).unwrap_err(),
            EditError::LockedNeedsConfirm
        );
        r.confirm_locked = true;
        let p = preview_edit(dir.path(), &r, &geo(), &no_resolve).unwrap();
        assert!(p.locked);
        assert!(p.warnings.iter().any(|w| w.contains("khóa vùng")));
    }

    #[test]
    fn the_shipped_sample_accounts_file_can_be_edited() {
        let sample = include_str!("../../../docs/accounts.yaml");
        let new = apply_edit(
            sample,
            &req(
                "acc_us_01",
                Some("socks5://203.0.113.50:1080"),
                Some(Region::Ca),
            ),
        )
        .unwrap();
        assert!(parse_accounts(&new)
            .unwrap()
            .iter()
            .any(|a| a.region == Region::Ca));
    }

    #[test]
    fn pool_file_is_optional_and_parsed() {
        let dir = root_with(FLOW);
        assert!(load_pool(dir.path()).unwrap().is_empty());
        std::fs::write(
            dir.path().join("docs/proxy-pool.yaml"),
            "pool:\n  - {name: CA-1, proxy_url: \"socks5://198.51.100.7:1080\", region: Ca}\n  - {name: any, proxy_url: \"socks5://198.51.100.8:1080\"}\n",
        )
        .unwrap();
        let p = load_pool(dir.path()).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].region, Some(Region::Ca));
        assert_eq!(p[1].region, None);
        std::fs::write(dir.path().join("docs/proxy-pool.yaml"), "pool: [").unwrap();
        assert!(load_pool(dir.path()).is_err());
    }
}
