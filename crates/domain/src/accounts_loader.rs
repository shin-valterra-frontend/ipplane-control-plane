//! Loads `docs/accounts.yaml` into typed [`Account`] records.

use std::path::Path;

use crate::error::DomainError;

/// Operating region of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Region {
    Uk,
    Us,
    Ca,
    Sg,
    Jp,
    Kr,
}

impl Region {
    /// Parse an operator code (`US`, `uk`, `GB`…); `GB` is the UK.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Region> {
        match code.trim().to_ascii_uppercase().as_str() {
            "UK" | "GB" => Some(Region::Uk),
            "US" => Some(Region::Us),
            "CA" => Some(Region::Ca),
            "SG" => Some(Region::Sg),
            "JP" => Some(Region::Jp),
            "KR" => Some(Region::Kr),
            _ => None,
        }
    }

    /// Two-letter code shown to operators.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Region::Uk => "UK",
            Region::Us => "US",
            Region::Ca => "CA",
            Region::Sg => "SG",
            Region::Jp => "JP",
            Region::Kr => "KR",
        }
    }
}

/// Stable account identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct AccountId(pub String);

/// Autonomous system number of the egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Asn(pub u32);

/// One managed account.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Account {
    pub id: AccountId,
    pub region: Region,
    pub locked_region: bool,
    pub asn: Asn,
    pub proxy_url: String,
    pub note: Option<String>,
    /// Optional operator grouping (e.g. `ig`, `fb`, `muse`) used for fleet summaries.
    #[serde(default)]
    pub group: Option<String>,
    /// Explicit IP of a host-name `proxy_url`, written by the operator (audit trail). It is the
    /// only way a host name counts as resolved without a DNS lookup.
    #[serde(default)]
    pub resolved_ip: Option<String>,
    /// Optional `pool_id` (from `geo_pools`) this account's proxy belongs to; its IP must then
    /// lie inside the pool's CIDRs.
    #[serde(default)]
    pub pool: Option<String>,
    /// A template / example entry: never run, never counted, never an error.
    #[serde(default)]
    pub sample: bool,
    /// The operator parks this account: it is left out of the run and, when its lane is known,
    /// blocked hard so no traffic leaks while it is out.
    #[serde(default)]
    pub exclude: bool,
}

#[derive(serde::Deserialize)]
struct AccountsFile {
    accounts: Vec<Account>,
}

/// Parse the `accounts.yaml` document.
///
/// # Errors
/// Returns [`DomainError::Parse`] when the YAML is malformed, a field is missing,
/// or a region is unknown.
pub fn parse_accounts(yaml: &str) -> Result<Vec<Account>, DomainError> {
    serde_yaml::from_str::<AccountsFile>(yaml.trim_start_matches('\u{feff}'))
        .map(|f| f.accounts)
        .map_err(|e| DomainError::Parse(e.to_string()))
}

/// Read and parse an accounts file from disk.
///
/// # Errors
/// Returns [`DomainError::Io`] if the file cannot be read, or the errors of [`parse_accounts`].
pub fn load_accounts(path: &Path) -> Result<Vec<Account>, DomainError> {
    let text = std::fs::read_to_string(path)?;
    parse_accounts(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCS: &str = include_str!("../../../docs/accounts.yaml");

    #[test]
    fn powershell_style_bom_and_crlf_file_parses() {
        let y = "\u{feff}accounts:\r\n  - {id: a, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.1:1\", group: ig}\r\n  - {id: b, region: Uk, locked_region: true, asn: 5089, proxy_url: \"socks5://203.0.113.2:1\"}\r\n";
        assert_eq!(parse_accounts(y).unwrap().len(), 2);
    }

    #[test]
    fn region_codes_roundtrip() {
        for r in [
            Region::Uk,
            Region::Us,
            Region::Ca,
            Region::Sg,
            Region::Jp,
            Region::Kr,
        ] {
            assert_eq!(Region::from_code(r.code()), Some(r));
        }
        assert_eq!(Region::from_code("gb"), Some(Region::Uk));
        assert_eq!(Region::from_code("DE"), None);
    }

    #[test]
    fn utf8_bom_is_ignored() {
        let y = "\u{feff}accounts:\n  - {id: a, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.1:1\"}\n";
        assert_eq!(parse_accounts(y).unwrap().len(), 1);
    }

    #[test]
    fn group_is_optional_and_parsed() {
        let y = "accounts:\n  - {id: a, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.1:1\", group: ig}\n  - {id: b, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.2:1\"}\n";
        let a = parse_accounts(y).unwrap();
        assert_eq!(a[0].group.as_deref(), Some("ig"));
        assert_eq!(a[1].group, None);
    }

    #[test]
    fn parses_docs_accounts_yaml() {
        let accs = parse_accounts(DOCS).unwrap();
        assert_eq!(accs.len(), 5);
        let uk = &accs[0];
        assert_eq!(uk.id, AccountId("acc_uk_01".into()));
        assert_eq!(uk.region, Region::Uk);
        assert!(uk.locked_region);
        assert_eq!(uk.asn, Asn(5089));
        assert!(accs[1..].iter().all(|a| !a.locked_region));
    }

    #[test]
    fn unknown_region_is_err() {
        let y =
            "accounts:\n  - {id: x, region: Mars, locked_region: false, asn: 1, proxy_url: p}\n";
        assert!(matches!(parse_accounts(y), Err(DomainError::Parse(_))));
    }

    #[test]
    fn missing_field_is_err() {
        let y = "accounts:\n  - {id: x, region: Us, locked_region: false, proxy_url: p}\n";
        let err = parse_accounts(y).unwrap_err();
        assert!(err.to_string().contains("asn"), "{err}");
    }

    #[test]
    fn load_missing_file_is_io_err() {
        let r = load_accounts(std::path::Path::new("definitely/not/here.yaml"));
        assert!(matches!(r, Err(DomainError::Io(_))));
    }
}
