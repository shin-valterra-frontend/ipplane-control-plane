//! Loads `policy.toml` into a validated, canonical [`Policy`] (Wave 2, step 1).

use std::collections::HashSet;
use std::path::Path;

use crate::policy::Policy;

/// Why a policy could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyLoadError {
    #[error("cannot read policy: {0}")]
    Io(String),
    #[error("policy is not valid TOML for the schema: {0}")]
    Parse(String),
    #[error("{0}")]
    Invalid(String),
}

/// Parse, validate and canonicalise policy text. Unknown keys are rejected, CIDRs are
/// normalised (`10.0.0.5/8` → `10.0.0.0/8`) and must be unique after normalisation.
///
/// # Errors
/// [`PolicyLoadError::Parse`] for malformed TOML or unknown/missing keys;
/// [`PolicyLoadError::Invalid`] for out-of-range values, malformed or `/0` CIDRs, or duplicates.
pub fn parse_policy(text: &str) -> Result<Policy, PolicyLoadError> {
    let mut policy: Policy =
        toml::from_str(text).map_err(|e| PolicyLoadError::Parse(e.to_string()))?;
    policy
        .validate()
        .map_err(|e| PolicyLoadError::Invalid(e.to_string()))?;
    let bypass = policy
        .bypass_set()
        .map_err(|e| PolicyLoadError::Invalid(e.to_string()))?;
    let mut seen = HashSet::new();
    let mut canonical = Vec::with_capacity(bypass.cidrs().len());
    for c in bypass.cidrs() {
        let s = c.to_string();
        if !seen.insert(s.clone()) {
            return Err(PolicyLoadError::Invalid(format!(
                "duplicate bypass CIDR {s} after normalisation"
            )));
        }
        canonical.push(s);
    }
    policy.bypass.cidrs = canonical;
    Ok(policy)
}

/// Read and [`parse_policy`] a file.
///
/// # Errors
/// [`PolicyLoadError::Io`] if the file cannot be read, otherwise the errors of [`parse_policy`].
pub fn load_policy(path: &Path) -> Result<Policy, PolicyLoadError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| PolicyLoadError::Io(format!("{}: {e}", path.display())))?;
    parse_policy(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = include_str!("../../../policy.toml");

    fn with(from: &str, to: &str) -> String {
        assert!(FILE.contains(from), "fixture missing {from}");
        FILE.replace(from, to)
    }

    #[test]
    fn loads_repo_policy_toml() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policy.toml");
        assert_eq!(load_policy(&root).unwrap(), Policy::default());
    }

    #[test]
    fn normalises_host_bits() {
        let p = parse_policy(&with("\"10.0.0.0/8\"", "\"10.0.0.5/8\"")).unwrap();
        assert!(
            p.bypass.cidrs.contains(&"10.0.0.0/8".to_string()),
            "{:?}",
            p.bypass.cidrs
        );
        assert!(!p.bypass.cidrs.iter().any(|c| c == "10.0.0.5/8"));
    }

    #[test]
    fn rejects_zero_prefix() {
        let e = parse_policy(&with("\"10.0.0.0/8\"", "\"0.0.0.0/0\"")).unwrap_err();
        assert!(matches!(e, PolicyLoadError::Invalid(_)), "{e}");
    }

    #[test]
    fn rejects_threshold_out_of_range() {
        for bad in ["threshold_pct = 0", "threshold_pct = 101"] {
            let e = parse_policy(&with("threshold_pct = 10", bad)).unwrap_err();
            assert!(e.to_string().contains("threshold_pct"), "{e}");
        }
    }

    #[test]
    fn rejects_malformed_cidr() {
        let e = parse_policy(&with("\"10.0.0.0/8\"", "\"10.0.0.0\"")).unwrap_err();
        assert!(matches!(e, PolicyLoadError::Invalid(_)), "{e}");
    }

    #[test]
    fn rejects_duplicate_cidr_after_normalisation() {
        let e =
            parse_policy(&with("\"10.0.0.0/8\"", "\"10.0.0.0/8\", \"10.9.9.9/8\"")).unwrap_err();
        assert!(e.to_string().contains("duplicate"), "{e}");
    }

    #[test]
    fn rejects_unknown_field() {
        let e = parse_policy(&with(
            "threshold_pct = 10",
            "threshold_pct = 10\nthreshhold = 1",
        ))
        .unwrap_err();
        assert!(matches!(e, PolicyLoadError::Parse(_)), "{e}");
    }

    #[test]
    fn invalid_toml_is_parse_err() {
        assert!(matches!(
            parse_policy("[canary"),
            Err(PolicyLoadError::Parse(_))
        ));
    }

    #[test]
    fn missing_file_is_io_err() {
        let e = load_policy(std::path::Path::new("no/such/policy.toml")).unwrap_err();
        assert!(matches!(e, PolicyLoadError::Io(_)));
    }
}
