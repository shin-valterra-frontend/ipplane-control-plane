//! Which installed programs the leak guard of `[leak_guard]` applies to. Pure: the environment and
//! the file system are passed in.

use crate::policy::LeakGuardPolicy;

/// Replace every `%NAME%`; `None` when a variable is not set or a `%` is left open.
fn expand(path: &str, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let mut out = String::new();
    let mut parts = path.split('%');
    out.push_str(parts.next()?);
    while let Some(name) = parts.next() {
        out.push_str(&env(name)?);
        out.push_str(parts.next()?);
    }
    Some(out)
}

/// Paths of the guarded programs that exist on this machine, without duplicates.
#[must_use]
pub fn installed_apps(
    policy: &LeakGuardPolicy,
    env: &dyn Fn(&str) -> Option<String>,
    exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    if !policy.enabled {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for path in policy.apps.iter().filter_map(|a| expand(a, env)) {
        if exists(&path) && !out.iter().any(|p| p.eq_ignore_ascii_case(&path)) {
            out.push(path);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "ProgramFiles" => Some(r"C:\Program Files".into()),
            "ProgramFiles(x86)" => Some(r"C:\Program Files (x86)".into()),
            "Same" => Some(r"c:\program files".into()),
            _ => None,
        }
    }

    fn apps(list: &[&str], enabled: bool) -> Vec<String> {
        let policy = LeakGuardPolicy {
            enabled,
            apps: list.iter().map(|s| (*s).to_owned()).collect(),
        };
        installed_apps(&policy, &env, &|p| !p.contains("missing"))
    }

    #[test]
    fn variables_are_expanded_and_only_installed_programs_count() {
        assert_eq!(
            apps(
                &[
                    r"%ProgramFiles%\a.exe",
                    r"%ProgramFiles(x86)%\b.exe",
                    r"%ProgramFiles%\missing.exe",
                    r"%NOT_SET%\c.exe",
                    r"D:\100%\d.exe",
                    r"D:\e.exe",
                ],
                true
            ),
            [
                r"C:\Program Files\a.exe",
                r"C:\Program Files (x86)\b.exe",
                r"D:\e.exe"
            ]
        );
    }

    #[test]
    fn the_same_file_counts_once_and_a_disabled_guard_names_nothing() {
        let same = [r"%ProgramFiles%\a.exe", r"%Same%\A.exe"];
        assert_eq!(apps(&same, true), [r"C:\Program Files\a.exe"]);
        assert!(apps(&same, false).is_empty());
    }
}
