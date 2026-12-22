//! Where the GUI keeps its configuration.
//!
//! * Portable / zip layout: `policy.toml` sits next to the executable: use that folder.
//! * Installed layout (installer): the install folder holds only read-only defaults. Operator
//!   data (`accounts.yaml`, backups, the GeoIP database) lives in a separate data folder that is
//!   seeded once from `defaults/` and never overwritten, so an upgrade cannot erase it.
//! * `IPPLANE_ROOT` always wins.

use std::path::{Path, PathBuf};

/// The chosen config folder and, for an installed layout, the defaults to seed it from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootChoice {
    pub root: PathBuf,
    pub seed_from: Option<PathBuf>,
}

/// Pure decision. `resource_dirs` are folders that may hold the installed `defaults/` directory
/// (the exe folder, and `../Resources` inside a macOS `.app`).
pub fn resolve_root(
    env_root: Option<PathBuf>,
    exe_dir: &Path,
    resource_dirs: &[PathBuf],
    data_dir: Option<PathBuf>,
) -> RootChoice {
    if let Some(root) = env_root {
        return RootChoice {
            root,
            seed_from: None,
        };
    }
    if exe_dir.join("policy.toml").exists() {
        return RootChoice {
            root: exe_dir.to_owned(),
            seed_from: None,
        };
    }
    let defaults = resource_dirs
        .iter()
        .map(|d| d.join("defaults"))
        .find(|d| d.is_dir());
    match (defaults, data_dir) {
        (Some(d), Some(data)) => RootChoice {
            root: data,
            seed_from: Some(d),
        },
        _ => RootChoice {
            root: exe_dir.to_owned(),
            seed_from: None,
        },
    }
}

/// Per-machine data folder for an installed app.
pub fn default_data_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join("IppLane"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library/Application Support/IppLane"))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .map(|p| PathBuf::from(p).join("ipplane"))
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share/ipplane"))
            })
    }
}

/// Copy every file under `defaults` that does not exist yet in `data`. Existing files are never
/// touched. Returns how many files were created.
pub fn seed_missing(defaults: &Path, data: &Path) -> std::io::Result<usize> {
    let mut n = 0;
    std::fs::create_dir_all(data)?;
    for entry in std::fs::read_dir(defaults)? {
        let entry = entry?;
        let (src, dst) = (entry.path(), data.join(entry.file_name()));
        if entry.file_type()?.is_dir() {
            n += seed_missing(&src, &dst)?;
        } else if !dst.exists() {
            std::fs::copy(&src, &dst)?;
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ipplane-paths-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn env_root_wins_then_portable_then_installed() {
        let exe = tmp("exe");
        let data = tmp("data");
        let env = Some(PathBuf::from("X:/cfg"));
        assert_eq!(
            resolve_root(env, &exe, &[exe.clone()], Some(data.clone())).root,
            PathBuf::from("X:/cfg")
        );

        // installed: no policy.toml beside the exe, but defaults/ exists
        std::fs::create_dir_all(exe.join("defaults")).unwrap();
        let c = resolve_root(None, &exe, &[exe.clone()], Some(data.clone()));
        assert_eq!(
            c,
            RootChoice {
                root: data.clone(),
                seed_from: Some(exe.join("defaults"))
            }
        );

        // portable: policy.toml beside the exe
        std::fs::write(exe.join("policy.toml"), "x").unwrap();
        let c = resolve_root(None, &exe, &[exe.clone()], Some(data.clone()));
        assert_eq!(
            c,
            RootChoice {
                root: exe.clone(),
                seed_from: None
            }
        );
    }

    #[test]
    fn macos_bundle_finds_defaults_in_resources() {
        let exe = tmp("macos-exe");
        let res = tmp("macos-res");
        std::fs::create_dir_all(res.join("defaults")).unwrap();
        let data = tmp("macos-data");
        let c = resolve_root(None, &exe, &[exe.clone(), res.clone()], Some(data.clone()));
        assert_eq!(c.seed_from, Some(res.join("defaults")));
        assert_eq!(c.root, data);
    }

    #[test]
    fn without_defaults_or_data_dir_it_falls_back_to_the_exe_folder() {
        let exe = tmp("fallback");
        assert_eq!(resolve_root(None, &exe, &[exe.clone()], None).root, exe);
        assert_eq!(
            resolve_root(None, &exe, &[exe.clone()], Some(tmp("d2"))).seed_from,
            None
        );
    }

    #[test]
    fn seeding_never_overwrites_operator_data() {
        let defaults = tmp("defaults");
        let data = tmp("seed-data");
        std::fs::create_dir_all(defaults.join("docs")).unwrap();
        std::fs::write(defaults.join("policy.toml"), "default policy").unwrap();
        std::fs::write(defaults.join("docs/accounts.yaml"), "default accounts").unwrap();
        assert_eq!(seed_missing(&defaults, &data).unwrap(), 2);
        // the operator edits their accounts and an upgrade re-runs seeding with new defaults
        std::fs::write(data.join("docs/accounts.yaml"), "MY ACCOUNTS").unwrap();
        std::fs::write(defaults.join("docs/accounts.yaml"), "new default").unwrap();
        std::fs::write(defaults.join("presets.toml"), "new file").unwrap();
        assert_eq!(
            seed_missing(&defaults, &data).unwrap(),
            1,
            "only the new file is created"
        );
        assert_eq!(
            std::fs::read_to_string(data.join("docs/accounts.yaml")).unwrap(),
            "MY ACCOUNTS"
        );
        assert_eq!(
            std::fs::read_to_string(data.join("presets.toml")).unwrap(),
            "new file"
        );
        assert_eq!(seed_missing(&defaults, &data).unwrap(), 0, "idempotent");
    }
}
