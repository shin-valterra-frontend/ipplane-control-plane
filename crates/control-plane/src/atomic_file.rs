//! Crash-safe file replacement: write a temporary file next to the target, flush it to disk, then
//! rename it over the target. A power cut leaves either the old content or the new, never half.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Extra rename attempts: on Windows an antivirus or indexer may hold the target for a moment.
const RENAME_RETRIES: u32 = 5;
const RENAME_RETRY_DELAY: Duration = Duration::from_millis(20);

/// Unique per process and call, so two writers never share a temporary file. Ends in `.tmp`.
fn tmp_path(file: &Path) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let mut name = file.file_name().unwrap_or_default().to_os_string();
    name.push(format!(
        ".{}-{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    file.with_file_name(name)
}

fn write_synced(tmp: &Path, target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)?;
    if let Ok(m) = std::fs::metadata(target) {
        // Keep the target's permissions: these files may hold proxy passwords.
        f.set_permissions(m.permissions())?;
    }
    f.write_all(bytes)?;
    f.sync_all()
}

fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut left = RENAME_RETRIES;
    loop {
        match std::fs::rename(from, to) {
            Err(e) if left > 0 && e.kind() == std::io::ErrorKind::PermissionDenied => {
                left -= 1;
                std::thread::sleep(RENAME_RETRY_DELAY);
            }
            r => return r,
        }
    }
}

/// Replace `file` with `bytes` atomically, creating its folder when missing. On error the old
/// content is untouched and the temporary file is removed.
///
/// # Errors
/// The I/O error of the step that failed.
pub fn write_atomic(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = tmp_path(file);
    let r = write_synced(&tmp, file, bytes).and_then(|()| rename_with_retry(&tmp, file));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return r;
    }
    // Make the rename itself durable. Windows cannot open a folder this way; NTFS journals it.
    #[cfg(unix)]
    if let Some(d) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::File::open(d)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn creates_folder_replaces_content_and_leaves_no_temp_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("state/ports.json");
        write_atomic(&f, b"a longer first version").unwrap();
        write_atomic(&f, b"second").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"second");
        assert_eq!(names(f.parent().unwrap()), ["ports.json"]);
    }

    #[test]
    fn a_failed_write_keeps_the_target_and_cleans_up() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("ports.json");
        // a non-empty folder in the target's place makes the final rename fail
        std::fs::create_dir(&f).unwrap();
        std::fs::write(f.join("keep"), b"old").unwrap();
        assert!(write_atomic(&f, b"new").is_err());
        assert_eq!(std::fs::read(f.join("keep")).unwrap(), b"old");
        assert_eq!(names(d.path()), ["ports.json"], "no temp file left");
    }

    #[test]
    fn readers_never_see_a_partial_file_while_writers_race() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("m.yaml");
        write_atomic(&f, "0".repeat(4096).as_bytes()).unwrap();
        std::thread::scope(|s| {
            for c in ["1", "2"] {
                let f = &f;
                s.spawn(move || {
                    for _ in 0..25 {
                        // Windows may refuse a replace while a reader holds the file open; the
                        // guarantee under test is that content is never torn.
                        let _ = write_atomic(f, c.repeat(4096).as_bytes());
                    }
                });
            }
            for _ in 0..200 {
                if let Ok(b) = std::fs::read(&f) {
                    assert_eq!(b.len(), 4096);
                    assert!(b.iter().all(|x| *x == b[0]), "torn read");
                }
            }
        });
        assert_eq!(names(d.path()), ["m.yaml"]);
    }

    #[cfg(unix)]
    #[test]
    fn keeps_the_permissions_of_the_target() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("proxies.yaml");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&f, b"y").unwrap();
        let mode = std::fs::metadata(&f).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
