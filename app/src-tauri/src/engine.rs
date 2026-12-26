//! Bridge to a child `ipplane run` process: one command line in, one response line out.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use ipplane_control_plane::cli::EVENT_PREFIX;

const START_TIMEOUT: Duration = Duration::from_secs(15);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Engine {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<String>,
    reply_timeout: Duration,
    /// Set by the first failed call: a late reply would answer the wrong question, so the
    /// process is never talked to again and counts as dead.
    broken: bool,
}

impl Engine {
    /// Start `ipplane run` and wait for its banner. Needs an elevated process for WFP.
    pub fn spawn(
        exe: &Path,
        root: &Path,
        accounts_file: Option<&Path>,
        extra: &[&str],
    ) -> Result<Self, String> {
        Self::spawn_with(
            exe,
            root,
            accounts_file,
            extra,
            START_TIMEOUT,
            REPLY_TIMEOUT,
        )
    }

    fn spawn_with(
        exe: &Path,
        root: &Path,
        accounts_file: Option<&Path>,
        extra: &[&str],
        start_timeout: Duration,
        reply_timeout: Duration,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(exe);
        cmd.arg("run")
            .arg("--root")
            .arg(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.args(extra);
        if let Some(f) = accounts_file {
            cmd.arg("--accounts-file").arg(f);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("không chạy được {}: {e}", exe.display()))?;
        let stdin = child.stdin.take().ok_or("không mở được stdin")?;
        let stdout = child.stdout.take().ok_or("không mở được stdout")?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut me = Self {
            child,
            stdin,
            rx,
            reply_timeout,
            broken: false,
        };
        // Informational lines (e.g. "PARTIAL: …", "EXCLUDED …") may precede the ready line: they
        // are not errors. Only the ready line starts the engine.
        let deadline = Instant::now() + start_timeout;
        let mut seen: Vec<String> = Vec::new();
        let first = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match me.rx.recv_timeout(left) {
                Ok(l) if l.starts_with("ipplane: running") => break Ok(l),
                Ok(l) => seen.push(l),
                Err(e) => break Err(e),
            }
        };
        match first {
            Ok(_) => Ok(me),
            Err(_) => {
                // Kill first: reading stderr of a process that hangs would never return.
                me.kill();
                let mut err = String::new();
                if let Some(mut s) = me.child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                Err(format!(
                    "ipplane run không khởi động (chạy bằng quyền Administrator?): {} {}",
                    seen.join(" | "),
                    err.trim()
                ))
            }
        }
    }

    /// Whether the process still runs and answers.
    pub fn is_alive(&mut self) -> bool {
        !self.broken && matches!(self.child.try_wait(), Ok(None))
    }

    /// Send one command and return its one-line reply. After an error the engine is unusable
    /// ([`is_alive`](Self::is_alive) is false) and must be replaced.
    pub fn call(&mut self, line: &str) -> Result<String, String> {
        if self.broken {
            return Err("ipplane run đã ngừng trả lời".to_owned());
        }
        let r = self.try_call(line);
        self.broken = r.is_err();
        r
    }

    fn try_call(&mut self, line: &str) -> Result<String, String> {
        writeln!(self.stdin, "{line}").map_err(|e| e.to_string())?;
        self.stdin.flush().map_err(|e| e.to_string())?;
        let deadline = Instant::now() + self.reply_timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(l) if l.starts_with(EVENT_PREFIX) => {}
                Ok(l) => return Ok(l),
                Err(_) => return Err("ipplane run không trả lời".to_owned()),
            }
        }
    }

    /// Kill the process and wait (at most 2 s) until it is gone, so that its WFP session and
    /// local ports are free for a successor.
    fn kill(&mut self) {
        self.broken = true;
        let _ = self.child.kill();
        for _ in 0..40 {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Ask the process to roll everything back and exit.
    pub fn stop(mut self) -> Result<(), String> {
        if !self.is_alive() {
            return Ok(()); // nothing to roll back: Windows removed the rules with the process
        }
        let _ = writeln!(self.stdin, "quit");
        let _ = self.stdin.flush();
        let _ = self.rx.recv_timeout(Duration::from_secs(10)); // "bye"
        for _ in 0..100 {
            if let Ok(Some(st)) = self.child.try_wait() {
                return if st.success() {
                    Ok(())
                } else {
                    Err(format!("ipplane run thoát với mã {st}"))
                };
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        self.kill();
        Err("ipplane run không thoát đúng hạn, đã buộc dừng (Windows sẽ gỡ rule khi tiến trình đóng)".into())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.kill(); // dynamic WFP session: rules vanish with the process
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// Real `ipplane run` over stdin/stdout. Needs Administrator (WFP) and a release build, so it
    /// only runs when `IPPLANE_WFP_SMOKE=1` and `IPPLANE_BIN` points at the built binaries.
    #[test]
    fn engine_roundtrip_against_real_ipplane_run() {
        if std::env::var("IPPLANE_WFP_SMOKE").as_deref() != Ok("1") {
            return;
        }
        let bin = std::path::PathBuf::from(std::env::var("IPPLANE_BIN").expect("IPPLANE_BIN"));
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = std::env::temp_dir().join(format!("ipplane-ipc-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        for f in ["policy.toml", "presets.toml"] {
            std::fs::copy(repo.join(f), dir.join(f)).unwrap();
        }
        std::fs::write(
            dir.join("docs/accounts.yaml"),
            "accounts:\n  - {id: ig_1, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.1:1080\", group: ig}\n  - {id: fb_1, region: Us, locked_region: false, asn: 1, proxy_url: \"socks5://203.0.113.2:1080\", group: fb}\n  - {id: acc_uk_01, region: Uk, locked_region: true, asn: 5089, proxy_url: \"socks5://203.0.113.3:1080\"}\n",
        )
        .unwrap();
        let mut e = Engine::spawn(&bin.join("ipplane.exe"), &dir, None, &[]).expect("spawn");
        let snap: serde_json::Value = serde_json::from_str(&e.call("snapshot").unwrap()).unwrap();
        assert_eq!(snap["total"], 3);
        assert_eq!(snap["armed"], true);
        e.call("signal fb_1 netfail").unwrap();
        let snap: serde_json::Value = serde_json::from_str(&e.call("snapshot").unwrap()).unwrap();
        assert_eq!(snap["dead"][0]["group"], "fb");
        assert_eq!(snap["blocked"], 1);
        e.stop().expect("clean stop");
        // A crash must leave nothing that blocks the automatic restart (WFP sublayer, ports).
        let mut e = Engine::spawn(&bin.join("ipplane.exe"), &dir, None, &[]).expect("spawn");
        e.child.kill().unwrap();
        for _ in 0..50 {
            if !e.is_alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!e.is_alive(), "a killed engine is noticed");
        drop(e);
        let mut e = Engine::spawn(&bin.join("ipplane.exe"), &dir, None, &[]).expect("respawn");
        let snap: serde_json::Value = serde_json::from_str(&e.call("snapshot").unwrap()).unwrap();
        assert_eq!(snap["armed"], true);
        e.stop().expect("clean stop after respawn");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The same bridge against small shell scripts that play a healthy, crashing or hanging engine.
#[cfg(all(test, unix))]
pub(crate) mod fake_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const SHORT: Duration = Duration::from_millis(400);

    pub(crate) fn fake(name: &str, body: &str) -> Result<Engine, String> {
        let dir = std::env::temp_dir().join(format!("ipplane-fake-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("engine.sh");
        std::fs::write(&exe, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        // another test's fork may briefly hold the script open for writing (ETXTBSY)
        let mut r = Err(String::new());
        for _ in 0..20 {
            r = Engine::spawn_with(&exe, &dir, None, &[], Duration::from_secs(2), SHORT);
            if !matches!(&r, Err(e) if e.contains("busy")) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        r
    }

    pub(crate) const ECHO: &str = "echo 'PARTIAL: x'; echo 'ipplane: running'
while read -r l; do
  case $l in
    quit) echo bye; exit 0;;
    die) exit 7;;
    hang) exec sleep 30;;
    noisy) echo 'event: error: late'; echo answer;;
    *) echo \"re $l\";;
  esac
done";

    #[test]
    fn replies_match_commands_and_events_are_skipped() {
        let mut e = fake("ok", ECHO).unwrap();
        assert_eq!(e.call("a").unwrap(), "re a");
        assert_eq!(e.call("noisy").unwrap(), "answer");
        assert_eq!(e.call("b").unwrap(), "re b");
        assert!(e.is_alive());
        e.stop().unwrap();
    }

    #[test]
    fn a_dead_process_is_noticed_without_talking_to_it() {
        let mut e = fake("die", ECHO).unwrap();
        writeln!(e.stdin, "die").unwrap();
        let t = Instant::now();
        while e.is_alive() && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!e.is_alive());
        assert!(e.call("a").is_err());
        assert!(e.stop().is_ok(), "stopping a dead engine is not an error");
    }

    #[test]
    fn a_hung_process_fails_the_call_once_and_then_counts_as_dead() {
        let mut e = fake("hang", ECHO).unwrap();
        assert!(e.call("hang").is_err());
        assert!(!e.is_alive());
        let t = Instant::now();
        assert!(e.call("a").is_err());
        assert!(t.elapsed() < SHORT, "no second wait");
        let t = Instant::now();
        e.stop().unwrap();
        assert!(t.elapsed() < Duration::from_secs(5), "killed, not awaited");
    }

    #[test]
    fn a_start_that_hangs_or_fails_returns_its_reason() {
        let t = Instant::now();
        assert!(fake("mute", "exec sleep 30").is_err());
        assert!(t.elapsed() < Duration::from_secs(10));
        let e = fake("fail", "echo 'cần Administrator' >&2; exit 1");
        assert!(e.err().unwrap().contains("cần Administrator"));
    }
}
