//! Bridge to a child `ipplane run` process: one command line in, one response line out.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ipplane_control_plane::cli::EVENT_PREFIX;

const START_TIMEOUT: Duration = Duration::from_secs(15);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// How much of the engine's stderr is kept, from the end.
const STDERR_KEEP: usize = 8 * 1024;

/// Something the engine did on its own, not in reply to a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    /// A line tagged [`EVENT_PREFIX`], without the tag.
    Line(String),
    /// The process ended or stopped answering.
    Down,
}

/// The end of a child's stderr, read all the time so that the child never blocks on a full pipe.
#[derive(Clone, Default)]
struct Tail {
    buf: Arc<Mutex<Vec<u8>>>,
    ended: Arc<AtomicBool>,
}

impl Tail {
    fn follow(mut from: impl Read + Send + 'static) -> Self {
        let me = Self::default();
        let t = me.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = from.read(&mut chunk) {
                if let Ok(mut b) = t.buf.lock() {
                    b.extend_from_slice(&chunk[..n]);
                    let extra = b.len().saturating_sub(STDERR_KEEP);
                    b.drain(..extra);
                }
            }
            t.ended.store(true, Ordering::Release);
        });
        me
    }

    /// What is there now, after giving the reader up to `wait` to reach the end. The wait is
    /// bounded because a grandchild may hold the pipe open long after the child is gone.
    fn text(&self, wait: Duration) -> String {
        let until = Instant::now() + wait;
        while !self.ended.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.buf
            .lock()
            .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
            .unwrap_or_default()
    }
}

pub struct Engine {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<String>,
    reply_timeout: Duration,
    /// Set by the first failed call: a late reply would answer the wrong question, so the
    /// process is never talked to again and counts as dead.
    broken: bool,
    /// Set the moment its stdout closes, which is before the process can be reaped.
    gone: Arc<AtomicBool>,
    stderr: Tail,
    events: Sender<EngineEvent>,
}

impl Engine {
    /// Start `ipplane run` and wait for its banner. Needs an elevated process for WFP. Whatever
    /// it does on its own from then on goes to `events`.
    pub fn spawn(
        exe: &Path,
        root: &Path,
        accounts_file: Option<&Path>,
        extra: &[&str],
        events: Sender<EngineEvent>,
    ) -> Result<Self, String> {
        Self::spawn_with(
            exe,
            root,
            accounts_file,
            extra,
            events,
            START_TIMEOUT,
            REPLY_TIMEOUT,
        )
    }

    fn spawn_with(
        exe: &Path,
        root: &Path,
        accounts_file: Option<&Path>,
        extra: &[&str],
        events: Sender<EngineEvent>,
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
        let stderr = Tail::follow(child.stderr.take().ok_or("không mở được stderr")?);
        let gone = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (gone2, events2) = (gone.clone(), events.clone());
        std::thread::spawn(move || {
            let mut out = BufReader::new(stdout);
            let mut raw = Vec::new();
            // bytes, not `lines()`: that one stops for good at the first invalid UTF-8
            while matches!(out.read_until(b'\n', &mut raw), Ok(1..)) {
                let line = String::from_utf8_lossy(&raw).trim_end().to_owned();
                raw.clear();
                if let Some(e) = line.strip_prefix(EVENT_PREFIX) {
                    let _ = events2.send(EngineEvent::Line(e.to_owned()));
                } else if tx.send(line).is_err() {
                    break;
                }
            }
            gone2.store(true, Ordering::Release);
            let _ = events2.send(EngineEvent::Down);
        });
        let mut me = Self {
            child,
            stdin,
            rx,
            reply_timeout,
            broken: false,
            gone,
            stderr,
            events,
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
                me.kill(); // first, or its stderr would never end
                let err = me.stderr.text(Duration::from_millis(500));
                Err(format!(
                    "ipplane run không khởi động (chạy bằng quyền Administrator?): {} {}",
                    seen.join(" | "),
                    err
                ))
            }
        }
    }

    /// Whether the process still runs and answers.
    pub fn is_alive(&mut self) -> bool {
        !self.broken
            && !self.gone.load(Ordering::Acquire)
            && matches!(self.child.try_wait(), Ok(None))
    }

    /// The last thing it complained about on stderr, to explain a crash.
    pub fn last_error(&self) -> Option<String> {
        let text = self.stderr.text(Duration::from_millis(100));
        let line = text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty() && !l.starts_with("INFO"))?;
        Some(line.trim().chars().take(160).collect())
    }

    /// Send one command and return its one-line reply. After an error the engine is unusable
    /// ([`is_alive`](Self::is_alive) is false) and must be replaced.
    pub fn call(&mut self, line: &str) -> Result<String, String> {
        if self.broken {
            return Err("ipplane run đã ngừng trả lời".to_owned());
        }
        let r = self.try_call(line);
        if r.is_err() {
            self.broken = true;
            let _ = self.events.send(EngineEvent::Down);
        }
        r
    }

    fn try_call(&mut self, line: &str) -> Result<String, String> {
        writeln!(self.stdin, "{line}").map_err(|e| e.to_string())?;
        self.stdin.flush().map_err(|e| e.to_string())?;
        self.rx
            .recv_timeout(self.reply_timeout)
            .map_err(|_| "ipplane run không trả lời".to_owned())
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
        let mut e = Engine::spawn(&bin.join("ipplane.exe"), &dir, None, &[], mpsc::channel().0)
            .expect("spawn");
        let snap: serde_json::Value = serde_json::from_str(&e.call("snapshot").unwrap()).unwrap();
        assert_eq!(snap["total"], 3);
        assert_eq!(snap["armed"], true);
        e.call("signal fb_1 netfail").unwrap();
        let snap: serde_json::Value = serde_json::from_str(&e.call("snapshot").unwrap()).unwrap();
        assert_eq!(snap["dead"][0]["group"], "fb");
        assert_eq!(snap["blocked"], 1);
        e.stop().expect("clean stop");
        // A crash must leave nothing that blocks the automatic restart (WFP sublayer, ports).
        let mut e = Engine::spawn(&bin.join("ipplane.exe"), &dir, None, &[], mpsc::channel().0)
            .expect("spawn");
        e.child.kill().unwrap();
        for _ in 0..50 {
            if !e.is_alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!e.is_alive(), "a killed engine is noticed");
        drop(e);
        let mut e = Engine::spawn(&bin.join("ipplane.exe"), &dir, None, &[], mpsc::channel().0)
            .expect("respawn");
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
        fake_with(name, body, &mpsc::channel().0)
    }

    pub(crate) fn fake_with(
        name: &str,
        body: &str,
        events: &Sender<EngineEvent>,
    ) -> Result<Engine, String> {
        let dir = std::env::temp_dir().join(format!("ipplane-fake-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("engine.sh");
        std::fs::write(&exe, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        // another test's fork may briefly hold the script open for writing (ETXTBSY)
        let mut r = Err(String::new());
        for _ in 0..20 {
            let ev = events.clone();
            r = Engine::spawn_with(&exe, &dir, None, &[], ev, Duration::from_secs(2), SHORT);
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
    fn an_engine_that_writes_a_lot_to_stderr_keeps_answering() {
        let mut e = fake(
            "chatty",
            "echo 'ipplane: running'
while read -r l; do head -c 300000 /dev/zero | tr '\\0' 'x' >&2; echo \"re $l\"; done",
        )
        .unwrap();
        assert_eq!(e.call("a").unwrap(), "re a");
        assert_eq!(e.call("b").unwrap(), "re b");
    }

    #[test]
    fn a_failed_start_does_not_wait_for_a_grandchild_that_holds_stderr() {
        let t = Instant::now();
        let e = fake("orphan", "echo 'lý do' >&2; sleep 20 & exec sleep 20");
        assert!(e.err().unwrap().contains("lý do"));
        assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());
    }

    #[test]
    fn a_line_that_is_not_utf8_does_not_end_the_conversation() {
        let mut e = fake(
            "bytes",
            "echo 'ipplane: running'; while read -r l; do printf 'event: \\377\\n'; echo \"re $l\"; done",
        )
        .unwrap();
        assert_eq!(e.call("a").unwrap(), "re a");
    }

    #[test]
    fn a_death_is_told_at_once_with_the_last_complaint() {
        let (tx, events) = mpsc::channel();
        let body = "echo 'ipplane: running'; read -r l; echo 'INFO x' >&2
echo 'mất quyền WFP' >&2; echo 'INFO y' >&2; exit 3";
        let mut e = fake_with("tell", body, &tx).unwrap();
        assert!(e.is_alive() && events.try_recv().is_err());
        writeln!(e.stdin, "go").unwrap();
        let got = events.recv_timeout(Duration::from_millis(1_000)).unwrap();
        assert_eq!(got, EngineEvent::Down);
        assert!(!e.is_alive(), "no matter whether it can be reaped yet");
        assert_eq!(e.last_error().unwrap(), "mất quyền WFP");
    }

    #[test]
    fn events_are_passed_on_without_anybody_asking() {
        let (tx, events) = mpsc::channel();
        let body = "echo 'ipplane: running'; echo 'event: isolated a Failover'; exec sleep 5";
        let mut e = fake_with("event", body, &tx).unwrap();
        let got = events.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(got, EngineEvent::Line("isolated a Failover".into()));
        // a hang is a death too
        assert!(e.call("x").is_err());
        let got = events.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(got, EngineEvent::Down);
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
