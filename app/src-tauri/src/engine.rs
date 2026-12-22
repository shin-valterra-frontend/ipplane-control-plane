//! Bridge to a child `ipplane run` process: one command line in, one response line out.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

pub struct Engine {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<String>,
}

impl Engine {
    /// Start `ipplane run` and wait for its banner. Needs an elevated process for WFP.
    pub fn spawn(
        exe: &Path,
        root: &Path,
        accounts_file: Option<&Path>,
        extra: &[&str],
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
        let mut me = Self { child, stdin, rx };
        // Informational lines (e.g. "PARTIAL: …", "EXCLUDED …") may precede the ready line: they
        // are not errors. Only the ready line starts the engine.
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut seen: Vec<String> = Vec::new();
        let first = loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match me.rx.recv_timeout(left) {
                Ok(l) if l.starts_with("ipplane: running") => break Ok(l),
                Ok(l) => seen.push(l),
                Err(e) => break Err(e),
            }
        };
        match first {
            Ok(_) => Ok(me),
            Err(_) => {
                let mut err = String::new();
                if let Some(mut s) = me.child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                let _ = me.child.kill();
                Err(format!(
                    "ipplane run không khởi động (chạy bằng quyền Administrator?): {} {}",
                    seen.join(" | "),
                    err.trim()
                ))
            }
        }
    }

    /// Send one command and return its one-line reply.
    pub fn call(&mut self, line: &str) -> Result<String, String> {
        writeln!(self.stdin, "{line}").map_err(|e| e.to_string())?;
        self.stdin.flush().map_err(|e| e.to_string())?;
        self.rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| "ipplane run không trả lời".to_owned())
    }

    /// Ask the process to roll everything back and exit.
    pub fn stop(mut self) -> Result<(), String> {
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
        let _ = self.child.kill();
        Err("ipplane run không thoát đúng hạn, đã buộc dừng (Windows sẽ gỡ rule khi tiến trình đóng)".into())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.child.kill(); // dynamic WFP session: rules vanish with the process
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
