//! `ipplane`: the operator app.
//!
//! ```text
//! ipplane validate [--root DIR]                     check config; exit 0 clean, 2 issues, 1 broken
//! ipplane plan     [--root DIR]                     dry-run report, touches nothing
//! ipplane run      [--root DIR] [--ttl-ms N] [--journal FILE] [--allow-issues]
//!                                                   (Windows, elevated) install the bypass and run
//! ipplane cleanup --force                           (Windows, elevated) remove leftover IppLane rules
//! ```
//! `run` reads operator commands from stdin (see `cli`), renews the dead-man lease while alive, and
//! rolls everything back on `quit`, on end of input, and — because the WFP session is dynamic — if
//! the process is killed or crashes.
#![forbid(unsafe_code)]

use std::path::PathBuf;

use ipplane_control_plane::cli::{load_fleet_config, system_resolver};
use ipplane_control_plane::fleet::{FleetConfig, FleetPlan};

const USAGE: &str = "usage: ipplane <validate|plan|run|cleanup> [--root DIR] [--ttl-ms N] [--journal FILE] [--allow-issues] [--force] [--headless]";

#[derive(Debug, PartialEq, Eq)]
struct Opts {
    cmd: String,
    root: PathBuf,
    ttl_ms: u64,
    journal: Option<PathBuf>,
    allow_issues: bool,
    force: bool,
    headless: bool,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut it = args.iter();
    let cmd = it.next().ok_or_else(|| USAGE.to_owned())?.clone();
    if !["validate", "plan", "run", "cleanup"].contains(&cmd.as_str()) {
        return Err(USAGE.to_owned());
    }
    let mut o = Opts {
        cmd,
        root: PathBuf::from("."),
        ttl_ms: 30_000,
        journal: None,
        allow_issues: false,
        force: false,
        headless: false,
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--root" => o.root = PathBuf::from(it.next().ok_or("--root needs a directory")?),
            "--journal" => {
                o.journal = Some(PathBuf::from(it.next().ok_or("--journal needs a file")?))
            }
            "--ttl-ms" => {
                o.ttl_ms = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v| *v >= 3)
                    .ok_or("--ttl-ms needs a number of at least 3")?;
            }
            "--allow-issues" => o.allow_issues = true,
            "--force" => o.force = true,
            "--headless" => o.headless = true,
            other => return Err(format!("unknown option `{other}`; {USAGE}")),
        }
    }
    Ok(o)
}

fn load(o: &Opts) -> Result<(FleetConfig, FleetPlan), String> {
    let cfg = load_fleet_config(&o.root, &system_resolver)?;
    let plan = FleetPlan::build(&cfg).map_err(|e| e.to_string())?;
    Ok((cfg, plan))
}

fn real_main(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    match o.cmd.as_str() {
        "cleanup" => cleanup(&o),
        "validate" | "plan" | "run" => {
            let (_, plan) = match load(&o) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ipplane: {e}");
                    return 1;
                }
            };
            let issues = plan.issues();
            match o.cmd.as_str() {
                "validate" => {
                    println!(
                        "{} account(s), {} issue(s)",
                        plan.entries.len(),
                        issues.len()
                    );
                    for (acc, msg) in &issues {
                        println!("UNPROTECTED {}: {msg}", acc.0);
                    }
                    i32::from(!issues.is_empty()) * 2
                }
                "plan" => {
                    print!("{}", plan.render());
                    i32::from(!issues.is_empty()) * 2
                }
                _ => {
                    if !issues.is_empty() && !o.allow_issues {
                        eprintln!(
                            "ipplane: refusing to run with {} issue(s); fix them (see `ipplane validate`) or pass --allow-issues",
                            issues.len()
                        );
                        return 2;
                    }
                    run(&o, plan)
                }
            }
        }
        _ => 1,
    }
}

#[cfg(windows)]
fn run(o: &Opts, plan: FleetPlan) -> i32 {
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::Duration;

    use ipplane_control_plane::cli::run_loop;
    use ipplane_control_plane::fleet::{Fleet, WfpFleetBackend};
    use ipplane_domain::clock::MonotonicClock;
    use ipplane_domain::journal::Journal;

    let journal = match &o.journal {
        Some(p) => match Journal::open(p) {
            Ok(j) => Some(j),
            Err(e) => {
                eprintln!("ipplane: journal {}: {e}", p.display());
                return 1;
            }
        },
        None => None,
    };
    let clock = Arc::new(MonotonicClock::new());
    let backend = match WfpFleetBackend::new(clock.clone(), o.ttl_ms) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ipplane: {e}");
            return 1;
        }
    };
    let n = plan.entries.len();
    let mut fleet = match Fleet::start(plan, backend, clock, journal) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("ipplane: cannot start (run elevated?): {e}");
            return 1;
        }
    };
    println!("ipplane: running {n} account(s); commands: status, log, signal, check, quit");
    let (tx, rx) = mpsc::channel();
    let headless = o.headless;
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
        // `--headless` (Task Scheduler, `< nul`): stdin EOF must not trigger the rollback, so keep
        // the sender alive and let the loop keep heartbeating until the process is stopped.
        if headless {
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
    });
    let tick = Duration::from_millis((o.ttl_ms / 3).max(1));
    let mut out = std::io::stdout();
    match run_loop(
        &mut fleet,
        &rx,
        tick,
        &mut |f| f.backend().heartbeat(),
        &mut out,
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!(
                "ipplane: rollback failed: {e}; stop this process to let Windows remove the rules"
            );
            1
        }
    }
}

#[cfg(not(windows))]
fn run(_: &Opts, _: FleetPlan) -> i32 {
    eprintln!("ipplane: `run` needs Windows (WFP backend)");
    1
}

#[cfg(windows)]
fn cleanup(o: &Opts) -> i32 {
    if !o.force {
        eprintln!("ipplane: cleanup also removes the rules of a running ipplane; stop it first, then pass --force");
        return 1;
    }
    match ipplane_platform::win::wfp::WfpEngine::open_static().and_then(|e| e.remove_all_ipplane())
    {
        Ok(n) => {
            println!("cleanup: removed {n} IppLane filter(s)");
            0
        }
        Err(e) => {
            eprintln!("ipplane: cleanup failed (run elevated?): {e}");
            1
        }
    }
}

#[cfg(not(windows))]
fn cleanup(o: &Opts) -> i32 {
    if !o.force {
        eprintln!("ipplane: cleanup needs --force");
    } else {
        eprintln!("ipplane: cleanup needs Windows");
    }
    1
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(real_main(&args));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn parses_options() {
        let o = parse_opts(&a(&[
            "run",
            "--root",
            "D:/cfg",
            "--ttl-ms",
            "9000",
            "--allow-issues",
            "--journal",
            "j.wal",
        ]))
        .unwrap();
        assert_eq!(o.cmd, "run");
        assert_eq!(o.root, PathBuf::from("D:/cfg"));
        assert_eq!((o.ttl_ms, o.allow_issues, o.force), (9000, true, false));
        assert_eq!(o.journal, Some(PathBuf::from("j.wal")));
    }

    #[test]
    fn headless_flag_is_parsed_and_off_by_default() {
        assert!(parse_opts(&a(&["run", "--headless"])).unwrap().headless);
        assert!(!parse_opts(&a(&["run"])).unwrap().headless);
    }

    #[test]
    fn defaults_and_errors() {
        let o = parse_opts(&a(&["validate"])).unwrap();
        assert_eq!(
            (o.root.as_path(), o.ttl_ms),
            (std::path::Path::new("."), 30_000)
        );
        for bad in [
            &[][..],
            &["nope"],
            &["run", "--ttl-ms", "x"],
            &["run", "--ttl-ms", "1"],
            &["run", "--root"],
            &["run", "--wat"],
        ] {
            assert!(parse_opts(&a(bad)).is_err(), "{bad:?}");
        }
    }
}
