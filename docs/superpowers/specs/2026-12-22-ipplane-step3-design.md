# IppLane Step 3 — design (assumptions are mine, not from the Mega-Prompt)

The Mega-Prompt names #8/#9/#12/#15 but does not define them. Everything below is my design; Shin delegated
design decisions on 2026-12-22. Invariants kept: F1 one-way DAG, F2 (429 is Throttle, never failover), F3 quorum,
F4 (locked_region never flips/prewarms/demotes), never cut Tailscale/LAN/media, IPv6 fd7a:115c:a1e0::/48 stays bypassed.

Use case: ~100 accounts (Muse AI image generation + multi-account social media) on one Windows 11 operations box.
Scope boundary: network-lane isolation, health, quarantine and rollback only — no detection-evasion features.

## #8 Kill Switch (fail-closed per lane)
- **Lane** = the egress endpoint of an account (`proxy_url` host:port). Per-account kill = BLOCK TCP+UDP to that lane's IP:port.
  Other accounts, Tailscale, LAN and media are untouched because bypass PERMITs (weight 14–15) outrank BLOCK (weight ≤ 8) in the same sublayer.
- **Global kill** (block all non-bypass) exists but needs `--global`, a dry-run first, and a dead-man timer.
- **Safety rails (all enforced in code + tests):**
  1. Arm only if the bypass PERMITs (incl. Tailscale v4+v6) are in the same transaction and listed first.
  2. Dynamic session only; BLOCKs vanish if the process dies.
  3. Dead-man lease: every armed BLOCK has a TTL (default 30 s, renewed by heartbeat); expiry ⇒ disarm. A frozen control plane cannot strand a block.
  4. Refuse to arm if the plan would block a bypass CIDR or a lane inside a bypass CIDR (overlap check).
  5. F4: a locked account's lane is quarantined in place — never failed over to another egress.

## #9 Policy profiles/presets
- `presets.toml`: named profiles (canary/blast/concurrency/killswitch mode/prewarm/probation knobs) + `[[assign]]` rules (match by region, id glob, tag) → profile. `Account` struct is unchanged (spec §4).
- Resolution order: exact id > region > default. Validation rejects unknown profiles, overlapping assignments with different profiles, and any profile that lowers a locked account below the F4 floor.

## #12 Predictive pre-warm
- Planner turns expected activity windows into `PrewarmAction{account, start_at}` with lead time; honours canary brake, ASN isolator and a max-concurrent-prewarm cap; skips locked accounts (F4).

## #15 Proof-of-Clean probation
- After quarantine/failover an account re-enters through probation: N consecutive clean checks over ≥ min duration, clean `verify_clean` hash, zero throttles; concurrency ramps 25 → 50 → 100 %; any failure resets to the first stage.

## Fleet layer (the "app")
- `fleet`: expand presets over accounts → per-lane desired state; `plan` (dry-run diff), `validate` (duplicate CIDR/port/lane conflicts), `apply` (journal-backed, reverse rollback), per-account failure isolation with blast-cap pause, one-touch `rollback`/`cleanup`.
- Binary `ipplane` (crates/control-plane/src/bin/ipplane.rs): `validate | plan | apply | status | rollback | cleanup`.
- Packaging: release build + zip with config templates and RUNBOOK (run/rollback), built in CI as an artifact.
