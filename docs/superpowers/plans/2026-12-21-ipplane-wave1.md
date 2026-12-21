# IppLane Wave 1 v1.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rust workspace 5 crate hiện thực Wave 1 (#4 #13 #14 #16 #18 + foundation), 20 AC đạt, `scripts/verify.sh` xanh trên Windows 11.

**Architecture:** `ipplane-domain` thuần (không phụ thuộc crate nội bộ nào) chứa mọi logic quyết định; `platform` (trait + stub WFP) và `proxy-adapters` (HMAC webhook) phụ thuộc domain; `control-plane` (capability lease, coalesce, policy defaults, reconciler skeleton) phụ thuộc domain; `ui` độc lập (chỉ kiểu IPC + badge state). Mọi thời gian đi qua `Clock` hoặc tham số `now_ms` để test tất định.

**Tech Stack:** Rust 1.100.1 (ghim), workspace deps đúng §3 Mega-Prompt, proptest, tempfile.

**Spec:** `ipplane_Wave_1_v1.0_Mega-Prompt.txt` + `docs/superpowers/specs/2026-12-21-ipplane-wave1-design.md`.

## Global Constraints

- Crate names/paths/version `0.1.0`, `edition = "2021"`, `publish = false` đúng bảng §3.
- `#![forbid(unsafe_code)]` dòng đầu `lib.rs` của domain, control-plane, ui, proxy-adapters. Không `unsafe` ở đâu cả trong Wave 1.
- domain: không dep crate `ipplane-*`, không `windows`, không `tokio`; `[dev-dependencies] toml.workspace = true`. platform: không `tokio`. ui: không dep domain/platform/proxy-adapters.
- Cây `.rs` khớp 100% F1 (không thêm file `.rs` nào: không `tests/common`, không `build.rs`, không `src/bin` cho tới commit Wave 1.1).
- `rust-toolchain.toml` và `ci.yml` ghim `1.100.1` (quyết định đã duyệt); phần còn lại của `ci.yml` giữ verbatim.
- `policy.toml`, `docs/accounts.yaml`, `docs/decision-registry.yaml`, `scripts/verify.sh` verbatim theo §4/§7.
- Mỗi `pub fn` trả `Result` có `/// # Errors` — ép bằng `#![warn(clippy::missing_errors_doc)]` trong mỗi `lib.rs`.
- `op_id` = UUIDv7; `fsync` (`sync_data`) sau mỗi `append`; rollback đi ngược.
- Commit messages đúng §5, kèm dòng `Co-Authored-By`.

## Review Focus

1. Journal có đuôi bị ghi dở (crash giữa append) → replay trả các bản ghi hợp lệ trước đó, không lỗi, không panic. (Task 2)
2. Nonce cũ bị đẩy khỏi ring 1000 rồi phát lại → vẫn bị chặn vì đã hết hạn TTL 3s (verify kiểm expiry trước). (Task 7)
3. `BlastRadiusCap::check(_, 0)` (pool rỗng) → `Ok`, không chia cho 0. (Task 6)
4. `accounts.yaml` có region lạ / thiếu trường → `Err` có thông điệp, không panic. (Task 2)
5. Coalesce nhận chuỗi action rỗng → trả `(false, latest_gen)` có tài liệu; UI không bao giờ hiện trạng thái trung gian < 200ms kể cả khi event đến dồn dập/không theo thứ tự gen. (Task 7)

---

### Task 1: Phase 0 — Bootstrap workspace

**Files:** `Cargo.toml`, `rust-toolchain.toml`, `.gitignore`, `policy.toml`, `.github/workflows/ci.yml`, `docs/{README.md,decision-registry.yaml,accounts.yaml}`, `scripts/verify.sh`, 5× `crates/*/Cargo.toml`, mọi file `.rs` trong F1 tạo rỗng-hợp-lệ (module khai báo, chưa logic), `Cargo.lock`.

- [ ] Kiểm `rg --version`, `cargo llvm-cov --version` (thiếu → ghi nhận SKIP).
- [ ] Viết các file cấu hình verbatim; `.gitignore` = `/target`, `*.swp`, `.env`, `*.wal.tmp`; README ≤ 30 dòng.
- [ ] Deps: domain{serde,serde_json,serde_yaml,sha2,crc32fast,uuid,thiserror,tracing,regex,parking_lot,hex; dev: toml,proptest,tempfile}; platform{domain,thiserror}; proxy-adapters{domain,hmac,sha2,hex,thiserror}; control-plane{domain,ed25519-dalek,rand_core,serde,thiserror,parking_lot,toml; dev: proptest}; ui{serde,thiserror}.
- [ ] Run: `cargo check --workspace --all-targets` → 0 warning; `cargo generate-lockfile` đã có lock.
- [ ] Commit `chore(workspace): bootstrap 5 crates + toolchain` (gồm `Cargo.lock`).

### Task 2: Phase 1 — Foundation (domain)

**Interfaces — Produces:**
- `clock.rs`: `trait Clock`, `SystemClock`, `ManualClock(Arc<AtomicU64>)` + `ManualClock::new(ms)`, `set(ms)`, `advance(ms)`.
- `error.rs`: `Signal`, `NetFailKind`, `SoftReason`, `Quorum`, `FlipError` (đúng §4); `DomainError { Io(String), Parse(String), Corrupt{offset:u64} }`.
- `accounts_loader.rs`: `Region`, `AccountId`, `Asn`, `Account` (đúng §4); `parse_accounts(&str) -> Result<Vec<Account>, DomainError>`; `load_accounts(&Path) -> Result<Vec<Account>, DomainError>`. YAML gốc `accounts:` list.
- `journal.rs`: `JournalEntry { op_id: Uuid, kind: String, payload: serde_json::Value }`; `Journal::open(&Path) -> Result<Journal, DomainError>`; `append(&mut self, kind, payload) -> Result<Uuid, DomainError>` (record = `u32 len LE | u32 crc32 LE | json`, `write_all` + `sync_data`); `replay(&Path) -> Result<Vec<JournalEntry>, DomainError>` dừng êm ở đuôi ngắn/CRC sai cuối file; `rollback_order(entries) -> Vec<JournalEntry>` = đảo ngược.
- `sweep.rs`: `pub const TAG_PREFIX: &str = "ipplane-"` (logic ở Task 4).
- `session_state.rs`: `SessionState` (8 state §4) — logic ở Task 8.

**Tests (unit, `#[cfg(test)]` trong từng file):**
- clock: `system_clock_after_2020` (>1_577_836_800_000), `manual_clock_set_and_advance`, `manual_clock_clones_share_time`.
- accounts: `parses_docs_accounts_yaml` (5 TK, `acc_uk_01` locked, asn 5089), `unknown_region_is_err`, `missing_field_is_err`, `load_missing_file_is_io_err`.
- journal: `append_then_replay_roundtrip`, `op_id_is_uuid_v7` (`get_version_num()==7`), `op_ids_are_monotonic`, `torn_tail_is_ignored` (cắt 3 byte cuối → còn n-1), `crc_mismatch_mid_file_is_corrupt_err`, `rollback_order_is_reverse`, `reopen_appends_after_existing`.

- [ ] Viết test → chạy `cargo test -p ipplane-domain` FAIL → hiện thực → PASS.
- [ ] Commit `feat(domain): clock, WAL journal, sweep, accounts loader`.

### Task 3: Phase 2 — Challenge #4 (domain + proxy-adapters)

**Produces:** `challenge.rs`: `Vote`, `ChallengeOutcome`, `classify(v: Vote) -> ChallengeOutcome` (luật F3 §4); `ChallengeClassifier::new()` + 4 method §4. HTTP: status ∈ {403, 503} và body khớp `(?i)captcha|cf-chl|challenge-platform|verify you are human` → `Some(Vote{l3_http:true,..false})`, còn lại `None` (429 KHÔNG phải challenge). DOM: selector khớp `(?i)#challenge-form|g-recaptcha|h-captcha|captcha` hoặc text khớp regex HTTP → `Some(Vote{l1_dom:true,..})`. `record_webhook(sig_valid, body)` → `l2_webhook = sig_valid && !body.trim().is_empty()`. `combine = classify`. `ChallengeOutcome::to_signal(&self) -> Signal` (Hard→HardChallenge{tier_hits, quorum}).
`proxy-adapters/webhook.rs`: `sign(secret:&[u8], body:&[u8]) -> String` (hex), `verify_signature(secret, body, sig_hex:&str) -> bool` (constant-time `verify_slice`, hex lỗi → false), `webhook_vote(classifier, secret, body, sig_hex) -> Vote`.

**Tests:** `tests/f3_quorum_vote.rs` — 8 test, mỗi tổ hợp (l1,l2,l3) một test: 4 tổ hợp l2=true → `Hard(Webhook)`; (1,0,1) → `Hard(TwoOfThree)`; (1,0,0),(0,0,1) → `Soft(SingleSource)`; (0,0,0) → `None`; cộng `proptest dom_alone_never_hard`. Unit challenge: `http_429_is_not_challenge`, `http_403_captcha_is_l3`, `dom_recaptcha_is_l1`, `invalid_webhook_sig_no_l2`, `to_signal_hard_counts_tiers`. Unit webhook: `sign_verify_roundtrip`, `tampered_body_fails`, `bad_hex_fails`, `wrong_secret_fails`.
- [ ] TDD như trên. Commit `feat(domain,proxy): 3-tier challenge classifier + quorum (F3)`.

### Task 4: Phase 3 — Snapshot #16

**Produces:** `snapshot.rs`: `RuleDescriptor`, `DnsPolicy`, `Snapshot` (§4); `SnapshotStore::compute_hash` = SHA-256 của `version.to_le_bytes()` rồi mỗi rule (sắp theo id) `id \0 tag \n` — bất biến thứ tự; `diff_against_baseline(cur, base)` → rỗng nếu bằng, ngược lại `vec!["hash mismatch: cur=<hex> baseline=<hex>"]`. `sweep.rs`: `find_zombies(live, baseline) -> Vec<RuleDescriptor>` (tag bắt đầu `TAG_PREFIX` và id không có trong baseline); `sweep_by_tag(live: &mut Vec<RuleDescriptor>, baseline) -> Vec<String>` xoá zombie, trả id đã xoá; rule không tag `ipplane-*` không bao giờ bị xoá.

**Tests:** `tests/snapshot_zombie.rs`: `zombie_changes_hash`, `sweep_removes_only_ipplane_zombies`, `foreign_rule_never_swept`, `hash_restored_after_sweep`, `hash_is_order_independent`, `proptest sweep_never_removes_foreign`. Unit: `diff_equal_is_empty`, `diff_mismatch_mentions_both`.
- [ ] TDD. Commit `feat(domain): content-addressed snapshot + tag-diff sweep (#16)`.

### Task 5: Phase 4 — Canary #14 + F2

**Produces:** `canary.rs`: `CanaryPolicy` (8 field = `[canary]` policy.toml, `Default` khớp file); `CanaryGuard::new(CanaryPolicy)`; `record_hit` (cửa sổ: ≥3 hit/120s→0.3, ≥2/60s→0.5, ≥1/30s→0.7; brake = min(hiện tại, mục tiêu)); `current_brake`; `maybe_recover(now)` (+0.1 mỗi ≥60s không hit, trần 1.0, làm tròn 1 chữ số). `queue.rs`: `ConcurrencyController::effective()` = `floor(base*brake)` tối thiểu 1 nếu base>0; `plan_batch(ids:&[AccountId], canary_pct:u8) -> BatchPlan{canary, main}` (canary = ceil(n*5%), ≥1 khi n>0). `asn_cache.rs`: `AsnIsolator::new(threshold:u32, window_ms:u64)`, `record_throttle(asn, now)`, `is_isolated(asn, now) -> bool`.

**Tests:** `tests/canary_brake.rs`: `one_hit_brakes_to_0_7`, `two_hits_in_60s_brake_0_5`, `three_hits_in_120s_brake_0_3`, `old_hits_outside_window_ignored`, `recovers_0_1_per_minute_to_1_0`, `no_recovery_before_interval`, `effective_concurrency_scales`, `canary_is_5_percent_min_1`, `asn_isolated_after_threshold`, `asn_other_unaffected`. `tests/f2_429_no_failover.rs`: `throttle_keeps_active`, `throttle_any_hit_count_never_failover` (proptest), `netfail_triggers_failover`, `http_429_not_classified_as_challenge`, `canary_429_brakes_main_batch`. (Cần `session_state::next_state` — viết tối thiểu ở đây, hoàn thiện Task 8.) Unit: `policy_defaults_match_policy_toml` (đọc `../../policy.toml` bằng `toml`).
- [ ] TDD. Commit `feat(domain): canary 5% guard + brake + ASN isolator (F2 #14)`.

### Task 6: Phase 5 — Split-plane #13

**Produces:** `platform/lib.rs`: `PlatformBackend` (§4), `InMemoryBackend { rules: Mutex<Vec<RuleDescriptor>>, baseline: [u8;32] }` (dùng cho test, `verify_clean` so hash). `platform/win/filters.rs`: `FilterPriority` (§4), `FilterPriority::weight() -> u8`, `tag(self, id:&str) -> String` (`ipplane-ctl-`/`ipplane-media-`/`ipplane-acct-`), `for_quarantine(scope: QuarantineScope) -> Option<FilterPriority>` (chỉ Account → `Some(Account)`), `blast_eligible(self) -> bool` (chỉ Account). `domain/quarantine.rs`: `QuarantineScope` (§4), `QuarantineError::ProtectedPlane`, `quarantine(scope, account: &AccountId) -> Result<QuarantineOrder, QuarantineError>` (Media/Control → Err). `domain/blast.rs`: `BlastVerdict`, `BlastRadiusCap::check` (total 0 → Ok; pct=dead*100/total; < thr → Ok; < 2·thr → PausePool; else Escalate), `BlastRadiusCap::applies_to_priority(p:u8) -> bool` (chỉ 30).

**Tests (unit):** platform: `priorities_are_10_20_30`, `control_media_never_quarantined`, `only_account_blast_eligible`, `tags_have_ipplane_prefix`, `in_memory_enumerate_by_prefix`, `verify_clean_matches_baseline`. domain: `quarantine_account_ok`, `quarantine_control_err`, `quarantine_media_err`, `blast_zero_total_ok`, `blast_below_threshold_ok`, `blast_at_threshold_pauses`, `blast_double_escalates`, `blast_ignores_priority_10_20`.
- [ ] TDD. Commit `feat(platform,domain): 3-plane priority + quarantine scope + blast cap (#13)`.

### Task 7: Phase 6 — Capability #18

**Produces:** `control-plane/capability.rs`: `CapabilityLease { account: String, capability: String, on: bool, exp_unix_ms: u64, nonce: [u8;16], sig: Vec<u8> }`; `LeaseIssuer::new(SigningKey, Arc<dyn Clock>, ttl_ms)` `.issue(account, capability, on) -> CapabilityLease`; `LeaseVerifier::new(VerifyingKey, Arc<dyn Clock>, ring_size)` `.verify(&lease) -> Result<(), LeaseError>` thứ tự: sig → expiry (`now >= exp` → Expired) → replay ring; `LeaseError {BadSignature, Expired, Replay}`. `coalesce.rs`: `CoalesceWindow::coalesce` (rỗng → `(false, latest_gen)`, ngược lại `(last, latest_gen)`); `Coalescer::new(window_ms)` `.push(on, now) -> u64 gen`, `.poll(now) -> Option<(bool,u64)>` chỉ phát khi `now - last_push >= window_ms`. `policy.rs`: `Policy{canary,blast,capability,bypass}` `Default` khớp policy.toml; `// TODO(wave2): policy_loader.rs`. `intent.rs`: `Intent{account, capability, desired:bool, gen:u64}`. `reconciler.rs`: `Reconciler::plan(&mut self, intents) -> Vec<Intent>` bỏ intent trùng trạng thái hiện tại (idempotent) và gen cũ. `ui/ipc.rs`: `UiCommand::Toggle{capability,on}`, `UiEvent::CapabilityState{capability,on,gen}` (serde). `ui/state.rs`: `Badge {On, Off, Pending}`, `UiState::toggle(cap, on, now)`, `apply(event)` bỏ gen cũ, `display(cap, now) -> Badge` = Pending chỉ khi chờ ≥ 200ms, trước đó giữ badge đã xác nhận.

**Tests:** `tests/capability_coalesce.rs`: `lease_valid_within_ttl`, `lease_expired_after_3s`, `nonce_replay_rejected`, `tampered_lease_rejected`, `evicted_nonce_still_expired`, `coalesce_on_off_on_is_on`, `coalesce_empty_is_off`, `coalescer_waits_200ms`, `coalescer_burst_emits_once`. Unit control-plane: `policy_default_matches_file`, `reconciler_idempotent`, `reconciler_drops_stale_gen`, `intent_roundtrip`. Unit ui: `pending_hidden_before_200ms`, `pending_shown_after_200ms`, `stale_gen_ignored`, `ipc_serde_roundtrip`.
- [ ] TDD. Commit `feat(control-plane,ui): capability lease + coalesce + PENDING (#18)`.

### Task 8: Phase 7 — F4 + DAG + Report

**Produces:** `lease.rs`: `ensure_flippable` (§4), `ensure_flip_allowed(from:&Account, to:&Account) -> Result<(), FlipError>` (locked → ImmutableIsland; region khác → CrossRegion; ASN trùng → SameAsn), `ensure_prewarmable`, `ensure_demotable` (cùng luật locked). `session_state.rs`: `next_state(cur, &Signal) -> SessionState` (Throttle → giữ nguyên; NetFail khi Active → Failover; HardChallenge → Quarantined; Soft/Healthy → giữ), `can_transition(from,to) -> bool`.

**Tests:** `tests/f4_uk_immutable.rs`: `uk_from_yaml_is_immutable`, `uk_flip_to_any_rejected`, `uk_prewarm_and_demote_rejected`, `unlocked_same_region_diff_asn_ok`, `cross_region_rejected`, `same_asn_rejected`, `proptest locked_always_rejected`. `tests/f1_import_dag.rs`: `domain_has_no_internal_deps`, `domain_has_no_windows_or_tokio`, `platform_has_no_tokio`, `ui_has_no_forbidden_deps`, `pure_crates_forbid_unsafe`, `domain_src_never_imports_other_crates`, `rs_tree_matches_f1`. Unit session_state: `lifecycle_happy_path`, `quarantined_only_to_rolledback_or_idle`.
- [ ] Chạy `bash scripts/verify.sh` → `✅ ALL CHECKS PASSED`; đếm test ≥ 60; doc build sạch.
- [ ] Viết `docs/wave1-report.md` 6 mục §8.
- [ ] Commit `feat(wave1): complete Wave 1 — F1-F4 enforced, all tests pass`.

### Task 9 (Wave 1.1, commit riêng): `ipplane-diag`

`crates/control-plane/src/bin/ipplane-diag.rs`: đọc `policy.toml` (toml) + `docs/accounts.yaml`, in bảng TK (UK = IMMUTABLE_ISLAND), policy hiệu lực, chạy `sweep_by_tag` trên `InMemoryBackend` rỗng → in "0 zombie". Thêm platform vào deps control-plane. Ghi chú vào report: AC-4 sau Wave 1.1 có thêm đúng 1 file. Chạy verify.sh xanh. Commit `feat(control-plane): ipplane-diag CLI (Wave 1.1)`.
