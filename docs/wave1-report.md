# IppLane Wave 1 v1.0 — Report

Ngày: 2026-12-21 · Branch: `wave1-v1.0` · Toolchain: rustc 1.100.1 (MSVC, Windows 11 Pro 26100)

## 1. git log --oneline

```text
5e7e2eb chore(workspace): bootstrap 5 crates + toolchain
217b042 chore(workspace): force LF line endings (verify.sh must run in bash)
516ee8d feat(domain): clock, WAL journal, sweep, accounts loader
9fedbbe feat(domain,proxy): 3-tier challenge classifier + quorum (F3)
b22c8e8 feat(domain): content-addressed snapshot + tag-diff sweep (#16)
cd86c48 feat(domain): canary 5% guard + brake + ASN isolator (F2 #14)
2cbdabe feat(platform,domain): 3-plane priority + quarantine scope + blast cap (#13)
ea1c999 feat(control-plane,ui): capability lease + coalesce + PENDING (#18)
(+ commit này) feat(wave1): complete Wave 1 — F1-F4 enforced, all tests pass
```

## 2. Acceptance Criteria

| # | Tiêu chí | Kết quả | Đo lường |
|---|---|---|---|
| AC-1 | Biên dịch sạch | PASS | `cargo check --workspace --all-targets` → 0 warning, 0 error |
| AC-2 | Clippy sạch | PASS | `cargo clippy --workspace --all-targets -- -D warnings` exit 0 |
| AC-3 | Test xanh | PASS | 111 passed, 0 failed, 0 ignored (≥ 60) |
| AC-4 | Cây thư mục F1 | PASS | `find crates -maxdepth 4 -name "*.rs"` = 36 file, khớp 100% §4 (test `rs_tree_matches_f1`) |
| AC-5 | DAG 1 chiều | PASS | `f1_import_dag` 8/8 + verify.sh [6/7] |
| AC-6 | 429 không failover | PASS | `f2_429_no_failover` 5/5 (gồm proptest) |
| AC-7 | Variant `Signal` | PASS | 5/5 trong `crates/domain/src/error.rs` |
| AC-8 | Quorum 8 tổ hợp | PASS | `f3_quorum_vote` 8/8 + proptest |
| AC-9 | Signature `classify` | PASS | `challenge.rs:45: pub fn classify(v: Vote) -> ChallengeOutcome` |
| AC-10 | UK không flip | PASS | `f4_uk_immutable` 7/7 |
| AC-11 | `ensure_flippable` | PASS | 9 lần xuất hiện (lease.rs 5, f4 test 4) |
| AC-12 | Coverage | SKIP | `cargo llvm-cov` chưa cài (`no such command: llvm-cov`) — xem §4 |
| AC-13 | Doc build | PASS | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` exit 0 |
| AC-14 | `#![forbid(unsafe_code)]` | PASS | 4/4 (dòng 1 của lib.rs) |
| AC-15 | `snapshot_zombie` | PASS | 7/7 |
| AC-16 | `canary_brake` | PASS | 11/11 |
| AC-17 | `capability_coalesce` | PASS | 9/9 |
| AC-18 | `/// # Errors` | PASS | `clippy::missing_errors_doc` bật ở mọi lib.rs + `-D warnings` |
| AC-19 | README | PASS | `docs/README.md` 24 dòng |
| AC-20 | Decision Registry | PASS | 18 mục: 15 frozen (10 nền + 5 W1), 2 accepted (W2), 1 proposed (W3) |

`scripts/verify.sh` → `✅ ALL CHECKS PASSED` (exit 0).

## 3. cargo test --workspace

| Test binary | Pass |
|---|---|
| ipplane-domain (lib) | 35 |
| domain/tests/canary_brake | 11 |
| domain/tests/f1_import_dag | 8 |
| domain/tests/f2_429_no_failover | 5 |
| domain/tests/f3_quorum_vote | 9 |
| domain/tests/f4_uk_immutable | 7 |
| domain/tests/snapshot_zombie | 7 |
| ipplane-control-plane (lib) | 4 |
| control-plane/tests/capability_coalesce | 9 |
| ipplane-platform (lib) | 6 |
| ipplane-proxy-adapters (lib) | 5 |
| ipplane-ui (lib) | 5 |
| **Tổng** | **111 passed · 0 failed · 0 ignored** |

## 4. Coverage

SKIP — `cargo-llvm-cov` chưa cài trên máy. Để đo: `rustup component add llvm-tools-preview && cargo install cargo-llvm-cov && cargo llvm-cov --workspace --summary-only`.

## 5. File ↔ Sơ đồ ↔ Wave

| File | Sơ đồ | Wave |
|---|---|---|
| domain/src/error.rs, clock.rs, journal.rs, accounts_loader.rs, session_state.rs | #3 #5 nền tảng | foundation |
| domain/src/challenge.rs, proxy-adapters/src/webhook.rs, tests/f3_quorum_vote.rs | #4 | 1 |
| platform/src/lib.rs, platform/src/win/{mod,filters}.rs, domain/src/{quarantine,blast}.rs | #13 | 1 |
| domain/src/{canary,queue,asn_cache}.rs, tests/{canary_brake,f2_429_no_failover}.rs | #14 | 1 |
| domain/src/{snapshot,sweep}.rs, tests/snapshot_zombie.rs | #16 | 1 |
| control-plane/src/{capability,coalesce}.rs, ui/src/{ipc,state}.rs, tests/capability_coalesce.rs | #18 | 1 |
| domain/src/lease.rs, tests/f4_uk_immutable.rs | #9 (F4 guard) | 1 |
| control-plane/src/{intent,reconciler,policy}.rs | #2 skeleton | foundation → 2 |
| domain/tests/f1_import_dag.rs | #10 (F1) | foundation |

## 6. TODO cho Wave 2/3

- `policy_loader.rs` đầy đủ (load/validate/hot-reload `policy.toml`) — `control-plane/src/policy.rs` (#9). Wave 2.
- Reconciler apply/verify/rollback thật qua WAL journal — `control-plane/src/reconciler.rs` (#2, #5). Wave 2.
- WFP thật (`windows` crate, unsafe + `// SAFETY:`) cho `platform/win/` — #13, #8 Kill Switch. Wave 2.
- #12 Predictive Pre-Warm (guard F4 `ensure_prewarmable` đã có). Wave 2.
- #15 Proof-of-Clean Probation (dựa trên `SnapshotStore` + `verify_clean`). Wave 2.
- #17 Temporal Jitter Guard / scheduler. Wave 3 (proposed).
- #11 Decision registry tooling. Wave 2+.
- UI thật (Tauri) dùng `ui::state::UiState`. Wave 2+.
- Wave 1.1 (đã duyệt, commit riêng): `crates/control-plane/src/bin/ipplane-diag.rs`.

## Phụ lục — Wave 1.1 (commit riêng, đã duyệt theo Option B)

- Thêm `crates/control-plane/src/bin/ipplane-diag.rs`: đọc `policy.toml` + `docs/accounts.yaml`, chạy `sweep_by_tag`, in guard đang có hiệu lực. Chạy: `cargo run -p ipplane-control-plane --bin ipplane-diag -- .`
- Sau Wave 1.1, cây `.rs` = 36 file của §4 + đúng 1 file bổ sung này; `rs_tree_matches_f1` đã cập nhật danh sách. AC-4 của Wave 1 (đo ở commit `a5149f2`) vẫn khớp 100%.
- Test: 116 passed (thêm 5 test của CLI), `scripts/verify.sh` → `✅ ALL CHECKS PASSED`.

## Phụ lục — Review toàn nhánh (reviewer độc lập) và bản sửa

| Mức | Phát hiện | Sửa | Test hồi quy |
|---|---|---|---|
| Critical | Sau crash, append tiếp sau đuôi ghi dở làm replay lỗi/hụt bản ghi | `Journal::open` cắt đuôi ghi dở về ranh giới bản ghi; corruption giữa file thì từ chối, không cắt | `append_after_torn_tail_survives_replay`, `open_refuses_mid_file_corruption` |
| Important | Nonce bị đẩy khỏi ring theo số lượng có thể replay trong TTL | Ring chỉ loại nonce đã hết hạn; đầy nonce còn sống → `LeaseError::RingFull` (fail closed) | `burst_cannot_evict_live_nonce` |
| Important | UI có thể nháy PENDING < 200ms hoặc nháy trạng thái bị thay thế | PENDING giữ ≥ 200ms khi đã hiện; xác nhận của toggle cũ không được hiển thị | `pending_held_at_least_200ms`, `fast_confirm_never_shows_pending`, `superseded_confirmation_not_flashed` |
| Important | TK UK khoá vùng vào `Failover` khi NetFail | `next_state_for(account, ..)`: TK `locked_region` → `Quarantined`, không failover | `uk_netfail_never_failover` |

Hoãn (Minor, Wave 2): `threshold_pct = 0` luôn Escalate; `Coalescer` không phát nếu toggle liên tục < 200ms; lease không giới hạn `exp - now`; bản ghi cuối CRC đúng nhưng JSON hỏng → Corrupt (chưa ghi tài liệu).

Sau sửa: 123 passed, 0 failed; `scripts/verify.sh` → `✅ ALL CHECKS PASSED`.

## Phụ lục — Nợ kỹ thuật mang sang Wave 2

- **Journal:** bản ghi cuối có CRC đúng nhưng JSON hỏng → `replay`/`open` trả `DomainError::Corrupt` (không coi là ghi dở, vì CRC khớp nghĩa là bytes đã ghi trọn vẹn nhưng nội dung sai). Bản ghi cuối có CRC sai → coi là ghi dở, bị cắt.
- **Dep workspace chưa dùng (dọn đầu Wave 2):** `tokio`, `bytes`, `tracing-subscriber` — đang giữ vì bảng §3 bắt buộc, lint `unused_workspace_dependencies` tạm `allow` trong `Cargo.toml`.
- **Bypass CIDR / cổng media** (`[bypass]` trong `policy.toml`) mới chỉ được nạp vào `Policy`, chưa có code nào áp dụng lên filter; cần nối vào WFP backend ở Wave 2.
- Minor còn lại: `threshold_pct = 0` luôn Escalate; `Coalescer` không phát khi toggle liên tục < 200ms; lease chưa giới hạn `exp - now`.

## Phụ lục — Wave 2: nợ đã trả (nhánh `wave2-debt`)

| # | Nợ | Trạng thái | Test |
|---|---|---|---|
| 1 | Dep thừa `tokio`, `bytes`, `tracing-subscriber` | Đã xoá khỏi workspace; lint dep thừa trở về mặc định | `workspace_has_no_unused_runtime_deps` |
| 2 | Bypass CIDR / cổng media chưa áp | `BypassSet` phân loại flow → Control/Media/Account; blast cap chỉ đếm Account; platform sinh rule `ipplane-ctl-*` / `ipplane-media-*`; `Policy::bypass_set()` | 7 test domain, 2 platform, 1 control-plane |
| 3 | `threshold_pct = 0` luôn Escalate | 0 người chết → luôn Ok; `Policy::validate` từ chối ngoài 1..=100 | `blast_zero_dead_always_ok`, `validate_*` |
| 4 | Coalescer không phát khi toggle liên tục | Trần độ trễ mặc định 5 × window (1000ms) | `coalescer_flushes_continuous_burst_at_max_latency` |
| 5 | Lease không giới hạn `exp - now` | `LeaseError::TtlTooLong` khi `exp - now > max_ttl` (3000ms) | `lease_with_far_future_exp_rejected` |
| 6 | Journal: CRC đúng nhưng JSON hỏng | Đã ghi tài liệu ở doc `Journal::replay` + `scan` | — |

Còn lại cho Wave 2 chính: WFP backend thật áp các rule bypass, `policy_loader.rs` đầy đủ, #8 #9 #12 #15.

Review độc lập nhánh `wave2-debt` → đã sửa: IPv4-mapped IPv6 (`::ffff:10.x`) giờ được phân loại như IPv4; `Policy::validate` kiểm cả CIDR bypass (sai cú pháp, `/0`) và được `ipplane-diag` gọi khi nạp; CIDR chuẩn hoá host bits; `Coalescer::with_max_latency` không nhỏ hơn window. Hoãn (Minor): TTL của issuer và max TTL của verifier đặt riêng (nên lấy từ cùng một hằng policy); `counts_flow`/`plan_bypass_filters` chưa có caller cho tới khi có WFP backend; tag bypass chứa `/` — kiểm ràng buộc tên filter WFP khi làm backend thật. 149 test pass.

## Phụ lục — Wave 2+ Bước 1: `policy_loader.rs`

Thêm `crates/control-plane/src/policy_loader.rs` (file `.rs` bổ sung thứ hai, đã duyệt; `rs_tree_matches_f1` cập nhật). `parse_policy`/`load_policy`: từ chối key lạ (`deny_unknown_fields`), kiểm `threshold_pct` 1..=100, CIDR sai cú pháp hoặc `/0`, chuẩn hoá host bits và từ chối CIDR trùng sau chuẩn hoá. `ipplane-diag` dùng loader này. 160 test pass.

## Phụ lục — Wave 2+ Bước 2: WFP thật cho rule bypass

- `crates/platform/src/win/wfp.rs`: phần thuần (`filter_specs`, `rule_of`, `rules_from_names`) test trên mọi OS; phần `#[cfg(windows)]` dùng crate `windows` 0.101 (chỉ trên Windows) với `WfpEngine` (session **động**, `Drop` đóng handle → Windows tự xoá mọi object), cài filter **PERMIT** trong một transaction (lỗi → abort), sublayer GUID cố định, `WfpBackend: PlatformBackend`. Mọi khối `unsafe` có `// SAFETY:` (ép bằng test `every_unsafe_block_has_safety_comment`); `unsafe` ngoài `platform/src/win/` bị test `unsafe_only_under_platform_win` chặn; trên OS khác `platform` vẫn `forbid(unsafe_code)`.
- `crates/platform/tests/wfp_smoke.rs`: smoke test thật, chỉ chạy khi `IPPLANE_WFP_SMOKE=1` (CI Windows bật), chạy tuần tự.
- `ipplane-diag --wfp-cleanup`: gỡ khẩn cấp mọi filter + sublayer IppLane.
- Không cài filter BLOCK nào — để dành cho #8 Kill Switch.
- Review độc lập → đã sửa: `WfpEngine` bỏ `Sync`; media ở lớp accept khớp **local port**; `install` chỉ trên session động, một lần mỗi session, và từ chối khi session khác đang giữ sublayer; cleanup chạy trong transaction; `--wfp-cleanup` bắt buộc `--force`.
- Hoãn (trước #8 Kill Switch): `#![deny(unsafe_code)]` + `allow` riêng cho `mod sys`; test SAFETY quét đệ quy và cả `unsafe fn`; bypass IPv6 của Tailscale (`fd7a:115c:a1e0::/48`); PERMIT mềm không thắng BLOCK của sublayer khác (Defender/VPN khác) — cần ghi tài liệu; smoke test mới kiểm cài/gỡ, chưa kiểm traffic thật khớp rule.

## Phụ lục — Trước Kill Switch (nhánh `wave2-plus/pre-killswitch`)

- `platform` trên Windows: `deny(unsafe_code)`, chỉ `mod sys` trong `win/wfp.rs` có `allow`; test F1 kiểm lint + `// SAFETY:` quét đệ quy.
- Bypass IPv6 Tailscale `fd7a:115c:a1e0::/48`: `Cidr` dual-stack, WFP lớp V6, media phủ 4 lớp. `policy.toml` thêm range này (lệch bảng spec §4, Shin yêu cầu).
- `docs/wfp-safety.md`: cơ chế phân xử sublayer PERMIT/BLOCK + luật cho #8. Phần "hard/soft permit" ghi rõ là **chưa xác minh**.
- `WfpAction {Permit, Block}`: planner bypass chỉ sinh Permit; smoke test traffic thật (loopback) chạy trên CI Windows.

## Phụ lục — Bước 3 / #8 Kill Switch (nhánh `wave3/killswitch-8`)

- `domain/src/killswitch.rs`: `lane_of` (proxy_url → IP:port), `plan_lane_kill` (từ chối: lane nằm trong CIDR bypass, trùng cổng media, lane dùng chung, plan rỗng, TTL=0), `DeadMan` (lease heartbeat).
- `platform/src/win/wfp.rs`: `WfpAction::Block`, `WfpMatch::LaneV4/V6`, `kill_specs` (PERMIT bypass trước, BLOCK sau), `validate_rails` **được enforce trong `install`** (BLOCK phải sau mọi PERMIT, có PERMIT địa chỉ cùng lớp, trọng số thấp hơn mọi PERMIT), `WfpKill` (watchdog thread gỡ filter khi hết heartbeat TTL, thử lại tới khi gỡ được; `Drop` đóng session).
- Smoke test thật (CI Windows): BLOCK bị rails từ chối khi thiếu PERMIT; dead-man tự gỡ block khi ngừng heartbeat.
- `docs/wfp-safety.md` mục 5 đã xác minh với Microsoft Learn (permit mặc định *soft*; `CLEAR_ACTION_RIGHT` ⇒ *hard*); ghi lại chỗ tài liệu tự mâu thuẫn.

## Phụ lục — Bước 3: #9 #12 #15, fleet, app, đóng gói

- **#9** `domain/src/profile.rs` + `presets.toml`: profile theo id/glob/region/default, từ chối mơ hồ, F4 (account locked không được profile prewarm).
- **#12** `domain/src/prewarm.rs`: lập lịch warm trước giờ hoạt động; bỏ qua locked (F4), ASN bị cô lập, brake < 0.5, vượt trần đồng thời.
- **#15** `domain/src/probation.rs`: ramp 25→50→100%, throttle restart stage, dirty reset về đầu.
- **Fleet** `control-plane/src/fleet.rs`: plan/dry-run + validate (lane trùng / trong bypass / trùng cổng media / hostname chưa resolve → UNPROTECTED, không làm hỏng account khác), cô lập từng account, F2/F4, blast pause toàn pool, probation, rollback ngược thứ tự, journal WAL.
- **WFP**: `WfpEngine::replace` đổi nguyên tử toàn bộ rule trong một transaction (bypass không bao giờ vắng mặt), `WfpFleetBackend`.
- **App** `ipplane` (`validate | plan | run | cleanup`) + `docs/RUNBOOK.md` + `scripts/package.ps1` (zip + SHA256SUMS + self-test) + job CI `package-windows` upload artifact.
- Giới hạn còn lại: tín hiệu sức khoẻ do operator/script đưa vào (chưa có probe tự động), chưa có UI đồ hoạ / Windows Service, kill theo egress IP:cổng (chưa theo ứng dụng).
