# IppLane Wave 2 — Debt Cleanup Plan

> Executor: superpowers:executing-plans (inline, TDD đỏ → xanh mỗi task). Branch `wave2-debt` từ `main@6ceb2ef`.

**Goal:** Trả 6 khoản nợ Wave 1 mà không phá DAG 1 chiều và 20 AC.
**Spec:** `docs/wave1-report.md` (phụ lục nợ) + bàn giao của Shin 2026-12-21.

## Global Constraints
- DAG: domain không phụ thuộc crate nội bộ; ui không phụ thuộc domain/platform/proxy-adapters. `scripts/verify.sh` xanh sau mỗi task.
- Không thêm file `.rs` mới (giữ `rs_tree_matches_f1`); logic mới vào file sẵn có.
- Không `unsafe`; không dep mới.

## Quyết định thiết kế (builder, ghi rõ)
- **Bypass/Media (mục 2):** logic thuần ở `domain/src/quarantine.rs` (cùng chủ đề "plane"): `Plane {Control, Media, Account}`, `BypassSet::from_policy(cidrs, udp, tcp) -> Result<BypassSet, DomainError>` (IPv4 CIDR tự parse bằng `std::net`), `BypassSet::plane_of(dst: IpAddr, proto: Proto, port: u16) -> Plane`. Ưu tiên: CIDR bypass → Control; cổng media → Media; còn lại → Account. `BlastRadiusCap::counts_flow(plane)` chỉ true với Account. Platform: `FilterPriority::from_plane(Plane)` + `plan_bypass_filters(&BypassSet) -> Vec<RuleDescriptor>` sinh rule tag `ipplane-ctl-*` (CIDR) / `ipplane-media-*` (port). Control-plane: `Policy::bypass_set()`.
- **Mục 3:** `check(0, total)` luôn `Ok` (không có ai chết thì không escalate) + `Policy::validate()` từ chối `threshold_pct` ∉ 1..=100.
- **Mục 4:** `Coalescer` thêm trần độ trễ `max_latency_ms` (mặc định 5 × window = 1000ms): phát khi im lặng ≥ window **hoặc** burst kéo dài ≥ max_latency.
- **Mục 5:** `LeaseVerifier::new(key, clock, ring_size, max_ttl_ms)`; lease có `exp - now > max_ttl_ms` → `LeaseError::TtlTooLong` (kiểm sau chữ ký, trước expiry).
- **Mục 1:** xoá `tokio`, `bytes`, `tracing-subscriber` khỏi `[workspace.dependencies]` và bỏ lint allow `unused_workspace_dependencies` (lệch bảng §3 — Shin yêu cầu).
- **Mục 6:** đã ghi ở commit `0e7663a` (phụ lục "Nợ kỹ thuật"); task chỉ thêm doc comment vào `journal::scan` và đánh dấu đã trả nợ trong report.

## Tasks
1. Blast cap `threshold_pct = 0` + `Policy::validate` — tests: `blast_zero_dead_always_ok`, `validate_rejects_zero_threshold`, `validate_rejects_over_100`, `validate_accepts_default`.
2. Coalescer max-latency — tests: `coalescer_flushes_continuous_burst_at_max_latency`, `coalescer_default_max_latency_is_5x_window`.
3. Lease TTL bound — tests: `lease_with_far_future_exp_rejected`, `lease_at_exact_max_ttl_ok`.
4. Bypass/Media planes — tests (domain): `tailscale_cidr_is_control`, `lan_cidrs_are_control`, `media_ports_are_media`, `other_traffic_is_account`, `cidr_wins_over_media_port`, `bad_cidr_is_err`, `blast_counts_only_account_flows`; (platform) `bypass_filters_tagged_by_plane`, `bypass_filters_never_account_priority`; (control-plane) `policy_bypass_set_from_default`.
5. Dọn dep thừa — test: `workspace_has_no_unused_runtime_deps` trong `f1_import_dag.rs`.
6. Doc journal + cập nhật `docs/wave1-report.md` (mục nợ đã trả) — chạy `verify.sh`.

Cuối: review toàn nhánh (reviewer độc lập), sửa Critical/Important, hỏi Shin trước khi push.
