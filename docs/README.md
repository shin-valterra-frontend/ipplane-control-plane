# IppLane — Wave 1 v1.0

Control plane quản trị hạ tầng mạng nội bộ (Rust, Windows 11 primary).
Wave 1 = thư viện + trait contracts, chưa phải VPN chạy được.

## Crates (DAG 1 chiều)
- `ipplane-domain` — logic thuần: challenge (#4), snapshot/sweep (#16), canary (#14), quarantine/blast (#13), WAL, F4.
- `ipplane-platform` — trait `PlatformBackend` + stub WFP priority (#13).
- `ipplane-proxy-adapters` — webhook HMAC-SHA256 (#4).
- `ipplane-control-plane` — capability lease + coalesce (#18), intent/reconciler skeleton.
- `ipplane-ui` — IPC + badge PENDING (#18), không phụ thuộc domain.

## Invariants
- F1: domain không phụ thuộc crate nội bộ; `unsafe` chỉ ở `platform/win/`.
- F2: HTTP 429 → Throttle (brake), không failover.
- F3: HARD cần webhook hợp lệ hoặc DOM + HTTP.
- F4: tài khoản `locked_region=true` (UK) không flip/prewarm/demote.

## Chạy
    bash scripts/verify.sh
    cargo test --workspace

App: `ipplane validate|plan|run|cleanup` — xem `docs/RUNBOOK.md`; đóng gói: `scripts/package.ps1`.
Cấu hình: `policy.toml`, `presets.toml`, `docs/accounts.yaml`.
Báo cáo: `docs/wave1-report.md`.
