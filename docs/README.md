# IppLane v0.1.4

Control plane quản trị hạ tầng mạng nội bộ (Rust, Windows 11 primary): engine `ipplane run` và app Tauri. Không phải VPN: không có card mạng ảo, chỉ những ứng dụng trỏ vào cổng cục bộ mới đi qua proxy.

## Crates (DAG 1 chiều)
- `ipplane-domain` — logic thuần: challenge (#4), snapshot/sweep (#16), canary (#14), quarantine/blast (#13), WAL, F4.
- `ipplane-platform` — WFP thật trên Windows (PERMIT, khóa làn, chống rò rỉ, kiểm tra xung đột), `pf` trên macOS.
- `ipplane-proxy-adapters` — webhook HMAC-SHA256 (#4).
- `ipplane-control-plane` — engine: fleet, cổng cục bộ, policy, pool proxy, lệnh `ipplane`; capability lease + coalesce (#18) mới là thư viện.
- `ipplane-ui` — IPC + badge PENDING (#18), không phụ thuộc domain.

## Cổng cục bộ
- Mỗi tài khoản đang chạy có một cổng riêng `127.0.0.1:<cổng>`, nhận SOCKS5 (không mật khẩu) và HTTP proxy (CONNECT hoặc URL `http://`).
- Dải cổng: **17080 đến 19079**. Tài khoản đầu tiên thường là 17080, tài khoản sau lấy cổng trống kế tiếp; cổng đã cấp được nhớ trong `state/ports.json` để không phải sửa lại trình duyệt.
- Chỉ mở trên máy này (loopback), chỉ cho tài khoản ACTIVE có proxy. Tài khoản mẫu, bị loại hoặc chưa có proxy thì không có cổng.
- Xem cổng: file `state/ports.json`, hoặc dòng `INFO local <tài khoản> -> 127.0.0.1:<cổng>` khi chạy `ipplane run`. App chưa hiện số cổng.
- Proxy chết thì cổng trả lỗi, không bao giờ tự đi thẳng. Nhưng trình duyệt **quên trỏ vào cổng** vẫn đi thẳng qua TCP IPv4 (xem `debt-after-p1.md`).
- Hai chiều đều bật `TCP_NODELAY` và keepalive: im lặng 60 giây thì thăm dò, mỗi 15 giây một lần, bỏ sau 8 lần không trả lời (khoảng 3 phút).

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
An toàn WFP: `docs/wfp-safety.md`. Trạng thái thật của từng quyết định: `docs/decision-registry.yaml`. Nợ còn lại: `docs/debt-after-p1.md`.
Báo cáo cũ: `docs/wave1-report.md`.
