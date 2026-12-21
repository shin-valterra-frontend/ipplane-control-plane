# IppLane Wave 1 v1.0 — Design

Nguồn chuẩn: `ipplane_Wave_1_v1.0_Mega-Prompt.txt` (Shin, 2026-12-21). Tài liệu này chỉ ghi
mục đích, các quyết định đã chốt trong phỏng vấn, và những điểm builder tự quyết. Mọi thứ
không nhắc ở đây làm đúng theo Mega-Prompt.

## Mục đích (why)
IppLane là control plane quản trị hạ tầng mạng nội bộ cho hệ thống vận hành của chính Shin:
tách luồng điều khiển (Tailscale 100.64.0.0/10, LAN) và tuyến phát sóng (OBS/SRT) khỏi luồng
tài khoản; chống rò rỉ DNS/IPv6/WebRTC; cô lập sự cố mạng và rate-limit (429 ≠ NET_FAIL);
giữ cấu hình vùng UK ổn định để tránh reset phiên hoặc xác minh lại.

## Goals / Non-goals / Anti-goals
- Goal: 7 phase, 20 AC, `scripts/verify.sh` xanh trên Windows 11, 5 crate đúng tên.
- Non-goal: VPN chạy được, WFP kernel thật, UI Tauri, #8 #9 #11 #12 #15 #17, policy_loader đầy đủ.
- Anti-goal: bất kỳ cơ chế né phát hiện/lách ToS nào ngoài spec. Challenge/canary chỉ phát
  hiện, backoff, cô lập — không retry "lách" và không failover khi 429.

## Quyết định đã chốt
1. Repo tại `D:\VPN - JARVIS` (không thư mục con).
2. **Option B**: Wave 1 đúng từng chữ, AC-4 khớp 100%. Sau `docs/wave1-report.md`, commit riêng
   thêm `crates/control-plane/src/bin/ipplane-diag.rs` (CLI mỏng: đọc policy.toml +
   accounts.yaml, chạy sweep, in trạng thái guard).
3. Toolchain: ghim đúng một bản stable hiện hành — **1.100.1** — ở `rust-toolchain.toml` và
   `ci.yml` (lệch khỏi `1.82` của spec, đã được Shin duyệt). MSVC Build Tools; GNU chỉ khi bị chặn.
   Commit `Cargo.lock` ngay sau Phase 0.
4. Coverage: `cargo-llvm-cov` thiếu → AC-12 = SKIP có ghi chú.

## Approaches đã cân nhắc
- CLI trong Wave 1 (A) vs sau Wave 1 (B) → chọn B để AC-4 sạch.
- Ghim `1.82` (spec) vs `stable` trôi vs ghim bản stable hiện hành → chọn ghim 1.100.1.

## Builder tự quyết (ghi rõ là quyết định của builder)
- Wave 1 policy: hằng số default nằm trong code khớp `policy.toml`; test đối chiếu hai bên.
- `Signal` và lỗi sống trong `domain/src/error.rs` (verify.sh grep ở đó).
- `SnapshotStore::compute_hash` = SHA-256 trên serialization chuẩn (version + rules sắp xếp theo id).
- Coalesce: chỉ action cuối trong cửa sổ có hiệu lực; trả generation mới nhất.
- Capability lease: Ed25519 ký (account, action, exp_unix_ms, nonce); ring 1000 nonce chống replay.
- Webhook HMAC-SHA256 so sánh constant-time.
- DAG: domain không phụ thuộc crate nội bộ nào; ui không phụ thuộc domain/platform/proxy-adapters
  (ui chỉ có kiểu IPC riêng). control-plane → domain (+ platform trait nếu cần).
