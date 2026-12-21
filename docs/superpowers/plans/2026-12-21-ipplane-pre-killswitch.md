# IppLane — Pre-Kill-Switch hardening plan

Branch `wave2-plus/pre-killswitch` from `main@a5b9554`. TDD đỏ → xanh mỗi mục, `verify.sh` xanh, F1–F4 giữ nguyên.

1. **Lint unsafe trên Windows** — `platform/lib.rs`: `cfg_attr(windows, deny(unsafe_code))` (OS khác vẫn `forbid`); chỉ `win/wfp.rs::sys` có `#[allow(unsafe_code)]`. Test F1: lib.rs có lint; test SAFETY quét đệ quy, tính cả `unsafe fn`.
2. **Bypass IPv6 Tailscale** — `Cidr` hỗ trợ IPv6 (`net: IpAddr`, prefix ≤ 128, chuẩn hoá host bits); thêm `fd7a:115c:a1e0::/48` vào `policy.toml` + `Policy::default` (lệch bảng spec, Shin yêu cầu). WFP: CIDR v4 → lớp V4, CIDR v6 → lớp V6 (`FWP_V6_ADDR_MASK`), cổng media → cả V4 và V6.
3. **Tài liệu PERMIT vs BLOCK** — `docs/wfp-safety.md`: arbitration giữa sublayer, vì sao PERMIT mềm không thắng BLOCK của Defender/VPN khác, cách gỡ khẩn cấp, ràng buộc cho #8.
4. **Test traffic thật** — `WfpAction {Permit, Block}` trong spec; smoke test loopback: BLOCK cổng P → connect thất bại; BLOCK + PERMIT 127.0.0.0/8 (weight cao hơn) → connect thành công; đóng session → bình thường. Chỉ chạy với `IPPLANE_WFP_SMOKE=1` (CI Windows).

Sau nhánh này: đề xuất thiết kế #8 Kill Switch (filter BLOCK) để Shin duyệt trước khi code, rồi #9, #12, #15.
