# IppLane — Runbook (vận hành / rollback)

Bản v0.1.0 · Windows 11 · cần PowerShell **Run as Administrator** khi chạy `run` / `cleanup`.

## 1. Cài đặt
Giải nén zip vào một thư mục cố định, ví dụ `D:\ipplane\`. Trong đó có `ipplane.exe`, `policy.toml`, `presets.toml`, `docs\accounts.yaml`.

## 2. Cấu hình (làm một lần, áp hàng loạt)
- `docs\accounts.yaml`: mỗi account một `proxy_url` dạng `socks5://IP:cổng` (hoặc hostname — sẽ được resolve khi chạy). `locked_region: true` = IMMUTABLE_ISLAND (không flip/prewarm).
- `presets.toml`: profile (canary, blast, concurrency, kill switch, prewarm, probation) và luật gán `[[assign]]` theo `id` (`acc_us_*`), `region`, hoặc mặc định. **Không cấu hình tay từng account.**
- `policy.toml`: bypass luôn thông (Tailscale `100.64.0.0/10` + `fd7a:115c:a1e0::/48`, LAN, cổng media UDP 9000 / TCP 1935), TTL lease, ngưỡng blast.

## 3. Kiểm tra trước (không đụng vào mạng)
```powershell
.\ipplane.exe validate     # 0 = sạch, 2 = có account UNPROTECTED, 1 = cấu hình hỏng
.\ipplane.exe plan         # dry-run: profile + lane của từng account
```
Account **UNPROTECTED** = không có lane an toàn (hostname không resolve, lane trùng account khác, nằm trong dải bypass, trùng cổng media). Sửa rồi `validate` lại.

## 4. Chạy
```powershell
.\ipplane.exe run --journal ipplane.wal
```
Lệnh gõ trong cửa sổ đó: `status` · `log` · `signal <acc> throttle|netfail|hard|soft|healthy` · `check <acc> clean|throttled|dirty` · `quit`.
- `throttle` (429): giảm tốc toàn pool, **không** failover.
- `netfail` / `hard`: cô lập **riêng account đó** (chặn lane của nó), account khác không đổi. Account `locked_region` luôn được giữ tại chỗ (quarantine), không đổi egress.
- Khi ≥ ngưỡng blast số account chết, cả pool tạm dừng (`status` hiện `PAUSED`).
- Hồi phục: gửi `check <acc> clean` định kỳ; account đi qua probation 25% → 50% → 100% rồi mở lại lane.

## 5. Rollback một chạm
Mọi cách dưới đây đều gỡ sạch rule IppLane (phiên WFP là *dynamic*):
1. Gõ `quit` (hoặc đóng stdin): thả lane theo thứ tự ngược, rồi gỡ bypass.
2. Ctrl+C, đóng cửa sổ, hoặc kill tiến trình: Windows tự xoá rule khi phiên đóng.
3. Tiến trình treo: watchdog dead-man tự gỡ sau `--ttl-ms` (mặc định 30 000 ms) khi không còn heartbeat.
4. Còn sót rule (hiếm): `.\ipplane.exe cleanup --force` (chỉ chạy khi `run` đã dừng).
5. Cuối cùng: khởi động lại máy — rule dynamic không sống qua reboot.
Kiểm tra: `netsh wfp show filters` rồi tìm `ipplane`.

## 6. An toàn mạng / Tailscale
- Bypass chỉ gồm rule **PERMIT**; rule **BLOCK** (kill lane) luôn cài *sau* PERMIT trong cùng một giao dịch nguyên tử và có trọng số thấp hơn — code từ chối cài nếu vi phạm.
- Kill lane chỉ chặn IP:cổng egress của đúng account đó; không chặn Tailscale, LAN, media.
- PERMIT của IppLane là *soft*: không thắng được BLOCK của Defender Firewall / VPN khác. Xem `docs\wfp-safety.md`.

## 7. Giới hạn hiện tại (nói thẳng)
- Tín hiệu sức khoẻ (`signal`, `check`) do bạn hoặc script đưa vào stdin; **chưa có probe tự động**.
- Chưa có UI đồ hoạ; chưa có chạy như Windows Service.
- Kill lane theo egress IP:cổng của account; chưa lọc theo ứng dụng/tiến trình.
- Test WFP thật chạy trên máy ảo CI của GitHub; hãy thử trên máy bạn bằng 1–2 account trước khi bật cả 100.

## Giao diện (GUI) — v0.1

Thư mục `app/` (React 18 + TypeScript + Tauri 2). Chạy thử giao diện với dữ liệu mô phỏng an toàn:

```powershell
cd app
npm ci
npm run dev        # http://localhost:1420, dùng MockApi (không đụng WFP)
npm test           # test store: xem trước diff, áp dụng, hoàn tác 1 chạm
npm run tauri dev  # cửa sổ 680x920, nối lệnh Rust (cần IPPLANE_ROOT trỏ tới thư mục có policy.toml)
```

Trong cửa sổ Tauri: số liệu và `Chạy thử & kiểm tra` lấy từ `FleetPlan` thật; `DỌN WFP` chạy `ipplane-diag.exe --wfp-cleanup --force`.

Giới hạn đã biết (v0.1):
- Khóa làn, đồng bộ preset, bật/tắt đội, BLOCK cần tiến trình `ipplane run` đang chạy; GUI chưa điều khiển tiến trình đó nên các thao tác này bị từ chối kèm thông báo (không giả vờ đã áp dụng).
- Khối Muse và Social dùng dữ liệu mặc định vì backend chưa có khái niệm nhóm mạng xã hội.
- Chưa đóng gói trình cài đặt GUI; bản phát hành vẫn là CLI (`scripts/package.ps1`).
- Nếu rule bị gỡ do dead-man hết hạn, `ipplane run` tự đẩy lại ở nhịp kế tiếp (có ghi log).
