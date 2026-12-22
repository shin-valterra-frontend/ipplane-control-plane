# IppLane — Runbook (vận hành / rollback)

Bản v0.1.4 · Windows 11 · cần PowerShell **Run as Administrator** khi chạy `run` / `cleanup`.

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

## Cài đặt 1-click (Windows)

CI tạo `IppLane-<ver>-windows-x64-setup.exe` (NSIS, kèm `.sha256`). Bấm đúp để cài: file đi vào `C:\Program Files\IppLane` (`ipplane-app.exe`, `ipplane.exe`, `ipplane-diag.exe`, `defaults\`, `docs\`), có shortcut Start Menu/Desktop và mục gỡ cài đặt. Build tay: `powershell -File scripts\package.ps1 -WithGui -Installer`.

- **Quyền Admin:** bản release của GUI tự xin UAC khi mở (cần để cài rule WFP); `ipplane.exe` con kế thừa quyền đó.
- **Dữ liệu của bạn** nằm ở `C:\ProgramData\IppLane` (`policy.toml`, `presets.toml`, `docs\accounts.yaml`, `docs\accounts.backups\`, `GeoLite2-Country.mmdb`). Lần chạy đầu tự chép mẫu từ `defaults\`; **nâng cấp hoặc cài lại không ghi đè** file đã có. Gỡ cài đặt cũng không xóa thư mục này.
- Bản zip vẫn chạy kiểu portable: nếu `policy.toml` nằm cạnh exe thì dùng thư mục đó. `IPPLANE_ROOT` luôn được ưu tiên.
- Installer chưa ký số: SmartScreen sẽ hỏi "Windows protected your PC" → More info → Run anyway.

## Giao diện (GUI)

GeoIP offline, cờ quốc gia, đổi proxy từng tài khoản, thu gọn 14%: xem `docs/USER_GUIDE.md`. Mã thoát của `ipplane validate`: 0 sạch, 2 có tài khoản UNPROTECTED, 3 chỉ lệch quốc gia GeoIP.

Hướng dẫn vận hành ngắn (nạp nhiều quốc gia, kiểm tra trước khi chạy, xử lý cách ly): `docs/USER_GUIDE.md`, cũng có trong GUI qua nút `?`.

Bản phát hành có `ipplane-gui.exe` cạnh `ipplane.exe`. **Chạy bằng quyền Administrator** (cần để cài rule WFP). Đặt `policy.toml`, `presets.toml`, `docs/accounts.yaml` cạnh file exe, hoặc đặt biến `IPPLANE_ROOT` trỏ tới thư mục đó.

Nhóm tài khoản: thêm trường tùy chọn `group` vào từng tài khoản trong `docs/accounts.yaml`, ví dụ `group: ig`, `group: fb`. Nhóm tên `muse` hiện ở khối MUSE A.I.; các nhóm khác hiện thành từng dòng ở khối Social; tài khoản không có nhóm vào `ungrouped`.

Cách các nút hoạt động:
- Công tắc đội tài khoản: BẬT chạy `ipplane run` ngầm; TẮT gửi `quit` (gỡ khóa làn, gỡ bypass). Luôn có bước xem trước diff.
- `Đồng bộ preset`: kiểm tra lại cấu hình rồi khởi động lại tiến trình để nạp preset mới. Trạng thái probation đang chạy sẽ mất.
- Nút thử lại cách ly: gửi một nhịp `check <tài khoản> clean` cho từng tài khoản đang cách ly trong nhóm.
- `DỌN WFP`: dừng tiến trình rồi chạy `ipplane-diag --wfp-cleanup --force`.
- Nếu một lần khóa làn thất bại, nhịp kế tiếp tự thử lại; nếu rule bị gỡ do dead-man hết hạn, tự đẩy lại và ghi log.

Chạy thử giao diện không đụng WFP: `cd app; npm ci; npm run dev` (dùng dữ liệu mô phỏng); `npm test` chạy test store.

Giới hạn đã biết:
- Chặn toàn bộ lưu lượng tài khoản (BLOCK toàn cục) chưa có trong backend nên bị từ chối; chỉ có khóa theo từng làn.
- Ping là độ trễ TCP-connect trung vị tới các proxy (đo mỗi 30 giây, từ máy chạy GUI, không đi qua làn); hiện `—` nếu không đo được. Thông lượng chưa có nguồn đo (hiện `—`). Chưa có thăm dò sức khỏe tự động.
- `region` là nước bạn khai báo, IppLane không tự tra quốc gia thật của IP.
- `Đồng bộ preset` khởi động lại engine: tài khoản đang chết vẫn giữ trạng thái chết (làn bị chặn lại ngay), nhưng tiến độ ramp probation bị đặt lại.
- Chưa có trình cài đặt/Windows Service; `ipplane-gui.exe` là một file chạy trực tiếp.
- Hoàn tác 1 chạm trong GUI chỉ đảo được công tắc đội; các thao tác khác do engine tự hoàn tác khi dừng.
