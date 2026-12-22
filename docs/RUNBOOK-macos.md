# IppLane trên macOS (MacBook Pro M1 / Apple silicon) — Runbook

**Trạng thái:** logic điều khiển (F1–F4, profile, probation, fleet) chạy y hệt Windows. Lớp chặn lưu lượng dùng **pf** (packet filter của macOS) thay cho WFP. Backend pf đã có test đơn vị và smoke test với `pfctl` thật trên runner macOS (Apple silicon) trong CI; **chưa được chạy trên MacBook của bạn**. Phần GUI Tauri trên macOS **chưa kiểm chứng**; dùng dòng lệnh làm đường chính.

## 0. Bản `.dmg` / `.app` (chưa kiểm chứng trên Mac thật)

CI (job macOS, đang để chế độ thông tin) cố tạo `IppLane-<ver>-macos-arm64.dmg`. Nếu có: mở `.dmg`, kéo `IppLane.app` vào Applications. App **chưa được ký/notarize** (cần tài khoản Apple Developer): lần đầu bấm chuột phải → Open, hoặc `xattr -dr com.apple.quarantine /Applications/IppLane.app`.

- **Quyền root:** pf cần root, và app mở bằng double-click không có root. Dùng `IppLane-Admin.command` (nằm trong `.tar.gz`): bấm đúp, Terminal hỏi mật khẩu rồi chạy app bằng `sudo`. Mở app thường vẫn xem/sửa/validate/GeoIP được, nhưng bật công tắc đội sẽ báo không đủ quyền.
- **Dữ liệu** ở `~/Library/Application Support/IppLane` (tự chép mẫu từ gói lần đầu, không bị ghi đè khi nâng cấp).
- **Network Extension:** chưa có. Cần chứng nhận Apple Developer, và là hướng tương lai nếu pf không đủ; hiện dùng pf không cần ký.
- GUI Tauri trên macOS chưa ai chạy thử; dòng lệnh (mục 1–4) là đường chính.

## 1. Cài đặt

Tải bản `ipplane-<ver>-macos-arm64.tar.gz` (artifact của CI hoặc tự build bằng `bash scripts/package.sh`), rồi:

```bash
cd ~/Downloads && tar xzf ipplane-0.1.4-macos-arm64.tar.gz && cd ipplane-0.1.4-macos-arm64
xattr -dr com.apple.quarantine .   # bỏ cờ Gatekeeper cho file tải về
./ipplane validate --root .        # phải in: N account(s), 0 issue(s)
```

Tự build cần Xcode Command Line Tools (`xcode-select --install`) và Rust 1.100.1 (có `rust-toolchain.toml`).

## 2. Chạy

Sửa `docs/accounts.yaml` (xem `docs/USER_GUIDE.md`; dùng IP cố định hoặc host một địa chỉ), rồi chạy **bằng sudo** (pf cần root):

```bash
sudo ./ipplane run --root .
```

Trong cửa sổ lệnh: `status`, `snapshot`, `signal <id> netfail`, `check <id> clean`, `quit`. `quit` gỡ mọi rule.

Kiểm tra rule đang có (cửa sổ terminal khác):

```bash
sudo pfctl -a com.apple/ipplane -s rules
```

## 3. Cách hoạt động và an toàn

- Rule nằm trong **anchor riêng** `com.apple/ipplane` (stock `pf.conf` của macOS đã gọi `com.apple/*`), không sửa `/etc/pf.conf`.
- Thứ tự: mọi `pass quick` (Tailscale `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, LAN, media UDP 9000 / TCP 1935) đứng **trước** mọi `block quick` của làn tài khoản, nên khóa làn không cắt được Tailscale/LAN. Cùng bộ kiểm tra rail với Windows.
- **Dead-man khác Windows:** rule pf *không* tự biến mất khi tiến trình chết. Vì vậy `ipplane run` bật một tiến trình canh `ipplane pf-watchdog`; nó xả sạch anchor nếu mất nhịp tim hoặc nếu `ipplane run` thoát/crash (kể cả bị kill -9). Nếu cả hai cùng chết, rule còn lại cho tới khi bạn dọn tay (mục 4).
- `pfctl -E` được bật khi cần và nhả khi dọn; nếu pf đã bật sẵn thì trạng thái trước đó được giữ.

## 4. Dọn dẹp / rollback

```bash
sudo ./ipplane-diag --pf-cleanup --force
```

Mong đợi: `pf cleanup: removed N IppLane rule(s)`. Xác nhận anchor rỗng:

```bash
sudo pfctl -a com.apple/ipplane -s rules
```

Kiểm tra mạng và Tailscale còn nguyên: `ping -c 2 1.1.1.1`, `tailscale status`. Chạy không giao diện: `sudo ./ipplane run --root . --headless`.

## 5. Giới hạn đã biết (macOS)

- Chặn theo **IP:port đích** của proxy (như Windows), không theo từng ứng dụng.
- Phần mềm khác nạp ruleset pf riêng (một số VPN/ứng dụng bảo mật) có thể ghi đè hoặc xả rule; bản này không tự phát hiện. Nếu `status` báo mất bảo vệ, dùng `snapshot` (trường `armed`) và chạy lại.
- Chưa có Network Extension / Endpoint Security (cần chứng nhận Apple Developer); pf là lựa chọn không cần ký.
- GUI Tauri trên macOS chưa kiểm chứng: muốn thử, build bằng `WITH_GUI=1 bash scripts/package.sh` rồi `sudo ./ipplane-gui` (chạy GUI bằng root có thể gặp hạn chế của macOS).
- Chưa thử trên máy thật: bật pf khi ruleset hệ thống bị tùy biến mạnh, ngủ/đánh thức máy, nhiều giao diện mạng cùng lúc.
