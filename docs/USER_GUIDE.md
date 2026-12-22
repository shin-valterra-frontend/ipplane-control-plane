# IppLane — Hướng dẫn sử dụng nhanh (người vận hành)

## 1. Thông tin quốc gia / IP của từng tài khoản nằm ở đâu

Mọi thứ nằm trong **một file**: `docs/accounts.yaml` (cạnh `ipplane-gui.exe`). Mỗi tài khoản:

| Trường | Ý nghĩa |
|---|---|
| `id` | Tên duy nhất. Trùng id sẽ bị từ chối. |
| `region` | Nước **bạn khai báo**: `Us`, `Uk`, `Ca`, `Sg`, `Kr`, `Jp`. |
| `locked_region` | `true` = đảo cố định (F4): không bao giờ đổi nước/ASN, khi lỗi sẽ cách ly tại chỗ. |
| `asn` | ASN của egress. |
| `proxy_url` | Proxy của tài khoản. **IP của làn** (thứ bị chặn khi cách ly) lấy từ host trong URL này. |
| `group` | Nhóm hiển thị: `muse` vào khối MUSE, nhóm khác (`ig`, `yt`, `x`, `tt`, `fb`…) vào khối MẠNG XÃ HỘI. Bỏ trống = "Chưa phân nhóm". |

**Lưu ý quan trọng:** `region` là nước bạn *khai báo*. IppLane **không tự tra quốc gia thật của IP**. Hãy tự đối chiếu IP với nhà cung cấp proxy trước khi chạy batch.

Trên GUI: bấm mũi tên cạnh một nhóm (hoặc cạnh khối MUSE) để xem từng tài khoản: `id`, `[US]`/`[UK]`…, `IP:port`, trạng thái, biểu tượng khóa nếu là đảo cố định. Mật khẩu trong `proxy_url` không bao giờ được hiển thị.

### GeoIP: tự kiểm tra quốc gia thật

- **Mặc định, offline:** đặt file `GeoLite2-Country.mmdb` (MaxMind GeoLite2, tải miễn phí theo giấy phép của MaxMind; IppLane không đóng gói sẵn) **cạnh `policy.toml`**. IppLane tra theo IP của `proxy_url` ngay trên máy, không phát sinh traffic ra ngoài, có cache theo IP.
- **Cờ + cảnh báo:** mỗi tài khoản hiện cờ và mã nước đã khai. Nếu GeoIP khác, hiện `🇨🇦 CA → 🇺🇸 US  [Khai: CA | Thực: US]` (cờ vẽ bằng SVG nên không bị ô vuông trên Windows).
- **Nút kính lúp "Kiểm tra IP thật" (tuỳ chọn):** gửi một yêu cầu HTTP nhẹ tới `ip-api.com` **qua chính proxy đó** (SOCKS5 hoặc HTTP proxy) để thấy IP đầu ra thật, kể cả proxy xoay. Không bao giờ đi thẳng từ IP máy bạn (scheme không hỗ trợ bị từ chối, không có đường dự phòng đi thẳng). Dịch vụ đó chỉ thấy IP đầu ra của proxy. Kết quả được đánh dấu `qua proxy`.
- **Thiếu DB:** hiện `Chưa có DB GeoIP`, không ảnh hưởng WFP/Tailscale/IPv6.
- **Dòng lệnh:** `ipplane validate` và `plan` in `GEO-MISMATCH <id>: [Khai: X | Thực: Y]`; mã thoát `2` = có tài khoản UNPROTECTED, `3` = chỉ lệch quốc gia (cảnh báo), `0` = sạch. Màn hình xem trước (DRY-RUN) trong GUI cũng liệt kê các lệch.

### Đổi proxy / region của một tài khoản

Bấm biểu tượng bút chì ở dòng tài khoản. Có thể nhập `proxy_url` mới (có thể kèm `user:pass@`), đổi region, hoặc chọn từ `docs/proxy-pool.yaml`:

```yaml
pool:
  - {name: CA-resi-1, proxy_url: "socks5://user:pass@198.51.100.7:1080", region: Ca}
  - {name: US-dc-2,   proxy_url: "socks5://203.0.113.55:1080"}
```

Luôn qua xem trước diff (mật khẩu được che `***`), kiểm tra an toàn (IP cố định hoặc host một địa chỉ, không trùng làn, không dính dải Tailscale/LAN), so khớp GeoIP. Lưu bằng cách sửa đúng dòng của tài khoản đó trong `docs/accounts.yaml` (giữ nguyên chú thích và các dòng khác, UTF-8 không BOM), có bản sao lưu trong `docs/accounts.backups/` (giữ 20 bản gần nhất) và nút **Hoàn tác 1 chạm**. Nếu `ipplane run` đang chạy, chỉ tài khoản đó được nạp lại: khóa làn cũ được gỡ, khóa làn mới được đặt nếu nó đang bị cách ly; các tài khoản khác không bị động. Nếu engine từ chối, file tự được khôi phục. Tài khoản `locked_region` (đảo F4) cần tick xác nhận riêng.

## 2. Nạp `accounts.yaml` nhiều quốc gia

```yaml
accounts:
  - {id: muse_us_01, region: Us, locked_region: false, asn: 7922,  proxy_url: "socks5://203.0.113.11:1080", group: muse}
  - {id: ig_ca_01,   region: Ca, locked_region: false, asn: 812,   proxy_url: "socks5://203.0.113.12:1080", group: ig}
  - {id: acc_uk_01,  region: Uk, locked_region: true,  asn: 5089,  proxy_url: "socks5://203.0.113.13:1080"}
```

- Lưu bằng UTF-8 (có hoặc không BOM đều được).
- Dùng IP cố định, hoặc hostname chỉ phân giải ra **đúng một** địa chỉ. Hostname nhiều địa chỉ bị đánh dấu `UNPROTECTED` vì không biết chặn IP nào.
- Mỗi IP:port chỉ nên thuộc một tài khoản (trùng làn sẽ bị báo).

## 3. Kiểm tra đúng quốc gia trước khi chạy batch

1. Mở GUI bằng quyền Administrator.
2. Bấm **CHẨN ĐOÁN**: phải báo `0 vấn đề`. (Dòng lệnh: `ipplane.exe validate --root .` thoát mã 0.)
3. Mở từng nhóm, đối chiếu từng dòng `[mã nước]` và `IP:port` với bảng proxy của bạn.
4. Chỉ khi khớp mới bật công tắc tổng → xem **diff** → **Áp dụng**.

## 4. Khi một tài khoản bị Cách ly (Quarantined)

- Làn của riêng tài khoản đó bị chặn (cột `làn bị chặn`); các tài khoản khác không bị ảnh hưởng. Tài khoản UK khóa vùng không đổi nước.
- Sửa proxy/IP hoặc chờ sự cố qua đi, rồi bấm biểu tượng thử lại ở dòng nhóm.
- Cần 3 lần kiểm tra sạch liên tiếp; tải tăng 25% → 50% → 100%. Một kiểm tra xấu đưa ramp về đầu.
- Nhiều tài khoản chết cùng lúc vượt ngưỡng sẽ làm **toàn bộ pool tạm dừng** (blast cap) để tránh lan lỗi.

## 5. Sự cố / dọn dẹp

- **DỌN WFP (BẮT BUỘC)** trong GUI dừng engine và gỡ toàn bộ rule IppLane.
- Dòng lệnh: `ipplane-diag.exe --wfp-cleanup --force`.
- Rule nằm trong phiên WFP động: tiến trình thoát hoặc khởi động lại máy là rule tự mất.
- Chạy không giao diện (Task Scheduler): `ipplane.exe run --root . --headless`.
