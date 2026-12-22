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
