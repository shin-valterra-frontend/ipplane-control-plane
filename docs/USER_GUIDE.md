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

## Proxy là tên miền: `resolved_ip`, và pool địa lý (`geo_pools`)

- **`resolved_ip`:** nếu `proxy_url` có host là tên miền, hãy khai IP của nó trong cùng entry (`resolved_ip: "198.51.100.7"`). IppLane **không tự resolve DNS ngầm**; thiếu cả hai thì tài khoản bị chặn (UNPROTECTED). Chỉ với `ipplane ... --resolve-dns` mới có tra cứu DNS (và có log).
- **File khác:** `ipplane validate|plan|run --accounts-file <đường dẫn>`; trong GUI: hộp thoại `?` ▸ "File tài khoản". Mỗi lần nạp đều ghi `INFO accounts file: …`.
- **`geo_pools`** (tuỳ chọn, file cũ vẫn chạy): Quốc gia (ISO alpha-2) ▸ bang/tỉnh (`US-CA`) ▸ thành phố ▸ ASN/CIDR ▸ danh sách proxy. Thêm bằng GUI (`?` ▸ "Thêm pool…") hoặc CLI:
  - `ipplane pool list|validate` — xem cây và lỗi. **CHẶN:** URL sai, thiếu IP/resolved_ip, IP ngoài CIDR đã khai, mã ISO sai. **CẢNH BÁO (không chặn):** thiếu hoặc lệch GeoIP. `strict_geo = true` trong `policy.toml` biến cảnh báo thành chặn.
  - `ipplane pool add --id us-ca-la --country US --subdivision US-CA --city "Los Angeles" --cidr 107.225.72.0/22 --proxy http://1.2.3.4:8080 [--yes]`
  - `ipplane pool sync --preset presets/us.yaml [--yes]` — gộp preset; pool đã có được giữ nguyên, không bao giờ ghi đè. Không có `--yes` thì chỉ xem trước.
  - Mỗi lần ghi đều backup vào `docs/accounts.backups/` và thêm một dòng vào `docs/audit.log` (chỉ tên pool, không có proxy/mật khẩu).
- **GeoIP:** đặt `GeoLite2-Country.mmdb` (và tuỳ chọn `GeoLite2-City.mmdb`) cạnh `policy.toml`. Banner: `missing` / `loaded (Country)` / `loaded (Country+City)`.

### Sửa `resolved_ip` từng tài khoản, liên kết tài khoản với pool, diễn tập 100 TK

- **GUI:** bấm bút chì ở dòng tài khoản ▸ ô "IP đã resolve (resolved_ip)" ▸ Xem trước diff ▸ Áp dụng. Có backup và Hoàn tác 1 chạm, `reload-account` chỉ nạp lại đúng tài khoản đó.
- **Preview/dry-run** gặp host là tên miền mà thiếu `resolved_ip` sẽ ghi rõ `<id tài khoản>: proxy host … là tên miền và chưa có IP: thêm resolved_ip …`; không gọi DNS.
- **Liên kết pool:** thêm `pool: <pool_id>` vào tài khoản. `ipplane validate`/`pool validate` kiểm: pool phải tồn tại (CHẶN), IP của tài khoản phải nằm trong CIDR của pool (CHẶN; thiếu IP cũng CHẶN khi pool có CIDR), region khác country của pool (CẢNH BÁO). UK dùng `Uk` ở tài khoản và `GB` ở pool.
- **Đồng bộ preset cho 100 TK:** preset chỉ áp cho tài khoản **đang có**, không tự tạo thêm. File nguồn <100 TK thì preview cảnh báo và nêu cách sửa. Để diễn tập: `ipplane accounts sample --count 100 --out D:\lab\100.yaml` (IP TEST-NET, không ghi đè file có sẵn) rồi trỏ `--accounts-file` hoặc `?` ▸ File tài khoản tới file đó.

## v0.1.3: bật ON là chạy

- **Gạt ON/OFF một chạm.** Không có lỗi thì bật ngay, hiện dòng xanh. Có lỗi thì hiện bảng ngắn: tóm tắt, lỗi gom theo nguyên nhân, nút **Sửa nhanh**, **Thử lại**, và **Bật một phần** (chỉ cần bấm một lần, được nhớ lại). Phần "chi tiết kỹ thuật" và cảnh báo được gập sẵn.
- **Ba trạng thái tài khoản:** ACTIVE (chạy), EXCLUDED (bị loại khỏi lượt chạy; nếu đã biết IP thì bị **chặn cứng** bằng rule lane BLOCK, nếu chưa có IP thì không chặn được và ghi rõ), SAMPLE (mẫu `sample: true`: bỏ qua, không tính, không báo lỗi). Banner vàng luôn hiện khi còn EXCLUDED hoặc SAMPLE. Mặc định vẫn fail-closed; "Cho phép bật một phần" nằm ở `?` ▸ Cài đặt.
- **Ghép proxy tự động:** `ipplane pool import --file us.txt --region US [--allow-private] [--check]` (dạng `ip:port`, `ip:port:user:pass`, `scheme://user:pass@ip:port`, IPv6 `[::1]:80`; có thể có cột vùng `UK 1.2.3.4:80`); `ipplane pool match --dry-run | --apply [--rematch] [--check] | --rollback`. Chỉ ghép proxy **sống** cùng vùng, không dùng chung, ưu tiên độ trễ thấp, giữ proxy đã ghim, **không đụng tài khoản khóa vùng (F4)**; proxy ghim đã chết chỉ đổi khi có `--rematch`. Trong GUI: `?` ▸ "Kiểm tra pool & xem trước". Dữ liệu: `pool/manifest.yaml`, `state/health.json`, `state/matches.json`, `logs/match-audit.jsonl`, backup `docs/accounts.yaml.<ts>.bak` + `.bak`.
- **DNS:** mặc định tự tra khi bật (có log, cache `cache/dns.json` 10 phút, ghim IP); tên miền trả nhiều IP vẫn bị chặn. Tắt ở Cài đặt.
- **Thoát an toàn:** đóng app khi đang ON sẽ tự tắt, dọn WFP, hiện "Đã tắt VPN và dọn WFP" rồi mới thoát. Nút `-` thu xuống khay hệ thống mặc định.
- **Kiểm tra trước:** `ipplane preflight [--json] [--partial]` (exit 0 sạch, 3 chạy được nhưng có loại/cảnh báo, 2 chưa thể bật).

## v0.1.4 — Gạt ON là chạy

Mở app, gạt công tắc ON. Không có cửa sổ hỏi nào: app tự lấy proxy còn thiếu (nguồn **trả phí**), ghép cho các tài khoản chưa có IP (có `.bak` + audit), bật WFP kill-switch và mở **cổng cục bộ** cho từng tài khoản. Tài khoản chưa sẵn sàng bị loại (EXCLUDED, chặn cứng nếu đã biết IP) để các làn còn lại vẫn chạy. Lý do (nếu chưa bật được) hiện thành một dòng ngay dưới công tắc.

- **Cổng cục bộ (phương án A):** mỗi tài khoản có `127.0.0.1:<cổng>` (SOCKS5 và HTTP/CONNECT, không cần mật khẩu, chỉ nghe loopback). Trình duyệt/app trỏ vào cổng đó một lần; IppLane tự đăng nhập proxy thật. Cổng giữ ổn định (`state/ports.json`, bắt đầu từ 17080). Không bao giờ rơi về kết nối trực tiếp. Lưu ý: mọi tiến trình trên máy đều dùng được cổng loopback.
- **Tài khoản thật:** `docs/accounts.yaml` mặc định **trống** — app không tự tạo tài khoản giả. 5 tài khoản mẫu nằm ở `docs/accounts.sample.yaml`, chỉ chạy ở **chế độ thử**.
- **Nâng cao** (`?` ▸ Nâng cao, mặc định gập): Subscription URL (proxy trả phí, nhập một lần, hiển thị dạng che), chế độ thử (lab), tra DNS, file tài khoản, kiểm tra pool, đồng bộ preset, GeoIP.
- **Chế độ thử (lab):** tài khoản mẫu dùng proxy công cộng miễn phí (TheSpeedX, monosans, proxifly), có banner vàng. **Không bao giờ** cấp cho tài khoản thật hay tài khoản khóa vùng (F4).
- **Tự phục hồi:** khi ON, nếu proxy đang dùng chết, app tự tìm proxy thay (không đụng F4), ghi `.bak`, nạp lại đúng tài khoản đó.
- **GeoIP:** đóng gói sẵn DB-IP Lite Country (CC BY 4.0, ghi nguồn: IP geolocation by DB-IP.com). Có `GeoLite2-Country.mmdb` thì ưu tiên nó; file hỏng thì tự quay về bản đóng gói.
