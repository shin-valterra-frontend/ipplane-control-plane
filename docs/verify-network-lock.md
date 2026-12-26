# Kiểm chứng Network Lock của ExpressVPN với IppLane

Chưa ai chạy các lệnh này. Chủ máy tự chạy khi ngồi trước PC. Cả hai lệnh chỉ đọc hoặc ping, không đổi rule, không tắt tiến trình. Không cần `taskkill`, không cần `--wfp-cleanup`.

## Chuẩn bị

1. Cần `ipplane-diag.exe` dựng từ nhánh `p0/truth-signals-wfp-diag` trở đi. Bản cài v0.1.4 **chưa có** `--wfp-check`. Lấy từ artifact `ipplane-windows-x64` của lượt CI trên nhánh, giải nén ra một thư mục riêng.
2. Mở PowerShell bằng **Run as administrator**, `cd` vào thư mục đó (có `policy.toml` nằm cạnh).
3. ExpressVPN đang kết nối. Trên iPhone: mở Tailscale, bật màn hình, chép địa chỉ `100.x.x.x` của iPhone. Điền vào chỗ `100.x.x.x` bên dưới.
4. Có thể mất Tailscale ở lượt 2. Đừng làm qua điều khiển từ xa bằng Tailscale: rớt là không vào lại được.

## Lượt 1: Network Lock TẮT

```powershell
.\ipplane-diag.exe --wfp-check; $LASTEXITCODE
ping -n 4 100.x.x.x
```

## Lượt 2: Network Lock BẬT (ExpressVPN vẫn kết nối, đợi khoảng 10 giây)

```powershell
.\ipplane-diag.exe --wfp-check; $LASTEXITCODE
ping -n 4 100.x.x.x
```

Làm xong thì trả Network Lock về trạng thái cũ.

## Đọc mã thoát

| Mã | Nghĩa |
| --- | --- |
| 0 | PASS: không thấy BLOCK nào đè lên PERMIT của IppLane |
| 1 | Chưa kiểm tra được (thường do không mở bằng Administrator). Không phải PASS |
| 2 | WARN: có thứ cần xem, đọc các dòng phía trên |
| 3 | FAIL: có BLOCK của phần mềm khác thắng PERMIT của IppLane |

## Đọc kết quả ghép

| Lượt 1 | Lượt 2 | Kết luận |
| --- | --- | --- |
| ping được | ping được | Network Lock không cắt Tailscale trên máy này |
| ping được | ping mất | Network Lock là thủ phạm. IppLane không cứu được bằng PERMIT mềm. Thử split tunneling của ExpressVPN cho Tailscale |
| ping mất | bất kỳ | Lỗi nằm ở Tailscale hoặc iPhone (ngủ, tắt VPN), chưa kết luận gì về Network Lock. Sửa rồi làm lại từ lượt 1 |

Nếu mã thoát và ping nói ngược nhau (ví dụ mã 0 mà ping mất ở lượt 2) thì tin ping: phần kiểm tra không đọc được rule nằm trong driver (callout).

Gửi lại: toàn bộ chữ in ra của cả hai lượt. Che bớt địa chỉ nếu đăng công khai.
