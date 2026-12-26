# Bàn giao: việc của chủ repo khi về PC

Chưa mục nào dưới đây được làm. Làm theo thứ tự, vì mục 3 phụ thuộc kết quả mục 1.

## 1. Kiểm chứng Network Lock

- [ ] Tải artifact `ipplane-windows-x64` từ [run CI 51977109047](https://github.com/shin-valterra-frontend/ipplane-control-plane/actions/runs/51977109047), giải nén ra một thư mục riêng. GitHub xóa artifact này ngày 2027-03-26.
- [ ] iPhone: bật Tailscale, tắt ExpressVPN, giữ màn hình sáng, chép địa chỉ `100.x.x.x`.
- [ ] PC: ExpressVPN đang kết nối, ngồi trực tiếp trước máy (không điều khiển từ xa qua Tailscale), mở PowerShell bằng **Run as administrator** trong thư mục vừa giải nén.
- [ ] Lượt 1, Network Lock **tắt**: chạy hai lệnh dưới.
- [ ] Lượt 2, Network Lock **bật**, đợi khoảng 10 giây: chạy lại đúng hai lệnh đó.
- [ ] Trả Network Lock về trạng thái cũ, lưu toàn bộ chữ in ra của cả hai lượt.

```powershell
.\ipplane-diag.exe --wfp-check; $LASTEXITCODE
ping -n 4 100.x.x.x
```

Cách đọc mã thoát và kết quả ghép: [`verify-network-lock.md`](verify-network-lock.md).

Bản trong run này dựng từ P1 (`348ba04`), chưa có phần gộp giao dịch WFP của P2. Nó đủ để trả lời câu hỏi về Network Lock, không chứng minh P2 chạy đúng trên PC thật.

## 2. Xóa nhánh nháp

- [ ] Xóa `scratch/p1-udp-probe` trên GitHub (trang Branches). Phiên làm việc trên cloud bị từ chối xóa nhánh, lỗi 403.

## 3. Đối chiếu trước khi merge P0, P1, P2 vào `main`

- [ ] `socket2` là gói mới duy nhất của P2, bản 0.6.7, chỉ `crates/control-plane` dùng (đặt keepalive trong `local_proxy.rs`):

```powershell
git fetch origin
git diff origin/p1/leak-guard-stderr-signal origin/p2/wfp-batch-nodelay-docs -- Cargo.toml Cargo.lock crates/control-plane/Cargo.toml app/src-tauri/Cargo.lock
cargo tree --locked --target all -i socket2
```

Kết quả đúng: `Cargo.lock` thêm một khối `socket2` 0.6.7 và một dòng phụ thuộc; `app/src-tauri/Cargo.lock` chỉ thêm một dòng `"socket2",`; hai file `Cargo.toml` mỗi file thêm một dòng. Lệnh `cargo tree` chạy trên nhánh P2 và chỉ ra `ipplane-control-plane`.

- [ ] Kết quả mục 1 đã đọc xong. Nếu ping mất ở lượt 2 thì xử lý trước, chưa merge.
- [ ] Ba nhánh nối tiếp nhau: P1 chứa P0, P2 chứa P1. `main` vẫn ở `195696e`.

## Trạng thái CI macOS

- Ở `b2f8c20`, job `macos-arm64` **chưa chạy**: bị hủy 2 lần vì GitHub không cấp được máy, chưa qua bước nào ([run 51982993352](https://github.com/shin-valterra-frontend/ipplane-control-plane/actions/runs/51982993352)). Bốn job còn lại xanh.
- Commit code ngay trước đó, `6a6b13c`, xanh cả 5 job, gồm macOS ([run 51982964442](https://github.com/shin-valterra-frontend/ipplane-control-plane/actions/runs/51982964442)). `b2f8c20` chỉ khác một dòng README.
- Job này đặt `continue-on-error`, nên run báo xanh không có nghĩa macOS đạt. Phải mở riêng job ra xem.
- **Nợ Prompt 4:** có một lượt `macos-arm64` xanh trên commit cuối, rồi thử trên máy Mac thật. Các nợ khác: [`debt-after-p1.md`](debt-after-p1.md).
