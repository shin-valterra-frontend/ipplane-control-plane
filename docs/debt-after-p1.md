# Nợ còn lại sau đợt P1 (chống rò rỉ, tín hiệu lỗi, stderr)

## Giới hạn đã biết của P1
- Chống rò rỉ chặn **UDP trên IPv4** và **toàn bộ IPv6** của từng trình duyệt trong `[leak_guard].apps`. **TCP IPv4 đi thẳng không bị chặn**: hồ sơ trình duyệt quên đặt proxy vẫn lộ IP thật.
- Nhận diện theo đường dẫn exe, nên trình duyệt dùng cho việc cá nhân cũng mất QUIC, WebRTC qua UDP và IPv6 khi IppLane đang bật.
- Trình duyệt antidetect, bản Store hoặc bản cài ở chỗ lạ phải tự thêm đường dẫn vào `policy.toml`.
- UDP của trình duyệt tới cổng media (SRT/OBS trong policy) và tới LAN, Tailscale vẫn được phép.
- Rule là động: engine chết thì chống rò rỉ và khóa làn mất tới khi bật lại (ít nhất 1 giây).
- macOS: chưa có chống rò rỉ theo ứng dụng, giao diện ghi rõ là tắt.
- Cách ly tự động cần ít nhất 3 lỗi trải trên 20 giây, không có lần thành công nào xen giữa. Kiểm tra nền chạy mỗi 30 giây (60 giây khi trên 10 tài khoản), nên proxy chết hẳn mà không có lưu lượng thì mất khoảng 30 đến 75 giây mới cách ly.
- Mất mạng của chính máy được nhận ra khi nhiều tài khoản cùng lỗi. Chỉ có **một** tài khoản đang chạy thì không có gì để so, nên mất Internet lâu có thể cách ly nhầm tài khoản đó.
- Tài khoản bị cách ly tự động **không tự quay lại**: vẫn phải bấm thử lại hoặc bật lại.
- 429 do trang web trả bên trong HTTPS thì gateway không đọc được. Chỉ thấy 429 của proxy ở bước CONNECT và 429 của đích kiểm tra.
- `allowed_concurrency` (phanh khi 429) vẫn chỉ được tính, chưa được gateway thi hành.

## Prompt 3 (P2)
- Khóa nhiều làn WFP vẫn là nhiều giao dịch, chưa gộp thành một.
- Gateway cục bộ chưa bật TCP_NODELAY/keepalive.
- `docs/wfp-safety.md`, RUNBOOK, USER_GUIDE và registry chưa đồng bộ với P0 và P1.

## Prompt 4 (tùy chọn)
- Thử với proxy/subscription thật, thử trên macOS thật, ký số bộ cài.

## Chưa xác minh trên máy thật
- `--wfp-check` và ping Tailscale với Network Lock tắt/bật: xem `docs/verify-network-lock.md`.
- Tự bật lại engine sau khi tiến trình chết, trên PC thật.
- PERMIT vẫn mềm; tên filter của ExpressVPN là phỏng đoán (như ghi ở `debt-after-p0.md`).
