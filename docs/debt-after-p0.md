# Nợ còn lại sau đợt P0 (tín hiệu thật, kiểm tra WFP)

## Prompt 2 (P1)
- Trình duyệt vẫn có thể đi thẳng ra mạng: chưa chặn UDP/WebRTC/IPv6 theo ứng dụng.
- Lỗi proxy (429, NET_FAIL, challenge) chưa tự đẩy vào `on_signal`. Kiểm tra qua proxy của P0 chỉ đổi đèn, không cách ly tài khoản.
- stderr của `ipplane run` chưa được đọc liên tục: ống đầy thì engine treo. P0 phát hiện treo và thay tiến trình, chưa sửa gốc.
- Khi engine chết, rule WFP động (kể cả BLOCK khóa làn) mất cho tới khi bật lại xong. Cổng 127.0.0.1 đóng nên ứng dụng trỏ vào cổng đó không ra mạng; ứng dụng không trỏ vào cổng thì không bị chặn.

## Prompt 3 (P2)
- Khóa nhiều làn WFP vẫn là nhiều giao dịch, chưa gộp.
- Gateway cục bộ chưa bật TCP_NODELAY/keepalive.
- `docs/wfp-safety.md`, RUNBOOK, USER_GUIDE và registry chưa đồng bộ với P0.

## Chưa xác minh
- PERMIT vẫn mềm (không có `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`). P0 chỉ báo xung đột, không thắng được BLOCK của VPN khác.
- Tên provider/sublayer của ExpressVPN là phỏng đoán; BLOCK vẫn bị bắt dù tên lạ, chỉ nhãn chủ sở hữu có thể sai. Callout (driver) không đánh giá được.
