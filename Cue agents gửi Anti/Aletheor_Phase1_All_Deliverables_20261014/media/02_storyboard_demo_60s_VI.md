# 2. Storyboard dự phòng — demo video 60 giây

**Người nhận:** 1st-BOSS · **Phụ trách:** Video Producer Agent · **Ngày:** 13/10/2026  
**Mục tiêu:** Nếu demo trực tiếp lỗi, phát một video 60 giây minh họa UI cảnh báo dự kiến trên hai trang mock Maybank/VCB. Overlay được dựng thủ công; không có detector hay extension chạy để tạo kết quả live.

## Ràng buộc quay dựng và an toàn

- Quay hoàn toàn trên **hai trang mock chạy local/offline**; không mở website ngân hàng thật, không gọi mạng, không dùng trang lừa đảo đang hoạt động.
- Dùng mockup nhận diện bằng chữ “Maybank”/“Vietcombank”, không sao chép logo hoặc giao diện đăng nhập thật; watermark nhỏ “SIMULATED DEMO”. URL hiển thị dùng hostname dành riêng cho thử nghiệm, ví dụ `maybank-check.example.test` và `vcb-online.example.test`.
- Trường mật khẩu luôn trống. Không nhập, ghi hình hay gửi thông tin đăng nhập; không bấm nút submit của form. Nêu rõ “no password value read” trong cảnh giải thích.
- Overlay là **UI mock được dựng thủ công**, không phải output của detector đang chạy. Không gắn nhãn “đã đạt độ chính xác X%”, “đã triển khai rộng” hoặc “bảo vệ tuyệt đối”.
- Tổng thời lượng **60 giây chính xác**. Nhạc nền tối giản, không dồn dập; phụ đề tiếng Anh để dùng trước giám khảo Malaysia.

## Shot list theo từng khung thời gian

| Thời gian | Hình ảnh / chuyển động | Chữ trên màn hình (English) | Voice-over / âm thanh | Ghi chú dựng |
|---|---|---|---|---|
| 00–04 (4s) | Màn hình đen chuyển sang biểu tượng khiên và con trỏ dừng trước nút đăng nhập. | **Aletheor — Pause before you trust.** | Nhịp âm thanh nhẹ; VO: “One familiar-looking page can ask for the wrong thing.” | Mở nhanh, không dùng hình ảnh nạn nhân hoặc hiệu ứng gây sợ hãi. |
| 04–10 (6s) | Trang mock ngân hàng thứ nhất xuất hiện; tiêu đề bằng chữ “Maybank Online Banking” ở dạng minh họa, hai trường email/mật khẩu trống. Thanh trình duyệt cho thấy `maybank-check.example.test`. | **SIMULATED DEMO · LOCAL ONLY** | VO: “First, a Maybank-style mock page.” | Host giả lập `.test`; không dùng domain Maybank thật hay logo chính thức. |
| 10–16 (6s) | Người dẫn bấm nút điều khiển demo để chuyển mock UI sang trạng thái cảnh báo; không chạy extension/detector. | **Illustrative UI mock · manually staged** | Âm thanh nhẹ; không phát tiếng báo động. | Nêu rõ đây là trạng thái dựng sẵn, không phải kết quả phân tích trang. |
| 16–22 (6s) | Người dẫn mở overlay mẫu đỏ/cam; huy hiệu **SIMULATED · HIGH RISK** xuất hiện. Nền trang bị làm mờ. | **Illustrative mock** · **Brand/domain mismatch** · **Destination unverified** | VO: “This staged mock illustrates the warning Aletheor is designed to provide.” | Không tạo cảm giác đây là kết quả live hay đã phát hiện ngân hàng thật. |
| 22–28 (6s) | Phóng gần khung lý do giả lập; hai thẻ minh họa mismatch thương hiệu–host và destination chưa xác minh. | **Example evidence (mock only)** · **Form destination: unverified** | VO: “The mock shows how reasons could be presented, not a live assessment.” | Dùng “unverified”; giữ nhãn mock trên khung. |
| 28–34 (6s) | Cận cảnh ô mật khẩu vẫn trống; nhãn quyền riêng tư xuất hiện cạnh overlay. Con trỏ bấm **Return to safety**. | **No password entered. No password value read.** | VO: “No credentials are entered or inspected.” | Không quay cận cảnh bàn phím thật; giữ trạng thái form rỗng. |
| 34–38 (4s) | Chuyển cảnh dạng swipe sang mock trang ngân hàng thứ hai; nhãn chuyển cảnh **Second scenario**. | **VCB-style mock page** | Âm chuyển cảnh mềm. | Không dùng logo/ảnh chụp thật của Vietcombank. |
| 38–44 (6s) | Mock “Vietcombank Online” xuất hiện cùng host `vcb-online.example.test`; form trống. Biểu tượng của mock demo sáng lên; extension không chạy. | **SIMULATED DEMO · LOCAL ONLY** | VO: “Now, a Vietcombank-style lookalike.” | Cùng cỡ chữ, ánh sáng, bố cục với cảnh Maybank để so sánh nhất quán. |
| 44–50 (6s) | Người dẫn thủ công bật overlay mẫu; các dòng minh họa xuất hiện theo thứ tự. | **SIMULATED UI** · **Brand/domain mismatch** · **Destination unverified** | VO: “The second staged mock illustrates the same explanation pattern.” | Không hàm ý detector đang chạy hay mọi trang tương tự sẽ bị chặn chính xác. |
| 50–55 (5s) | Hai mock warning đặt cạnh nhau; từng nhãn evidence được khoanh sáng. | **Maybank-style + VCB-style · One clear next step** | VO: “See the evidence. Choose the safe exit.” | Giữ host test và watermark đủ nhìn thấy. |
| 55–58 (3s) | Hai khung thu nhỏ, icon khiên ở giữa; hiện lời mời xem demo/pilot. | **Explainable. Privacy-first. Built for local context.** | Nhạc nâng nhẹ. | Dùng “built for” như mục tiêu thiết kế, không phải chứng nhận hay kết quả đo. |
| 58–60 (2s) | End card Aletheor, QR placeholder hoặc URL demo chính thức đã được phê duyệt. | **Aletheor — Check the reasons before you type.** | VO: “Aletheor. Pause before you trust.” | Chỉ thay placeholder QR khi có link demo an toàn đã xác minh. |

## Lời thoại liền mạch (English, ~64 từ)

> “One familiar-looking page can ask for the wrong thing. First, a Maybank-style mock page. A manually staged mock illustrates a mismatch before anyone types. The UI concept gives reasons, not just a score. No credentials are entered or inspected. Now, a Vietcombank-style lookalike. Different bank; the same explainable warning. See the evidence. Choose the safe exit. Aletheor. Pause before you trust.”

**Checklist trước khi xuất:** 60 giây; hai trang mock offline; overlay được dựng thủ công, không detector/extension live; hai trường mật khẩu rỗng; không submit; không URL/ngân hàng thật ngoài trích dẫn; watermark “SIMULATED UI MOCK”; không số đo hiệu năng chưa xác nhận.

