## Thiết kế dành cho Nguyễn Hoàng Thi, AI có thể tham khảo để hiểu thêm ngữ cảnh dự án


Lộ trình triển khai dự án **Aletheor AI** được chia thành 5 giai đoạn nối tiếp, tối ưu hóa sự phối hợp giữa hai thành viên và hai hệ thống AI (Antigravity thi công, CUE! phản biện/học thuật hóa) nhằm hướng tới mục tiêu giành giải tại Youth ASIA Challenge:

---

### GIAI ĐOẠN 1: NGUYÊN MẪU CỐT LÕI (EXTENSION & DEEP DOM INSPECTION)

**Mục tiêu:** Xây dựng xong tấm khiên bảo vệ trên trình duyệt chạy trực tiếp trên Google Chrome/Edge, bắt gọn hành vi mạo danh và đánh cắp thông tin đăng nhập.

* **Tuần 1:**
* **Antigravity (Backend & Extension):**
* Tạo khung Extension Manifest V3 (`manifest.json`, `background.js`, `content.js`, `popup`).
* Viết logic cào DOM trong `content.js`: Trích xuất tiêu đề, logo, các thẻ `<form action="...">`, các ô input nhạy cảm (`password`, `otp`).
* Dựng Backend FastAPI cục bộ (`port 8000`) gồm 3 service: `brand_matcher.py` (đối soát root domain bằng `tldextract`), `form_analyzer.py` (phát hiện form action trỏ về IP/domain lạ), và `xai_explainer.py` (đóng gói lý do báo đỏ).
* Hoàn thiện giao diện màn hình chặn đỏ `warning_overlay.html` phủ kín trang khi phát hiện nguy hiểm.


* **CUE! (Ban Tham mưu & Dữ liệu):**
* Cung cấp file cơ sở dữ liệu `brand_whitelist.json` gồm 25 thương hiệu trọng điểm (Việt Nam: Vietcombank, Techcombank, VNeID, Shopee; Malaysia: Maybank2u, CIMB Clicks, Touch 'n Go, Shopee MY).
* Rà soát các ca lẩn trốn (Evasion) của form (form gửi bằng Ajax/Fetch, form dùng thẻ `<div>` thay vì `<form>`).


* **Cột mốc bàn giao:** Cài Extension vào Chrome, truy cập 1 trang test mạo danh ngân hàng ➜ Màn hình đỏ lập tức chặn trang và hiển thị đúng 2 lý do kỹ thuật trong vòng 0.15 giây.



---

### GIAI ĐOẠN 2: TÍCH HỢP MACHINE LEARNING & ĐƯA TOÀN BỘ LÊN CLOUD 0 ĐỒNG

**Mục tiêu:** Tổng quát hóa khả năng nhận diện các trang web lạ chưa có trong Whitelist và triển khai toàn bộ hệ thống lên Internet mà không phụ thuộc vào máy tính cá nhân.

* **Tuần 2:**
* **Phát triển Mô hình Machine Learning (LightGBM / Random Forest):**
* Trích xuất 12 đặc trưng từ URL và DOM (Shannon Entropy, độ dài URL, tỷ lệ link trỏ ra ngoài `external_links_ratio`, sự hiện diện của ô password/OTP).
* Huấn luyện mô hình nhị phân phân loại lừa đảo bằng `scikit-learn` trên tập dữ liệu mở (PhishTank + Tranco Top 1M).
* Đóng gói mô hình thành file `model.joblib` (~5MB) tích hợp trực tiếp vào pipeline FastAPI với độ trễ dưới 3ms.


* **Triển khai Cloud toàn diện (Zero Localhost):**
* Đẩy mã nguồn Backend FastAPI và mô hình ML lên **Hugging Face Spaces** (sử dụng môi trường Docker/FastAPI miễn phí, 16GB RAM) để nhận URL HTTPS công khai.
* Cập nhật địa chỉ API trong file `background.js` của Extension trỏ về link Cloud của Hugging Face.


* **Cột mốc bàn giao:** Extension hoạt động độc lập trên mọi máy tính có kết nối Internet mà không cần bật bất kỳ dòng lệnh nào trên laptop của bạn.



---

### GIAI ĐOẠN 3: XÂY DỰNG WEB PORTAL TRÊN VERCEL & PHÒNG LAB ĐA PHƯƠNG THỨC

**Mục tiêu:** Hoàn thiện cổng thông tin chính thức của dự án và các tính năng giám định ngoại tuyến (QR Code, File ghi âm cuộc gọi).

* **Tuần 3:**
* **Bạn phụ trách Frontend & Web:**
* Dựng giao diện Web Portal (Landing Page) chuẩn phong cách an ninh mạng (Dark Theme) bằng TailwindCSS/Next.js và deploy lên **Vercel** (`[https://aletheor.vercel.app](https://aletheor.vercel.app)`).
* Trang chủ gồm: Banner giới thiệu sứ mệnh Aletheor AI, nút tải Extension cho Chrome, và khu vực **Offline Multimodal Lab**.


* **Bạn phụ trách Backend (Hỗ trợ bởi Antigravity):**
* Bổ sung endpoint `POST /api/v1/inspect/qr`: Nhận ảnh tải lên, giải mã bằng `pyzbar`/`opencv`, bóc tách link đích đưa qua pipeline kiểm tra URL.
* Bổ sung endpoint `POST /api/v1/inspect/audio`: Tận dụng **Groq API** (chạy `whisper-large-v3` miễn phí) hoặc **Gemini 1.5 Flash API** để bóc băng tiếng nói và phát hiện kịch bản thao túng tâm lý (đe dọa bắt tạm giam, nộp phạt).


* **Cột mốc bàn giao:** Người dùng có thể truy cập trang web trên Vercel bằng điện thoại hoặc máy tính, kéo thả ảnh mã QR hoặc file `.mp3` để nhận kết quả phân tích tức thì.



---

### GIAI ĐOẠN 4: THỬ NGHIỆM ĐỐI KHÁNG (RED TEAM), ĐO LƯỜNG HỌC THUẬT & PDPA

**Mục tiêu:** Kiểm thử thực tế, triệt tiêu lỗi nhận diện sai, hoàn thiện các chỉ số toán học và bảo mật theo luật pháp quốc tế.

* **Tuần 4:**
* **CUE! (Red Team & QA):**
* Tạo file `benchmark_dataset.json` gồm 200 mẫu thử nghiệm thực tế (100 mẫu an toàn, 100 mẫu độc hại/mạo danh tại ASEAN).
* Tấn công thử nghiệm hệ thống bằng các ca biên (trang web tải chậm, link chứa ký tự unicode lạ, domain hết hạn).


* **Đo lường chỉ số học thuật (Academic Evaluation):**
* Chạy 200 mẫu qua hệ thống để tính toán chính xác 4 chỉ số:
* Accuracy (Độ chính xác tổng quát)
* Precision & Recall (Khả năng không báo nhầm web chính chủ)
* F1-Score
* Latency Matrix (Độ trễ phản hồi từng phương thức)




* **Tuân thủ Đạo luật PDPA 2010 của Malaysia:**
* Tích hợp module ẩn danh hóa dữ liệu cá nhân (`mask_pii`): Tự động che số điện thoại, số tài khoản ngân hàng và số thẻ căn cước trước khi đưa qua mô hình AI.


* **Cột mốc bàn giao:** Bảng số liệu thực nghiệm khoa học hoàn chỉnh và xác nhận hệ thống đạt tỉ lệ báo nhầm (False Positive) dưới 2%.



---

### GIAI ĐOẠN 5: ĐÓNG GÓI HỒ SƠ THI ĐẤU, POSTER & DIỄN TẬP PITCHING

**Mục tiêu:** Chuẩn bị trọn vẹn tài liệu học thuật và kịch bản trình diễn trước Ban Giám khảo trường đại học tại Malaysia.

* **Tuần 5 (Tuần về đích):**
* **Hồ sơ Báo cáo KHKT (Research Paper / Technical Report):**
* Hoàn thiện báo cáo khoa học tiếng Anh theo cấu trúc chuẩn: Abstract ➜ Introduction (Vấn nạn lừa đảo tại Đông Nam Á) ➜ Methodology (Kiến trúc Hybrid: Whitelist + ML + In-DOM Form Tracking) ➜ Experimental Results (Bảng Confusion Matrix & F1-Score) ➜ Conclusion.


* **Gian hàng Triển lãm (Exhibition Poster A0):**
* Thiết kế Poster khổ A0: Sơ đồ khối kiến trúc hệ thống, biểu đồ radar 5 trục của thuật toán XAI, và ảnh chụp màn hình cơ chế chặn trang web thời gian thực.


* **Kịch bản thuyết trình 5 phút (Pitch Script) & Demo 90 giây:**
* *Phút 0 - 1:* Nêu thực trạng lừa đảo tài chính số và sự bất lực của các công cụ quét tên miền truyền thống trước kỹ thuật lẩn trốn hiện đại.
* *Phút 1 - 3:* Trình diễn trực tiếp trên máy: Mở web chính thống (an toàn) ➜ Mở web giả mạo (Extension lập tức chặn đứng, chỉ rõ lý do mạo danh và rò rỉ form).
* *Phút 3 - 4:* Trình chiếu bảng số liệu thực nghiệm, tính toán độ chính xác và khả năng tuân thủ chuẩn PDPA.
* *Phút 4 - 5:* Định hướng tương lai, tính khả thi trong việc nhân rộng ra toàn khu vực ASEAN và phần trả lời chất vấn (Q&A Defense).





---

### BẢNG PHÂN CHIA TRÁCH NHIỆM TỔNG THỂ

| Thành phần tham gia | Vai trò cốt lõi trong lộ trình |
| --- | --- |
| **Bạn (Kỹ sư trưởng)** | Chỉ đạo kiến trúc, tinh chỉnh backend FastAPI, tích hợp mô hình Machine Learning, kiểm soát luồng hoạt động của Extension. |
| **Bạn đồng hành** | Xây dựng giao diện Web Portal trên Vercel, hỗ trợ thu thập tập dữ liệu thử nghiệm, phụ trách thiết kế Poster A0 và cùng tập dượt thuyết trình. |
| **Antigravity** | Đảm nhiệm viết toàn bộ mã nguồn thi công (Extension Manifest V3, API endpoints, logic lọc DOM và giao diện màn hình cảnh báo). |
| **CUE! Organization** | Đảm nhiệm Red Team tìm lỗi ca biên, cung cấp tập Whitelist/Dataset thực tế, tính toán ma trận số liệu học thuật và soạn thảo kịch bản Pitch tiếng Anh. |