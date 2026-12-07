# [MASTER STRATEGIC DIRECTIVE] ALETHEOR AI - PHASE 1: RESEARCH, AUDIT & COMPETITION DEFENSE

Kính gửi toàn thể Ban chuyên môn CUE!:
1st-BOSS, AI CTO, Core Backend Dev Agent, QA & Test Automation Agent, Web Frontend Dev Agent, Video Producer Agent.

---

## 1. PHÂN CÔNG TỔNG QUAN & BỐI CẢNH MỚI
- Dự án Aletheor AI đã chính thức chuyển sang KIẾN TRÚC PHA 1: Browser Extension (Manifest V3) bảo vệ thời gian thực trên trình duyệt + FastAPI Backend đối soát mạo danh, phân tích form thu thập mật khẩu và áp dụng Explainable AI.
- Đối tác kỹ thuật (Antigravity) đang trực tiếp code mã nguồn Backend và Extension.
- NHIỆM VỤ CỦA CUE!: Đóng vai trò là Hội đồng Nghiên cứu khoa học, Đội ngũ Kiểm thử tấn công (Red Team / QA) và Ban Chiến lược chuẩn bị hồ sơ thi đấu tại Youth ASIA Challenge (Malaysia).
- QUY TẮC CỐT LÕI: Các nhân sự không viết code server chính, mà sản xuất các tài nguyên dữ liệu, quy tắc logic, báo cáo kiểm thử và tài liệu học thuật.

---

## 2. NHIỆM VỤ CHI TIẾT THEO DANH SÁCH NHÂN SỰ

### 📌 1. AI CTO (Kiến trúc An ninh & Chuẩn hóa Toán học)[cite: 2]
- Nhiệm vụ 1 (Công thức Toán học XAI): Thiết lập công thức toán học có trọng số tính điểm Aletheor Trust Score ($Score_{Total} = \sum w_i \cdot S_i \in [0, 100]$). Chứng minh bằng toán học tại sao các trọng số $w_i$ được phân bổ giữa: Tính toàn vẹn tên miền ($w_1$), Đối soát thương hiệu ($w_2$), Đích đến form dữ liệu ($w_3$), và Phân tích nội dung/cờ bạc ($w_4$).
- Nhiệm vụ 2 (Chống Lẩn trốn - Anti-Evasion Architecture): Lập tài liệu phân tích 4 kỹ thuật lẩn trốn mà hacker có thể dùng để qua mặt Extension (như: Form không dùng `<form>` mà dùng `div.onClick` gửi bằng `fetch()`; dùng iFrame lồng nhau; dùng SVG che giấu link) và đưa ra giải pháp kỹ thuật để chuyển giao cho Antigravity vá lỗi.

### 📌 2. Core Backend Dev Agent (Dữ liệu Whitelist & Tuân thủ PDPA)[cite: 2]
- Nhiệm vụ 1 (Cơ sở dữ liệu Whitelist chuẩn): Xuất file JSON `brand_whitelist.json` gồm 25 thương hiệu trọng điểm khu vực Đông Nam Á & Việt Nam:
  + Tên thương hiệu, từ khóa nhận diện trong Title/DOM.
  + Danh sách chính thức các Root Domain hợp pháp (VD: Maybank2u -> `maybank2u.com.my`, CIMB -> `cimbclicks.com.my`, Vietcombank -> `vietcombank.com.vn`, Touch 'n Go -> `touchngo.com.my`).
- Nhiệm vụ 2 (Tuyên bố Bảo mật Quyền riêng tư - Privacy Architecture): Soạn thảo bản cam kết tuân thủ Đạo luật PDPA 2010 của Malaysia: Chứng minh bằng logic rằng Extension chỉ trích xuất Structural Metadata, cam kết mã nguồn loại trừ tuyệt đối việc đọc `input.value` để bảo vệ người dùng trước giám khảo.

### 📌 3. QA & Test Automation Agent (Benchmark Dataset & Audit Bugs)[cite: 2]
- Nhiệm vụ 1 (Tập dữ liệu Kiểm chuẩn): Tạo file JSON `benchmark_urls.json` gồm 30 trường hợp thử nghiệm thực tế chia làm 4 nhóm:
  + 10 link mạo danh ngân hàng (VN & Malaysia).
  + 5 link cờ bạc/cá cược trực tuyến.
  + 10 link chính thống có cấu trúc phức tạp (cổng dịch vụ công `.gov`, trường đại học `.edu.my`, web bán hàng startup) để kiểm tra chống báo nhầm (False Positive).
  + 5 link chứa kỹ thuật rò rỉ form lén lút.
- Nhiệm vụ 2 (Bảng Ma trận Nhầm lẫn - Confusion Matrix): Lập bảng đánh giá thực nghiệm giả định trên 200 mẫu, tính toán chi tiết: Accuracy, Precision, Recall, F1-Score, và bảng độ trễ (Latency Matrix) phục vụ slide thuyết trình.

### 📌 4. Web Frontend Dev Agent (Thiết kế Warning UI/UX & Giám sát DOM)[cite: 2]
- Nhiệm vụ 1 (Thiết kế Warning Overlay): Soạn thảo cấu trúc HTML/CSS cho màn hình chặn đỏ toàn trang (Warning Overlay) đạt chuẩn UX: Phải hiển thị huy hiệu mức độ đe dọa (CRITICAL/HIGH), danh sách thẻ lý do bóc tách nguyên nhân, và nút hành động khẩn cấp.
- Nhiệm vụ 2 (Phao kiến thức Frontend): Viết tài liệu hướng dẫn nhanh cho bạn làm Frontend của đội: Cách giải thích cơ chế inject CSS/JS vào DOM, cơ chế chống xung đột style giữa extension và trang web nạn nhân (sử dụng Shadow DOM).

### 📌 5. Video Producer Agent (Kịch bản Thuyết trình & Video Demo Dự phòng)[cite: 2]
- Nhiệm vụ 1 (Kịch bản Pitch 5 phút bằng TIẾNG ANH): Soạn bài thuyết trình hoàn chỉnh dành riêng cho Ban Giám khảo đại học Malaysia. Cấu trúc: Hook thực trạng lừa đảo Đông Nam Á ➜ Sự thất bại của các công cụ quét tên miền cũ ➜ Giải pháp Aletheor Extension + XAI ➜ Demo 90 giây ➜ Khả năng mở rộng xã hội.
- Nhiệm vụ 2 (Fail-Safe Video Storyboard): Lập kịch bản chi tiết từng khung hình cho video demo dự phòng 60 giây (ghi lại cảnh Extension chặn trang Fake Maybank và Fake VCB trong tích tắc).
- Nhiệm vụ 3: Bản phác thảo nội dung Poster A0 triển lãm gian hàng.

---

## 3. QUY TRÌNH TỔNG HỢP & BÀN GIAO CỦA 1st-BOSS[cite: 2]
Sau khi các nhân sự hoàn thành nhiệm vụ[cite: 2]:
1. Thu thập toàn bộ dữ liệu `brand_whitelist.json`, các ca kiểm thử `benchmark_urls.json`, các phân tích ca biên và giải pháp chống lẩn trốn[cite: 2].
2. ĐÓNG GÓI THÀNH MỘT BẢN DUY NHẤT có tiêu đề:
   `# [PATCH & DATASET HANDOFF FOR ANTIGRAVITY]`
   Bao gồm: Dữ liệu JSON cần nạp vào Backend, các đoạn code logic vá lỗi, và danh sách ca kiểm thử để Giám đốc (User) chỉ việc copy ném sang cho Antigravity hoàn thiện sản phẩm[cite: 2].

Toàn thể công ty triển khai thực hiện ngay!