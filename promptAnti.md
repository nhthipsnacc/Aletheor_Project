# MISSION SPECIFICATION: ALETHEOR AI - PHASE 1 PRODUCTION (EXTENSION & CORE BACKEND)

## 1. PROJECT SCOPE & ARCHITECTURAL PIVOT
- Project Name: ALETHEOR AI (Greek: "Aletheia" – Unveiling Digital Truth).
- Target: First-Prize Prototype for Youth ASIA Challenge (Malaysia).
- Critical Pivot: TỪ BỎ hoàn toàn việc cào web thụ động bằng Playwright/WHOIS từ máy chủ (dễ bị Cloudflare chặn, ngốn tài nguyên, báo nhầm domain cũ). CHUYỂN DỊCH SANG:
  1. Frontend Client: Chrome Extension (Manifest V3) đóng vai trò lá chắn thời gian thực (Real-time Shield) trên trình duyệt người dùng.
  2. Backend Engine: FastAPI siêu nhẹ, tích hợp Hybrid Pipeline (Brand Matching + Machine Learning Classifier + Form Action Tracker + Explainable AI).
  3. Controlled Testbed: Bộ mock server nội bộ chạy 3 trang web giả lập (Fake Maybank2u, Fake Vietcombank, Clean Shop) để demo an toàn 100% không phụ thuộc link sống/chết.
- Ethics & Privacy: Tuân thủ PDPA Malaysia 2010. Extension TUYỆT ĐỐI KHÔNG đọc `input.value` (không chạm vào mật khẩu/dữ liệu người dùng gõ). Chỉ kiểm tra metadata cấu trúc DOM (`input.type === 'password'`, `form.action`).

---

## 2. DIRECTORY STRUCTURE
Hãy tạo cấu trúc mã nguồn hoàn chỉnh sau:

aletheor-core/
├── backend/
│   ├── main.py                     # FastAPI entry point, CORS, routing
│   ├── requirements.txt            # fastapi, uvicorn, tldextract, scikit-learn, joblib, pydantic
│   ├── config.py                   # Cấu hình Whitelist thương hiệu & từ khóa rủi ro
│   ├── services/
│   │   ├── brand_matcher.py        # Đối soát tên miền chính thức qua tldextract
│   │   ├── form_analyzer.py        # Bóc tách đích đến của form thu thập mật khẩu/OTP
│   │   ├── ml_classifier.py        # Trích xuất 12 đặc trưng (Entropy, DOM ratio) & chạy model LightGBM/Random Forest
│   │   └── xai_explainer.py        # Đóng gói lý do báo đỏ (Root-cause reasons) & Trust Score (0-100)
│   └── routers/
│       └── inspect.py              # POST /api/v1/inspect/dom
├── extension/
│   ├── manifest.json               # Manifest V3 (activeTab, storage, scripting)
│   ├── background.js               # Service worker điều phối gửi metadata về backend
│   ├── content.js                  # Lắng nghe DOM, phát hiện form nhạy cảm, chặn trang web
│   ├── overlay/
│   │   ├── warning.html            # Màn hình đỏ chặn truy cập phong cách Cyberpunk Security
│   │   └── warning.css             # CSS animation phát sáng đỏ/đen, bảng chi tiết lý do
│   └── popup/
│       ├── popup.html              # Giao diện mini khi nhấn icon extension
│       ├── popup.css
        └── popup.js                # Hiển thị điểm số tín nhiệm (Trust Score)
└── mock_phishing_lab/
    ├── run_mocks.py                # Script chạy server mini phục vụ demo offline (Port 8080)
    ├── templates/
    │   ├── fake_maybank.html       # Giả lập trang login Maybank2u, form gửi dữ liệu về IP lạ
    │   ├── fake_vcb.html           # Giả lập trang xác thực OTP Vietcombank
    │   └── clean_store.html        # Trang web bán hàng bình thường không có trong whitelist (Test chống báo nhầm)

---

## 3. LOGIC XỬ LÝ KỸ THUẬT CHI TIẾT

### 3.1. Content Script & Privacy Preservation (`extension/content.js`)
- Khi trang tải:
  1. Trích xuất metadata an toàn: `document.title`, `window.location.href`, protocol.
  2. Quét thẻ form: Thu thập danh sách `action` URL, `method`, kiểm tra sự tồn tại của ô nhập nhạy cảm: `input[type="password"]`, `input[name*="otp"]`, `input[name*="pin"]`.
  3. Đo lường tỷ lệ liên kết ngoại vi: Đếm tổng số thẻ `<a>` và số thẻ có `href` trỏ ra ngoài tên miền hiện tại (`external_links_ratio`).
  4. Trích xuất text tóm tắt trang (tối đa 500 ký tự đầu tiên).
  5. Gửi JSON payload về Backend: `POST http://localhost:8000/api/v1/inspect/dom`.
- Cơ chế chặn (In-DOM Warning Overlay):
  + Nếu kết quả trả về `verdict === "DANGER"`, lập tức dừng mọi hành vi nhập liệu, inject toàn bộ `warning.html` đè lên trang web với `z-index: 2147483647`. Hiển thị danh sách lý do cụ thể và nút "Quay lại vùng an toàn".

### 3.2. Hybrid Detection Pipeline (`backend/services/`)
- TẦNG 1: Fast Brand Matching (`brand_matcher.py`):
  + Sử dụng `tldextract` lấy root domain (loại bỏ subdomain đánh lừa).
  + Đối soát: Nếu nội dung/tiêu đề chứa từ khóa thương hiệu trong Whitelist (Vietcombank, Maybank2u, CIMB, VNeID, PayPal...) nhưng root domain không khớp ➜ **KẾT LUẬN: DANGER (Mạo danh thương hiệu)**.
- TẦNG 2: Form & Credential Leak Tracker (`form_analyzer.py`):
  + Nếu trang có ô nhập mật khẩu/OTP nhưng thuộc tính `action` của form:
    a) Trỏ về địa chỉ IP thô (ví dụ: `http://103.x.x.x/...`).
    b) Trỏ về một domain thứ ba hoàn toàn khác với trang hiện tại.
    c) Trỏ về webhook bot Telegram/Discord.
    ➜ **KẾT LUẬN: CRITICAL DANGER (Đánh cắp thông tin đăng nhập trực tiếp)**.
- TẦNG 3: ML Classifier (`ml_classifier.py`):
  + Trích xuất vector đặc trưng: Shannon Entropy của domain, độ dài URL, số cấp subdomain, tỷ lệ external links, có IP trong URL không, TLD giá rẻ (`.xyz`, `.top`...).
  + Dự đoán qua mô hình (huấn luyện sẵn hoặc fallback scoring logic có trọng số).
- TẦNG 4: Explainable AI Engine (`xai_explainer.py`):
  + Chuẩn hóa JSON phản hồi: Luôn chứa `verdict`, `trust_score` (0-100), `threat_type`, và mảng `reasons` chứa các thẻ giải thích rõ ràng cho người dùng phổ thông.

---

## 4. LOCAL MOCK PHISHING LAB (`mock_phishing_lab/run_mocks.py`)
- Viết một script chạy server độc lập trên cổng 8080.
- Cung cấp sẵn 3 route phục vụ diễn tập thuyết trình:
  1. `http://localhost:8080/maybank-login`: Nhái Maybank2u, form action gửi về IP lạ ➜ Test Extension phải chặn ngay và báo lỗi "Mạo danh Maybank + Form rò rỉ".
  2. `http://localhost:8080/vcb-verify`: Nhái VCB OTP ➜ Test Extension báo đỏ.
  3. `http://localhost:8080/clean-cafe`: Trang web quán cà phê mới mở chưa có tên tuổi ➜ Test Extension phải hiển thị XANH (Safe/Neutral), chứng minh hệ thống không bao giờ bắt nhầm.

---

## 5. GENERATION OUTPUT
Hãy sinh mã nguồn hoàn chỉnh cho toàn bộ các file trong cây thư mục. Đảm bảo:
1. File `requirements.txt` sạch sẽ, cài đặt tương thích hoàn toàn trên Windows/Linux.
2. Code Python tuân thủ chuẩn Clean Architecture, type hinting đầy đủ.
3. Cung cấp hướng dẫn ngắn gọn 3 bước: Bật Backend, bật Mock Server, và Load Unpacked Extension vào Chrome để test.