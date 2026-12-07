# Aletheor SMS Checker

Sàng lọc tin nhắn SMS / chat lừa đảo: phân tích nội dung bằng mô hình AI (Google AI Studio),
tự động điều phối mọi liên kết trong tin nhắn qua dịch vụ phân tích của **aletheor-core**,
rồi hợp nhất thành một phán quyết cuối cùng kèm hướng giải quyết cụ thể.

## 1. Kiến trúc

```
Người dùng (web UI)
      │  tên người gửi + nội dung tin nhắn
      ▼
FastAPI (Aletheor SMS Checker, cổng 8100)
      ├── services/ai_analyzer.py    → Google AI Studio (Gemini) phân tích ý đồ nội dung
      │                                 (fallback: bộ quy tắc cục bộ nếu thiếu khóa / lỗi mạng)
      ├── services/link_extractor.py → trích xuất URL, tên miền, số điện thoại, card-like
      ├── services/dom_fetcher.py    → tải trang đích (có lớp chống SSRF) + trích telemetry DOM
      ├── services/core_bridge.py    → POST payload về aletheor-core: /api/v1/inspect/dom
      └── services/verdict.py        → hợp nhất AI + kết quả link thành phán quyết cuối
```

Mọi phân tích nội dung đều tuân thủ PDPA 2010: chỉ đọc siêu dữ liệu cấu trúc, không bao giờ
đọc giá trị trường nhập của người dùng, và không lưu trữ nội dung tin nhắn.

## 2. Yêu cầu

- Python 3.10+
- Khóa Google AI Studio: https://aistudio.google.com/apikey (đã cấu hình trong `.env`, file này được `.gitignore`)
- `aletheor-core` đang chạy ở `http://127.0.0.1:8000` (để phân tích liên kết)

Cấu hình hiện tại trong `.env`:

| Biến | Giá trị | Ghi chú |
| --- | --- | --- |
| `GEMINI_API_KEY` | (đã cấu hình) | Khóa AI Studio, giữ kín, nằm ngoài version control |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Model chính, có danh sách model dự phòng |
| `ALETHEOR_CORE_URL` | `http://127.0.0.1:8000` | Địa chỉ dịch vụ phân tích liên kết |
| `SMS_CHECKER_PORT` | `8100` | Cổng web app |

## 3. Cài đặt & chạy

```powershell
cd "C:\Users\Administrator\Documents\Aletheor\Aletheor SMS checker"
python -m pip install -r requirements.txt
Copy-Item .env.example .env
# mo .env va dien GEMINI_API_KEY

# Terminal 1: Aletheor Core (phan tich lien ket)
cd "C:\Users\Administrator\Documents\Aletheor\aletheor-core\backend"
python -m uvicorn main:app --host 127.0.0.1 --port 8000

# Terminal 2: SMS Checker
cd "C:\Users\Administrator\Documents\Aletheor\Aletheor SMS checker\backend"
python -m uvicorn main:app --host 127.0.0.1 --port 8100
```

Hoặc chạy nhanh bằng `run_sms_checker.bat`.

Giao diện: <http://127.0.0.1:8100> · API docs: <http://127.0.0.1:8100/docs>

## 4. API

| Method | Endpoint | Mô tả |
| --- | --- | --- |
| GET | `/api/v1/health` | Trạng thái AI + kết nối aletheor-core |
| GET | `/api/v1/samples` | Bộ tin nhắn mẫu cho kiểm thử nhanh |
| POST | `/api/v1/check-sms` | Phân tích một tin nhắn |

```json
POST /api/v1/check-sms
{
  "sender_name": "Vietcombank CSKH",
  "phone_number": "0901234567",
  "message": "Khanh cap! ... xac thuc OTP tai https://...",
  "consent_ai": true
}
```

Phản hồi gồm: `verdict` (SAFE/WARNING/DANGER), `safety_score` (0-100, càng cao càng an toàn),
`risk_level`, `categories`, `reasons[]`, `recommended_actions[]`, `explanation`,
`links[]` (kết quả phân tích từng liên kết) và `disclaimer`.

## 5. Quy tắc chấm điểm

- Ngưỡng: `>=75` SAFE, `45-74` WARNING, `<45` DANGER.
- Trần điểm theo nhóm rủi ro: cá cược 20, đánh cắp thông tin 25, mã độc 25, phishing 35,
  Ponzi 35, thao túng tâm lý 40, giả mạo đa phương thức 45, lừa đảo giao hàng 55.
- Trong tin nhắn có liên kết: điểm bị kéo xuống theo trang đích nguy hiểm nhất mà aletheor-core phát hiện.
- Tin nhắn chứa link rút gọn: trần 60.

## 6. Bảo mật

- Chống SSRF: chỉ tải được host công cộng, chặn dải IP nội bộ/loopback, giới hạn redirect và kích thước tải.
- `consent_ai` phải được người dùng bật mới gửi nội dung tới dịch vụ AI bên ngoài.
- Không ghi log nội dung tin nhắn vào disk.
- Khóa API nằm trong `.env` và bị `.gitignore` loại khỏi version control.

## 7. Kiểm thử

```powershell
cd "C:\Users\Administrator\Documents\Aletheor\Aletheor SMS checker\backend"
python test_sms_checker.py   # bộ mẫu chạy ở chế độ quy tắc cục bộ (8/8 đạt)
python test_ai_mode.py        # bộ mẫu chạy ở chế độ AI + Aletheor Core
```
