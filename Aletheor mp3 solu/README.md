# Aletheor MP3 Checker

Sàng lọc lừa đảo bằng **giọng nói**: người dùng tải tệp âm thanh (mp3/wav/m4a...) của một
cuộc gọi đáng ngờ lên web app, hệ thống **chuyển giọng nói thành văn bản**, đưa văn bản đó
cho **AI phân tích**, kiểm tra mọi liên kết được nói ra bằng **Aletheor Core**, rồi hợp
nhất thành một phán quyết cuối cùng kèm hướng xử lý cụ thể.

## 1. Luồng xử lý

```
Tệp âm thanh (mp3/wav/m4a/ogg/webm)
      │  services/audio_probe.py  → thời lượng, bitrate, tần số lấy mẫu, hồ sơ bản ghi
      ▼
services/transcriber.py  → Gemini (audio inline) hoặc Groq Whisper
      │  văn bản lời nói
      ├──────────────► services/spoken_parser.py + link_extractor.py
      │                 → URL / số điện thoại / số tài khoản (kể cả cách đọc bằng lời)
      ▼
services/ai_analyzer.py  → AI đọc toàn bộ lời nói, phân tích, giải thích, đưa lời khuyên
      │                     và GẮN NHÃN theo danh mục, kèm trích dẫn bằng chứng
      │                     (evidence) + điều chưa chắc chắn (uncertainties)
      ▼
services/core_bridge.py  → POST /api/v1/inspect/dom của aletheor-core cho từng liên kết
      ▼
services/verdict.py  → quyết định theo danh sách nhãn AI gắn + bằng chứng kỹ thuật
                         → SAFE / WARNING / DANGER + điểm an toàn + hướng xử lý
```

**Nguyên tắc quyết định (đã sửa theo phản hồi dự án):**

- **AI là nguồn quyết định duy nhất.** Phán quyết được tính từ danh sách nhãn AI gắn,
  không phải từ từ khóa.
- **Mỗi nhãn AI gắn phải kèm câu trích dẫn** nguyên văn trong lời nói (`evidence`) để người
  dùng tự kiểm chứng, kèm `uncertainties` nếu AI chưa chắc chắn.
- **Bộ từ khóa chỉ còn là "gợi ý quan sát"** (`services/voice_signals.py::observe`), hiển thị
  trong mục "Gợi ý từ lời nói" và **không bao giờ cộng/trừ điểm hay kết luận lừa đảo**.
  Một từ khóa đơn lẻ (ví dụ "công an", "OTP") không bao giờ dẫn tới phán quyết đỏ.
- **Nhãn chia làm cứng / mềm:** nhãn cứng (đòi OTP, đòi tiền, đe dọa, cô lập nạn nhân, mã QR…)
  mới giới hạn điểm; nhãn mềm (mạo danh cơ quan chức năng, thúc ép thời gian, nhắc thương hiệu)
  là thông tin tham khảo và không hạ điểm khi đứng một mình.
- **Không có AI ⇒ không kết luận.** Chế độ không dùng AI trả về trạng thái trung tính
  `WARNING` / 50 điểm kèm lời giải thích "cần AI để có phán quyết", thay vì báo đỏ theo từ khóa.

Mọi phân tích tuân thủ PDPA 2010: tệp âm thanh **không được lưu trữ** trên máy chủ, hệ thống
chỉ trích xuất siêu dữ liệu cấu trúc và nội dung lời nói, không đọc bất kỳ trường nhập nào
của người dùng. Gửi tới dịch vụ AI bên ngoài chỉ khi người dùng **tick đồng ý**.

## 2. Yêu cầu

- Python 3.10+ (đã kiểm thử trên Python 3.14 / Windows)
- Khóa Google AI Studio: https://aistudio.google.com/apikey (đã cấu hình trong `.env`, file này bị `.gitignore`)
- Tùy chọn: khóa Groq để dùng Whisper làm phương án dự phòng
- `aletheor-core` đang chạy ở `http://127.0.0.1:8000` (để phân tích liên kết nói trong lời nói)

Cấu hình hiện tại trong `.env`:

| Biến | Giá trị | Ghi chú |
| --- | --- | --- |
| `GEMINI_API_KEY` | (đã cấu hình) | Dùng cho chuyển giọng nói thành văn bản **và** cho bước AI phân tích |
| `GEMINI_MODEL` | `gemini-3.1-flash-lite` | Model mặc định (người dùng đổi được trên giao diện) |
| `GEMINI_FALLBACK_MODELS` | `gemini-3.5-flash` | Model dự phòng bổ sung ngoài danh sách chọn |
| `GEMINI_TIMEOUT` | `25` | Timeout mỗi lần gọi AI (model dự phòng được thêm 20s) |
| `ANALYSIS_TOTAL_BUDGET_SEC` | `70` | Tổng ngân sách thời gian cho bước phân tích AI |
| `GROQ_API_KEY` | (trống) | Phương án dự phòng: `whisper-large-v3` |
| `ALETHEOR_CORE_URL` | `http://127.0.0.1:8000` | Dịch vụ phân tích liên kết |
| `MP3_CHECKER_PORT` | `8200` | Cổng web app (không trùng SMS Checker 8100, Core 8000) |

> File `.env` nằm ở thư mục gốc dự án (cùng vị trí với `requirements.txt`), backend tự đọc file này khi khởi động.

### 2.1. Chọn model AI

Giao diện có ô chọn **Model AI** áp dụng cho cả hai bước (chuyển giọng nói thành văn bản và phân tích):

| Model | Ghi chú |
| --- | --- |
| **Gemini 3.1 Flash Lite** | Mặc định (`gemini-3.1-flash-lite`) |
| Gemini 3.8 Flash | Nhanh hơn khi dịch vụ không quá tải (`gemini-3.8-flash`) |
| Gemini 3.5 Flash Lite | Dự phòng ổn định (`gemini-3.5-flash-lite`) |

Gửi tham số `model` khi gọi API trực tiếp:
`POST /api/v1/check-transcript` với `{"transcript": "...", "consent_ai": true, "model": "gemini-3.8-flash"}`
hoặc `POST /api/v1/check-audio` với field `model` trong form-data.
Model lạ sẽ tự quy về model mặc định. Nếu model đang chọn bị quá tải (503) hoặc hết hạn mức (429),
hệ thống tự chuyển sang model dự phòng và **hiển thị rõ model nào đã trả lời** (trường `ai_meta.model`).

## 3. Cài đặt & chạy

```powershell
cd "C:\Users\Administrator\Documents\Aletheor\Aletheor mp3 solu"
python -m pip install -r requirements.txt
Copy-Item .env.example .env      # nếu chưa có .env, điền GEMINI_API_KEY

# Terminal 1: Aletheor Core (phân tích liên kết)
cd "C:\Users\Administrator\Documents\Aletheor\aletheor-core\backend"
python -m uvicorn main:app --host 127.0.0.1 --port 8000

# Terminal 2: MP3 Checker
cd "C:\Users\Administrator\Documents\Aletheor\Aletheor mp3 solu\backend"
python -m uvicorn main:app --host 127.0.0.1 --port 8200
```

Hoặc chạy nhanh bằng `run_mp3_checker.bat`.

Giao diện: <http://127.0.0.1:8200> · API docs: <http://127.0.0.1:8200/docs>

## 4. API

| Method | Endpoint | Mô tả |
| --- | --- | --- |
| GET | `/api/v1/health` | Trạng thái AI + chuyển giọng nói + kết nối aletheor-core |
| GET | `/api/v1/samples` | Bộ lời nói mẫu cho kiểm thử nhanh |
| POST | `/api/v1/check-audio` | Phân tích tệp âm thanh (multipart) |
| POST | `/api/v1/check-transcript` | Phân tích lời nói đã chép sẵn (JSON) |

```bash
curl -X POST http://127.0.0.1:8200/api/v1/check-audio \
  -F "file=@cuocgoi.mp3" \
  -F "caller_id=0901 234 567" \
  -F "note=Cuộc gọi lạ lúc 22h" \
  -F "consent_ai=true"
```

Phản hồi gồm: `verdict` (SAFE/WARNING/DANGER), `safety_score` (0-100, càng cao càng an toàn),
`risk_level`, `categories[]`, `summary`, `explanation`, `reasons[]`, `recommended_actions[]`,
`voice_signals[]`, `transcript`, `audio_meta` (thời lượng/bitrate/hồ sơ bản ghi), `links[]`
(kết quả phân tích từng liên kết), `detected_phone_numbers[]`, `detected_account_numbers[]`,
`analysis_mode` và `disclaimer`.

## 5. Nhóm rủi ro giọng nói

`VOICE_AUTHORITY_IMPERSONATION` (mạo danh cơ quan chức năng) · `VOICE_LEGAL_THREAT` (đe dọa pháp lý) ·
`VOICE_CREDENTIAL_REQUEST` (đòi OTP/mật khẩu/PIN) · `VOICE_PAYMENT_REQUEST` (đòi chuyển tiền) ·
`VOICE_QR_PAYMENT` (quét mã QR) · `VOICE_URGENCY` (thúc ép thời gian) ·
`VOICE_ISOLATION` (yêu cầu giữ bí mật) · `VOICE_GAMBLING_INVESTMENT` (cá cược/đầu tư) ·
`VOICE_MALWARE_DOWNLOAD` (cài app) · `VOICE_BRAND_MISREPRESENTATION` (nhắc thương hiệu) ·
`VOICE_FAKE_AUTHORITY_POLICE_COMMON` (kịch bản giả cảnh sát) · `VOICE_FAMILY_EMERGENCY` (giả người thân).

Ngoài ra còn các nhóm chung: `PHISHING_BRAND_IMPERSONATION`, `ONLINE_GAMBLING`,
`INVESTMENT_PONZI_SCAM`, `PSYCHOLOGICAL_COERCION`, `CREDENTIAL_THEFT`, `DELIVERY_PAYMENT_SCAM`,
`MALWARE_DOWNLOAD`, `MULTIMODAL_BRAND_SPOOFING`, `SAFE_LEGITIMATE`, `UNSURE`.

## 6. Quy tắc chấm điểm

- Ngưỡng: `>=75` SAFE, `45-74` WARNING, `<45` DANGER.
- Điểm khởi điểm là `safety_score` do **AI** chấm, rồi điều chỉnh theo:
  - **Nhãn cứng do AI gắn** → trần điểm tương ứng: OTP/mật khẩu 25, giả cảnh sát 25,
    cá cược 20, mã độc 30, lừa đảo đầu tư 35, đe dọa pháp lý 35, yêu cầu chuyển tiền 35,
    mạo danh thương hiệu 35, thao túng tâm lý 40, cô lập nạn nhân 50, giả người thân 50.
  - **Nhãn mềm** (mạo danh cơ quan chức năng, thúc ép thời gian, nhắc thương hiệu) →
    **không hạ điểm khi đứng một mình**.
  - **Bằng chứng kỹ thuật của aletheor-core**: link nguy hiểm → trần 30, link cảnh báo → trần theo trust score,
    link rút gọn → trần 60.
  - AI nói hợp pháp (`SAFE_LEGITIMATE`) và không gắn nhãn cứng nào → nâng lên ≥80.
- Gợi ý từ từ khóa: **không tác động đến điểm**.

## 7. Bảo mật

- Tệp âm thanh chỉ tồn tại trong RAM suốt quá trình xử lý, không ghi xuống đĩa.
- `consent_ai` phải được bật thì mới gửi tệp/nội dung tới dịch vụ AI bên ngoài.
- Chống SSRF khi tải trang đích: chỉ tải host công cộng, chặn dải IP nội bộ/loopback, giới hạn redirect và kích thước tải.
- Khóa API nằm trong `.env` và bị `.gitignore` loại khỏi version control.
- Mọi lỗi mạng/timeout đều được bắt và trả về phán quyết trung tính kèm cảnh báo, không bao giờ trả 500.

## 7.1. Tốc độ (đã tối ưu, không đổi độ chính xác)

| Kỹ thuật | File | Tác động |
| --- | --- | --- |
| **Cache theo nội dung** (TTL 15 phút, lưu theo model thực sự trả lời) | `services/cache.py` | Lần gọi lặp lại: 15.000 ms → **160 ms** |
| **Chạy song song** phân tích AI ↔ phân tích liên kết | `backend/main.py:98` | Tiết kiệm thời gian chờ của nhánh chậm hơn |
| **Phân tích nhiều liên kết song song** + ngân sách thời gian 12s | `services/core_bridge.py:225` | N link chạy cùng lúc thay vì tuần tự |
| **Giữ kết nối** tới aletheor-core (Session keep-alive) | `services/core_bridge.py:27` | Bỏ chi phí bắt tay TLS mỗi lần gọi |
| **Chính sách retry thu hẹp**: 503 → thử lại 1 lần rồi đổi model; timeout → không đốt thêm thời gian | `services/ai_analyzer.py:395` | Không còn chuỗi 3×60s khi dịch vụ lỗi |
| **Timeout riêng theo model** (model chính ngắn, model dự phòng dài hơn) + tổng ngân sách 70s | `services/ai_analyzer.py:405` | Có phán quyết trong thời gian hợp lý |
| **Cắt đoạn im lặng** trong WAV trước khi gửi đi (giữ nguyên mọi từ) | `services/audio_prep.py` | Audio 22s → 18s, STT nhanh hơn ~18% |
| **Model mặc định nhanh** `gemini-3.8-flash` cho phân tích, `gemini-3.1-flash-lite` cho STT | `.env` | Phân tích 44.000 ms → 16.000 ms |

Kết quả đo được trên cùng một tệp âm thanh (tệp 22s, 1 link):

| Tình huống | Trước | Sau |
| --- | --- | --- |
| `check-transcript` (AI + 1 link) | 51.173 ms | **15.336 ms** |
| `check-audio` (STT + AI + 1 link) | 94.095 ms | **53.399 ms** |
| Gọi lại cùng nội dung (cache hit) | — | **≈160 ms** |

Độ chính xác được giữ nguyên: bộ hồi quy 5/5 ca (3 cuộc gọi hợp pháp có "OTP"/"công an" → SAFE, 2 kịch bản lừa đảo → DANGER), 6/6 mẫu lời nói, 37/37 test ngoại tuyến.

> **Lưu ý vận hành:** khi Gemini báo 503 ("đang quá tải") hoặc 429 ("hết hạn mức"), hệ thống tự chuyển model dự phòng và ghi rõ model đã dùng. Nếu gặp 429 liên tục, cần nâng hạn mức hạn mức API hoặc dùng thêm khóa khác trong `.env`.

## 8. Kiểm thử

```powershell
cd "C:\Users\Administrator\Documents\Aletheor\Aletheor mp3 solu\backend"
python test_mp3_checker.py
```

Bộ kiểm thử ngoại tuyến gồm: đọc siêu dữ liệu WAV/MP3 (kể cả tệp hỏng), dựng lại tên miền và
số điện thoại nói bằng lời, kiểm tra **không còn báo đỏ theo từ khóa** (kể cả cuộc gọi thật có
nhắc "OTP"/"công an") và các đường lỗi. Kết quả hiện tại: **37/37 đạt**.

Kiểm thử chế độ AI (cần khóa API):

```powershell
# chạy server trước: python -m uvicorn main:app --host 127.0.0.1 --port 8200
python -c "import requests;s=requests.get('http://127.0.0.1:8200/api/v1/samples').json()['samples'];print([(x['label'],requests.post('http://127.0.0.1:8200/api/v1/check-transcript',json={'transcript':x['transcript'],'consent_ai':True}).json()['verdict']) for x in s])"
```

Kết quả hiện tại: 6/6 mẫu lời nói khớp phán quyết mong đợi, và 5/5 ca kiểm thử hồi quy
(3 cuộc gọi hợp pháp có chứa từ "OTP"/"công an"/"ngân hàng" → SAFE; 2 kịch bản lừa đảo → DANGER),
mỗi nhãn đều kèm trích dẫn bằng chứng từ lời nói.
