# Aletheor AI — Local Risk-Screening Backend

Aletheor là backend FastAPI sàng lọc URL, SMS/chat, ảnh QR/VietQR và audio. Kết quả có Trust Score, năm trục, coverage, bằng chứng và cảnh báo. Đây là công cụ sàng lọc, không phải kết luận pháp lý hay bảo đảm an toàn.

## Chạy tại localhost

Yêu cầu Python 3.10–3.12. Cài dependency trong môi trường ảo, sau đó chạy ứng dụng từ thư mục `Aletheor`:

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
cp .env.example .env             # Windows: Copy-Item .env.example .env
python test_samples/generate_mock_assets.py
python main.py
```

`python main.py` bind `127.0.0.1:8000`; testbench ở `http://127.0.0.1:8000/testbench`, API docs ở `/docs`. Không đổi bind host hoặc `CORS_ORIGINS` sang mạng công khai nếu chưa bổ sung xác thực và triển khai bảo vệ phù hợp. UI dùng Tailwind CDN cho kiểu hiển thị; các API URL/QR bên dưới không cần mạng ngoài.

## Phạm vi URL và QR

- URL/QR được xử lý **thuần cục bộ**. Không có DNS, WHOIS, TLS handshake, socket, HTTP, tải trang hay request tới hostname người dùng nhập. Bằng chứng luôn ghi `network_requests: 0` và đích là **chưa xác minh**.
- Chỉ nhận scheme `http`/`https`; chỉ cổng chuẩn `80` cho HTTP hoặc `443` cho HTTPS. URL có IP literal private/special bị từ chối. Tên miền không được phân giải và không được xác nhận là công khai.
- URL chỉ được so khớp cú pháp/brand-lookalike; tuổi domain, hạ tầng, hành vi mã và tín nhiệm cộng đồng không được đo khi không có bằng chứng.
- QR chỉ chấp nhận PNG/JPEG thực tế, tối đa 12 MB, 20 megapixel, cạnh tối đa 10.000 px, đúng một frame và payload tối đa 16 KiB. Body multipart có ingress cap (12 MB + 64 KiB); kích thước/pixel/frame được kiểm trước chuyển đổi pixel và giải mã. Decode chạy trong subprocess, một job/API process, không hàng đợi, hard wall timeout 8 giây; timeout gửi kill và slot chỉ được trả khi process exit được xác nhận. QR worker cố áp CPU 10 giây và address-space 1.5 GiB trên POSIX; status quota thực tế được ghi trong evidence, không được giả định đã áp dụng.

## Verdict và coverage

Mỗi signal trả một trong `OBSERVED_RISK`, `CHECKED_CLEAR`, `UNKNOWN`, `NOT_APPLICABLE`, kèm nguồn/lý do; các metric chưa đo là `null`, không gán điểm mặc định. `SAFE` chỉ có thể được phát khi đủ bằng chứng cho năm signal bắt buộc (tuổi domain, TLS, content, social engineering, community trust), không còn `UNKNOWN`/lỗi, `NOT_APPLICABLE` hợp lệ theo modality, có ít nhất một signal được đo `CHECKED_CLEAR`, confidence của tất cả signal đã đo là `high`, không có red flag/risk status và Trust Score từ 75. All-`NOT_APPLICABLE`/không có signal đo được không thể kết luận `SAFE`. Thiếu/lỗi evidence hoặc confidence thấp cho verdict `INSUFFICIENT_DATA` bất kể điểm; mọi red flag đều chặn `SAFE` và vẫn được giữ cùng các signal còn `UNKNOWN`. Trust Score chỉ dùng metric đã đo, chuẩn hóa trên weight của các trục có bằng chứng; nếu coverage/confidence chưa đủ, score trả `null`. Nguồn URL local-only và heuristic/ASR hiện tại không đạt confidence cao hoặc còn signal UNKNOWN nên không tự phát `SAFE`.

### Contract cho UI/QA

- Đọc verdict duy nhất từ `$.verdict`; UI chỉ được hiển thị trạng thái an toàn khi giá trị đúng bằng `SAFE`.
- `$.trust_score` là `null` nếu coverage hoặc confidence chưa đủ; không suy ra verdict từ score. `$.radar_metrics.*` là metric theo trục UI và có thể `null` khi chưa đo.
- Nguồn signal chuẩn: `$.evidence.signals.{domain_age,tls,content,social_engineering,community_trust}.status`. Alias đầu vào `infrastructure` được chuẩn hóa thành `tls`; `code_behavior` được chuẩn hóa thành `content`.
- Backend luôn phát đủ năm key chuẩn trong `$.evidence.signals` và đặt `$.evidence.coverage.required_signals` bằng đúng cùng tập key; giá trị `required_signals` do input gửi vào không được tin cậy hoặc dùng để bỏ signal.
- Axis hiển thị: `$.radar_metrics.infrastructure` nhận metric TLS; `$.radar_metrics.code_behavior` nhận metric content; `$.radar_metrics.social_engineering` nhận metric social.
- Cảnh báo hiển thị từ `$.red_flags[]`; TLS risk tạo category `transport_security`, social risk tạo category `social_engineering`. `OBSERVED_RISK` được giữ thành signal và tạo flag ngay cả khi metric/provenance thiếu; khi đó `$.evidence.coverage.unscored_signals` giải thích vì sao score bị ẩn.
- Coverage QA: `$.evidence.coverage.{complete,unknown_signals,unscored_signals,errors,missing_axes}`; confidence gate ở `$.evidence.confidence.{level,sufficient_for_safe}`.

## Audio

- Giới hạn tối đa 12 MB và **120 giây** (có thể cấu hình thấp hơn, không thể nâng qua giới hạn cứng), mono/stereo tối đa 2 kênh, sample rate 8–48 kHz, tổng tối đa **5.760.000 scalar samples** (tính cả các kênh). Ingress request body có cap 12 MB + 64 KiB; riêng từng WAV và compressed stream được xác thực channel/rate/sample count trước Whisper.
- Chỉ nhận các codec trong allowlist phù hợp phần mở rộng: MP3; WAV PCM; M4A AAC/ALAC; OGG Vorbis/Opus/FLAC; FLAC; WebM Opus/Vorbis. Container có video/frame, codec khác, audio không xác định được thời lượng, hoặc thời lượng quá giới hạn bị từ chối trước khi nạp Whisper.
- `AUDIO_MODEL` chỉ nhận `tiny` hoặc `base`; CPU/int8 được cố định. Mỗi API process chỉ chạy một worker audio, không hàng đợi (yêu cầu cạnh tranh nhận 429), wall timeout tối đa 240 giây; transcript tối đa 20.000 ký tự/500 đoạn. Nếu chạy nhiều API process, concurrency và tổng quota cộng dồn theo số process.
- Worker chạy trong tiến trình riêng; timeout/ngắt kết nối gửi kill, ứng dụng chờ tối đa 5 giây xác nhận kết thúc. Nếu chưa xác nhận được, worker/temp file được giữ trong reaper và slot không mở lại cho đến khi worker dừng. Trên POSIX worker cố áp `RLIMIT_CPU=250s` và `RLIMIT_AS=4 GiB`; trạng thái `applied`/`partial`/`unavailable` được trả trong metadata worker, không tuyên bố quota đã có nếu OS từ chối. Trên Windows dùng worker process và parent timeout/kill, nhưng Python standard library không cung cấp OS CPU/address-space quota tương đương ở implementation này. Các quota không bảo vệ khỏi kernel/process manager bị treo hoặc giới hạn tổng tài nguyên của nhiều API process.
- Tệp tạm tạo bằng `mkstemp` quyền owner-only và được xóa sau khi worker dừng. Chưa benchmark mô hình Whisper thực tế trên máy 8 GB; test suite không tải/nạp model. Runtime hiện tại cũng không có PyAV, nên các giới hạn WAV và routing đã kiểm thử, còn decode compressed media cần CI/runtime có PyAV để kiểm thử tích hợp trước merge/deploy. Test suite không gọi mạng.

Whisper được nạp khi người dùng gọi audio endpoint; nếu model chưa có trong cache, thư viện có thể tải model ở lần chạy thật đầu tiên. Không phát sinh tải trong test offline.

## Gemini tùy chọn và chia sẻ dữ liệu

Mặc định `GEMINI_OPT_IN=false`, vì vậy chỉ có API key cũng **không** tạo request. Cần đồng thời bật `GEMINI_OPT_IN=true` ở cấu hình máy chủ và người dùng tick checkbox đồng ý cho từng lần phân tích. Khi cả hai điều kiện thỏa, tối đa 5.000 ký tự đầu được gửi tới endpoint Google Gemini cố định qua HTTPS (port 443), không theo redirect; cờ local scoring không phụ thuộc phản hồi Gemini. Tránh gửi OTP, thông tin tài chính, định danh hoặc nội dung nhạy cảm. `store=false` được yêu cầu trong payload; cách nhà cung cấp xử lý dữ liệu còn phụ thuộc điều khoản/chính sách của họ.

## Lưu trữ, retention và xóa

- SQLite lưu kết quả phân tích, bao gồm transcript audio, ở `aletheor.db` (hoặc `ALETHEOR_DB`); tệp database đặt quyền hạn chế khi hệ thống hỗ trợ.
- Khi khởi tạo, schema cũ có `trust_score NOT NULL` được migrate sang nullable; record `INSUFFICIENT_DATA` lịch sử và record mới đều lưu/trả `trust_score: null` để history không hiển thị điểm gây hiểu nhầm.
- Mặc định tự xóa dữ liệu cũ hơn **30 ngày** khi khởi động, ghi kết quả hoặc đọc lịch sử. Có thể đặt `DATA_RETENTION_DAYS` trong khoảng 1–3650.
- `GET /api/v1/history?limit=30` trả danh sách; `DELETE /api/v1/history/{id}` xóa một mục; `DELETE /api/v1/history` xóa toàn bộ lịch sử. Các API này mặc định chỉ phục vụ localhost; không public chúng khi chưa có auth.
- Access/error handling không ghi nội dung transcript, upload, khóa Gemini hoặc temp path vào log ứng dụng. Gemini chỉ được gọi khi consent kép đã bật.

## API chính

- `POST /api/v1/inspect/url` — JSON `{"url":"https://..."}`
- `POST /api/v1/inspect/text` — JSON `{"text":"...","gemini_opt_in":false}`
- `POST /api/v1/inspect/qr` — multipart `file` PNG/JPEG
- `POST /api/v1/inspect/audio` và `/api/v1/inspect/audio/stream` — multipart audio
- `GET /api/v1/samples`, `/api/v1/samples/qr-image`, `/api/v1/history`, `/api/v1/privacy`
- `DELETE /api/v1/history/{id}`, `DELETE /api/v1/history`
- `GET /health`, `/docs`, `/testbench`

## Kiểm thử hardening (offline/mock)

Từ thư mục `Aletheor`:

```bash
python -m unittest discover -s tests -v
python -m compileall -q .
```

Các test chỉ dùng URL mẫu, socket/network mocks, ảnh/audio tổng hợp và database tạm. Chúng không truy vấn host ngoài, không gọi Gemini và không tải Whisper.
