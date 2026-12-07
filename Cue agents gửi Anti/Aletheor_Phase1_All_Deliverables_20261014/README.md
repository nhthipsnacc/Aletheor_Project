# Aletheor AI — Phase 1 Handoff Bundle

Tài liệu chuyển giao và các tệp nguồn đã hoàn tất cho Chủ tịch/Antigravity. Gói này tổng hợp deliverable nghiên cứu/dữ liệu; không phải bản phát hành Extension MV3 và không chứng minh tuân thủ pháp luật.

## Nội dung

- `HANDOFF_FOR_ANTIGRAVITY.md` — tài liệu tổng hợp duy nhất theo tiêu đề trong brief, gồm công thức XAI, hai snippet tham chiếu, 4 anti-evasion cases, privacy/PDPA, Frontend, JSON QA, whitelist, Media, kiểm chứng nguồn và giới hạn.
- `data/brand_whitelist.json` — 25 thương hiệu; 24 verified, 1 partial (SCB); `scbeasy.com` còn chờ direct fetch. CIMB Clicks là endpoint được CIMB chỉ định nhưng quyền sở hữu/vận hành chưa xác minh độc lập.
- `data/benchmark_urls.json` — 30 case chia 10/5/10/5; threat/policy/form markers là synthetic trên `.invalid`/`.example`; không mở/quét mục tiêu thật.
- `data/benchmark_metrics_assumed.json` — confusion/latency `HYPOTHETICAL — NOT OBSERVED OR EMPIRICAL`; không phải hiệu năng đo của sản phẩm.
- `cto/` — công thức và kiến trúc anti-evasion; code snippets được đánh dấu reference, chưa triển khai/chưa audit.
- `privacy/` — Privacy Architecture và đối chiếu PDPA Malaysia; design target, không phải ý kiến pháp lý/chứng thư tuân thủ. Nêu rõ testbench hiện đọc text nhập và POST body là gap cần xử lý/duyệt riêng.
- `frontend/` — ZIP nguồn gốc và ba tệp đã giải nén (`warning-overlay.js`, `demo.html`, `frontend-guide.md`). Chưa tích hợp extension MV3 thật, cross-browser, hoặc audit accessibility đầy đủ.
- `media/` — pitch tiếng Anh, storyboard dự phòng 60 giây bằng tiếng Việt và outline poster A0; demo được ghi rõ là UI mock dựng thủ công, không có detector live.
- `software_reference/` — local FastAPI/SQLite prototype + testbench đã QA; không phải Extension MV3, không public deploy.
- `evidence/` — ảnh tương ứng với báo cáo QA browser smoke 20/20; CTO retest riêng 9/11 và chưa tái lập 20/20 (hai assertion `scoreConnected`/`meterConnected` đòi xóa node khỏi DOM thay vì kiểm visibility/AX theo tiêu chí).
- `MANIFEST.sha256` — SHA-256 toàn bộ tệp trong gói, không tính chính manifest.

## Kiểm chứng và giới hạn quan trọng

Local prototype ZIP SHA-256 `4438b07efdc2680909b39e6577a027963b348653bd5a96a390ec692871df9197`. Theo báo cáo QA: README unittest 39/39, compileall pass và browser smoke 20/20; CTO retest cùng archive 9/11, hai assertion `browser_smoke.py` yêu cầu `scoreConnected`/`meterConnected == false`, chưa đo hidden/computed visibility/AX-excluded. 20/20 là QA-reported, chưa được CTO tái lập; reconcile harness trước khi coi là xác nhận độc lập. Chỉ local/mocks, không egress Gemini/Whisper. Chưa thử compressed audio/PyAV, Whisper thật, Gemini thật, Windows/8GB benchmark hay Tailwind CDN styling đầy đủ. Tailwind CDN cần Internet để nạp style; Whisper có thể tải model lần đầu tùy cấu hình. Chỉ dùng localhost, không public deploy.
