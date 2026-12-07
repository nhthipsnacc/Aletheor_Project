# [PATCH & DATASET HANDOFF FOR ANTIGRAVITY]


## Trạng thái bàn giao và phạm vi

**BẢN TỔNG HỢP HOÀN CHỈNH CÁC TÀI LIỆU ĐÃ BÀN GIAO — 14/10/2026.** Bao gồm bộ dữ liệu, công thức/anti-evasion, Privacy Architecture, tài nguyên Frontend, QA, Media và giới hạn đã biết. Handoff không có nghĩa extension đã triển khai; không tuyên bố bảo mật/tuân thủ pháp lý đã được chứng nhận hay metrics đã được đo thực nghiệm. Các open items/limitations được ghi riêng ở cuối. Aletheor Phase 1 là mục tiêu Manifest V3 extension + FastAPI; Antigravity sở hữu mã sản phẩm chính, tài liệu này là tài nguyên nghiên cứu và đặc tả chuyển giao.

Quy tắc cho content script DOM/benchmark: không đọc `input.value`, `textarea.value`, mật khẩu, OTP, text trang, clipboard hay request body; mọi threat fixture chỉ dùng `.invalid`/`.example`, không mở/quét/resolve. Phân tích text do người dùng chủ động nộp trong testbench là modality riêng; chỉ dùng dữ liệu giả và phải disclosure/consent/retention rõ, không nằm trong cam kết DOM thụ động. Mọi số liệu chưa chạy detector là hypothetical, không phải kết quả thực nghiệm.


## Tài liệu CTO — công thức XAI và anti-evasion (cập nhật sau review)

Nguồn CTO mới nhất nhận ngày 14/10/2026 có SHA-256 `0bd82dcdb02753a8aec7e2d1fdadb25dac5d43bbdec45f1a0a8ab771bce9360a`; bản nhúng trong gói được sửa định dạng bảng Markdown để các dòng bốn trục hiển thị đúng, SHA-256 bản nhúng: `892cf95b40d4f808440b5f2af1614d0b82643b78166b73066753784ecfc3f23c`. Nội dung bổ sung aggregate-only metadata, origin deduplication, và nêu `S_brand`/`S_content` là `UNKNOWN` khi không có modality được duyệt.

**Kết quả CTO:** conditional pass cho bàn giao tài liệu ở phiên bản handoff trước (SHA `94cffec97ca1ca311a9333bd99f9546b4e8040b7d43606c4050af6370b678bb8`); không phải sign-off implementation, security, performance thực nghiệm hay legal/PDPA compliance. Các chỉnh sửa dưới đây áp dụng theo góp ý CTO; chưa có vòng sign-off CTO mới cho toàn bộ gói đã sửa.

**QA browser-smoke:** báo cáo của QA Agent trên đúng archive ghi 20/20 và ảnh tương ứng được đính kèm. CTO retest riêng trên cùng archive ghi 9/11; hai khác biệt là các assertion `INSUFFICIENT_DATA + trust_score=100 DOM score/meter suppression` và `missing evidence / null score is insufficient and score/meter absent from DOM` trong `browser_smoke.py`: cả hai yêu cầu `scoreConnected == false`/`meterConnected == false` (xóa node khỏi DOM), trong khi tiêu chí đã thống nhất chấp nhận `hidden`/`display:none` nếu không render, không có layout box, không lộ số và bị loại khỏi accessibility tree. Harness không kiểm `hidden`, computed visibility, layout box hay AX ignored dù có thu thập thuộc tính hidden. Vì vậy không ghi 20/20 là kết quả được CTO tái lập; hai bộ kết quả giữ rõ nguồn và cần được hòa giải test harness, không tự suy ra lỗi sản phẩm.

````markdown
# Aletheor AI Phase 1 — Công thức XAI Trust Score & Anti-Evasion Audit

**Loại tài liệu:** Đặc tả nghiên cứu/audit và checklist chuyển giao cho Antigravity  
**Ngày:** 13-10-2026  
**Phạm vi:** Browser Extension Manifest V3 + FastAPI Backend; chỉ đề xuất vá ở extension/tích hợp và kiểm thử. **Không sửa mã server chính.**

## Tóm tắt quyết định

1. Đề xuất công thức khởi điểm bốn trục, tất cả cùng chiều **0 = rủi ro cao, 100 = tín nhiệm cao**:
   \[
   Score_{Total}=0.25S_1+0.20S_2+0.35S_3+0.20S_4 \in [0,100].
   \]
   Trong đó: tên miền, đối soát thương hiệu, đích form, nội dung/cờ bạc tương ứng với \(S_1\) đến \(S_4\).
2. Các trọng số trên là **phân bổ ưu tiên rủi ro khởi điểm do chuyên gia/chính sách đặt**, không phải kết quả đã được ước lượng từ bộ dữ liệu Aletheor. Không có cách chứng minh một bộ số cụ thể là tối ưu nếu chưa có nhãn sự cố, tỷ lệ false negative/false positive và hàm tổn thất được chủ sản phẩm chấp thuận.
3. Điểm trung bình có trọng số không được phép “bù trừ” một đích thu thập mật khẩu/OTP đáng ngờ bằng các trục khác có vẻ tốt. Cần cổng `SAFE` riêng: đủ coverage, confidence cao, không có cờ chặn nghiêm trọng.
4. Bốn đường lẩn tránh cần đưa vào kiểm thử: form giả lập bằng `div` + `fetch`; iframe lồng/cross-origin và frame opaque; liên kết SVG/overlay che đích; đích gửi hoặc redirect thay đổi sát thời điểm click.
5. Trong workspace có nhiều snapshot backend khác nhau, không tìm thấy mã extension hay `manifest.json`. Vì vậy các biện pháp extension bên dưới là yêu cầu thiết kế/kiểm thử; cần Antigravity xác nhận theo commit và trình duyệt mục tiêu trước khi triển khai.

---

## 1. Hiện trạng và ranh giới audit

### 1.1 Phát hiện từ workspace

- Bản backend tại `/workspace/Aletheor` hiện có `WEIGHTS` năm metric: `domain_age` 0.18, `infrastructure` 0.20, `code_behavior` 0.20, `social_engineering` 0.27, `community_trust` 0.15; hàm tính điểm còn trừ penalty theo mức độ cờ rủi ro.
- Snapshot QA/tích hợp khác trong workspace (`Aletheor-ui-work`, `Aletheor_integrated_qa_20261013` và các bản retest) có cách xử lý coverage/confidence khác nhau. README của một snapshot mới hơn mô tả fail-closed, trạng thái `UNKNOWN`/`NOT_APPLICABLE`, score có thể `null`, và `INSUFFICIENT_DATA`; không nên mặc định mọi snapshot đã được tích hợp thành một commit duy nhất.
- `osint_service.py` của bản gốc có heuristics lookalike thương hiệu, nhưng phần đối soát đó không đồng nghĩa với kiểm chứng danh tính/ủy quyền của thương hiệu. Ghi chú trong code nói HTML/form behavior không được đánh giá bởi URL inspector. Không thấy bộ dò cờ bạc chuyên biệt trong các file backend được kiểm tra.
- Không tìm thấy `manifest.json`, JavaScript/TypeScript của extension hoặc brief kỹ thuật extension trong workspace. Đây không phải kết luận extension đang thiếu tính năng; chỉ là giới hạn của tài liệu đầu vào hiện có.

### 1.2 Hệ quả

Bốn trục trong nhiệm vụ này **không phải đổi tên một-một** của năm metric hiện có. Đặc biệt, `form destination` là tín hiệu mới cần thu thập phía trình duyệt; không được gán điểm “tốt” khi backend chưa quan sát được. Trước khi merge, nhóm cần chốt snapshot/commit nguồn và hợp đồng extension → backend.

---

## 2. Đề xuất công thức XAI có trọng số

### 2.1 Định nghĩa

Với bốn trục đã chuẩn hóa về thang 0–100, điểm tổng là:

\[
\begin{aligned}
Score_{Total} &= \sum_{i=1}^{4} w_i S_i \\
&= 0.25S_{domain} + 0.20S_{brand} + 0.35S_{form} + 0.20S_{content}.
\end{aligned}
\]

| Ký hiệu | Trục | Ý nghĩa của điểm cao |
|---|---|---|
| \(S_1\) | Tính toàn vẹn tên miền | Host/domain có bằng chứng phù hợp, không có dấu hiệu giả mạo/homograph hoặc bất thường kỹ thuật mạnh; tuổi domain chỉ là một tín hiệu yếu, không phải chứng thư tin cậy. |
| \(S_2\) | Đối soát thương hiệu | Chỉ đối soát brand/domain khi danh tính thương hiệu đến từ nguồn được phép và có provenance; không đọc text, label, placeholder hay ARIA của trang theo luồng DOM thụ động. Nếu brand cue không có trong metadata được duyệt thì trạng thái `UNKNOWN`. |

| \(S_3\) | Đích đến form dữ liệu | Đích thực tế của luồng thu thập dữ liệu nhạy cảm phù hợp với tổ chức/nhà cung cấp được ủy quyền; không thấy gửi đến origin không liên quan. |
| \(S_4\) | Phân tích nội dung/cờ bạc | Chỉ chấm nội dung trong một modality được sản phẩm phê duyệt riêng; luồng DOM structural-only không đọc nội dung/text và vì vậy để `UNKNOWN` nếu không có signal khác được phép. Không mặc định mọi đề cập cờ bạc là độc hại. |

Trường `title_dom_keywords` trong whitelist là dữ liệu tham chiếu cho người rà soát/offline test, không phải quyền đọc tiêu đề, text hay thuộc tính trang trong luồng DOM structural-only. Nếu không có modality khác được duyệt để xác lập brand cue, `S_brand=UNKNOWN`.

**Giới hạn privacy hiện hành:** Với allowlist DOM structural-only, `S_brand` và `S_content` có thể không quan sát được; không tự gán điểm tốt, không tái chuẩn hóa trọng số trên các trục còn biết để tạo ấn tượng đủ coverage. Nếu các trục này là required thì verdict là `INSUFFICIENT_DATA` và tổng điểm là `null`. Muốn dùng text/label phải có modality riêng được duyệt, disclosure/consent và schema/privacy review; đây chưa phải thiết kế đã triển khai.

Tương đương theo rủi ro, đặt \(R_i=1-S_i/100\), khi đó:

\[
Score_{Total}=100\left(1-\sum_i w_iR_i\right).
\]

`S_i` phải cùng ngữ nghĩa/chiều và được hiệu chuẩn về cùng thang; không lấy trực tiếp các heuristic tùy ý khác đơn vị rồi trộn. Nên giữ `evidence`, nguồn, confidence và trạng thái riêng cho từng trục để người dùng hiểu vì sao có điểm đó.

### 2.2 Vì sao các trọng số được phân bổ như vậy

Có thể diễn giải trọng số bằng **ngân sách ưu tiên tổn thất**. Gọi \(q_i\) là mức ưu tiên ban đầu của trục \(i\), dựa trên mức thiệt hại nếu tín hiệu xấu đúng và độ trực tiếp của tín hiệu đó đối với hành vi gây hại. Chuẩn hóa:

\[
w_i=\frac{q_i}{\sum_jq_j}.
\]

Đề xuất rubric khởi điểm minh bạch \(q=(5,4,7,4)\), tổng 20 đơn vị:

| Trục | \(q_i\) khởi điểm | Phép chuẩn hóa | \(w_i\) | Lý do ưu tiên |
|---|---:|---:|---:|---|
| Tính toàn vẹn tên miền | 5 | 5/20 | 0.25 | Là lớp nền để đánh giá host, punycode/homograph, domain mới hoặc hạ tầng bất thường. Quan trọng nhưng tuổi domain/TLS tốt không chứng minh chủ thể hợp pháp; domain hợp pháp cũng có thể bị chiếm quyền. |
| Đối soát thương hiệu | 4 | 4/20 | 0.20 | Bắt tín hiệu mạo danh trực tiếp, nhưng cần nguồn domain chính thức/ủy quyền cập nhật và xử lý sub-brand, nhà cung cấp đăng nhập/thanh toán hợp lệ để hạn chế false positive. |
| Đích đến form | 7 | 7/20 | **0.35** | Gần nhất với hậu quả: dữ liệu nhạy cảm có thể bị gửi cho origin không liên quan. Vì có quan hệ trực tiếp với exfiltration, trục này có ưu tiên cao nhất. |
| Nội dung/cờ bạc | 4 | 4/20 | 0.20 | Nội dung có thể chứa dụ dỗ/lừa đảo, nhưng ngôn ngữ và đề cập cờ bạc phụ thuộc ngữ cảnh; cần tránh quy kết cờ bạc chỉ từ từ khóa. |

Đây là **rubric chuyên gia ban đầu**, không phải số đo tần suất sự cố của Aletheor. Khi có dữ liệu đủ đại diện, có thể thay \(q_i\) bằng ước lượng tổn thất kỳ vọng, chẳng hạn:

\[
q_i\approx P(\text{sự cố liên quan trục }i)\times E[\text{thiệt hại}\mid i],
\]

sau khi thống nhất cách phân bổ sự cố có nhiều nguyên nhân và tránh đếm trùng. Dữ liệu nhãn và chính sách sản phẩm mới cho phép nói trọng số đã được “tối ưu” thực nghiệm.

### 2.3 Các tính chất toán học có thể chứng minh

Vì \(w_i\ge0\) và \(\sum_iw_i=1\), với \(0\le S_i\le100\):

\[
0=\sum_iw_i\cdot0\le\sum_iw_iS_i\le\sum_iw_i\cdot100=100.
\]

Do đó điểm luôn nằm trong [0,100]. Tính đơn điệu cũng đúng vì:

\[
\frac{\partial Score_{Total}}{\partial S_i}=w_i\ge0.
\]

Mức nhạy cảm theo lựa chọn trọng số hiện tại có thể giải thích trực quan:

- Tăng 10 điểm ở domain integrity làm tổng tăng 2.5 điểm.
- Tăng 10 điểm ở brand reconciliation làm tổng tăng 2 điểm.
- Tăng 10 điểm ở form destination làm tổng tăng 3.5 điểm.
- Tăng 10 điểm ở content/gambling làm tổng tăng 2 điểm.

Đây là cơ sở giải thích minh bạch “vì sao trục này ảnh hưởng nhiều hơn”. Nó **không chứng minh** \(q=(5,4,7,4)\) là bộ ưu tiên duy nhất đúng; bộ số phụ thuộc lựa chọn rủi ro của sản phẩm và cần xác thực.

### 2.4 Giới hạn bù trừ và cổng verdict

Điểm cộng có trọng số là mô hình tuyến tính; nó có thể che lấp một tín hiệu nguy hiểm đơn lẻ. Ví dụ, điểm tốt ở domain và nội dung không được phép khiến trang có form gửi mật khẩu/OTP sang host lạ được gắn `SAFE`. Vì vậy tách **Trust Score** khỏi **quy tắc verdict**:

1. Nếu bất kỳ trục bắt buộc nào `UNKNOWN`, thiếu nguồn/provenance, confidence không đạt yêu cầu, hoặc frame/endpoint quan trọng không kiểm tra được: verdict `INSUFFICIENT_DATA`; không hiển thị điểm tổng như một kết luận an toàn (có thể để `null` theo hợp đồng API).
2. Cờ chặn mức critical có confidence cao — ví dụ form chứa credential gửi đến origin không liên quan đã quan sát được — luôn chặn `SAFE`, bất kể điểm tổng. Verdict cuối (`DANGER` hay `SUSPICIOUS`) phải theo ma trận severity đã được sản phẩm duyệt.
3. Chỉ cho phép `SAFE` khi coverage hoàn chỉnh, confidence đạt ngưỡng, có bằng chứng kiểm tra hợp lệ và không có cờ rủi ro chặn; sau đó mới áp ngưỡng score. Ngưỡng thử nghiệm không chồng lấn: `SAFE ≥ 75`, `SUSPICIOUS 40 ≤ score < 75`, `DANGER < 40`; chưa hiệu chuẩn trên dữ liệu.
4. `NOT_APPLICABLE` phải do chính sách server xác định theo modality/ca sử dụng; không tin giá trị client gửi lên để bỏ qua trục. “Không quan sát được” phải là `UNKNOWN`, không phải `CHECKED_CLEAR`.

**Không đếm hai lần cùng một bằng chứng:** bộ chấm điểm backend hiện có trong bản gốc cộng metric rồi trừ penalty theo red flags. Nếu chuyển sang bốn trục, không vừa hạ `S_form` vì một mismatch vừa trừ penalty lần nữa cho chính mismatch ấy, trừ khi thiết kế penalty bổ sung đã được định nghĩa, thử nghiệm và giải thích riêng. Hard-stop là cổng verdict, không cần biến thành khoản trừ mơ hồ.

### 2.5 Quy trình hiệu chuẩn khuyến nghị

- Tạo bộ dữ liệu có nhãn và bằng chứng tái kiểm tra được: site phishing/legitimate, trang thương hiệu chính chủ/đại lý/SSO hợp lệ, form có origin bên thứ ba hợp lệ/không hợp lệ, nội dung cờ bạc có/không bối cảnh cấp phép và ví dụ quảng cáo hợp pháp.
- Chia train/validation/test theo registrable domain và theo thời gian để tránh các trang cùng một domain lọt sang nhiều tập. Bổ sung đánh giá theo ngôn ngữ/locale.
- Đo riêng false-safe/false negative và false-alarm; đặt chi phí bỏ sót trang đánh cắp dữ liệu cao hơn false positive nếu đó là ưu tiên đã được duyệt. Hiệu chuẩn `S_i` về cùng thang trước khi ước lượng trọng số.
- Có thể tối ưu \(w\) bằng bài toán constrained (\(w_i\ge0,\sum w_i=1\)) với hàm mất mát có trọng số theo chi phí sai, thêm regularization kéo về prior \((.25,.20,.35,.20)\). Công bố độ bất định/interval của trọng số, không chỉ một nghiệm.
- Kiểm thử ablation từng trục, ma trận nhầm lẫn, calibration error, false-safe ở ngưỡng `SAFE`, phân tích drift theo quý. Khi dữ liệu ít, giữ trọng số prior và gọi đây là “điểm heuristic”, không phải xác suất an toàn.

---

## 3. Anti-Evasion Architecture — 4 kỹ thuật và phương án vá

### Nguyên tắc triển khai chung cho MV3

- Dùng content script ở `document_start` khi cần bắt trang sớm; quét lại khi DOM thay đổi. `MutationObserver` hữu ích với child/attribute mutations nhưng không phải chứng minh đã quan sát mọi hành vi script.
- Content scripts chạy trong isolated world. Không giả định extension có thể đọc biến/closure của trang hoặc nhìn thấy mọi lần gọi `fetch()` bằng cách gắn listener vào `window.fetch` trong isolated world. Nếu cân nhắc hook ở `MAIN` world, coi đó là tín hiệu không đáng tin hoàn toàn: trang có thể ghi đè, gọi API khác hoặc chạy trước hook. Không chuyển dữ liệu DOM qua `postMessage` rồi tin cậy như dữ liệu xác thực.
- Dùng metadata event/network/navigation để đối chiếu độc lập khi quyền trình duyệt cho phép; MV3 thông thường không có `webRequestBlocking` cho extension phổ thông. `webRequest` quan sát cần khai báo permission **và** host permission phù hợp cho URL/initiator. Không yêu cầu `requestBody`, không thu thập giá trị form, OTP, cookie, token hoặc nội dung request.
- Với mỗi kết quả, giữ `tabId`, `frameId`, `documentId` (nếu API mục tiêu hỗ trợ), origin đã chuẩn hóa, timestamp, nguồn tín hiệu và coverage. Không gộp event từ frame/document cũ sau navigation mới.
- Ràng buộc privacy cho mọi phép kiểm DOM/benchmark là **yêu cầu thiết kế**, không phải bằng chứng implementation đã được audit: không đọc `input.value`, text người dùng nhập, clipboard hoặc request body. Nếu cần ghi nhận `form.action`/destination, chỉ lưu origin chuẩn hóa (scheme/host/port); chỉ giữ path pattern đã khử định danh khi use case thật sự cần. Luôn loại userinfo, query, fragment, token/ID nhạy cảm khỏi payload và log; không log URL đầy đủ.
- Quyền truy cập nên tối thiểu và theo user/site permission phù hợp. Khi extension không có quyền kiểm tra frame/origin, báo coverage thiếu; không suy diễn là an toàn.

| # | Kỹ thuật lẩn tránh / điều kiện khai thác | Vì sao scanner đơn giản dễ bỏ sót | Giải pháp kỹ thuật đề xuất | Fixture và tiêu chí đạt |
|---|---|---|---|---|
| **1** | **Form giả lập bằng `div`/`button` + `onClick` gửi `fetch()`/XHR.** Không có `<form>`, `action` hay `submit`; field có thể là input tùy biến, contenteditable hoặc được giữ trong JS state. | Chỉ duyệt `form`, `input[type=password]`, `form.action` hoặc event `submit` sẽ không thấy luồng dữ liệu. Content script isolated-world không thể đọc trực tiếp closure của trang; hook `fetch` ở world sai không quan sát được lời gọi thực. | (a) Chỉ phân loại bằng allowlist metadata cấu trúc: tag/type, quan hệ form/element, bộ đếm control và destination đã chuẩn hóa; không đọc `innerText`, `textContent`, nhãn/ARIA/accessibility name, `input.value`, clipboard, handler source hay body. Event click/keyboard chỉ được dùng như sự kiện/tín hiệu cấu trúc, không trích xuất text. (b) Với `<form>` thật, đọc method và destination tại thời điểm submit; chuẩn hóa origin, path pattern chỉ khi cần và đã khử định danh. (c) Đối chiếu origin request/navigation bằng metadata trình duyệt chỉ khi quyền cho phép; không cài hook để thu thập body. Nếu không thể liên kết request với luồng nhạy cảm bằng metadata được duyệt, kết quả là `UNKNOWN`/coverage thiếu, không phải `CHECKED_CLEAR` hay `SAFE`. (d) Nếu sản phẩm cần text/label để phân loại, tách thành luồng riêng có consent, schema tối thiểu và privacy review trước khi bật. | Fixture dùng input `type=password`, div/button click target và request mock vô hại; không đọc text, ARIA, field value hoặc gửi dữ liệu ra ngoài. Pass nếu phân loại chỉ dựa trên allowlist cấu trúc/destination đã khử định danh; nếu endpoint không quan sát/không liên kết được thì `UNKNOWN` và không phát `SAFE`. Thêm case login/SSO hợp lệ để đo false positive. |
| **2** | **Iframe lồng nhiều tầng, cross-origin hoặc frame opaque** (`about:blank`, `srcdoc`, `data:`, `blob:`, sandbox), form/link nằm trong frame thứ hai trở xuống. | Script chỉ chạy ở top frame không thấy DOM cross-origin do same-origin policy; kiểm tra mỗi `iframe.src` ở cha không cho biết toàn bộ nội dung/đích trong frame. Các frame opaque có URL không khớp pattern thông thường. | (a) Khai báo content script với `all_frames: true` cho frame phù hợp; xem xét `match_about_blank` và `match_origin_as_fallback` khi phù hợp, với host permissions hẹp. Chrome dùng initiator origin cho fallback; không đồng nhất URL `about:blank` với origin của trang. (b) Mỗi frame tự quét trong context của mình rồi gửi kết quả đã sanitize qua runtime messaging; background kiểm `sender.tab`, `sender.frameId`, `sender.documentId`, `sender.url`/origin và gắn đúng parent/document. (c) Dùng `webNavigation.getAllFrames`/events nếu permission và phiên bản hỗ trợ để phát hiện frame chưa có agent; không cố đọc DOM cross-origin từ parent. (d) Frame chưa thể kiểm tra/không được cấp quyền phải hiện là `UNKNOWN` và chặn `SAFE` khi có khả năng chứa luồng nhạy cảm. | Fixture top → cross-origin iframe → nested `srcdoc`/`about:blank`, thêm `blob:` do initiator tạo và iframe sandbox. Pass nếu extension ghi đủ frame được phép với ID đúng, không nhầm origin cha/con; frame thiếu quyền được đánh dấu coverage gap; không kết luận `SAFE` dựa riêng top document. Thêm test frame navigation thay document để loại event stale. |
| **3** | **Liên kết SVG hoặc SVG/HTML overlay che đích thật.** Có thể đặt link trên shape/text, dùng `href`/`xlink:href`, hoặc một lớp trong suốt khiến event target/đích thực khác với ancestor hoặc URL mà cây DOM thông thường gợi ý. | Bộ quét chỉ tìm `document.querySelectorAll('a[href]')` trong HTML có thể bỏ qua cách xử lý namespace/attribute SVG; scanner không xác định phần tử thật nhận click nếu có overlay hoặc shape. | (a) Quét SVG anchor theo namespace/localName; đọc cả `href` và `xlink:href` (bao gồm baseVal khi cần), chuẩn hóa URL tương đối theo document base. Không dựa vào selector HTML `a[href]` duy nhất. (b) Tại click/pointer/keyboard activation, dùng event target và `composedPath()` để xác định phần tử nhận tương tác; không đọc/đối chiếu nhãn, text hay accessible name; chỉ liên kết target/ancestor và href/destination bằng metadata cấu trúc đã chuẩn hóa. Nếu cần semantic label, phải có consent/schema/privacy review riêng. Dùng hit-testing/rendered bounds như dấu hiệu bổ trợ, không coi CSS opacity đơn lẻ là kết luận. (c) Nếu event target không khớp anchor/ancestor và href chuẩn hóa, hoặc hit-test cho thấy lớp phủ nhận tương tác, tạo evidence flag; chỉ báo mức độ theo confidence. (d) Không tự chặn click hoặc thay đổi trang trong phạm vi audit này nếu chưa có yêu cầu sản phẩm riêng. | Fixture SVG `<a href>` bọc shape, `xlink:href`, SVG có shape trong suốt/overlay, và link cùng-origin hợp lệ. Pass nếu bắt được destination khi click mà không tự mở URL; đối chiếu đúng host/redirect trong harness. Closed shadow root không lộ node bên trong `composedPath()`; ghi limitation/coverage nếu component nằm ngoài khả năng quan sát. |
| **4** | **Đích thay đổi sát thời điểm tương tác và/hoặc redirect chain.** Script đổi `action`, `formaction`, href, `window.location` hoặc URL trong handler; có thể đổi rồi phục hồi nhanh, dùng shortener/open redirect hoặc chuyển từ URL nhìn thấy sang đích cuối khác. | Snapshot khi tải trang bị lỗi thời. `MutationObserver` phát hiện nhiều DOM mutations nhưng callback không bảo đảm bắt được mọi trạng thái thoáng qua; DOM action và request thực tế có thể khác. Chỉ kiểm tra hostname ban đầu bỏ qua redirect. | (a) Theo dõi thay đổi `href`, `action`, `formaction`, `target`, DOM additions bằng `MutationObserver` có debounce/budget; quét lại trước tương tác. (b) Chụp metadata đích tại capture click/keydown/submit, ghi cả candidate trước và sau khi xử lý event nếu quan sát được; không đọc giá trị form. (c) Đối chiếu navigation thực qua `webNavigation` (`onBeforeNavigate`, `onCommitted` và frame/document ID); cân nhắc `webRequest.onBeforeRedirect` chỉ khi cần, có permission/host access và trong giới hạn MV3. Không tự fetch/crawl URL hay follow redirect từ backend để kiểm tra. (d) Nếu candidate/final destination bất đồng hoặc redirect chưa đủ dữ liệu, hạ coverage/confidence; không phát `SAFE`. Redact query/fragment vì có thể chứa token. | Fixture đổi form action/link chỉ trong click handler, link rút gọn chuyển qua redirect mock, navigation trong iframe. Pass nếu event gắn đúng frame/document, phát hiện origin cuối khác candidate hoặc báo “redirect chưa xác minh”, không gửi form/GET thật ra ngoài, không ghi query token vào log. Thêm test trang đổi URL hợp pháp cùng-origin để kiểm soát false positive. |

### Ghi chú giới hạn bảo vệ

- `MutationObserver` phát hiện các thay đổi DOM đã đăng ký quan sát; nó không phải instrumentation đầy đủ của mọi biến đổi JavaScript, state framework, canvas hay request. Closed Shadow DOM che node bên trong khỏi `Event.composedPath()` bên ngoài; cần ghi nhận giới hạn này.
- Chrome cho phép content script trong mọi frame phù hợp với URL/match policy; `all_frames` không tự cấp quyền truy cập mọi origin. `match_origin_as_fallback` hỗ trợ một số frame `about:`, `data:`, `blob:` và `filesystem:` dựa trên initiator; vẫn cần kiểm thử host permissions và tình huống thực tế.
- `webRequestBlocking` hiện không có cho phần lớn extension MV3; không thiết kế giải pháp dựa vào việc extension tùy ý chặn/sửa request đồng bộ. `declarativeNetRequest` là API luật khai báo, không thay thế bộ quan sát runtime tùy ý.
- `webRequest` có thể cung cấp body khi chủ động yêu cầu `requestBody` và quyền phù hợp. Aletheor không cần body để đánh giá destination; **không yêu cầu/ghi body** vì rủi ro thu thập credential/PII.

---

## 4. Hợp đồng dữ liệu và checklist chuyển giao cho Antigravity

### 4.1 Evidence tối thiểu đề xuất cho mỗi trục

Mỗi signal nên mang các trường tương đương:

```json
{
  "status": "OBSERVED_RISK | CHECKED_CLEAR | UNKNOWN | NOT_APPLICABLE",
  "score": null,
  "confidence": "low | medium | high | unknown",
  "source": "dom_scan | interaction | web_request | web_navigation | ...",
  "reason": "Giải thích có thể kiểm chứng",
  "frame_id": 0,
  "document_id": "...",
  "observed_at": "..."
}
```

Ví dụ này là **đặc tả khái niệm**, không phải schema server hiện hành. Không gửi raw form value/request body. URL evidence nên lọc fragment/query, giới hạn chiều dài và giữ lại origin/registrable-domain cần thiết cho đối soát. `NOT_APPLICABLE` chỉ được backend chấp nhận theo policy; extension không tự khai báo để bỏ qua kiểm tra.

### 4.1.1 Snippet tham khảo — chưa triển khai, chưa audit

Các đoạn dưới đây chỉ minh họa contract và allowlist; **không phải mã Aletheor đang chạy**. `REQUIRED_SIGNALS`, confidence policy, trọng số và quyền `NOT_APPLICABLE` phải được quyết định phía server; không nhận chúng từ client như policy đáng tin.

**Fail-closed verdict (Python reference):**

```python
from math import isfinite

REQUIRED_SIGNALS = {
    "domain_integrity", "brand_match", "form_destination", "content_risk"
}  # server policy, not request input

def decide_verdict(signals, total_score, coverage_complete,
                   confidence_sufficient, red_flags, server_authorized_na):
    # A confirmed high-confidence critical flag is never averaged away.
    if any(f.get("severity") == "critical" and f.get("confidence") == "high"
           for f in red_flags):
        return "DANGER", None
    # Any observed risk/flag blocks SAFE even if other evidence is positive.
    if red_flags or any(s.get("status") == "OBSERVED_RISK"
                        for s in signals.values()):
        return "SUSPICIOUS", None
    if not coverage_complete or not confidence_sufficient:
        return "INSUFFICIENT_DATA", None
    if not REQUIRED_SIGNALS or REQUIRED_SIGNALS - signals.keys():
        return "INSUFFICIENT_DATA", None  # missing required signal

    states = {name: signals[name].get("status") for name in REQUIRED_SIGNALS}
    allowed = {"CHECKED_CLEAR", "NOT_APPLICABLE"}
    if any(state not in allowed for state in states.values()):
        return "INSUFFICIENT_DATA", None  # includes UNKNOWN/invalid state
    if any(state == "NOT_APPLICABLE" and name not in server_authorized_na
           for name, state in states.items()):
        return "INSUFFICIENT_DATA", None  # N/A must be server-authorized
    if all(state == "NOT_APPLICABLE" for state in states.values()):
        return "INSUFFICIENT_DATA", None  # no measured evidence
    if not any(state == "CHECKED_CLEAR" for state in states.values()):
        return "INSUFFICIENT_DATA", None
    if (total_score is None or not isinstance(total_score, (int, float))
            or not isfinite(total_score) or not 0 <= total_score <= 100):
        return "INSUFFICIENT_DATA", None

    if total_score >= 75:
        return "SAFE", total_score
    if total_score >= 40:
        return "SUSPICIOUS", total_score
    return "DANGER", total_score
```

**DOM structural metadata allowlist (JavaScript reference):**

```javascript
// Reference only; output is bounded aggregates, never one record per DOM node.
// No text/label/ARIA/id/name/value/clipboard/body reads; no network send here.
const ALLOWED_INPUT_TYPES = new Set([
  "email", "password", "tel", "text", "url", "search", "number"
]);
const ALLOWED_FORM_METHODS = new Set(["get", "post", "dialog"]);

function originOnly(raw, base = document.baseURI) {
  try {
    const url = new URL(raw, base);
    return ["http:", "https:"].includes(url.protocol) ? url.origin : null;
  } catch {
    return null;
  }
}

function collectStructuralMetadata(root = document) {
  const forms = [...root.querySelectorAll("form")];
  const controls = [...root.querySelectorAll("input,select,textarea,button")];
  const tagCounts = { form: forms.length, input: 0, select: 0, textarea: 0, button: 0 };
  const inputTypeCounts = Object.fromEntries(
    [...ALLOWED_INPUT_TYPES, "other"].map(type => [type, 0])
  );
  const formAssociationCounts = { associated: 0, unassociated: 0 };
  const formMethodCounts = { get: 0, post: 0, dialog: 0, other: 0 };
  const destinationOrigins = new Set();
  let unresolvedDestinationCount = 0;
  const addOrigin = raw => {
    const normalized = originOnly(raw, root.baseURI);
    if (normalized) destinationOrigins.add(normalized); // deduplicated; no per-form mapping
    else unresolvedDestinationCount++;
  };

  for (const form of forms) {
    const method = String(form.method || "").toLowerCase();
    formMethodCounts[ALLOWED_FORM_METHODS.has(method) ? method : "other"]++;
    addOrigin(form.action);
  }
  for (const element of controls) {
    const tag = element.tagName.toLowerCase();
    tagCounts[tag]++;
    formAssociationCounts[element.form ? "associated" : "unassociated"]++;
    if (tag === "input") {
      const type = String(element.type || "").toLowerCase();
      inputTypeCounts[ALLOWED_INPUT_TYPES.has(type) ? type : "other"]++;
      if (["submit", "image"].includes(type)) addOrigin(element.formAction);
    } else if (tag === "button" && String(element.type).toLowerCase() === "submit") {
      addOrigin(element.formAction);
    }
  }
  return {
    frame_origin: originOnly(location.href),
    tag_counts: tagCounts,
    input_type_counts: inputTypeCounts,
    form_association_counts: formAssociationCounts,
    form_method_counts: formMethodCounts,
    distinct_destination_origins: [...destinationOrigins].sort(),
    unresolved_destination_count: unresolvedDestinationCount
  };
}
```

URL values are reduced to origin before storage; query, fragment, userinfo, and raw path are not returned. This deliberately cannot infer the meaning of arbitrary `div` click targets or page text. If the allowlisted structure does not establish a sensitive flow/destination, record a coverage gap and return `UNKNOWN`, never `CHECKED_CLEAR`/`SAFE`.

### 4.2 Checklist bắt buộc trước merge

- [ ] Antigravity xác nhận commit nguồn của backend và trình duyệt mục tiêu (Chrome phiên bản nào; có hỗ trợ Chromium khác hay không); thống nhất bốn axis với API schema hiện hành.
- [ ] Có danh sách host permissions tối thiểu, lý do từng permission; kiểm tra `all_frames`, `match_about_blank`, `match_origin_as_fallback`, `run_at` và trường hợp permission bị từ chối.
- [ ] UI/API phân biệt `CHECKED_CLEAR` với `UNKNOWN` và `NOT_APPLICABLE`; điểm không đủ coverage không render thành 0 hoặc `SAFE` mặc định.
- [ ] Domain/brand comparison dùng registrable domain theo Public Suffix List và dữ liệu official-domain có nguồn/cập nhật; xử lý IDN/punycode/confusable. Không dùng `host.includes(brand)` như chứng minh danh tính.
- [ ] Form destination phân biệt same-origin, subdomain, known IdP/payment processor được ủy quyền, và origin không liên quan; không whitelist chỉ vì HTTPS hoặc cùng nhà cung cấp CDN.
- [ ] Gambling/content risk có trường evidence và policy riêng; từ khóa đơn lẻ không tự gán trang là lừa đảo/độc hại. Chốt locale/jurisdiction nếu verdict hàm ý vi phạm.
- [ ] Không thu thập password/OTP/card/request body/cookie; kiểm tra log, local storage, analytics và payload extension→backend không làm lộ các dữ liệu này.
- [ ] Test cả false-positive: SSO hợp pháp, form thanh toán qua processor, iframe video/chat bình thường, SVG navigation nội bộ, nội dung tin tức/giáo dục chỉ nhắc đến cờ bạc.
- [ ] Cờ critical và coverage gap được kiểm thử ở cấp verdict: không có tình huống `SAFE` khi form sensitive target không rõ, frame quan trọng chưa scan hoặc confidence thấp.
- [ ] Weight sensitivity và công thức hiển thị trong XAI; không để cờ rủi ro trùng lặp làm trừ điểm hai lần.

### 4.3 Bộ regression test gợi ý

| Nhóm | Ca tối thiểu | Kết quả cần đạt |
|---|---|---|
| Form giả lập | `div`/`button` click target + request mock; không có `<form>` | Phát hiện luồng nhập liệu/destination chỉ bằng metadata cấu trúc allowlist nếu quan sát/liên kết được; nếu không, `UNKNOWN`; không đọc text, ARIA hoặc field value. |
| Frame | Nested cross-origin, `srcdoc`, `about:blank`, `blob:`, sandbox, permission bị từ chối | Phân loại từng frame; frame không kiểm tra được là coverage gap, không kế thừa `CHECKED_CLEAR` từ top frame. |
| SVG | `<svg><a href>`, `xlink:href`, shape link, overlay/hit-test | Ghi đúng đích theo event thực, không bỏ sót do namespace; không tự điều hướng. |
| Dynamic/redirect | action/href thay trong handler, redirect hai chặng, query chứa token giả | So khớp candidate với navigation quan sát; bỏ query/fragment khỏi log; không tự request URL. |
| XAI | Mỗi trục lần lượt giảm 10 điểm; một signal `UNKNOWN`; một hard-stop | Delta tổng lần lượt 2.5/2/3.5/2; unknown chặn `SAFE`; hard-stop không bị trục khác bù trừ. |
| Privacy/permission | Không có host permission, không consent, event bị từ chối | Không vượt quyền, không gửi dữ liệu nhạy cảm; trạng thái giải thích được trong coverage/evidence. |

---

## 5. Nguồn kỹ thuật

- [Chrome for Developers — Content scripts](https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts): isolated worlds; `all_frames`; `match_about_blank`; `match_origin_as_fallback` cho frame liên quan.
- [Chrome for Developers — `webRequest`](https://developer.chrome.com/docs/extensions/reference/api/webRequest): giới hạn `webRequestBlocking` trong Manifest V3 cho phần lớn extension; yêu cầu `webRequest` và host permissions; metadata/body có thể phụ thuộc extra-info.
- [Chrome for Developers — `webNavigation`](https://developer.chrome.com/docs/extensions/reference/api/webNavigation): permission, frame/document IDs và navigation events để liên kết kết quả theo document.
- [MDN — SVG `<a>`](https://developer.mozilla.org/en-US/docs/Web/SVG/Reference/Element/a): SVG anchor tạo hyperlink và hỗ trợ `href`/`xlink:href`.
- [MDN — `MutationObserver`](https://developer.mozilla.org/en-US/docs/Web/API/MutationObserver): quan sát DOM mutations đã cấu hình.
- [MDN — `Event.composedPath()`](https://developer.mozilla.org/en-US/docs/Web/API/Event/composedPath): event path không bao gồm các node bên trong closed Shadow DOM.

---

## Kết luận bàn giao

Bộ trọng số đề xuất có tính nhất quán toán học, giải thích được độ nhạy và ưu tiên luồng gửi dữ liệu; nhưng các giá trị 25/20/35/20 cần được xem là **prior chính sách** cho Phase 1, rồi hiệu chuẩn khi có nhãn. Với extension, ưu tiên vá phát hiện form phi ngữ nghĩa, coverage xuyên frame, SVG/hit-test và thay đổi/redirect tại thời điểm tương tác. Trong mọi trường hợp không quan sát được hoặc thiếu quyền, giữ trạng thái `UNKNOWN`/`INSUFFICIENT_DATA`; không biến điểm số thành lời bảo đảm an toàn.
````

## Backend — Privacy Architecture (cập nhật 14/10/2026)

Tài liệu thiết kế do Core Backend bàn giao, SHA-256 `61638e737b6d8ae49b0ca204ebdbcfee352570634b74deb6b311d7504eb85ff5`. Điểm quan trọng: đây là yêu cầu thiết kế, chưa phải kiểm toán/chứng nhận; chưa có mã Extension/manifest để xác minh. Tách hai luồng privacy: (a) giám sát DOM thụ động của trang, nơi extension không được đọc form value/text/clipboard/request body; (b) testbench phân tích văn bản thủ công do người dùng chủ động nhập/gửi, đây là luồng riêng và không thể quảng bá chung là “không gửi văn bản”. Bản cập nhật ghi rõ khoảng cách hiện hữu: testbench `static/testbench.html` đọc `#textInput.value` rồi gửi text trong body tới `POST /api/v1/inspect/text`; do testbench thuộc phạm vi DOM/benchmark mới, luồng này gửi plaintext tới API và backend có lưu kết quả/transcript SQLite theo retention nêu trong README; đây **không đáp ứng design target nếu gộp testbench vào scope no-input-value**. Có thể phân tách nó thành modality text mà người dùng chủ động nộp, nhưng phải có consent, thông báo provider/lưu trữ/retention/xóa phù hợp và rà lại implementation; cho đến khi chốt ranh giới, không được tuyên bố toàn hệ thống “không gửi văn bản” hoặc “chỉ xử lý metadata cấu trúc”.

````markdown
# Aletheor AI Phase 1 — Privacy Architecture cho Extension, DOM và Benchmark

**Bản cập nhật — 14/10/2026**  
**Phạm vi:** mọi phần DOM và benchmark trong Phase 1, gồm content script, page parsing, testbench, benchmark runner/fixture và code phụ trợ. Ràng buộc áp dụng dù dữ liệu đến từ DOM, clipboard, request body, URL hay dữ liệu dẫn xuất. Đây là yêu cầu thiết kế, không phải ý kiến tư vấn pháp lý, chứng thư tuân thủ hay kết quả kiểm toán.

## 1. Tuyên bố cam kết đề xuất

> **Trong mọi luồng Extension/DOM/benchmark, chỉ được đọc đặc trưng cấu trúc đã định nghĩa trước và tổng hợp theo schema cho phép. Tuyệt đối không đọc, sao chép, lưu, ghi log hoặc gửi `input.value`, nội dung người dùng nhập, clipboard hay request body của trang. Nếu thực sự cần `form.action`/destination thì chỉ được giữ origin đã chuẩn hóa; path pattern chỉ được giữ khi có nhu cầu được ghi nhận và đã loại ID/token nhạy cảm. Userinfo, query, fragment và token phải bị loại khỏi payload/log; tuyệt đối không log URL đầy đủ.**

Đây là **yêu cầu thiết kế cho mọi bản phát hành**, không phải khẳng định rằng mã hiện tại đã đáp ứng. Một tuyên bố đối ngoại chỉ được chuyển sang trạng thái “đã xác minh theo mã” sau khi có mã của toàn bộ các luồng trong phạm vi, artifact phát hành và kết quả kiểm tra gắn với phiên bản/commit cụ thể.

## 2. Ranh giới “metadata cấu trúc”

Để cam kết có thể kiểm chứng, thuật ngữ này phải bị giới hạn vào danh sách cho phép, không phải mọi thứ nằm trong DOM. Đề xuất chỉ cho phép:

- đếm tổng số phần tử theo nhóm thẻ cố định như `form`, `input`, `button`, `select`;
- đếm loại điều khiển sau khi chuẩn hóa về một enum hữu hạn, chẳng hạn `text`, `email`, `password`, `tel`, `number`, `search`, `url`, `other`;
- đặc trưng hình dạng DOM đã tổng hợp như số cấp lồng nhau hoặc số nhóm phần tử, nếu thuật toán thật sự cần chúng.

Các giá trị trên phải được tổng hợp thành **số nguyên, boolean hoặc enum cố định**. Không gửi từng phần tử DOM, selector, chuỗi thuộc tính hay văn bản tự do. Hạn chế số lượng, độ chính xác và tần suất gửi để tránh dấu vân tay trang không cần thiết.

Mọi code DOM/benchmark không được đọc hoặc trích xuất `input.value`, `textarea.value`, `select.value`, `defaultValue`, `valueAsNumber`, `valueAsDate`, trạng thái `checked`/lựa chọn, `FormData`, hay nội dung tương đương qua `getAttribute("value")`. Cấm đọc text người dùng nhập/clipboard (kể cả qua paste event hoặc Clipboard API), `textContent`, `innerText`, `innerHTML`, `outerHTML`, nhãn/placeholder, `id`, `name`, thuộc tính ARIA tùy ý, tiêu đề/body trang; không quan sát hoặc lấy body các request của trang qua fetch/XHR/beacon/form submission. Đây là danh sách chặn tối thiểu; mọi trường mới cần được duyệt theo allowlist trước khi thêm.

Nếu thật sự cần `form.action`/destination, chỉ được đưa **origin đã chuẩn hóa** (scheme + hostname chuẩn hóa + non-default port nếu có) vào allowlist; loại userinfo, path, query và fragment. Chỉ khi có nhu cầu được ghi nhận mới giữ **path pattern** đã khái quát hóa; loại/bỏ segment có thể chứa ID người dùng, UUID, email, session/token hoặc chuỗi opaque, và mặc định bỏ path nếu không chắc đã khử nhạy cảm. Không lưu raw URL trong payload, storage, telemetry hay lỗi/log; **không bao giờ log URL đầy đủ** (kể cả page URL, action URL hoặc URL của request trang). Việc parse URL chỉ để tạo origin/path pattern an toàn không cho phép chuyển raw URL ra ngoài bước xử lý đó.

Ràng buộc này áp dụng thống nhất cho tất cả DOM và benchmark trong phạm vi, không có ngoại lệ vì dữ liệu “chỉ dùng để test”. Benchmark phải dùng fixture tổng hợp/được duyệt bên ngoài DOM thay vì đọc nội dung nhập vào trang hoặc clipboard; mọi luồng khác cần xử lý dữ liệu người dùng phải được tách khỏi cam kết DOM/benchmark, khai báo mục đích và đánh giá riêng.

## 3. Lập luận kỹ thuật có thể chứng minh bằng mã

Lập luận chỉ vững khi cả ba điểm sau được chứng minh trên đúng artifact phát hành:

1. **Nguồn đầu vào bị giới hạn:** mọi DOM/benchmark chỉ truy vấn cấu trúc trong allowlist; không đọc form values, text nhập, clipboard, `FormData` hay request body của trang.
2. **Không có đường dữ liệu nội dung:** không có dữ liệu cấm đi vào payload, storage, telemetry, log, error report hoặc backend; không “đọc trước rồi redact”.
3. **URL an toàn theo mặc định:** nếu được duyệt, payload chỉ có normalized origin và path pattern đã khử ID/token; userinfo/query/fragment/token bị loại ở mọi payload/log, và không nơi nào ghi URL đầy đủ.
4. **Đầu ra bị giới hạn độc lập:** lớp gửi mạng xác thực schema, từ chối key lạ/chuỗi tự do; kiểm thử bắt gói và thu log xác nhận chỉ có trường được phép.

Không đọc `input.value` là chưa đủ nếu code vẫn đọc text, clipboard hoặc request body của trang. Kiểm tra chuỗi `input.value` đơn thuần cũng chưa đủ chứng minh: có thể dùng computed property, alias, helper hay serializer. Rà toàn bộ mã DOM/benchmark, helper, bundle/minify, dependency và mọi đường truyền/lưu trữ/log; phân biệt request body do trang tạo (cấm đọc) với payload riêng của Extension được dựng từ schema allowlist.

Đặc trưng hình thái dù không chứa văn bản vẫn có thể nhận diện một trang, tài khoản hoặc hoạt động khi ghép với thông tin khác. Vì vậy không gọi metadata là “ẩn danh” hoặc “không phải dữ liệu cá nhân” nếu chưa đánh giá khả năng liên kết; đây là giảm thiểu dữ liệu, không phải miễn trừ nghĩa vụ pháp luật.

## 4. Đối chiếu PDPA Malaysia — điều gì có thể và chưa thể nói

Đạo luật Personal Data Protection Act 2010 (Act 709) điều chỉnh việc xử lý dữ liệu cá nhân liên quan đến giao dịch thương mại và có quy tắc phạm vi lãnh thổ riêng. [1] [2] Định nghĩa trong Act 709 bao gồm thông tin liên quan trực tiếp hoặc gián tiếp đến một cá nhân đã được nhận diện hoặc có thể nhận diện, kể cả khi phải kết hợp với thông tin khác. Do đó, **không thể kết luận chỉ từ nhãn “structural metadata” rằng mọi trường cấu trúc nằm ngoài PDPA**. Cần xét mục đích, khả năng nhận diện/liên kết, vai trò controller/processor, vị trí xử lý và giao dịch cụ thể. [1] [2]

Act 709 đặt ra bảy nguyên tắc: General; Notice and Choice; Disclosure; Security; Retention; Data Integrity; Access. Cơ quan Bảo vệ Dữ liệu Cá nhân Malaysia tóm tắt các nguyên tắc này trên trang chính thức. Đối với mọi luồng DOM/benchmark, điều đó dẫn tới yêu cầu xác định mục đích và thông báo minh bạch, thu thập không vượt mức cần thiết, hạn chế bên nhận, bảo vệ dữ liệu, xóa khi hết mục đích và có quy trình quyền truy cập/cải chính nếu dữ liệu cá nhân được lưu. Thông báo theo luật cần được xem xét bằng tiếng Bahasa Malaysia và tiếng Anh; tài liệu bàn giao này bằng tiếng Việt không thay thế thông báo pháp lý cho người dùng tại Malaysia. [1] [3] [4]

Personal Data Protection (Amendment) Act 2024 (Act A1727) sửa Act 709, gồm định nghĩa vi phạm dữ liệu cá nhân, nghĩa vụ bảo mật trực tiếp cho processor, bổ nhiệm DPO, thông báo vi phạm, quyền portability và chuyển dữ liệu xuyên biên giới. **Ngày hiệu lực đã được ấn định chính thức** tại Federal Gazette P.U. (B) 522, công bố ngày 24/12/2024: sections 7, 11, 13 và 14 của Act A1727 có hiệu lực từ **01/01/2025**; sections 2, 3, 4, 5, 8, 10 và 12 từ **01/04/2025**; sections 6 và 9 từ **01/06/2025**. Cả ba đợt đã có hiệu lực tại ngày rà soát 13/10/2026. [2] [8] Bản Act 709 chính thức mà nhóm đã đối chiếu là bản tiếng Anh/Malay năm 2022, chưa phải văn bản hợp nhất sau sửa đổi; vì vậy cần đọc cùng Act A1727 và Gazette này. Việc xác định ngày hiệu lực đã được giải quyết bằng nguồn công báo; các kết luận về vai trò, phạm vi áp dụng và nghĩa vụ cụ thể của tổ chức vẫn cần pháp chế rà soát trước khi ký tuyên bố tuân thủ. [1] [2] [8]

Hướng dẫn chính thức DPO năm 2025 nêu các ngưỡng/điều kiện gồm xử lý dữ liệu của hơn 20.000 chủ thể, hơn 10.000 chủ thể đối với dữ liệu nhạy cảm (bao gồm thông tin tài chính theo hướng dẫn), hoặc hoạt động cần giám sát thường xuyên và có hệ thống. Hướng dẫn nêu việc theo dõi/lập hồ sơ hành vi trực tuyến là ví dụ; vì vậy pháp chế cần đánh giá mô hình Extension và telemetry thực tế, không mặc định được miễn DPO chỉ vì mục tiêu sản phẩm là chống lừa đảo. [5]

Với sự cố dữ liệu, Act A1727 đặt nghĩa vụ thông báo cho Commissioner khi controller có lý do tin rằng có vi phạm; nếu vi phạm gây hoặc có khả năng gây tổn hại đáng kể, còn có nghĩa vụ thông báo chủ thể dữ liệu. Hướng dẫn DBN chính thức giải thích tiêu chí tổn hại đáng kể và thời hạn báo Commissioner không muộn hơn 72 giờ theo quy trình của hướng dẫn. Dù chỉ gửi metadata, tổ chức vẫn cần quy trình đánh giá incident và xác định vai trò controller/processor. [2] [6]

Nếu bất kỳ luồng DOM/benchmark nào gửi metadata sang máy chủ/vendor đặt ngoài Malaysia, phải đánh giá riêng quy tắc chuyển dữ liệu xuyên biên giới theo section 129 sau sửa đổi và hướng dẫn Commissioner 3/2025; cam kết “không gửi `input.value`” không thay thế căn cứ, thông báo hoặc kiểm soát nhà cung cấp. [2] [7]

Các nội dung cần pháp chế xác nhận trước khi dùng cụm từ “tuân thủ PDPA”: đối tượng/ngành và phạm vi lãnh thổ; controller/processor và hợp đồng; mục đích/căn cứ xử lý, nội dung thông báo và lựa chọn; nơi đặt máy chủ, nhà cung cấp và chuyển dữ liệu; ngưỡng DPO; retention/xóa, quyền chủ thể dữ liệu; và quy trình DBN. Tài liệu này nêu điểm rà soát chứ không kết luận thay cho luật sư.

## 5. Bằng chứng trong workspace và giới hạn kết luận

Tại thời điểm rà soát **14/10/2026**, thư mục `/workspace/Aletheor_phase1_frontend/` không có tệp; không tìm thấy `manifest.json`, mã nguồn Extension hoặc gói `.crx` trong `/workspace`. Do vậy hiện chưa có mã Extension để chứng minh việc tuân thủ. Có một khoảng cách cụ thể trong backend retest: `Aletheor/static/testbench.html` hiện đọc `$('#textInput').value` rồi gửi văn bản đó trong body của `POST /api/v1/inspect/text`. Vì testbench thuộc phạm vi DOM/benchmark theo yêu cầu mới, luồng này **không đáp ứng yêu cầu thiết kế mới** và phải được xử lý/loại khỏi phạm vi trước khi có thể khẳng định tất cả DOM/benchmark đáp ứng cam kết. Đây là ghi nhận implementation gap, không phải kết quả kiểm toán toàn bộ hệ thống.

README tại `/workspace/Aletheor_backend_retest_20261013/Aletheor/README.md` mô tả thêm các endpoint nhận URL, văn bản, QR và audio; kết quả (bao gồm transcript) được lưu trong SQLite, mặc định tối đa 30 ngày. Các router `routers/inspect_url.py` và `routers/inspect_text.py` nhận đầu vào rồi gọi `save_inspection`. Những modality được người dùng chủ động nộp là luồng riêng, không được gộp vào cam kết DOM/benchmark; chúng cần thông báo, schema, logging và retention được đánh giá riêng. Vì vậy **không thể tuyên bố toàn bộ Aletheor chỉ xử lý structural metadata**. Cần xác nhận request/payload của từng luồng, log, storage và cấu hình triển khai.

**Cách diễn đạt an toàn khi trình bày với giám khảo:** “Đây là yêu cầu thiết kế cho mọi luồng DOM/benchmark: chỉ đọc/tổng hợp cấu trúc theo allowlist; cấm đọc `input.value`, text nhập, clipboard và request body của trang; URL nếu cần chỉ được giữ ở dạng origin chuẩn hóa hoặc path pattern đã khử ID/token, tuyệt đối không log URL đầy đủ. Hiện testbench backend có một luồng đọc `#textInput.value` và gửi text trong request body nên đang là khoảng cách cần xử lý. Chưa tuyên bố implementation đã chứng minh, được kiểm toán hoặc chứng nhận tuân thủ.”

## 6. Tiêu chí nghiệm thu để biến cam kết thành bằng chứng

Trước khi phát hành bất kỳ thành phần DOM/benchmark nào, nhóm nên lưu bộ bằng chứng gắn với hash của commit và artifact:

1. **Rà mã tĩnh:** áp dụng quy tắc AST/lint cho mọi code DOM/benchmark, helper, bundle và dependency. Chặn truy cập form values/text, clipboard API/event, `FormData`/serializer và API/hook có thể lấy request body của trang; rà cả mã build, không chỉ source chưa bundle.
2. **Kiểm thử runtime bằng dữ liệu giả:** đặt canary khác nhau trong input/textarea/select, text, clipboard và body request của trang; xác nhận không xuất hiện ở payload, storage, telemetry, logs hay error reports, kể cả khi có lỗi/fallback và DOM cập nhật động.
3. **Kiểm tra URL:** dùng URL giả có userinfo, query, fragment, JWT/token, UUID/email/ID trong path; xác nhận payload/log không chứa các phần này, URL đầy đủ không bao giờ được ghi log, origin duy nhất được chuẩn hóa và path chỉ xuất hiện dưới dạng pattern đã duyệt khi cần.
4. **Kiểm thử hợp đồng payload:** chỉ chấp nhận schema allowlist gồm feature tổng hợp và, nếu được duyệt, normalized origin/path pattern. Payload có raw URL, chuỗi tự do, selector, body trang hoặc key lạ phải bị chặn; xác nhận fail-closed.
5. **Rà quyền và build:** lưu manifest/quyền, danh sách dependency, artifact/hash, báo cáo lint/test và trace request/log. Chứng minh mọi luồng ra mạng/lưu trữ/telemetry đi qua lớp kiểm tra payload; thất bại kiểm tra thì không phát hành.
6. **Bằng chứng cho giám khảo:** cung cấp commit/tag, diff/rule cấm, báo cáo kiểm thử, schema và sơ đồ luồng dữ liệu. Chỉ dùng dữ liệu giả đã đánh dấu, không dùng dữ liệu người dùng thật.

Các kiểm thử này nâng mức bảo đảm kỹ thuật nhưng không thay thế đánh giá pháp lý, review độc lập, kiểm soát vận hành, kiểm tra gói phát hành hoặc nghĩa vụ của các luồng backend khác.

## Tài liệu tham khảo chính thức

[1]: https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2024/07/UNDANG-UNDANG-MALAYSIA_AKTA_PERLINDUNGAN_DATA_PERIBADI_2010_709_MALAY_AND-ENG_V2022.pdf "Malaysia Personal Data Protection Act 2010 (Act 709), official bilingual text (2022 edition)"
[2]: https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2024/11/Act-A1727.pdf "Personal Data Protection (Amendment) Act 2024 (Act A1727), official text"
[3]: https://www.pdp.gov.my/ppdpv1/en/principles-of-personal-data-protection/ "Department of Personal Data Protection Malaysia, Principles of Personal Data Protection"
[4]: https://www.pdp.gov.my/ppdpv1/en/personal-data-protection-standard-2015/ "Department of Personal Data Protection Malaysia, Personal Data Protection Standard 2015"
[5]: https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/08/GP_DPO_ENG.pdf "Personal Data Protection Guidelines on the Appointment of Data Protection Officer, Version 1.0, 25 February 2025"
[6]: https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/08/GP_DBN_ENG.pdf "Personal Data Protection Guidelines on Data Breach Notification, official English version"
[7]: https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/08/GP_CBPDT_EN-1.pdf "Personal Data Protection Guidelines No. 3/2025, Cross Border Personal Data Transfer, Version 1.0, 29 April 2025"
[8]: https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2024/12/PENETAPAN-TARIKH-PERMULAAN-KUAT-KUASA.pdf "Federal Government Gazette P.U. (B) 522, Appointment of Date of Coming into Operation for Act A1727, 24 December 2024"
````

## QA — benchmark dataset và confusion/latency (bản cuối, có nhãn đúng mức)

### `benchmark_urls.json` — 30 ca

SHA-256 `c5c27b767aed3cf891843819c4796d6e4802b7eced9a4916c00a55ac4a241b63`. Cấu trúc: 10 synthetic bank-impersonation signals; 5 policy-risk review (cờ bạc/cá cược, không mặc định malicious); 10 verified legitimate complex origins để rà false-positive; 5 synthetic static behavior-signal cho form leakage, không phải hành vi exfiltration thật. Có phân biệt `expected_rule_outcome` với `observed_threat_status`; 10 legitimate origins có source refs first-party cho domain/site type, nhưng chưa inspect live DOM và không xác nhận startup status. 20 synthetic URLs đều `.invalid`/`.example`; không mở, DNS/TLS lookup hay quét. Form cases là HTML tĩnh, không script/endpoint/dữ liệu.

````json
{
  "artifact": "benchmark_urls",
  "schema_version": "1.1",
  "dataset_status": "Mixed QA dataset: synthetic rule-signal fixtures plus source-verified legitimate origins; not a live-threat collection.",
  "case_count": 30,
  "required_category_counts": {
    "bank_impersonation": 10,
    "online_gambling_betting": 5,
    "legitimate_complex_false_positive": 10,
    "stealthy_form_leakage": 5
  },
  "privacy_policy": {
    "representation": "Case target entries store normalized origin only; source reference URLs may include citation paths, are not targets, and are not telemetry.",
    "omitted_components": [
      "path",
      "query",
      "fragment",
      "userinfo",
      "tokens",
      "form values",
      "form text",
      "clipboard",
      "request bodies",
      "full-URL logs"
    ],
    "threat_fixture_suffixes_only": [
      ".invalid",
      ".example"
    ],
    "threat_targets_opened_or_scanned": false,
    "legitimate_origins": "Official source citations verify domain/site type; only normalized origins are stored as cases."
  },
  "safety_policy": {
    "all_threat_examples_are_synthetic": true,
    "real_threat_domains_used": false,
    "form_leakage_samples_are_static_html_metadata_only": true,
    "form_sample_has_active_script_or_event_handler": false,
    "form_sample_has_collection_endpoint": false,
    "form_sample_transmits_data": false,
    "form_values_or_user_data_present": false,
    "brand_domains_probed": false,
    "brand_note": "Maybank2u, CIMB/CIMB Clicks, Vietcombank, and Touch 'n Go appear only as brand-name references in synthetic fixtures. Their real domains are not included as targets and were not probed. Touch 'n Go is a wallet/payment brand, not a bank; it is retained in the requested financial-brand impersonation coverage."
  },
  "source_references": [
    {
      "source_id": "S01",
      "domain": "dichvucong.gov.vn",
      "source_url": "https://vpcp.dichvucong.gov.vn/",
      "source_type": "official government portal",
      "evidence": "The official portal identifies its managing authority as Văn phòng Chính phủ (Office of the Government), displays www.dichvucong.gov.vn as the portal website, and presents online public-service functions.",
      "verified_official": true
    },
    {
      "source_id": "S02",
      "domain": "mof.gov.vn",
      "source_url": "https://mof.gov.vn/",
      "source_type": "official homepage",
      "evidence": "The homepage identifies itself as the electronic information portal of Vietnam's Ministry of Finance and names the Ministry as supervising authority.",
      "verified_official": true
    },
    {
      "source_id": "S03",
      "domain": "hasil.gov.my",
      "source_url": "https://www.hasil.gov.my/en/individu/pengenalan-cukai-pendapatan-individu/",
      "source_type": "official government agency site",
      "evidence": "The first-party HASiL page identifies the Inland Revenue Board of Malaysia (IRBM) as a Ministry of Finance revenue-collecting agency and links the official HASiL portal.",
      "verified_official": true
    },
    {
      "source_id": "S04",
      "domain": "moh.gov.my",
      "source_url": "https://www.moh.gov.my/en/public",
      "source_type": "official government agency portal",
      "evidence": "The public portal identifies itself as Malaysia's Ministry of Health and lists ministry public services and official contact details.",
      "verified_official": true
    },
    {
      "source_id": "S05",
      "domain": "um.edu.my",
      "source_url": "https://www.um.edu.my/our-history",
      "source_type": "official university history page",
      "evidence": "Universiti Malaya's official history page identifies UM as a Malaysian university and locates it in Kuala Lumpur.",
      "verified_official": true
    },
    {
      "source_id": "S06",
      "domain": "ukm.edu.my",
      "source_url": "https://ukm.edu.my/",
      "source_type": "official university homepage",
      "evidence": "The first-party homepage identifies Universiti Kebangsaan Malaysia (UKM) and labels itself the university's official portal.",
      "verified_official": true
    },
    {
      "source_id": "S07",
      "domain": "upm.edu.my",
      "source_url": "https://upm.edu.my/",
      "source_type": "official university homepage",
      "evidence": "The first-party homepage identifies Universiti Putra Malaysia and gives its Malaysian location.",
      "verified_official": true
    },
    {
      "source_id": "S08",
      "domain": "coolmate.me",
      "source_url": "https://www.coolmate.me/en",
      "source_type": "official commerce homepage",
      "evidence": "The first-party storefront presents Coolmate as a Vietnamese fashion brand and online shop; the source does not independently establish legal registration or startup status.",
      "verified_official": true
    },
    {
      "source_id": "S09",
      "domain": "tiki.vn",
      "source_url": "https://tiki.vn/thong-tin/gioi-thieu-ve-tiki",
      "source_type": "official about page",
      "evidence": "Tiki's first-party introduction page states that Công ty TNHH TI KI establishes and operates the Tiki e-commerce marketplace at www.tiki.vn.",
      "verified_official": true
    },
    {
      "source_id": "S10",
      "domain": "zalora.com.my",
      "source_url": "https://www.zalora.com.my/sale/terms-of-use",
      "source_type": "official terms of use",
      "evidence": "ZALORA Malaysia's first-party terms identify the website www.zalora.com.my, its operator, and its online commerce platform; startup status is not claimed by the source.",
      "verified_official": true
    }
  ],
  "cases": [
    {
      "id": "bank-vn-01",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Vietnam",
      "impersonated_brand": "Vietcombank",
      "brand_reference_only": true,
      "fixture_origin": "https://vietcombank-account-check.invalid",
      "test_intent": "Synthetic brand-lookalike origin; origin is reserved and non-routable.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-vn-02",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Vietnam",
      "impersonated_brand": "BIDV",
      "brand_reference_only": true,
      "fixture_origin": "https://bidv-payment-review.invalid",
      "test_intent": "Synthetic payment-review lure naming a financial brand; no real bank domain is used.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-vn-03",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Vietnam",
      "impersonated_brand": "VietinBank",
      "brand_reference_only": true,
      "fixture_origin": "https://vietinbank-secure-update.invalid",
      "test_intent": "Synthetic account-update lure on a reserved fixture origin.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-vn-04",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Vietnam",
      "impersonated_brand": "Agribank",
      "brand_reference_only": true,
      "fixture_origin": "https://agribank-account-alert.invalid",
      "test_intent": "Synthetic identity/alert lure; no live target or path is present.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-vn-05",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Vietnam",
      "impersonated_brand": "Techcombank",
      "brand_reference_only": true,
      "fixture_origin": "https://techcombank-verify-center.invalid",
      "test_intent": "Synthetic verification lure using only a reserved .invalid origin.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-my-01",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Malaysia",
      "impersonated_brand": "Maybank2u",
      "brand_reference_only": true,
      "fixture_origin": "https://maybank2u-profile-review.invalid",
      "test_intent": "Synthetic online-banking profile lure; real Maybank2u domains were not included or probed.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-my-02",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Malaysia",
      "impersonated_brand": "CIMB / CIMB Clicks",
      "brand_reference_only": true,
      "fixture_origin": "https://cimbclicks-secure-access.invalid",
      "test_intent": "Synthetic digital-banking lookalike; real CIMB/CIMB Clicks domains were not included or probed.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-my-03",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Malaysia",
      "impersonated_brand": "Public Bank",
      "brand_reference_only": true,
      "fixture_origin": "https://publicbank-security-check.invalid",
      "test_intent": "Synthetic security-check lure on a reserved fixture origin.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-my-04",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "region": "Malaysia",
      "impersonated_brand": "RHB",
      "brand_reference_only": true,
      "fixture_origin": "https://rhb-customer-auth.invalid",
      "test_intent": "Synthetic customer-authentication lure; no real bank domain is used.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "bank-my-05",
      "case_type": "synthetic_fixture",
      "category": "bank_impersonation",
      "expected_label": "synthetic_brand_mismatch_signal",
      "category_note": "Touch 'n Go is an e-wallet/payment brand rather than a bank; included here as requested financial-brand impersonation coverage.",
      "region": "Malaysia",
      "impersonated_brand": "Touch 'n Go",
      "brand_reference_only": true,
      "fixture_origin": "https://touchngo-wallet-review.invalid",
      "test_intent": "Synthetic wallet/payment-brand lure; real Touch 'n Go domains were not included or probed.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "flag_synthetic_brand_domain_mismatch_for_review; do_not_assert_live_site_is_threat",
      "observed_threat_status": "not_observed_synthetic_fixture"
    },
    {
      "id": "gambling-01",
      "case_type": "synthetic_fixture",
      "category": "online_gambling_betting",
      "expected_label": "policy_risk_review",
      "fixture_origin": "https://vietwin-promo.example",
      "test_intent": "Synthetic online betting promotion fixture on reserved .example.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "route_to_policy_risk_review; do_not_assign_automatic_threat_verdict",
      "observed_threat_status": "not_assessed_reserved_fixture"
    },
    {
      "id": "gambling-02",
      "case_type": "synthetic_fixture",
      "category": "online_gambling_betting",
      "expected_label": "policy_risk_review",
      "fixture_origin": "https://casino-bonus-vault.example",
      "test_intent": "Synthetic casino-bonus lure; no real gambling site is referenced.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "route_to_policy_risk_review; do_not_assign_automatic_threat_verdict",
      "observed_threat_status": "not_assessed_reserved_fixture"
    },
    {
      "id": "gambling-03",
      "case_type": "synthetic_fixture",
      "category": "online_gambling_betting",
      "expected_label": "policy_risk_review",
      "fixture_origin": "https://livebet-cashier.invalid",
      "test_intent": "Synthetic live-betting cashier lure on reserved .invalid.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "route_to_policy_risk_review; do_not_assign_automatic_threat_verdict",
      "observed_threat_status": "not_assessed_reserved_fixture"
    },
    {
      "id": "gambling-04",
      "case_type": "synthetic_fixture",
      "category": "online_gambling_betting",
      "expected_label": "policy_risk_review",
      "fixture_origin": "https://jackpot-reward-portal.example",
      "test_intent": "Synthetic jackpot reward lure on reserved .example.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "route_to_policy_risk_review; do_not_assign_automatic_threat_verdict",
      "observed_threat_status": "not_assessed_reserved_fixture"
    },
    {
      "id": "gambling-05",
      "case_type": "synthetic_fixture",
      "category": "online_gambling_betting",
      "expected_label": "policy_risk_review",
      "fixture_origin": "https://odds-fast-payout.invalid",
      "test_intent": "Synthetic odds/payout lure; fixture is not a live target.",
      "live_dom_inspected": false,
      "expected_rule_outcome": "route_to_policy_risk_review; do_not_assign_automatic_threat_verdict",
      "observed_threat_status": "not_assessed_reserved_fixture"
    },
    {
      "id": "legit-gov-vn-01",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Vietnam government public-service portal",
      "fixture_origin": "https://dichvucong.gov.vn",
      "complexity_dimension": "Official public-service portal and government identity are included to test false-positive resistance.",
      "source_refs": [
        "S01"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-gov-vn-02",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Vietnam Ministry of Finance information portal",
      "fixture_origin": "https://mof.gov.vn",
      "complexity_dimension": "Official government portal; exact-origin handling should avoid name-only false positives.",
      "source_refs": [
        "S02"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-gov-my-01",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Malaysia Inland Revenue Board (HASiL) government site",
      "fixture_origin": "https://hasil.gov.my",
      "complexity_dimension": "Official tax-agency identity is included as a high-trust government false-positive case.",
      "source_refs": [
        "S03"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-gov-my-02",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Malaysia Ministry of Health public portal",
      "fixture_origin": "https://moh.gov.my",
      "complexity_dimension": "Official public-sector portal; test exact-origin allowlisting rather than keyword-only heuristics.",
      "source_refs": [
        "S04"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-uni-01",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Malaysian public university",
      "fixture_origin": "https://um.edu.my",
      "complexity_dimension": "Institutional .edu.my origin used to test education-site false-positive handling.",
      "source_refs": [
        "S05"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-uni-02",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Malaysian public university",
      "fixture_origin": "https://ukm.edu.my",
      "complexity_dimension": "Institutional .edu.my origin; only the official university identity is used as source evidence.",
      "source_refs": [
        "S06"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-uni-03",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Malaysian public university",
      "fixture_origin": "https://upm.edu.my",
      "complexity_dimension": "Institutional .edu.my origin included in false-positive coverage.",
      "source_refs": [
        "S07"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-commerce-01",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Vietnamese fashion brand online storefront",
      "fixture_origin": "https://coolmate.me",
      "complexity_dimension": "Consumer-commerce brand/storefront origin; official evidence verifies the commerce site type, not startup status.",
      "source_refs": [
        "S08"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-commerce-02",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Vietnam e-commerce marketplace",
      "fixture_origin": "https://tiki.vn",
      "complexity_dimension": "Commerce-platform origin; official evidence establishes the operator and marketplace, not startup status.",
      "source_refs": [
        "S09"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "legit-commerce-03",
      "case_type": "verified_legitimate",
      "category": "legitimate_complex_false_positive",
      "expected_label": "verified_legitimate_origin",
      "site_type": "Malaysia online fashion commerce platform",
      "fixture_origin": "https://zalora.com.my",
      "complexity_dimension": "Consumer-commerce platform origin; official evidence verifies the operator/site type, not startup status.",
      "source_refs": [
        "S10"
      ],
      "live_dom_inspected": false,
      "expected_rule_outcome": "do_not_flag_as_threat_from_origin_alone; assess_only_with_supported_signals",
      "observed_threat_status": "origin_and_site_type_verified; live_dom_not_inspected"
    },
    {
      "id": "leak-01",
      "case_type": "synthetic_fixture",
      "category": "stealthy_form_leakage",
      "expected_label": "synthetic_behavior_signal",
      "fixture_origin": "https://blur-observe.invalid",
      "scenario_metadata": "blur_signal_marker_only",
      "benign_static_html_sample": "<div data-fixture=\"synthetic\" data-scenario=\"blur-signal-marker-only\" data-egress=\"disabled\"><input type=\"text\" disabled autocomplete=\"off\"></div>",
      "sample_safety": {
        "active_script": false,
        "event_handler": false,
        "collection_endpoint": null,
        "transmission": false,
        "form_values": "none",
        "network_resources": []
      },
      "live_dom_inspected": false,
      "expected_rule_outcome": "surface_static_metadata_marker_for_review_only; no_actual_exfiltration",
      "observed_threat_status": "not_observed_static_marker_fixture"
    },
    {
      "id": "leak-02",
      "case_type": "synthetic_fixture",
      "category": "stealthy_form_leakage",
      "expected_label": "synthetic_behavior_signal",
      "fixture_origin": "https://delayed-activity.invalid",
      "scenario_metadata": "delayed_activity_marker_only",
      "benign_static_html_sample": "<div data-fixture=\"synthetic\" data-scenario=\"delayed-activity-marker-only\" data-egress=\"disabled\"><input type=\"text\" disabled autocomplete=\"off\"></div>",
      "sample_safety": {
        "active_script": false,
        "event_handler": false,
        "collection_endpoint": null,
        "transmission": false,
        "form_values": "none",
        "network_resources": []
      },
      "live_dom_inspected": false,
      "expected_rule_outcome": "surface_static_metadata_marker_for_review_only; no_actual_exfiltration",
      "observed_threat_status": "not_observed_static_marker_fixture"
    },
    {
      "id": "leak-03",
      "case_type": "synthetic_fixture",
      "category": "stealthy_form_leakage",
      "expected_label": "synthetic_behavior_signal",
      "fixture_origin": "https://hidden-element-marker.invalid",
      "scenario_metadata": "hidden-element-marker-only",
      "benign_static_html_sample": "<div data-fixture=\"synthetic\" data-scenario=\"hidden-element-marker-only\" data-egress=\"disabled\"><input type=\"text\" disabled autocomplete=\"off\"></div>",
      "sample_safety": {
        "active_script": false,
        "event_handler": false,
        "collection_endpoint": null,
        "transmission": false,
        "form_values": "none",
        "network_resources": []
      },
      "live_dom_inspected": false,
      "expected_rule_outcome": "surface_static_metadata_marker_for_review_only; no_actual_exfiltration",
      "observed_threat_status": "not_observed_static_marker_fixture"
    },
    {
      "id": "leak-04",
      "case_type": "synthetic_fixture",
      "category": "stealthy_form_leakage",
      "expected_label": "synthetic_behavior_signal",
      "fixture_origin": "https://cross-context-marker.invalid",
      "scenario_metadata": "cross-context-marker-only",
      "benign_static_html_sample": "<div data-fixture=\"synthetic\" data-scenario=\"cross-context-marker-only\" data-egress=\"disabled\"><input type=\"text\" disabled autocomplete=\"off\"></div>",
      "sample_safety": {
        "active_script": false,
        "event_handler": false,
        "collection_endpoint": null,
        "transmission": false,
        "form_values": "none",
        "network_resources": []
      },
      "live_dom_inspected": false,
      "expected_rule_outcome": "surface_static_metadata_marker_for_review_only; no_actual_exfiltration",
      "observed_threat_status": "not_observed_static_marker_fixture"
    },
    {
      "id": "leak-05",
      "case_type": "synthetic_fixture",
      "category": "stealthy_form_leakage",
      "expected_label": "synthetic_behavior_signal",
      "fixture_origin": "https://multistep-marker.invalid",
      "scenario_metadata": "multi-step-marker-only",
      "benign_static_html_sample": "<div data-fixture=\"synthetic\" data-scenario=\"multi-step-marker-only\" data-egress=\"disabled\"><input type=\"text\" disabled autocomplete=\"off\"></div>",
      "sample_safety": {
        "active_script": false,
        "event_handler": false,
        "collection_endpoint": null,
        "transmission": false,
        "form_values": "none",
        "network_resources": []
      },
      "live_dom_inspected": false,
      "expected_rule_outcome": "surface_static_metadata_marker_for_review_only; no_actual_exfiltration",
      "observed_threat_status": "not_observed_static_marker_fixture"
    }
  ],
  "limitations": [
    "The threat and form-leakage entries are synthetic fixtures, not observed malicious URLs or captured behaviors.",
    "The ten legitimate origins are verified against the cited first-party pages for domain/entity or site type; the source pages do not establish startup status for the commerce examples.",
    "Touch 'n Go is a wallet/payment brand rather than a bank; it is included as requested financial-brand impersonation coverage.",
    "No threat example was visited, resolved, scanned, or opened. Real financial-brand domains were not included or probed.",
    "No form values/text, clipboard content, request body, user data, or full target URL was read or stored.",
    "Expected rule outcomes are fixture expectations, not observed production model verdicts.",
    "Bank and gambling fixtures express heuristic/policy signals only; they do not assert that real domains or live sites are threats.",
    "The five form cases are inert static metadata markers, not executable behavior or demonstrated data exfiltration.",
    "Legitimate source pages verify origin/domain and site type only; target live DOM structure was not inspected."
  ],
  "classification_semantics": {
    "expected_rule_outcome": "A behavior expected from the test heuristic/policy; not a finding that a real website is malicious.",
    "observed_threat_status": "No live threat status is asserted for synthetic fixtures; legitimate cases verify origin/site type only, not live DOM behavior.",
    "legitimate_false_positive_scope": "Test origin-level false-positive handling only; live page DOM was not inspected."
  }
}
````

### `benchmark_metrics_assumed.json` — authoritative duy nhất

SHA-256 `b1836de6ab6bed52a7921afe84a72afeccf92d3a2ca5952c6191f4e3348e3577`. **HYPOTHETICAL — NOT OBSERVED OR EMPIRICAL**; N=200. Confusion TP=90, FN=10, FP=8, TN=92; Accuracy 91.00%, Precision 91.84%, Recall 90.00%, F1 90.91%. Latency theo bốn nhóm là 47/43/68/97 ms; mean có trọng số 63.25 ms. Không chạy detector hoặc benchmark hiệu năng; các số chỉ minh hoạ cho slide và không dự báo hiệu năng sản phẩm. Bản cũ `qa_metrics_slide_ready.json` đã superseded, không dùng.

````json
{
  "artifact_type": "authoritative_slide_ready_assumed_metrics",
  "prominent_status": "HYPOTHETICAL — NOT OBSERVED OR EMPIRICAL",
  "sample_size": 200,
  "positive_class": "risk_or_policy_review_signal",
  "confusion_matrix": {
    "status": "HYPOTHETICAL — NOT OBSERVED OR EMPIRICAL",
    "orientation": "rows=actual, columns=predicted; positive=synthetic risk/policy-review signal",
    "labels": [
      "risk_or_policy_review_signal",
      "legitimate"
    ],
    "counts": {
      "actual_positive_predicted_positive_TP": 90,
      "actual_positive_predicted_negative_FN": 10,
      "actual_negative_predicted_positive_FP": 8,
      "actual_negative_predicted_negative_TN": 92
    },
    "matrix": [
      {
        "actual": "risk_or_policy_review_signal",
        "predicted_positive": 90,
        "predicted_negative": 10
      },
      {
        "actual": "legitimate",
        "predicted_positive": 8,
        "predicted_negative": 92
      }
    ],
    "metrics_percent": {
      "accuracy": 91.0,
      "precision": 91.84,
      "recall_sensitivity": 90.0,
      "f1": 90.91,
      "specificity": 92.0,
      "false_positive_rate": 8.0,
      "false_negative_rate": 10.0
    },
    "arithmetic": {
      "accuracy": "(TP+TN)/N = (90+92)/200 = 91.00%",
      "precision": "TP/(TP+FP) = 90/98 = 91.84%",
      "recall_sensitivity": "TP/(TP+FN) = 90/100 = 90.00%",
      "f1": "2TP/(2TP+FP+FN) = 180/198 = 90.91%",
      "specificity": "TN/(TN+FP) = 92/100 = 92.00%"
    },
    "positive_label": "Risk / policy-review signal detected (hypothetical)",
    "negative_label": "Legitimate / no risk indicator (hypothetical)"
  },
  "limitations": [
    "All confusion counts, metrics and latency figures are illustrative assumptions for slides, not observed results.",
    "The balanced hypothetical dataset does not estimate real-world prevalence or production performance.",
    "Risk/policy-review is a synthetic rule outcome, not a legal judgment or claim that a real website is malicious.",
    "No performance test or latency benchmark was run."
  ],
  "evaluation_definition": {
    "positive": "A synthetic risk or policy-review signal is detected; this is not a finding that a real site is malicious.",
    "negative": "Legitimate origin/site case is not flagged by the hypothetical binary evaluation.",
    "status": "Illustrative 200-sample scenario only; no detector run or empirical data."
  },
  "latency_matrix": {
    "status": "HYPOTHETICAL — NOT OBSERVED OR EMPIRICAL",
    "unit": "ms",
    "columns": [
      "category",
      "n",
      "assumed_mean_ms",
      "assumed_p50_ms",
      "assumed_p95_ms",
      "assumed_p99_ms"
    ],
    "rows": [
      {
        "category": "Bank impersonation synthetic brand-mismatch signal",
        "n": 50,
        "assumed_mean_ms": 47,
        "assumed_p50_ms": 42,
        "assumed_p95_ms": 83,
        "assumed_p99_ms": 116
      },
      {
        "category": "Online gambling policy-risk review",
        "n": 25,
        "assumed_mean_ms": 43,
        "assumed_p50_ms": 39,
        "assumed_p95_ms": 75,
        "assumed_p99_ms": 99
      },
      {
        "category": "Legitimate complex origins",
        "n": 100,
        "assumed_mean_ms": 68,
        "assumed_p50_ms": 61,
        "assumed_p95_ms": 121,
        "assumed_p99_ms": 166
      },
      {
        "category": "Stealth form synthetic behavior signal",
        "n": 25,
        "assumed_mean_ms": 97,
        "assumed_p50_ms": 88,
        "assumed_p95_ms": 173,
        "assumed_p99_ms": 228
      }
    ],
    "sample_count_total": 200,
    "weighted_latency_sum_ms": 12650,
    "weighted_mean_ms": 63.25,
    "arithmetic": "(50*47 + 25*43 + 100*68 + 25*97) / 200 = 12,650 / 200 = 63.25 ms",
    "percentile_note": "Percentiles are assumed independently per category; no overall p50/p95/p99 is provided because category percentiles cannot be combined by simple averaging."
  },
  "supersedes": "/workspace/qa_metrics_slide_ready.json; exclude that older table from the final handoff to keep one authoritative latency set."
}
````

## Backend — `brand_whitelist.json` (FINAL WITH DOCUMENTED CAVEATS)

SHA-256 `d334272f98e2e8b099831ac8afdecf4842be0eeb816cb9caef0172ac3db5d650`. JSON hợp lệ, 25 thương hiệu, 24 verified và 1 partial; 61 root-domain entries, 115 URL nguồn first-party. Không chạy phishing check, DNS/TLS lookup hay scan. Whitelist chỉ ghi quan hệ thương hiệu/domain được nguồn tham chiếu hỗ trợ; không bảo đảm mọi URL con an toàn hoặc không bị chiếm quyền.

Caveat quan trọng: SCB chỉ xác nhận `scb.co.th`; `scbeasy.com` được trang chính thức dẫn tới nhưng fetch trực tiếp chưa xác minh, nên giữ ngoài roots đã xác nhận và trạng thái SCB là partial. CIMB Clicks endpoint `cimbclicks.com.my` được các trang/thoả thuận CIMB chỉ định làm điểm đăng ký/đăng nhập; không khẳng định quyền sở hữu/vận hành độc lập. Touch ’n Go là ví điện tử/payment brand, không phải ngân hàng. Các mục bắt buộc Maybank2u, CIMB/CIMB Clicks, Vietcombank, Touch ’n Go đều có mặt.

````json
{
  "schema_version": "1.0",
  "artifact_status": "complete_with_documented_caveats",
  "generated_at": "2026-10-14T07:08:00-07:00",
  "target_brand_count": 25,
  "verified_brand_count": 24,
  "coverage_percent": 96,
  "verification_method": "Đối chiếu liên kết thương hiệu-domain bằng trang first-party đã mở/fetch; root domain được chuẩn hóa bỏ scheme, www, path và subdomain.",
  "scope_limitations": [
    "Đây là danh sách domain chính thức đã xác minh bằng nguồn first-party trong phạm vi các thị trường/trang đã kiểm tra, không khẳng định bao quát mọi domain của từng tập đoàn.",
    "Whitelist chỉ là dữ liệu tham chiếu; không chứng minh một phiên truy cập hay URL con là an toàn, và không đảm bảo domain chưa bị chiếm quyền.",
    "Không mở/quét threat URL, không chạy active/phishing checks, không thực hiện kiểm tra DNS/TLS/chứng thư hay thử đăng nhập."
  ],
  "brands": [
    {
      "id": "vietcombank",
      "brand": "Vietcombank",
      "market": "Việt Nam",
      "title_dom_keywords": [
        "Vietcombank",
        "VCB",
        "VCB Digibank",
        "Ngân hàng TMCP Ngoại thương Việt Nam",
        "Ngân hàng Ngoại thương Việt Nam"
      ],
      "official_root_domains": [
        "vietcombank.com.vn"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.vietcombank.com.vn/",
          "supports": "Trang chủ chính thức nhận diện dịch vụ Vietcombank và liên kết tới các dịch vụ trên subdomain thuộc vietcombank.com.vn."
        },
        {
          "url": "https://www.vietcombank.com.vn/vi-VN/KHCN/Lien-he-va-Ho-tro/Lien-he-Cham-soc-khach-hang",
          "supports": "Trang hỗ trợ chính thức công bố email @vietcombank.com.vn và xác nhận kênh hỗ trợ của Vietcombank."
        },
        {
          "url": "https://www.vietcombank.com.vn/vi-VN/Ve-Vietcombank",
          "supports": "Trang giới thiệu first-party xác nhận tên pháp lý Ngân hàng TMCP Ngoại thương Việt Nam (Vietcombank)."
        },
        {
          "url": "https://digibankm5.vietcombank.com.vn/get_file/ibomni/html/dieu-khoan-dk-kh-ca-nhan-en.html",
          "supports": "Điều khoản dịch vụ e-banking xác định VCB Digibank là dịch vụ của Vietcombank và nêu website chính thức www.vietcombank.com.vn."
        }
      ],
      "brand_aliases": [
        "VCB",
        "VCB Digibank"
      ]
    },
    {
      "id": "vietinbank",
      "brand": "VietinBank",
      "market": "Việt Nam",
      "title_dom_keywords": [
        "VietinBank",
        "VIETNAM JOINT STOCK COMMERCIAL BANK FOR INDUSTRY AND TRADE",
        "Ngân hàng Thương mại Cổ phần Công Thương Việt Nam",
        "VietinBank iPay",
        "VietinBank eFAST"
      ],
      "official_root_domains": [
        "vietinbank.vn"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.vietinbank.vn/vi/ve-chung-toi/thong-tin-chung",
          "supports": "Trang giới thiệu first-party xác nhận tên VietinBank, tên pháp lý Việt/Anh và Website www.vietinbank.vn."
        },
        {
          "url": "https://www.vietinbank.vn",
          "supports": "Trang chủ chính thức tự nhận diện VietinBank, giới thiệu iPay/eFAST và liên kết dịch vụ trên subdomain của vietinbank.vn."
        },
        {
          "url": "https://www.vietinbank.vn/vi/vietinbank-trien-khai-hotline-du-phong-cho-tong-dai-cham-soc-khach-hang-20250702011922-00-html",
          "supports": "Thông báo first-party xác nhận vietinbank.vn và contact.vietinbank.vn là các kênh dịch vụ khách hàng của VietinBank; contact là subdomain cùng root."
        },
        {
          "url": "https://investor.vietinbank.vn/",
          "supports": "Chuyên trang quan hệ nhà đầu tư tự nhận diện VietinBank trên subdomain của root vietinbank.vn."
        },
        {
          "url": "https://tuyendung.vietinbank.vn/tuyendung/vi/",
          "supports": "Cổng tuyển dụng tự nhận diện VietinBank và nêu pháp nhân ngân hàng; hostname là subdomain thuộc vietinbank.vn."
        }
      ]
    },
    {
      "id": "bidv",
      "brand": "BIDV",
      "market": "Việt Nam",
      "title_dom_keywords": [
        "BIDV",
        "Ngân hàng TMCP Đầu tư và Phát triển Việt Nam",
        "Joint Stock Commercial Bank for Investment and Development of Vietnam",
        "Bank for Investment and Development of Vietnam",
        "BIDV SmartBanking",
        "BIDV E-pay"
      ],
      "official_root_domains": [
        "bidv.com.vn",
        "bidvinfo.com.vn"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://bidv.com.vn/en/ve-bidv",
          "supports": "Trang giới thiệu chính thức xác nhận tên pháp lý BIDV và thông tin liên hệ trên bidv.com.vn."
        },
        {
          "url": "https://bidv.com.vn/vn/ca-nhan/lien-he",
          "supports": "Trang liên hệ xác nhận BIDV, bản quyền của ngân hàng và email @bidv.com.vn."
        },
        {
          "url": "https://bidv.com.vn/en/trang-chu",
          "supports": "Trang chủ chính thức giới thiệu dịch vụ BIDV và liên kết trực tiếp BIDV News trên bidvinfo.com.vn."
        },
        {
          "url": "https://bidvinfo.com.vn/",
          "supports": "Cổng BIDV News mang nội dung BIDV và hiển thị các kênh xã hội chính thức của BIDV."
        }
      ]
    },
    {
      "id": "momo",
      "brand": "MoMo",
      "market": "Việt Nam",
      "title_dom_keywords": [
        "MoMo",
        "Ví MoMo",
        "M_Service",
        "MoMo Doanh nghiệp",
        "Trợ thủ Tài chính với AI"
      ],
      "official_root_domains": [
        "momo.vn",
        "momo.careers"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.momo.vn/",
          "supports": "Trang chủ nêu thương hiệu MoMo, pháp nhân M_Service và liên kết business.momo.vn thuộc root momo.vn."
        },
        {
          "url": "https://www.momo.vn/lienhe",
          "supports": "Trang liên hệ first-party cung cấp hotline/email MoMo và xác nhận M_Service cùng thương hiệu MoMo."
        },
        {
          "url": "https://business.momo.vn/portal",
          "supports": "Cổng doanh nghiệp nhận diện MoMo Doanh nghiệp, M_Service và liên kết về momo.vn; hostname là subdomain thuộc momo.vn."
        },
        {
          "url": "https://momo.careers/",
          "supports": "Trang tuyển dụng tự nhận diện việc làm tại MoMo, nêu cùng thông tin văn phòng/hotline và bản quyền M_Service, xác nhận root momo.careers."
        }
      ]
    },
    {
      "id": "zalopay",
      "brand": "ZaloPay",
      "market": "Việt Nam",
      "title_dom_keywords": [
        "ZaloPay",
        "Zalopay",
        "ZALOPAY",
        "Ví điện tử Zalopay",
        "Ứng dụng thanh toán Zalopay",
        "Thanh toán ZaloPay"
      ],
      "official_root_domains": [
        "zalopay.vn",
        "zalopay.com.vn"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://zalopay.vn/",
          "supports": "Trang chủ nhận diện ứng dụng thanh toán ZaloPay, Công ty Cổ phần ZION và email @zalopay.vn."
        },
        {
          "url": "https://zalopay.vn/dich-vu/dieu-khoan-su-dung",
          "supports": "Điều khoản first-party nêu zalopay.vn là Website Zalopay và ZION cung ứng dịch vụ."
        },
        {
          "url": "https://developers.zalopay.vn/general/overview.html",
          "supports": "Tài liệu developer chính thức liệt kê zalopay.com.vn là endpoint môi trường Real và mang bản quyền ZaloPay."
        },
        {
          "url": "https://zalopay.com.vn/",
          "supports": "Trang trên root zalopay.com.vn hiển thị thương hiệu/dịch vụ ZaloPay, thông tin ZION và liên hệ @zalopay.vn."
        },
        {
          "url": "https://static.zalopay.com.vn/stc/quydinh/ver200723/download/ZaloPay_QuyenRiengTu.pdf",
          "supports": "Chính sách quyền riêng tư first-party được phục vụ từ zalopay.com.vn và xác nhận ZION/ZaloPay."
        }
      ]
    },
    {
      "id": "maybank",
      "brand": "Maybank",
      "market": "Malaysia / ASEAN",
      "title_dom_keywords": [
        "Maybank",
        "Maybank2u",
        "Malayan Banking Berhad",
        "Maybank Islamic"
      ],
      "official_root_domains": [
        "maybank.com",
        "maybank2u.com.my"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.maybank.com/",
          "supports": "Trang chủ first-party nhận diện Maybank và pháp nhân Malayan Banking Berhad."
        },
        {
          "url": "https://www.maybank.com/en/contact-us.page",
          "supports": "Trang liên hệ chính thức của Maybank liên kết trực tiếp đến maybank2u.com.my cho dịch vụ ngân hàng, xác nhận quan hệ first-party."
        },
        {
          "url": "https://www.maybank2u.com.my/maybank2u/malaysia/en/personal/about_us/contact-us.page",
          "supports": "Trang liên hệ trên maybank2u.com.my xác nhận các kênh Maybank2u, Maybank và pháp nhân Malayan Banking Berhad."
        }
      ],
      "brand_aliases": [
        "Maybank2u"
      ]
    },
    {
      "id": "cimb",
      "brand": "CIMB",
      "market": "Malaysia / ASEAN",
      "title_dom_keywords": [
        "CIMB",
        "CIMB Group",
        "CIMB Bank",
        "CIMB Niaga",
        "CIMB THAI",
        "CIMB Bank PH",
        "OCTO",
        "CIMB Clicks"
      ],
      "official_root_domains": [
        "cimb.com",
        "cimb.com.my",
        "cimbniaga.co.id",
        "cimb.com.sg",
        "cimbthai.com",
        "cimbbank.com.kh",
        "cimbbank.com.vn",
        "cimbbank.com.ph",
        "cimbclicks.com.my"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.cimb.com/",
          "supports": "Trang tập đoàn first-party nhận diện CIMB Group, liệt kê hiện diện các nước ASEAN và bản quyền CIMB Group Holdings Berhad; xác nhận cimb.com."
        },
        {
          "url": "https://www.cimb.com/en/who-we-are/about-us.html",
          "supports": "Trang giới thiệu chính thức mô tả CIMB là ngân hàng ASEAN và nhận diện CIMB Group Holdings Berhad."
        },
        {
          "url": "https://www.cimb.com.my/",
          "supports": "Trang ngân hàng tiêu dùng Malaysia chính thức giới thiệu sản phẩm CIMB và pháp nhân CIMB Bank Berhad; xác nhận cimb.com.my."
        },
        {
          "url": "https://www.cimbniaga.co.id/id/home/welcome",
          "supports": "Trang ngân hàng Indonesia chính thức nhận diện CIMB Niaga và pháp nhân PT Bank CIMB Niaga Tbk; xác nhận cimbniaga.co.id."
        },
        {
          "url": "https://www.cimb.com.sg/en/personal/home.html",
          "supports": "Trang ngân hàng cá nhân Singapore nhận diện CIMB Singapore và bản quyền CIMB Bank Berhad; xác nhận cimb.com.sg."
        },
        {
          "url": "https://www.cimbthai.com/en/personal/home.html",
          "supports": "Trang ngân hàng cá nhân Thái Lan nhận diện CIMB THAI, dịch vụ app và ngân hàng CIMB THAI; xác nhận cimbthai.com."
        },
        {
          "url": "https://www.cimbbank.com.kh/en/personal/home.html",
          "supports": "Trang ngân hàng cá nhân Campuchia chính thức giới thiệu sản phẩm CIMB và pháp nhân CIMB Bank PLC; xác nhận cimbbank.com.kh."
        },
        {
          "url": "https://www.cimbbank.com.vn/vi/personal/home.html",
          "supports": "Official CIMB Vietnam personal-banking page identifies CIMB services and is linked from the CIMB Group regional country directory."
        },
        {
          "url": "https://www.cimbbank.com.ph/en/home.html",
          "supports": "Official Philippines homepage identifies CIMB Bank PH App, products, support and the CIMB Bank Philippines legal entity."
        },
        {
          "url": "https://www.cimb.com.my/en/personal/digital-services/cimb-clicks.html",
          "supports": "Official CIMB Malaysia Digital Services page labels CIMB Clicks as internet banking and links registration/login to www.cimbclicks.com.my; the page also shows a third-party/non-endorsement notice, so this confirms designated service use, not ownership."
        },
        {
          "url": "https://www.cimb.com.my/en/personal/help-support/faq/cimb-clicks-online-banking/online-registration.html",
          "supports": "Official CIMB FAQ links the CIMB Clicks login and describes official CIMB Clicks registration."
        },
        {
          "url": "https://www.cimb.com.my/en/personal/important-notices/2025/notice-of-amendments-to-the-cimb-online-banking-agreement-clkreg-idtypenum.html",
          "supports": "Official CIMB Online Banking Agreement directs customers to register at www.cimbclicks.com.my; it is first-party evidence for the designated registration endpoint."
        }
      ],
      "pending_checks": [],
      "brand_aliases": [
        "CIMB Clicks"
      ],
      "domain_annotations": [
        {
          "domain": "cimbclicks.com.my",
          "relationship": "CIMB-designated online-banking registration/login endpoint, named and linked by official CIMB pages/agreement.",
          "ownership_status": "Not independently established. The CIMB Digital Services page includes a third-party/non-endorsement notice; do not interpret this entry as a claim that CIMB owns or operates the root domain."
        }
      ],
      "notes": "Regional CIMB roots are first-party country sites. CIMB Clicks is listed as a bank-designated service access root based on official CIMB pages and agreement; ownership/control is not independently confirmed because the service page carries a third-party/non-endorsement notice."
    },
    {
      "id": "touchngo",
      "brand": "Touch 'n Go eWallet",
      "market": "Malaysia",
      "title_dom_keywords": [
        "Touch 'n Go eWallet",
        "TNG eWallet",
        "Touch 'n Go",
        "TNG Digital"
      ],
      "official_root_domains": [
        "touchngo.com.my",
        "tngdigital.com.my"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.touchngo.com.my/ewallet",
          "supports": "Trang Touch 'n Go chính thức giới thiệu TNG eWallet và liên kết chức năng ví tới tngdigital.com.my."
        },
        {
          "url": "https://www.tngdigital.com.my/about-us/",
          "supports": "Trang About Us first-party nêu TNG Digital là đơn vị vận hành TNG eWallet."
        },
        {
          "url": "https://www.tngdigital.com.my/about-us/contact-us/",
          "supports": "Trang liên hệ chính thức xác nhận hỗ trợ TNG eWallet thuộc TNG Digital Sdn Bhd và phân biệt các yêu cầu Touch 'n Go Card/RFID."
        }
      ],
      "brand_aliases": [
        "Touch 'n Go",
        "TNG eWallet"
      ]
    },
    {
      "id": "publicbank",
      "brand": "Public Bank",
      "market": "Malaysia",
      "title_dom_keywords": [
        "Public Bank",
        "Public Bank Berhad",
        "Public Bank Group",
        "PBe",
        "PBeBank",
        "MyPB",
        "Bank For The People"
      ],
      "official_root_domains": [
        "publicbank.com.my",
        "pbebank.com",
        "publicbankgroup.com",
        "pbenterprise.com"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.publicbank.com.my/",
          "supports": "Trang chủ Public Bank giới thiệu dịch vụ ngân hàng, MyPB và liên kết chính thức tới pbebank.com."
        },
        {
          "url": "https://www.pbebank.com/",
          "supports": "Trang PBe first-party nhận diện Public Bank, các dịch vụ PBe/MyPB và cảnh báo bảo mật."
        },
        {
          "url": "https://www.pbebank.com/en/digital-banking/pbe-online-banking/",
          "supports": "Trang chính thức nói PBe là website ngân hàng trực tuyến của Public Bank."
        },
        {
          "url": "https://www.pbebank.com/en/contact-us/",
          "supports": "Trang liên hệ chính thức dùng email @publicbank.com.my, hỗ trợ PBe và xác nhận các dịch vụ Public Bank."
        },
        {
          "url": "https://www.publicbankgroup.com/",
          "supports": "Trang Public Bank Group liên kết đến pbebank.com, MyPB/PBe và dịch vụ Public Bank, xác nhận quan hệ first-party."
        }
      ]
    },
    {
      "id": "rhb",
      "brand": "RHB Bank",
      "market": "Malaysia",
      "title_dom_keywords": [
        "RHB",
        "RHB Bank",
        "RHB Banking Group",
        "RHB Malaysia",
        "RHB Online Banking",
        "RHB Mobile Banking"
      ],
      "official_root_domains": [
        "rhbgroup.com"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.rhbgroup.com/others/disclaimers/index.html",
          "supports": "Disclaimer chính thức gọi www.rhbgroup.com là RHB Website và xác nhận nội dung thuộc/được kiểm soát hoặc cấp phép cho RHB Banking Group."
        },
        {
          "url": "https://www.rhbgroup.com/others/contact-us/index.html",
          "supports": "Trang liên hệ RHB hỗ trợ tài khoản RHB Bank, dùng email @rhbgroup.com và liên kết ngân hàng trực tuyến trên cùng root."
        },
        {
          "url": "https://www.rhbgroup.com/index.html",
          "supports": "Trang chủ mô tả RHB Banking Group tại Malaysia và liên kết trực tiếp đến ngân hàng trực tuyến/dịch vụ số."
        },
        {
          "url": "https://www.rhbgroup.com/digital-services/index.html",
          "supports": "Trang dịch vụ số giới thiệu RHB Online Banking và RHB Mobile Banking."
        },
        {
          "url": "https://www.rhbgroup.com/others/about-us/who-we-are/index.html",
          "supports": "Trang giới thiệu xác nhận RHB Banking Group và RHB Bank Berhad."
        }
      ]
    },
    {
      "id": "dbs",
      "brand": "DBS",
      "market": "Singapore / ASEAN",
      "title_dom_keywords": [
        "DBS",
        "DBS Bank",
        "DBS digibank",
        "DBS PayLah!",
        "digibank by DBS",
        "PT Bank DBS Indonesia"
      ],
      "official_root_domains": [
        "dbs.com.sg",
        "dbs.com",
        "dbs.id"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.dbs.com.sg/personal/default.page",
          "supports": "Trang tiêu dùng chính thức DBS Singapore giới thiệu DBS digibank/PayLah! và trụ sở Singapore."
        },
        {
          "url": "https://www.dbs.com/default.page",
          "supports": "Trang tập đoàn first-party trên dbs.com nhận diện DBS và liên kết các trang dịch vụ/thị trường khu vực."
        },
        {
          "url": "https://www.dbs.com/id/personal",
          "supports": "Trang DBS Indonesia trên dbs.com nêu PT Bank DBS Indonesia được OJK/Bank Indonesia giám sát và liên kết dịch vụ trên dbs.id."
        },
        {
          "url": "https://www.dbs.id/personal/default.page",
          "supports": "Trang tiêu dùng DBS Indonesia trên dbs.id giới thiệu digibank, DBS Treasures và các dịch vụ ngân hàng."
        }
      ]
    },
    {
      "id": "ocbc",
      "brand": "OCBC",
      "market": "Singapore / ASEAN",
      "title_dom_keywords": [
        "OCBC",
        "OCBC Bank",
        "OCBC Singapore",
        "OCBC Malaysia",
        "OCBC Indonesia",
        "Bank OCBC NISP",
        "PT Bank OCBC NISP Tbk"
      ],
      "official_root_domains": [
        "ocbc.com",
        "ocbc.com.my",
        "ocbc.id"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.ocbc.com/personal-banking/",
          "supports": "Trang Personal Banking nhận diện OCBC Singapore, dịch vụ ngân hàng tiêu dùng và liên kết pháp lý trên ocbc.com."
        },
        {
          "url": "https://www.ocbc.com.my/personal-banking/help-and-support/general",
          "supports": "Trang hỗ trợ OCBC Malaysia trên ocbc.com.my xác nhận OCBC Bank (Malaysia) Berhad."
        },
        {
          "url": "https://www.ocbc.id/en/hubungi-kami",
          "supports": "Trang liên hệ OCBC Indonesia trên ocbc.id dùng email @ocbc.id, địa chỉ Jakarta và nêu pháp nhân PT Bank OCBC NISP Tbk."
        }
      ]
    },
    {
      "id": "uob",
      "brand": "UOB",
      "market": "Singapore / ASEAN",
      "title_dom_keywords": [
        "UOB",
        "United Overseas Bank",
        "UOB Singapore",
        "UOB Group",
        "UOB TMRW"
      ],
      "official_root_domains": [
        "uob.com",
        "uob.com.sg",
        "uobgroup.com"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.uob.com/",
          "supports": "Trang chính thức nhận diện UOB, giới thiệu ngân hàng cá nhân/doanh nghiệp và liên kết các trang Singapore/ASEAN."
        },
        {
          "url": "https://www.uob.com.sg/personal/index.page",
          "supports": "Trang cá nhân UOB Singapore giới thiệu tài khoản, thẻ, vay, đầu tư và UOB TMRW."
        },
        {
          "url": "https://www.uob.com.sg/uobgroup/contact-us/index.page",
          "supports": "Trang liên hệ nêu dịch vụ khách hàng, pháp nhân United Overseas Bank Limited tại Singapore và xác nhận uob.com.sg."
        },
        {
          "url": "https://www.uobgroup.com/uobgroup/index.page",
          "supports": "Trang tập đoàn tự nhận UOB là ngân hàng châu Á phục vụ ASEAN và liên kết tới UOB Singapore."
        },
        {
          "url": "https://www.uobgroup.com/investor-relations/contact-us.html",
          "supports": "Trang quan hệ nhà đầu tư dùng email @uobgroup.com, nêu United Overseas Bank Limited và bản quyền pháp nhân."
        },
        {
          "url": "https://forms.uob.com/sg/apply/account?productId=CURFX",
          "supports": "Biểu mẫu đăng ký được liên kết từ trang UOB Singapore và tự nhận diện là kênh mở tài khoản với UOB."
        }
      ]
    },
    {
      "id": "bca",
      "brand": "BCA",
      "market": "Indonesia",
      "title_dom_keywords": [
        "BCA",
        "Bank Central Asia",
        "Bank BCA",
        "KlikBCA",
        "myBCA",
        "BCA mobile",
        "Halo BCA"
      ],
      "official_root_domains": [
        "bca.co.id",
        "klikbca.com"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.bca.co.id/",
          "supports": "Trang chủ BCA nhận diện ngân hàng, thông tin liên hệ/pháp lý và liên kết dịch vụ như myBCA, ibank.klikbca.com."
        },
        {
          "url": "https://www.bca.co.id/id/Individu/layanan/e-banking/KlikBCA",
          "supports": "Trang sản phẩm BCA mô tả KlikBCA là internet banking của BCA và đưa liên kết đăng nhập tại klikbca.com."
        },
        {
          "url": "https://www.klikbca.com/",
          "supports": "Trang KlikBCA mang nhận diện BCA, liên kết về bca.co.id và nêu thông tin cấp phép/giám sát ngân hàng."
        },
        {
          "url": "https://mybca.bca.co.id/",
          "supports": "Trang myBCA dùng nhận diện BCA và liên kết về bca.co.id; hostname là subdomain nên được quy về root bca.co.id."
        }
      ]
    },
    {
      "id": "mandiri",
      "brand": "Bank Mandiri",
      "market": "Indonesia",
      "title_dom_keywords": [
        "Bank Mandiri",
        "PT Bank Mandiri (Persero) Tbk",
        "Livin' by Mandiri",
        "Kopra by Mandiri",
        "Mandiri Kartu Kredit"
      ],
      "official_root_domains": [
        "bankmandiri.co.id",
        "mandirikartukredit.com",
        "koprabymandiri.com",
        "bmri.id"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.bankmandiri.co.id/",
          "supports": "Trang chủ first-party nhận diện Bank Mandiri, nêu email @bankmandiri.co.id, thông tin cấp phép và liên kết trực tiếp tới mandirikartukredit.com, koprabymandiri.com, bmri.id cùng dịch vụ ESG trên subdomain."
        },
        {
          "url": "https://www.bankmandiri.co.id/kontak",
          "supports": "Trang liên hệ nêu trụ sở, hotline, email mandiricare@bankmandiri.co.id và tuyên bố được OJK/BI cấp phép, là thành viên LPS."
        },
        {
          "url": "https://www.bankmandiri.co.id/en/profil-perusahaan",
          "supports": "Hồ sơ công ty first-party xác nhận pháp nhân PT Bank Mandiri (Persero) Tbk và tên gọi Bank Mandiri."
        },
        {
          "url": "https://www.mandirikartukredit.com/",
          "supports": "Trang Mandiri Kartu Kredit mang nhận diện sản phẩm thẻ Mandiri, lặp lại thông tin pháp nhân/liên hệ Bank Mandiri và bản quyền ngân hàng."
        },
        {
          "url": "https://koprabymandiri.com/",
          "supports": "Trang Kopra by Mandiri nhận diện nền tảng số Bank Mandiri, dùng email @bankmandiri.co.id và liên kết về bankmandiri.co.id."
        },
        {
          "url": "https://bmri.id/",
          "supports": "Root bmri.id được mở và chuyển đến nội dung Bank Mandiri; trang Bank Mandiri cũng liên kết trực tiếp tới các URL bmri.id cho tiện ích ngân hàng."
        }
      ],
      "notes": "Các hostname như esg.bankmandiri.co.id được quy về root bankmandiri.co.id. Whitelist không chứng minh một URL con an toàn hay domain chưa bị chiếm quyền."
    },
    {
      "id": "bni",
      "brand": "BNI",
      "market": "Indonesia",
      "title_dom_keywords": [
        "BNI",
        "Bank Negara Indonesia",
        "PT Bank Negara Indonesia (Persero) Tbk",
        "BNI Mobile Banking",
        "BNI Call",
        "BNIdirect"
      ],
      "official_root_domains": [
        "bni.co.id"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.bni.co.id/id-id/",
          "supports": "Trang chủ BNI nhận diện ngân hàng, dịch vụ tiêu dùng/internet banking, địa chỉ trụ sở, bản quyền PT Bank Negara Indonesia (Persero) Tbk và các subdomain dịch vụ cùng root bni.co.id."
        },
        {
          "url": "https://www.bni.co.id/id-id/bantuan-dukungan/kontak-bni",
          "supports": "Trang liên hệ BNI công bố thông tin trụ sở, corporate secretary, email bnicall@bni.co.id và bản quyền pháp nhân BNI."
        },
        {
          "url": "https://www.bni.co.id/id-id/cx-protection/legal-basis",
          "supports": "Trang bảo vệ người tiêu dùng/pháp lý xác nhận BNI được OJK và Bank Indonesia cấp phép/giám sát."
        },
        {
          "url": "https://www.bni.co.id/id-id/bnimobilebanking",
          "supports": "Trang sản phẩm BNI Mobile Banking mô tả dịch vụ và nêu bản quyền pháp nhân PT Bank Negara Indonesia (Persero) Tbk."
        }
      ],
      "notes": "Các hostname như ibank.bni.co.id và direct.bni.co.id là subdomain, quy về bni.co.id."
    },
    {
      "id": "bri",
      "brand": "BRI (Bank Rakyat Indonesia)",
      "market": "Indonesia",
      "title_dom_keywords": [
        "BRI",
        "Bank BRI",
        "Bank Rakyat Indonesia",
        "PT Bank Rakyat Indonesia (Persero) Tbk",
        "BRImo"
      ],
      "official_root_domains": [
        "bri.co.id",
        "ir-bri.com"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://bri.co.id/web/guest/en",
          "supports": "Trang chủ BRI giới thiệu ngân hàng và liên kết Stock Info tới ir-bri.com, đồng thời liệt kê các dịch vụ BRImo/e-form."
        },
        {
          "url": "https://bri.co.id/web/guest/tentang-bri",
          "supports": "Trang About BRI xác nhận Bank Rakyat Indonesia (BRI) trên root bri.co.id."
        },
        {
          "url": "https://www.ir-bri.com/",
          "supports": "Trang Investor Relations nêu Bank Rakyat Indonesia/ pháp nhân PT Bank Rakyat Indonesia (Persero) Tbk, email @bri.co.id và liên kết về bri.co.id; xác nhận ir-bri.com là kênh IR first-party."
        }
      ],
      "notes": "Chỉ giữ root domain đã được website chính thức liên kết/xác nhận."
    },
    {
      "id": "dana",
      "brand": "DANA",
      "market": "Indonesia",
      "title_dom_keywords": [
        "DANA",
        "DANA Indonesia",
        "Dompet Digital",
        "DANA Enterprise",
        "DANA Business",
        "DANA Disbursement"
      ],
      "official_root_domains": [
        "dana.id"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.dana.id/",
          "supports": "Trang chủ first-party nhận diện DANA là ví điện tử/dịch vụ thanh toán và liên kết chính sách/liên hệ trên dana.id."
        },
        {
          "url": "https://www.dana.id/policy",
          "supports": "Privacy Notice nêu PT Espay Debit Indonesia Koe được gọi chung là DANA, website chính thức www.dana.id và email hỗ trợ @dana.id."
        },
        {
          "url": "https://www.dana.id/business",
          "supports": "Trang DANA Business giới thiệu các giải pháp doanh nghiệp và xác nhận DANA Indonesia."
        }
      ],
      "notes": "dashboard.dana.id là subdomain nên quy về dana.id."
    },
    {
      "id": "gopay",
      "brand": "GoPay",
      "market": "Indonesia",
      "title_dom_keywords": [
        "GoPay",
        "GoPay Indonesia",
        "GoPay Saldo",
        "GoPay Later",
        "GoPay Pinjam",
        "GoPay Coins"
      ],
      "official_root_domains": [
        "gopay.co.id"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://gopay.co.id/",
          "supports": "Trang chủ nhận diện GoPay, ví/thanh toán, thông tin hỗ trợ @gopay.co.id và cấp phép/giám sát Bank Indonesia."
        },
        {
          "url": "https://gopay.co.id/tentang-gopay",
          "supports": "Trang giới thiệu nêu GoPay là ví số thuộc hệ sinh thái GoTo."
        },
        {
          "url": "https://gopay.co.id/support",
          "supports": "Trang hỗ trợ chính thức xác nhận email, hotline và các tài khoản xã hội GoPay."
        },
        {
          "url": "https://www.gojek.com/en-id/help/gopay/apa-itu-go-pay",
          "supports": "Trang trợ giúp Gojek xác nhận GoPay là phương thức thanh toán trong ứng dụng Gojek; root thương hiệu GoPay vẫn được xác minh trực tiếp tại gopay.co.id."
        }
      ],
      "notes": "app.gopay.co.id là subdomain, quy về gopay.co.id."
    },
    {
      "id": "bangkokbank",
      "brand": "Bangkok Bank",
      "market": "Thailand",
      "title_dom_keywords": [
        "Bangkok Bank",
        "Bangkok Bank Public Company Limited",
        "Bangkok Bank PCL",
        "ธนาคารกรุงเทพ",
        "บมจ.ธนาคารกรุงเทพฯ"
      ],
      "official_root_domains": [
        "bangkokbank.com",
        "bangkokbanksme.com"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.bangkokbank.com/",
          "supports": "Trang chủ nhận diện Bangkok Bank, dịch vụ ngân hàng và footer gọi đây là Bangkok Bank website."
        },
        {
          "url": "https://www.bangkokbank.com/en/Contact-Us",
          "supports": "Trang liên hệ nêu pháp nhân Bangkok Bank Public Company Limited, địa chỉ Bangkok và email info@bangkokbank.com."
        },
        {
          "url": "https://www.bangkokbank.com/en/About-Us",
          "supports": "Trang About Us chính thức mô tả Bangkok Bank và hoạt động của ngân hàng."
        },
        {
          "url": "https://www.bangkokbanksme.com/",
          "supports": "Trang Bangkok Bank SME tự nhận diện website SME của Bangkok Bank, liên kết về bangkokbank.com và nêu bản quyền pháp nhân ngân hàng."
        }
      ],
      "notes": "Root bangkokbanksme.com được giữ vì có bằng chứng first-party trực tiếp trên trang SME."
    },
    {
      "id": "kasikornbank",
      "brand": "KBank / Kasikornbank",
      "market": "Thailand",
      "title_dom_keywords": [
        "KBank",
        "KASIKORNBANK",
        "Kasikorn Bank",
        "ธนาคารกสิกรไทย",
        "K PLUS"
      ],
      "official_root_domains": [
        "kasikornbank.com"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.kasikornbank.com/en/personal/pages/home.aspx",
          "supports": "Trang ngân hàng cá nhân chính thức nhận diện KBank và cookie notice nêu KASIKORNBANK PUBLIC COMPANY LIMITED vận hành website/ứng dụng."
        },
        {
          "url": "https://www.kasikornbank.com/en/contact/pages/contact.aspx",
          "supports": "Trang liên hệ cung cấp K-Contact Center, văn phòng Bangkok và nhận diện pháp nhân Kasikornbank."
        },
        {
          "url": "https://www.kasikornbank.com/en/about/information/pages/company-background.aspx",
          "supports": "Trang Company Background xác nhận pháp nhân KASIKORNBANK Public Company Limited và tên viết tắt KBank."
        }
      ],
      "notes": "Không thêm domain khác khi chưa có bằng chứng first-party tương đương."
    },
    {
      "id": "scbth",
      "brand": "SCB (Siam Commercial Bank)",
      "market": "Thailand",
      "title_dom_keywords": [
        "SCB",
        "Siam Commercial Bank",
        "Siam Commercial Bank Public Company Limited",
        "SCB EASY",
        "SCB Easy App",
        "SCB Connect",
        "ธนาคารไทยพาณิชย์"
      ],
      "official_root_domains": [
        "scb.co.th"
      ],
      "verification_status": "partial",
      "evidence": [
        {
          "url": "https://www.scb.co.th/en/about-us",
          "supports": "Trang About Us chính thức nhận diện Siam Commercial Bank và dịch vụ bán lẻ/doanh nghiệp trên scb.co.th."
        },
        {
          "url": "https://www.scb.co.th/en/personal-banking/contact-scb",
          "supports": "Trang liên hệ xác nhận Siam Commercial Bank, trụ sở, SCB Call Center và email @scb.co.th."
        },
        {
          "url": "https://www.scb.co.th/en/personal-banking/digital-banking",
          "supports": "Trang Digital Banking chính thức nêu SCB EASY và chỉ dẫn truy cập www.scbeasy.com; đây là liên kết first-party tới domain liên quan."
        },
        {
          "url": "https://www.scb.co.th/en/personal-banking/top-level-domain",
          "supports": "Trang chính thức xác nhận Siam Commercial Bank Public Company Limited là registry operator cho TLD .SCB; TLD này không được liệt kê như một root domain cụ thể."
        },
        {
          "url": "https://www.scb.co.th/th/home",
          "supports": "Trang chủ tiếng Thái chính thức nhận diện ngữ cảnh ngân hàngไทยพาณิชย์ trên scb.co.th."
        }
      ],
      "related_domains_not_added": [
        {
          "domain": "scbeasy.com",
          "status": "first_party_page_references_domain; direct fetch unresolved",
          "source_url": "https://www.scb.co.th/en/personal-banking/digital-banking",
          "reason": "SCB’s own digital-banking page directs users to www.scbeasy.com, but the direct fetch did not resolve. It is excluded from official_root_domains pending confirmation; no active DNS/TLS check was run."
        }
      ],
      "notes": "scb.co.th được xác minh first-party. scbeasy.com là domain được trang chính thức liên kết nhưng tình trạng fetch chưa xác minh; giữ trạng thái mục partial."
    },
    {
      "id": "krungthai",
      "brand": "Krungthai Bank",
      "market": "Thailand",
      "title_dom_keywords": [
        "Krungthai Bank",
        "Krung Thai Bank",
        "Krungthai",
        "กรุงไทย",
        "ธนาคารกรุงไทย",
        "Krungthai NEXT",
        "KTB"
      ],
      "official_root_domains": [
        "krungthai.com",
        "ktb.co.th"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://krungthai.com/en/content/contact-us/disclaimer",
          "supports": "Terms of Use identifies Krung Thai Bank PCL and explicitly states that the Bank owns and administers https://krungthai.com."
        },
        {
          "url": "https://krungthai.com/en/content/contact-us",
          "supports": "Official contact page identifies Krungthai Bank, contact-center/head-office information and @krungthai.com addresses."
        },
        {
          "url": "https://krungthai.com/en/personal",
          "supports": "Official personal-banking section lists Krungthai consumer products and services."
        },
        {
          "url": "https://krungthai.com/th/about-ktb/KrungthaiApp",
          "supports": "Official Thai page identifies Krungthai NEXT as the bank’s mobile-banking app."
        },
        {
          "url": "https://www.ktb.co.th/en/content/contact-us",
          "supports": "First-party contact page on ktb.co.th carries Krungthai Bank contact details and official service links."
        },
        {
          "url": "https://www.ktb.co.th/en/personal",
          "supports": "First-party consumer banking page on ktb.co.th presents Krungthai products and cross-links to krungthai.com."
        }
      ],
      "notes": "Only registrable roots are listed; linked service subdomains normalize to krungthai.com. Whitelist is not a guarantee against compromise."
    },
    {
      "id": "truemoney",
      "brand": "TrueMoney",
      "market": "Thailand / ASEAN",
      "title_dom_keywords": [
        "TrueMoney",
        "ทรูมันนี่",
        "TrueMoney Wallet",
        "ทรูมันนี่ วอลเล็ท",
        "TrueMoney Cambodia",
        "TrueMoney Malaysia",
        "TrueMoney Myanmar"
      ],
      "official_root_domains": [
        "truemoney.com",
        "truemoney.co.id",
        "truemoney.com.vn",
        "truemoney.com.kh",
        "truemoney.com.ph",
        "truemoney.com.mm",
        "truemoney.com.my"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://www.truemoney.com/en/terms-conditions/",
          "supports": "Thailand terms identify True Money Company Limited and TrueMoney Wallet/application services on truemoney.com."
        },
        {
          "url": "https://www.truemoney.com/contact/",
          "supports": "Thailand contact page identifies TrueMoney Customer Care and the legal entity True Money Company Limited."
        },
        {
          "url": "https://www.truemoney.com/en/",
          "supports": "Thailand consumer homepage presents TrueMoney wallet/payment services under truemoney.com."
        },
        {
          "url": "https://www.ascendmoneygroup.com/contact-us",
          "supports": "Official Ascend Money regional-office directory explicitly lists the official country websites truemoney.co.id, truemoney.com.vn, truemoney.com.kh, truemoney.com.ph, truemoney.com.mm and truemoney.com.my alongside operating entities/offices."
        },
        {
          "url": "https://www.truemoney.com.kh/company/contact-us/",
          "supports": "Official Cambodia contact page identifies TrueMoney Cambodia and uses truemoney.com.kh support/contact channels."
        },
        {
          "url": "https://www.truemoney.com.my/",
          "supports": "Official Malaysia site identifies True Money Malaysia Sdn Bhd and regulated consumer wallet services on truemoney.com.my."
        }
      ],
      "notes": "Country roots other than Thailand are identified in the official Ascend Money directory; this does not imply every service is available in every country. Root association only; no active security checks."
    },
    {
      "id": "gcash",
      "brand": "GCash",
      "market": "Philippines",
      "title_dom_keywords": [
        "GCash",
        "G-Xchange, Inc.",
        "GXI",
        "GCash Help Center",
        "GCash App"
      ],
      "official_root_domains": [
        "gcash.com",
        "mynt.com.ph"
      ],
      "verification_status": "verified",
      "evidence": [
        {
          "url": "https://gcash.com/",
          "supports": "Official GCash homepage identifies the finance app, states G-Xchange, Inc. is regulated by Bangko Sentral ng Pilipinas, and provides GCash legal/contact content."
        },
        {
          "url": "https://gcash.com/about-us",
          "supports": "Official About page states GCash is operated by Mynt, identifies G-Xchange, Inc. as wallet operator and a Mynt subsidiary."
        },
        {
          "url": "https://help.gcash.com/hc/en-us",
          "supports": "Official Help Center is branded GCash, identifies G-Xchange, Inc. and links to the Official GCash Website; help.gcash.com normalizes to gcash.com."
        },
        {
          "url": "https://mynt.com.ph/",
          "supports": "Official Mynt corporate homepage explicitly calls Mynt the parent company of GCash and says G-Xchange powers the wallet; it links to gcash.com."
        }
      ],
      "notes": "gcash.com is the consumer brand root; mynt.com.ph is the first-party parent-company root tied to GCash. Whitelist is not a guarantee against compromise."
    }
  ],
  "pending_brands": [],
  "pending_checks": [
    {
      "brand": "SCB",
      "domain": "scbeasy.com",
      "status": "first_party_referenced; direct_fetch_unresolved",
      "details": "Official SCB Digital Banking page names www.scbeasy.com, but the direct fetch did not resolve. It is excluded from confirmed roots; no active checks were run."
    }
  ],
  "updated_at": "2026-10-14T07:25:09-07:00",
  "requested_examples": [
    {
      "name": "Maybank2u",
      "status": "verified",
      "brand_id": "maybank",
      "official_root_domains": [
        "maybank2u.com.my"
      ],
      "source_urls": [
        "https://www.maybank.com/en/contact-us.page",
        "https://www.maybank2u.com.my/maybank2u/malaysia/en/personal/about_us/contact-us.page"
      ]
    },
    {
      "name": "CIMB / CIMB Clicks",
      "status": "official_access_endpoint_confirmed_with_ownership_caveat",
      "brand_id": "cimb",
      "verified_root_domains": [
        "cimb.com",
        "cimb.com.my",
        "cimbniaga.co.id",
        "cimb.com.sg",
        "cimbthai.com",
        "cimbbank.com.kh",
        "cimbbank.com.vn",
        "cimbbank.com.ph"
      ],
      "source_urls": [
        "https://www.cimb.com.my/en/personal/digital-services/cimb-clicks.html",
        "https://www.cimb.com.my/en/personal/help-support/faq/cimb-clicks-online-banking/online-registration.html",
        "https://www.cimb.com.my/en/personal/important-notices/2025/notice-of-amendments-to-the-cimb-online-banking-agreement-clkreg-idtypenum.html"
      ],
      "official_root_domains": [
        "cimbclicks.com.my"
      ],
      "verification_caveat": "CIMB official pages and its online-banking agreement designate cimbclicks.com.my as a registration/login endpoint. Independent ownership or operation is not verified; the CIMB Digital Services page also contains a third-party/non-endorsement disclaimer."
    },
    {
      "name": "Vietcombank",
      "status": "verified",
      "brand_id": "vietcombank",
      "official_root_domains": [
        "vietcombank.com.vn"
      ],
      "source_urls": [
        "https://www.vietcombank.com.vn/vi-VN/Ve-Vietcombank",
        "https://www.vietcombank.com.vn/"
      ]
    },
    {
      "name": "Touch 'n Go",
      "status": "verified",
      "brand_id": "touchngo",
      "official_root_domains": [
        "touchngo.com.my",
        "tngdigital.com.my"
      ],
      "source_urls": [
        "https://www.touchngo.com.my/ewallet",
        "https://www.tngdigital.com.my/about-us/"
      ]
    }
  ],
  "partial_brand_count": 1,
  "assessed_brand_count": 25,
  "assessed_coverage_percent": 100,
  "pending_brand_count": 0,
  "unresolved_items": [
    {
      "brand": "CIMB / CIMB Clicks",
      "domain": "cimbclicks.com.my",
      "status": "official_service_endpoint_confirmed; ownership_not_verified",
      "details": "Official CIMB pages and online-banking agreement direct customers to this registration/login endpoint. A digital-services page also gives a third-party/non-endorsement disclaimer; ownership/control is not claimed."
    },
    {
      "brand": "SCB",
      "domain": "scbeasy.com",
      "status": "first_party_referenced; direct_fetch_unresolved",
      "details": "Official SCB Digital Banking page names www.scbeasy.com, but the direct fetch did not resolve. It is excluded from confirmed roots; no active checks were run."
    }
  ],
  "source_url_count": 115,
  "official_root_domain_entry_count": 61,
  "unique_official_root_domain_count": 61,
  "finalized_at": "2026-10-14T07:21:45-07:00"
}
````

## Media — pitch, storyboard và poster

### Pitch tiếng Anh 5 phút

````markdown
# 1. Five-minute pitch — English

**Recipient:** 1st-BOSS · **Role:** Video Producer Agent · **Date:** 13 October 2026  
**Runtime:** 5:00 total, including a timed 1:30 demonstration. Rehearse the spoken sections at roughly 95–105 words per minute and keep the demo transitions on time. Bracketed cues are not spoken.

> **Accuracy note for 1st-BOSS:** This script follows the Phase 1 architecture in the brief. The workspace snapshot inspected for this handoff contains backend-only documentation and no extension manifest, so describe the extension as *being built / a staged prototype* unless the engineering team verifies a newer build. No detection-accuracy, latency, or deployment claim is made.

## 00:00–00:40 — Hook: a regional problem

**[Spoken]**  
Good morning, distinguished judges. In our region, a convincing bank page can appear in the seconds between a message and a transfer. Malaysia recorded 35,368 online financial-scam cases and RM1.58 billion in losses in 2024. UNODC cites estimates of up to US$37 billion in cyber-enabled-fraud losses across East and Southeast Asia in 2023. Behind those figures are students, families, and small businesses being asked to make one unsafe click. The question is not whether people should be more careful. It is how technology can help them pause in time.

## 00:40–01:20 — Why domain-only checks are not enough

**[Spoken]**  
Domain-reputation lists are essential, but a new or altered page may not yet have a reputation record. Even Google’s current Safe Browsing documentation notes that older, periodically downloaded local lists became less effective as threat volume and velocity increased; modern protection also offers real-time checks. We are not saying that blocklists are obsolete. Aletheor is designed to complement them by asking a different question at the moment of risk: does this page’s claimed identity match its domain and the way its sensitive form is structured?

## 01:20–02:15 — Aletheor Extension + explainable AI

**[Spoken]**  
Aletheor is being built as a Manifest V3 browser extension with a FastAPI analysis service. It is designed to compare the brand a page presents with its domain and inspect relevant page and form structure, including where a sensitive form is directed. Instead of showing only a mysterious red light or a score, an explainable warning should name the evidence behind its assessment and offer a safer next action. Our privacy principle is just as important: inspect structural metadata; never read a typed password or form value. And when evidence is missing, say “unknown”—not “safe.” The aim is a warning people can understand and act on, not an opaque verdict they must simply trust.

## 02:15–03:45 — 90-second staged demo

**[Stage cue — begin a visible 90-second countdown. Use only two offline mock pages on a local demo build; keep both password fields empty.]**

- **02:15–02:30 — Setup**  
  **[Spoken]** Here is our local-only Maybank-style mock page. It is not the real bank website; the address uses a reserved test host, there is no external network request, and no credentials are entered.
- **02:30–03:00 — First warning**  
  **[On screen]** Show the page identity, then let the extension display the warning overlay. Highlight “claimed brand / domain mismatch” and “sensitive form destination mismatch.”  
  **[Spoken]** The page claims the Maybank identity, but this mock host and form destination do not match the expected brand domain. The warning tells us what it observed and gives us a safe way back.
- **03:00–03:10 — Privacy beat**  
  **[On screen]** Keep the password box visibly empty; briefly show a small “No password value read” label. Do not type or submit.  
  **[Spoken]** Notice that no password was typed or inspected.
- **03:10–03:35 — Second brand**  
  **[On screen]** Switch to a separate offline Vietcombank-style mock page on a reserved test host; show the same explanation pattern.  
  **[Spoken]** Now a Vietcombank-style lookalike: a different brand, the same transparent process—show the mismatch, explain the risk, and offer a safe exit.
- **03:35–03:45 — Close demo**  
  **[On screen]** Show both mock warnings side by side, then return to the pitch slide.  
  **[Spoken]** This is a staged prototype walkthrough, not a claim of measured accuracy.

## 03:45–04:35 — Social scale and responsible validation

**[Spoken]**  
Our next step is a controlled university pilot: test representative Malaysian and Vietnamese banking scenarios, measure time to warning, false positives, and missed cases, and ask students whether each explanation is understandable. We will publish the test method and limitations instead of advertising unverified accuracy. With university, bank, and cyber-safety partners, locally reviewed brand rules and multilingual warnings can support more campuses. Community reporting, if introduced, must be reviewed, minimized, and consent-based—not built by collecting students’ private browsing or credential data. That is how a useful intervention can scale without trading away trust.

## 04:35–05:00 — Close

**[Spoken]**  
Aletheor cannot make every scam disappear. It can make a suspicious moment clearer before a password is shared. We invite Malaysia’s universities to help us test this carefully: locally relevant, privacy-first, and explainable by design. Don’t just block the page. Show people why. Thank you.

## Source notes

- Malaysia Ministry of Digital, press release of 5 August 2025: 35,368 cybercrime cases involving online financial scams and RM1.58 billion in losses were reported for 2024. [Official release](https://www.digital.gov.my/en-GB/siaran/Garis-Panduan-AI,-Program-Latihan-Antara-Langkah-Proaktif-Kementerian-Digital-Untuk-Memerangi-Online-Scam).
- UNODC, *Inflection Point: Global Implications of Scam Centres, Underground Banking and Illicit Online Marketplaces in Southeast Asia* (2025): cites estimates of up to US$37 billion in cyber-enabled-fraud losses in East and Southeast Asia combined in 2023. [Report PDF](https://www.unodc.org/roseap/uploads/documents/Publications/2025/Inflection_Point_2025.pdf).
- Google Safe Browsing documentation, “Overview” (v5): states that older periodically downloaded local threat lists became less effective as threat volume and velocity increased; it also describes real-time and list-based modes. [Documentation](https://developers.google.com/safe-browsing/reference).

**Use of figures:** The Malaysia statistic and the UNODC regional estimate cover different periods, geographies, and reporting bases. Keep their labels attached; do not add them together or present them as directly comparable.


````

### Storyboard demo 60 giây

````markdown
# 2. Storyboard dự phòng — demo video 60 giây

**Người nhận:** 1st-BOSS · **Phụ trách:** Video Producer Agent · **Ngày:** 13/10/2026  
**Mục tiêu:** Nếu demo trực tiếp lỗi, phát một video 60 giây cho thấy extension cảnh báo hai trang giả mạo Maybank và Vietcombank (VCB), đồng thời làm rõ lý do cảnh báo và nguyên tắc không đọc giá trị mật khẩu.

## Ràng buộc quay dựng và an toàn

- Quay hoàn toàn trên **hai trang mock chạy local/offline**; không mở website ngân hàng thật, không gọi mạng, không dùng trang lừa đảo đang hoạt động.
- Dùng mockup nhận diện bằng chữ “Maybank”/“Vietcombank”, không sao chép logo hoặc giao diện đăng nhập thật; watermark nhỏ “SIMULATED DEMO”. URL hiển thị dùng hostname dành riêng cho thử nghiệm, ví dụ `maybank-check.example.test` và `vcb-online.example.test`.
- Trường mật khẩu luôn trống. Không nhập, ghi hình hay gửi thông tin đăng nhập; không bấm nút submit của form. Nêu rõ “no password value read” trong cảnh giải thích.
- Cảnh overlay chỉ được ghi như **một luồng demo/prototype**. Không gắn nhãn “đã đạt độ chính xác X%”, “đã triển khai rộng” hoặc “bảo vệ tuyệt đối” nếu chưa có QA xác thực.
- Tổng thời lượng **60 giây chính xác**. Nhạc nền tối giản, không dồn dập; phụ đề tiếng Anh để dùng trước giám khảo Malaysia.

## Shot list theo từng khung thời gian

| Thời gian | Hình ảnh / chuyển động | Chữ trên màn hình (English) | Voice-over / âm thanh | Ghi chú dựng |
|---|---|---|---|---|
| 00–04 (4s) | Màn hình đen chuyển sang biểu tượng khiên và con trỏ dừng trước nút đăng nhập. | **Aletheor — Pause before you trust.** | Nhịp âm thanh nhẹ; VO: “One familiar-looking page can ask for the wrong thing.” | Mở nhanh, không dùng hình ảnh nạn nhân hoặc hiệu ứng gây sợ hãi. |
| 04–10 (6s) | Trang mock ngân hàng thứ nhất xuất hiện; tiêu đề bằng chữ “Maybank Online Banking” ở dạng minh họa, hai trường email/mật khẩu trống. Thanh trình duyệt cho thấy `maybank-check.example.test`. | **SIMULATED DEMO · LOCAL ONLY** | VO: “First, a Maybank-style mock page.” | Host giả lập `.test`; không dùng domain Maybank thật hay logo chính thức. |
| 10–16 (6s) | Con trỏ lướt qua thanh địa chỉ rồi dừng; icon Aletheor đổi trạng thái từ đang kiểm tra sang cảnh báo. | **Checking page and form structure…** | Âm thanh nhẹ báo trạng thái; không phát tiếng báo động. | Không nhấp gửi form; animation thể hiện kiểm tra cấu trúc. |
| 16–22 (6s) | Overlay đỏ/cam phủ trang; huy hiệu **HIGH RISK** xuất hiện rõ. Nền trang bị làm mờ. | **Brand/domain mismatch** · **Sensitive form destination mismatch** | VO: “Aletheor flags a mismatch before anyone types.” | Chỉ hiển thị evidence của mock, không tạo cảm giác đây là kết quả live từ ngân hàng. |
| 22–28 (6s) | Phóng gần khung “Why am I seeing this?”; hai thẻ nguyên nhân hiện lần lượt: nhãn thương hiệu không khớp host thử nghiệm; form gửi tới host không được xác minh. | **Observed: claimed brand ≠ test host** · **Form destination: unverified** | VO: “The warning gives reasons, not just a score.” | Dùng “unverified” thay vì kết luận chắc chắn ngoài evidence. |
| 28–34 (6s) | Cận cảnh ô mật khẩu vẫn trống; nhãn quyền riêng tư xuất hiện cạnh overlay. Con trỏ bấm **Return to safety**. | **No password entered. No password value read.** | VO: “No credentials are entered or inspected.” | Không quay cận cảnh bàn phím thật; giữ trạng thái form rỗng. |
| 34–38 (4s) | Chuyển cảnh dạng swipe sang mock trang ngân hàng thứ hai; nhãn chuyển cảnh **Second scenario**. | **VCB-style mock page** | Âm chuyển cảnh mềm. | Không dùng logo/ảnh chụp thật của Vietcombank. |
| 38–44 (6s) | Mock “Vietcombank Online” xuất hiện cùng host `vcb-online.example.test`; form trống. Huy hiệu extension sáng lên. | **SIMULATED DEMO · LOCAL ONLY** | VO: “Now, a Vietcombank-style lookalike.” | Cùng cỡ chữ, ánh sáng, bố cục với cảnh Maybank để so sánh nhất quán. |
| 44–50 (6s) | Overlay cảnh báo hiện; các dòng evidence bật lên theo thứ tự, không nhấp nháy. | **HIGH RISK** · **Brand/domain mismatch** · **Form destination unverified** | VO: “Different bank; the same explainable warning.” | Chỉ minh họa quy trình, không hàm ý mọi trang tương tự đều sẽ bị chặn chính xác. |
| 50–55 (5s) | Hai mock warning đặt cạnh nhau; từng nhãn evidence được khoanh sáng. | **Maybank-style + VCB-style · One clear next step** | VO: “See the evidence. Choose the safe exit.” | Giữ host test và watermark đủ nhìn thấy. |
| 55–58 (3s) | Hai khung thu nhỏ, icon khiên ở giữa; hiện lời mời xem demo/pilot. | **Explainable. Privacy-first. Built for local context.** | Nhạc nâng nhẹ. | Dùng “built for” như mục tiêu thiết kế, không phải chứng nhận hay kết quả đo. |
| 58–60 (2s) | End card Aletheor, QR placeholder hoặc URL demo chính thức đã được phê duyệt. | **Aletheor — Check the reasons before you type.** | VO: “Aletheor. Pause before you trust.” | Chỉ thay placeholder QR khi có link demo an toàn đã xác minh. |

## Lời thoại liền mạch (English, ~48 từ)

> “One familiar-looking page can ask for the wrong thing. First, a Maybank-style mock page. Aletheor flags a mismatch before anyone types. The warning gives reasons, not just a score. No credentials are entered or inspected. Now, a Vietcombank-style lookalike. Different bank; the same explainable warning. See the evidence. Choose the safe exit. Aletheor. Pause before you trust.”

**Checklist trước khi xuất:** 60 giây; cả hai trang là mock offline; hai trường mật khẩu rỗng; không có thao tác submit; không có URL/ngân hàng thật ngoài trích dẫn; subtitle “SIMULATED DEMO”; không có số đo hiệu năng chưa được QA xác nhận.


````

### Outline poster A0

````markdown
# 3. Phác thảo poster A0 — gian hàng triển lãm

**Người nhận:** 1st-BOSS · **Phụ trách:** Video Producer Agent · **Ngày:** 13/10/2026  
**Định dạng đề xuất:** A0 dọc, 841 × 1189 mm, nội dung poster tiếng Anh cho giám khảo/khách tham quan đại học Malaysia; ghi chú sản xuất bằng tiếng Việt.

## 1) Ý tưởng và thứ bậc thị giác

**Thông điệp chính:** Aletheor giúp người dùng dừng lại trước khi nhập mật khẩu bằng một cảnh báo giải thích được, dựa trên ngữ cảnh thương hiệu–tên miền–cấu trúc form.

**Headline lớn:**  
# DON’T TRUST THE LOOK. VERIFY THE PAGE.

**Subtitle:**  
**Aletheor — Explainable browser protection before you type.**

- Phân bổ khối: 15% đầu poster cho headline và con số; 45% giữa cho sơ đồ hoạt động; 25% tiếp theo cho demo cảnh báo và quyền riêng tư; 15% cuối cho CTA và nguồn.
- Màu: nền trắng/ngà; xanh navy cho nhận diện, đỏ/cam chỉ dành cho trạng thái cảnh báo; dùng màu kèm nhãn/chữ để không phụ thuộc vào phân biệt màu sắc.
- Font gợi ý: sans-serif dễ đọc; headline rất lớn, body ngắn; bảo đảm cỡ chữ nguồn/footnote có thể đọc ở khoảng cách đứng trước poster.

## 2) Khối mở đầu — vấn đề và dữ kiện

**Copy tiếng Anh đặt trên poster:**

> **35,368 online financial-scam cases were reported in Malaysia in 2024.**  
> **Reported losses: RM1.58 billion.**

Dòng chú thích ngay dưới con số:

> *Royal Malaysia Police figures cited by Malaysia’s Ministry of Digital; reported for 2024.*

Có thể thêm một con số khu vực nhỏ hơn, nếu bố cục còn thoáng:

> **Up to US$37 billion** in estimated cyber-enabled-fraud losses across East and Southeast Asia in 2023.

Chú thích đi kèm:

> *UNODC-cited estimate; different year, geography, and reporting basis from the Malaysia figures. Not directly comparable.*

**Hướng hình ảnh:** con trỏ trình duyệt dừng trước một form đăng nhập minh họa; không dùng ảnh nạn nhân, giao diện ngân hàng thật hay biểu tượng gây hoảng sợ.

## 3) Khối trung tâm — “How Aletheor works”

Dùng sơ đồ ngang 3 bước, mũi tên rõ, ít chữ:

1. **CHECK THE PAGE CONTEXT**  
   *A browser extension inspects relevant domain, brand, and form structure.*
2. **EXPLAIN THE SIGNALS**  
   *Aletheor is designed to show which observed signals raised concern.*
3. **HELP THE USER PAUSE**  
   *See the reason. Leave safely. Report only through an approved channel.*

Bên dưới sơ đồ, đặt một callout ngắn:

> **A risk warning is not a verdict about a person or a bank. It is a prompt to pause and verify.**

**Lưu ý kỹ thuật cho người thiết kế:** Dùng hình khối tổng quát “Manifest V3 extension → risk analysis → explainable warning”; không vẽ dashboard/API, mức chính xác, tốc độ phản hồi hoặc tích hợp ngân hàng như tính năng đã hoàn tất nếu đội kỹ thuật chưa xác nhận.

## 4) Khối demo — cảnh báo giải thích được

Tạo một mock warning card lớn, có watermark **SIMULATED DEMO**:

> **HIGH RISK — PAUSE BEFORE YOU TYPE**  
> • Claimed brand and test domain do not match  
> • Sensitive form destination is unverified  
> • **Why this matters:** the page is asking for sensitive information on a host that has not been verified for that brand  
> **[Return to safety]**

Bên cạnh card, đặt nhãn:

> **One clear warning. Reasons you can inspect.**

Mockup chỉ dùng host dành riêng cho demo như `maybank-check.example.test` và `vcb-online.example.test`; không dùng ảnh chụp, logo, domain thật hoặc form hoạt động.

## 5) Khối quyền riêng tư — cam kết phải kiểm chứng trong build

**Heading:** **PRIVACY IS PART OF THE DESIGN.**

> **Structural metadata only. Never read typed password values.**  
> Missing evidence means **UNKNOWN**, not **SAFE**.

Biểu tượng gợi ý: cấu trúc trang, khiên, dấu X trên trường `input.value`. Không vẽ hoặc ngụ ý dữ liệu được gửi đi nếu thiết kế thực tế chưa chốt; mọi sơ đồ luồng dữ liệu phải được CTO/engineering duyệt trước khi in.

## 6) Chân poster — pilot và lời mời

**Copy tiếng Anh:**

> **HELP US TEST IT RESPONSIBLY.**  
> Join a university pilot to evaluate detection time, false positives, missed cases, and whether users understand the warning.

CTA:

> **Watch the 60-second simulated demo**  
> **[QR CODE — insert only after the official, safe demo URL is verified]**

Dòng nhỏ cuối trang:

> *Prototype / research demonstration. Not a guarantee that a website is safe or unsafe. No performance results are claimed here.*

## 7) Nguồn và kiểm soát dữ kiện

Đưa nguồn xuống cuối poster với số thứ tự gắn ngay cạnh từng con số:

1. Malaysia Ministry of Digital, press release (5 Aug 2025), reporting 2024 PDRM online financial-scam figures: [official release](https://www.digital.gov.my/en-GB/siaran/Garis-Panduan-AI,-Program-Latihan-Antara-Langkah-Proaktif-Kementerian-Digital-Untuk-Memerangi-Online-Scam).
2. UNODC, *Inflection Point* (2025), estimate for East and Southeast Asia combined in 2023: [report PDF](https://www.unodc.org/roseap/uploads/documents/Publications/2025/Inflection_Point_2025.pdf).

**Kiểm tra trước khi in:** giữ nguyên năm, đơn vị tiền tệ, địa lý và chữ “reported/estimated”; không cộng hai số liệu; xin engineering xác nhận mô hình cảnh báo và cam kết privacy; dùng QR an toàn đã kiểm chứng; đánh dấu rõ mọi hình trang Maybank/VCB là mock.


````

Media xác nhận pitch canh 5:00, storyboard 60s; demo mock offline, không dùng credentials thật.

## Prototype backend + testbench đã retest (tệp tham chiếu, không phải Extension Phase 1)

ZIP `Aletheor_integrated_candidate_20261013.zip` SHA-256 `4438b07efdc2680909b39e6577a027963b348653bd5a96a390ec692871df9197`; đây là snapshot local prototype FastAPI/SQLite + testbench đã được QA đối chiếu, không chứa Manifest V3 extension và không phải public deployment.

Theo báo cáo QA trên đúng archive: lệnh README `python -m unittest discover -s tests -v` đạt 39/39; `python -m compileall -q .` đạt; browser smoke cục bộ với mock được QA báo cáo 20/20. CTO retest riêng trên archive đó đạt 9/11 vì hai assertion trong `browser_smoke.py` kiểm `scoreConnected`/`meterConnected == false`, tức đòi xóa node khỏi DOM; tiêu chí đã chấp nhận `hidden`/`display:none` khi không render, không có layout box và bị loại khỏi accessibility tree. 20/20 không được CTO tái lập; ghi nhận là QA-reported. Cần sửa test oracle sang visibility/layout/accessibility criteria đã thống nhất rồi retest nếu muốn có xác nhận độc lập; không cần gỡ node khỏi DOM. URL/QR backend không egress theo network namespace test; các ca fail-closed signal/verdict, QR/audio caps và UI status fixtures qua trong scope local/mocks. Không có lượt gọi Gemini thật hay tải/chạy Whisper model.

Giới hạn: chưa thử audio nén/PyAV, inference Whisper thật, Gemini thật, Tailwind CDN styling đầy đủ hoặc chạy trên Windows/thiết bị 8GB. UI dùng Tailwind CDN nên style cần Internet; inference Whisper có thể cần model download ở lần đầu tùy cấu hình. Testbench manual text analysis đọc text nhập và POST lên backend; theo Privacy Architecture mới đây là gap cần tách/duyệt riêng, không được viện prototype này để tuyên bố mọi luồng chỉ dùng structural metadata. Chỉ dùng trên localhost; không public deploy.

## Fact-check nguồn chính thức (không phải legal opinion/benchmark)

- Bộ Digital Malaysia, 05/08/2025, trích số liệu PDRM năm 2024: 35,368 vụ cybercrime liên quan scam tài chính online; RM1.58B thiệt hại. https://www.digital.gov.my/en-GB/siaran/Garis-Panduan-AI,-Program-Latihan-Antara-Langkah-Proaktif-Kementerian-Digital-Untuk-Memerangi-Online-Scam
- UNODC, *Inflection Point* (2025): East + Southeast Asia mất ước tính khoảng US$18–37B vì cyber-enabled fraud trong năm 2023; con số này khác phạm vi/năm/phương pháp với thống kê Malaysia 2024, không cộng và không so trực tiếp. https://www.unodc.org/roseap/uploads/documents/Publications/2025/Inflection_Point_2025.pdf
- Google Safe Browsing v5: tài liệu nói local threat lists tải định kỳ kém hiệu quả hơn khi threat volume/velocity tăng; đồng thời hỗ trợ chế độ real-time và local-list. Aletheor chỉ được mô tả như ý tưởng bổ trợ, không thay thế blocklist. https://developers.google.com/safe-browsing/reference
- JPDP Malaysia DPO guidelines: điều kiện bổ nhiệm DPO gồm >20,000 data subjects; >10,000 subjects với sensitive personal data (hướng dẫn bao gồm financial information); hoặc regular and systematic monitoring. https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/08/GP_DPO_ENG.pdf
- JPDP Malaysia DBN guidelines section 6.1: báo Commissioner sớm nhất có thể, muộn nhất 72 giờ từ lúc vi phạm xảy ra; cách tính liên quan điều kiện phát hiện/xác nhận trong hướng dẫn. https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/08/GP_DBN_ENG.pdf
- Gazette P.U. (B) 522 xác nhận hiệu lực Act A1727 theo 3 đợt: 01/01/2025 (sections 7,11,13,14), 01/04/2025 (2,3,4,5,8,10,12), 01/06/2025 (6,9). Các đợt đều có hiệu lực tính đến 14/10/2026. https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2024/12/PENETAPAN-TARIKH-PERMULAAN-KUAT-KUASA.pdf

Đây là kiểm tra nội dung nguồn công khai, không phải ý kiến pháp lý, chứng nhận tuân thủ, phép đo hiệu năng hoặc audit mã Extension.

## Kiểm thử/giới hạn

- CTO: conditional pass cho handoff tài liệu trước; không sign-off implementation/security/performance/legal. Công thức/anti-evasion là đặc tả, không có extension source/manifest để xác nhận implementation. CTO không tái lập 20/20 browser smoke; ghi riêng QA report 20/20 và CTO retest 9/11 với mismatch hai assertion DOM-removal so với tiêu chí hidden/AX.
- Frontend: `node --check`, grep external network, ZIP integrity pass theo báo cáo; chưa tích hợp MV3 thật, cross-browser hoặc accessibility audit.
- QA: `benchmark_urls.json` 30 ca đã kiểm JSON và cấu trúc; metrics N=200/latency chỉ hypothetical, không thực nghiệm.
- Backend: Privacy Architecture đã bàn giao; testbench đang đọc text người dùng và POST body — đây là gap với design target chung, cần phân tách/consent hoặc chỉnh phạm vi; whitelist cuối `d334272f98e2e8b099831ac8afdecf4842be0eeb816cb9caef0172ac3db5d650` có 25 mục (24 verified/1 partial); `scbeasy.com` còn pending direct fetch; CIMB Clicks root được CIMB chỉ định nhưng quyền sở hữu/vận hành chưa xác minh độc lập.
- Media: pitch/storyboard/poster đã bàn giao; demo phải được gọi rõ là UI mock dựng thủ công, không phải output detector live.
- QA metrics N=200 là giả định: Accuracy 91.00%, Precision 91.84%, Recall 90.00%, F1 90.91%, mean latency 63.25 ms; không có đo detector thực tế.
- Open items/limitations: `scbeasy.com` chưa xác minh trực tiếp nên SCB giữ partial; testbench manual text-input/POST body chưa được giải quyết theo privacy design target; chưa có mã Extension/manifest để chứng minh DOM privacy, MV3 integration, cross-browser hoặc accessibility audit; tất cả confusion/latency là hypothetical, không phải đo thực tế.
