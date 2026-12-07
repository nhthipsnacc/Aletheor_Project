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
