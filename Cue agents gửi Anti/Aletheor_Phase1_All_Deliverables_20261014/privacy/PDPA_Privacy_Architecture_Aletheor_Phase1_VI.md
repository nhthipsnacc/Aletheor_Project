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
