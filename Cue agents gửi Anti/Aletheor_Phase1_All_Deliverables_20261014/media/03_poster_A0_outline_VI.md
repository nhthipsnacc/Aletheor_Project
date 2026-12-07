# 3. Phác thảo poster A0 — gian hàng triển lãm

**Người nhận:** 1st-BOSS · **Phụ trách:** Video Producer Agent · **Ngày:** 13/10/2026  
**Định dạng đề xuất:** A0 dọc, 841 × 1189 mm, nội dung poster tiếng Anh cho giám khảo/khách tham quan đại học Malaysia; ghi chú sản xuất bằng tiếng Việt.

## 1) Ý tưởng và thứ bậc thị giác

**Thông điệp chính:** Aletheor là đề xuất cảnh báo giải thích được nhằm giúp người dùng dừng lại trước khi nhập mật khẩu; đây là concept/prototype, chưa phải detector đã triển khai.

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
   *Proposed extension would inspect permitted domain and form metadata.*
2. **EXPLAIN THE SIGNALS**  
   *Designed to show evidence; demo warning is manually staged UI only.*
3. **HELP THE USER PAUSE**  
   *See the reason. Leave safely. Report only through an approved channel.*

Bên dưới sơ đồ, đặt một callout ngắn:

> **A risk warning is not a verdict about a person or a bank. It is a prompt to pause and verify.**

**Lưu ý kỹ thuật cho người thiết kế:** Dùng hình khối tổng quát “Manifest V3 extension → risk analysis → explainable warning”; không vẽ dashboard/API, mức chính xác, tốc độ phản hồi hoặc tích hợp ngân hàng như tính năng đã hoàn tất nếu đội kỹ thuật chưa xác nhận.

## 4) Khối demo — cảnh báo giải thích được

Tạo một mock warning card lớn, có watermark **SIMULATED UI MOCK · MANUALLY STAGED · NO LIVE DETECTOR**:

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

> *Manually staged UI mock / research concept. No live detector is shown. Not a guarantee that a website is safe or unsafe. No performance results are claimed here.*

## 7) Nguồn và kiểm soát dữ kiện

Đưa nguồn xuống cuối poster với số thứ tự gắn ngay cạnh từng con số:

1. Malaysia Ministry of Digital, press release (5 Aug 2025), reporting 2024 PDRM online financial-scam figures: [official release](https://www.digital.gov.my/en-GB/siaran/Garis-Panduan-AI,-Program-Latihan-Antara-Langkah-Proaktif-Kementerian-Digital-Untuk-Memerangi-Online-Scam).
2. UNODC, *Inflection Point* (2025), estimate for East and Southeast Asia combined in 2023: [report PDF](https://www.unodc.org/roseap/uploads/documents/Publications/2025/Inflection_Point_2025.pdf).

**Kiểm tra trước khi in:** giữ nguyên năm, đơn vị tiền tệ, địa lý và chữ “reported/estimated”; không cộng hai số liệu; xin engineering xác nhận mô hình cảnh báo và cam kết privacy; dùng QR an toàn đã kiểm chứng; đánh dấu rõ mọi hình trang Maybank/VCB là mock.

