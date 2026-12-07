# PLAN 02: KHAI THÁC 500.000+ MẪU SẠCH & TẬP MẪU KHÓ CHỐNG BÁO NHẦM (BENIGN & HARD-NEGATIVE MINING)
> **Mục tiêu:** Xây dựng tập dữ liệu website an toàn 500.000+ mẫu, tập trung khai thác các "Hard Negatives" (mẫu khó dễ gây báo nhầm) để đảm bảo mô hình không bao giờ chặn sai các website chính thống của người dùng.  
> **Thư mục lưu:** `C:\Users\Administrator\Downloads\PLAN_02_BENIGN_HARD_NEGATIVE_MINING.md`

---

## 1. VÌ SAO CHỈ CÀO WEB SẠCH THÔNG THƯỜNG LÀ CHƯA ĐỦ?

Trong thực tế, mô hình AI chống lừa đảo yếu kém thường báo nhầm (False Positive) vào các trang web:
- **Cổng đăng nhập SSO chính thống**: `login.microsoftonline.com`, `accounts.google.com`, `auth0.com` (có cấu trúc form đăng nhập cực giống phishing).
- **Single Page Applications (SPA)**: Các trang React/Vue/Angular tải mã nguồn ban đầu rỗng chỉ có `<div id="root"></div>` và tải script từ bên thứ ba.
- **Website Chính phủ & Đại học lâu đời**: Giao diện cũ, nhiều thẻ table lồng nhau, tỷ lệ link đứt tương đối cao nhưng hoàn toàn an toàn.
- **Trang thương mại điện tử nhỏ**: Các shop Shopify, WooCommerce mới tạo, có form thu thập thông tin thẻ thanh toán hợp lệ.

**Bí quyết của Kaspersky:** Họ xây dựng một tập nhãn riêng biệt mang tên **Hard Negatives** (Mẫu an toàn có bề ngoài giống lừa đảo) để ép mô hình học được các ranh giới tinh vi, thay vì chỉ học các đặc trưng hời hợt.

---

## 2. CHIẾN LƯỢC PHÂN TẦNG TẬP DỮ LIỆU SẠCH (500.000 MẪU)

```
┌────────────────────────────────────────────────────────────────────────┐
│ TỔNG QUY MÔ TẬP BENIGN: 500.000 MẪU                                    │
├───────────────────────────────────┬────────────────────────────────────┤
│ PHÂN TẦNG TRANCO 1M (400.000 MẪU) │ TẬP MẪU KHÓ HARD NEGATIVES (100k) │
│ • 50.000 mẫu: Top 1 – 50.000      │ • 30.000 mẫu: Cổng đăng nhập/SSO   │
│ • 150.000 mẫu: Rank 50k – 200k    │ • 30.000 mẫu: SPA & Web Apps mới   │
│ • 200.000 mẫu: Rank 200k – 1M     │ • 25.000 mẫu: Cổng Gov, Edu, Y tế  │
│                                   │ • 15.000 mẫu: Shop online Shopify  │
└───────────────────────────────────┴────────────────────────────────────┘
```

---

## 3. DANH SÁCH 5 NHÓM HARD NEGATIVES CẦN THU THẬP ĐẶC TRỊ

### Nhóm 1: Cổng đăng nhập xác thực liên kết (Federated Login & SSO)
- **Đặc điểm**: Có ô password, có ô OTP, chuyển hướng cross-origin sang OAuth endpoint.
- **Mục tiêu thu thập**:
  - `login.microsoftonline.com`, `auth.atlassian.com`, `id.apple.com`, `auth0.com`, `okta.com`, `pingidentity.com`, `firebaseapp.com`.
  - Cổng e-banking chính thức của các ngân hàng Việt Nam, Malaysia, Singapore.

### Nhóm 2: Các trang web sử dụng dịch vụ đám mây công cộng (Public Cloud Hosting)
- **Đặc điểm**: Tên miền dạng `app.s3-website.amazonaws.com`, `*.blob.core.windows.net`, `*.pages.dev`, `*.web.app`.
- **Mục tiêu thu thập**: Các trang landing page giới thiệu sản phẩm thật của doanh nghiệp đặt trên Cloud Storage.

### Nhóm 3: Trang dịch vụ công, cổng hành chính địa phương và viện nghiên cứu
- **Đặc điểm**: Tên miền `.gov.vn`, `.gov.my`, `.edu.vn`, `.ac.th` có mã nguồn HTML thiết kế từ nhiều năm trước, liên kết tĩnh nhiều, chứng thư số cũ.
- **Mục tiêu thu thập**: Toàn bộ danh mục cổng thông tin các sở ban ngành 63 tỉnh thành Việt Nam và các bang của Malaysia.

### Nhóm 4: Single Page Applications (SPA) và Micro-Frontends
- **Đặc điểm**: File HTML ban đầu dung lượng siêu nhỏ (< 2KB), tỷ lệ từ ngữ (word count) rất thấp, tài nguyên tải từ các CDN (Cloudflare, jsDelivr, CloudFront).
- **Mục tiêu thu thập**: Các ứng dụng web SaaS hiện đại (Notion, Figma, Canva, Trello, Linear, Vercel Dashboard).

### Nhóm 5: Trang web bán hàng & Giỏ hàng thương mại điện tử
- **Đặc điểm**: Có form nhập địa chỉ, thông tin cá nhân, iframe thanh toán nhúng Stripe, VNPay, PayPal.
- **Mục tiêu thu thập**: 15.000 shop kinh doanh thời trang, gia dụng hợp pháp trên nền tảng Haravan, Sapo, Shopify.

---

## 4. MÃ NGUỒN PIPELINE THU THẬP TẬP BENIGN & HARD NEGATIVES (`harvest_benign_samples.py`)

```python
"""
Pipeline thu thập tập mẫu an toàn phân tầng từ Tranco Top 1M kết hợp Hard Negatives.
"""
import asyncio
import aiohttp
import pandas as pd
from bs4 import BeautifulSoup
from urllib.parse import urljoin

TRANCO_LIST_PATH = "aletheor-core/backend/data/top_1m_whitelist.txt"

async def crawl_benign_url(session, domain, category="tranco_general"):
    url = f"https://{domain}"
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=6), allow_redirects=True, ssl=False) as resp:
            if resp.status not in (200, 301, 302):
                return None
            html = await resp.text(errors="ignore")
            soup = BeautifulSoup(html[:100000], "html.parser")
            
            forms = soup.find_all("form")
            form_actions = [urljoin(str(resp.url), f.get("action", "")) for f in forms if f.get("action")]
            
            has_pwd = bool(soup.find("input", {"type": "password"}))
            has_otp = any("otp" in (i.get("name", "") + i.get("id", "")).lower() for i in soup.find_all("input"))
            
            links = soup.find_all("a")
            null_links = [a for a in links if a.get("href", "") in ("", "#", "javascript:void(0)")]
            
            return {
                "domain": domain,
                "url": str(resp.url),
                "title": (soup.title.string or "")[:200] if soup.title else "",
                "category": category,
                "has_password": has_pwd,
                "has_otp": has_otp,
                "form_actions": form_actions,
                "null_links_ratio": round(len(null_links) / len(links), 3) if links else 0.0,
                "total_links": len(links),
                "ground_truth_label": 0  # BENIGN
            }
    except Exception:
        return None

async def main():
    # Đọc danh sách Tranco và chọn mẫu phân tầng
    with open(TRANCO_LIST_PATH, "r", encoding="utf-8") as f:
        domains = [line.strip() for line in f if line.strip()]
    
    # Lấy phân tầng 10.000 domain đầu tiên cho đợt chạy thử nghiệm
    sample_domains = domains[:10000]
    print(f"[*] Thu nạp {len(sample_domains)} tên miền Benign mẫu...")
    
    conn = aiohttp.TCPConnector(limit=50)
    async with aiohttp.ClientSession(connector=conn, headers={"User-Agent": "Mozilla/5.0"}) as session:
        tasks = [crawl_benign_url(session, d) for d in sample_domains]
        results = [res for res in await asyncio.gather(*tasks) if res is not None]
        
    df = pd.DataFrame(results)
    df.to_parquet("benign_hard_negatives.parquet", index=False)
    print(f"[✓] Đã lưu thành công {len(df)} mẫu web sạch vào benign_hard_negatives.parquet!")

if __name__ == "__main__":
    asyncio.run(main())
```

---

## 5. KẾ HOẠCH TỔ CHỨC DỮ LIỆU ĐÀO TẠO CHỐNG RÒ RỈ (LEAK-FREE DATA SPLIT)

1. **Grouped Split theo Registrable Domain**:
   - Khi chia tập Train (70%) - Validation (15%) - Test (15%), toàn bộ các URL thuộc cùng một tên miền gốc (ví dụ: `sub1.example.com` và `sub2.example.com`) **bắt buộc phải nằm cùng một tập**.
   - Tuyệt đối không để một tên miền vừa xuất hiện ở Train vừa xuất hiện ở Test, tránh mô hình "học vẹt" tên miền.
2. **Time-Based Holdout (Kiểm định xu hướng thời gian)**:
   - Dành riêng 20.000 mẫu thu thập trong tuần cuối cùng làm tập **Out-of-Time Test Set** để đánh giá khả năng phòng thủ của mô hình trước các kỹ thuật lừa đảo mới nổi.
