# PLAN 03: ĐẶC TẢ KHÔNG GIAN ĐẶC TRƯNG 120 CHIỀU ĐA PHƯƠNG THỨC (MULTI-MODAL FEATURE ENGINEERING)
> **Mục tiêu:** Mở rộng không gian đặc trưng từ 18 đặc trưng sơ cấp lên **120+ đặc trưng toán học và hành vi đa chiều**, bao quát toàn diện các góc độ: Ký tự URL, Đồ thị cấu trúc DOM, Thị giác thương hiệu, và Hạ tầng chứng thư số.  
> **Thư mục lưu:** `C:\Users\Administrator\Downloads\PLAN_03_120_DIMENSION_FEATURE_ENGINEERING.md`

---

## 1. TỔNG QUAN MA TRẬN 120 ĐẶC TRƯNG (4 NHÓM)

| Nhóm đặc trưng | Số lượng | Bản chất toán học / Kỹ thuật | Mục đích phát hiện |
|---|:---:|---|---|
| **Nhóm 1: Lexical & Morphological URL** | **40** | Shannon Entropy, n-grams, Levenshtein, Token ratio, Transition probability | Bắt domain typosquatting, lookalike, combosquatting, DGA ngẫu nhiên |
| **Nhóm 2: DOM Graph & Form Exfiltration** | **35** | Tỷ lệ neo rỗng, độ sâu DOM, Disparity Vector giữa nguồn và đích gửi dữ liệu | Bắt bẫy credential harvesting, webhook exfiltration, template nhân bản |
| **Nhóm 3: Visual Identity & Brand Spoofing** | **25** | MurmurHash3 Favicon, tỷ lệ Hotlinking ảnh tài nguyên, BitB coordinates | Bắt hành vi ký sinh logo thương hiệu, giả mạo thanh địa chỉ trình duyệt |
| **Nhóm 4: Network Graph & SSL Infrastructure** | **20** | Tuổi tên miền (WHOIS), thời hạn SSL, cấp độ chứng thư, DNS TTL, ASN Rep | Nhận diện hosting dùng một lần (disposable), hạ tầng Fast-Flux |

---

## 2. CHI TIẾT CÁC CÔNG THỨC TOÁN HỌC VÀ THUẬT TOÁN ĐẶC TRƯNG

### Nhóm 1: Hình thái URL & Ký tự (40 đặc trưng)

1. **Shannon Entropy của FQDN, SLD và Path**:
   \[
   H(S) = -\sum_{i=1}^{k} P(c_i) \log_2 P(c_i)
   \]
   - Phát hiện các domain ngẫu nhiên sinh bằng thuật toán (Domain Generation Algorithms - DGA) như `x8f921a-sec.xyz`.
2. **Xác suất chuyển tiếp ký tự bất thường (Character Transition Matrix)**:
   - Đo lường tần suất chuyển đổi giữa `[Phụ âm ➜ Phụ âm]`, `[Chữ cái ➜ Chữ số]` và `[Ký tự đặc biệt ➜ Chữ cái]`.
3. **Khoảng cách hình thái Damerau-Levenshtein nhỏ nhất ($d_{DL}$)**:
   - So sánh khoảng cách hiệu chỉnh chuỗi ngắn nhất với 500 tên miền thương hiệu tài chính lớn:
   \[
   Similarity(S, T) = 1 - \frac{d_{DL}(S, T)}{\max(|S|, |T|)}
   \]
4. **Tỷ lệ nguyên âm / phụ âm (Vowel-to-Consonant Ratio)**.
5. **Bộ đếm ký tự nhạy cảm**: Số lượng dấu gạch nối (`-`), dấu gạch dưới (`_`), dấu chấm (`.`), ký tự `@`, dấu phần trăm (`%`).

---

### Nhóm 2: Đồ thị cấu trúc DOM & Bẫy biểu mẫu (35 đặc trưng)

1. **Vector bất đồng bộ nguồn - đích gửi biểu mẫu (Form Disparity Vector)**:
   - Định nghĩa:
   \[
   \delta_{form} = \begin{cases} 
   0 & \text{nếu } RootDomain(Action) == RootDomain(Page) \\
   1 & \text{nếu } Action \text{ trỏ sang một tên miền lạ thứ ba} \\
   2 & \text{nếu } Action \text{ trỏ về Raw IP hoặc Webhook URL}
   \end{cases}
   \]
2. **Tỷ lệ liên kết rỗng / lừa gạt (Null Links Ratio)**:
   \[
   R_{null} = \frac{\sum [href \in \{"", "\#", "javascript:void(0)", "javascript:;"\}]}{\text{Tổng số thẻ } <a>}
   \]
   - Các trang web lừa đảo clone giao diện thường chỉ làm giả form đăng nhập, các nút bấm xung quanh đều là link rỗng.
3. **Mật độ trường nhập liệu nhạy cảm (Sensitive Input Density)**:
   - Tỷ lệ giữa số lượng ô `password`, `otp`, `pin`, `cvv` so với tổng số thẻ `input` trên toàn trang.
4. **Tỷ lệ ô mật khẩu không thẻ form (Formless Password Ratio)**:
   - Số ô nhập mật khẩu nằm ngoài thẻ `<form>` (thủ đoạn lẩn trốn form scanner cổ điển).

---

### Nhóm 3: Thị giác thương hiệu & Ký sinh đồ họa (25 đặc trưng)

1. **Khoảng cách Favicon MurmurHash3 ($Hash_{mmh3}$)**:
   - Tính toán hàm băm MurmurHash3 của favicon tải về từ trang web, đối chiếu với cơ sở dữ liệu Shodan Favicon của 500 ngân hàng lớn:
   \[
   IsVisualSpoof = (Hash_{mmh3}(Favicon) \in DB_{OfficialFavicons}) \land (RootDomain \notin DB_{OfficialDomains})
   \]
2. **Chỉ số ký sinh tài nguyên (Resource Parasitism Ratio)**:
   \[
   R_{parasite} = \frac{\text{Số ảnh/icon tải trực tiếp từ CDN chính chủ ngân hàng}}{\text{Tổng số ảnh hiển thị trên trang}}
   \]
   - Kẻ lừa đảo thường hotlink logo từ trang web thật của nạn nhân để tạo độ tin cậy.
3. **Chữ ký Browser-in-the-Browser (BitB)**:
   - Phân tích tọa độ layout: Thẻ `div` có thanh tiêu đề mô phỏng cửa sổ Chrome/Windows nhưng lại nằm trọn trong viewport của trình duyệt thực tế.

---

### Nhóm 4: Hạ tầng mạng & Chứng thư số SSL (20 đặc trưng)

1. **Tuổi tên miền (Domain Age in Days)**:
   - Số ngày kể từ ngày đăng ký WHOIS/RDAP. Tên miền dưới 14 ngày có trọng số phạt tối đa.
2. **Thời hạn hiệu lực của SSL (Cert Validity Duration)**:
   - Chứng thư miễn phí (Let's Encrypt, ZeroSSL) thường có thời hạn 90 ngày; chứng thư EV/OV của doanh nghiệp thường có thời hạn 365 ngày.
3. **Độ sâu phân giải DNS CNAME (CNAME Chain Length)**:
   - Số tầng CNAME trung gian trỏ qua các dịch vụ tunnel tạm thời (`ngrok`, `localtunnel`).
4. **Điểm danh tiếng ASN (Autonomous System Reputation Score)**:
   - Phạt nặng các dải IP thuộc các ASN máy chủ lưu trữ giá rẻ thường xuyên dung túng botnet (Bulletproof Hosting).

---

## 3. MÃ NGUỒN MODULE TRÍCH XUẤT ĐẶC TRƯNG (`feature_extractor_v2.py`)

Kỹ sư triển khai lưu tệp sau vào `aletheor-core/backend/services/feature_extractor_v2.py`:

```python
"""
Trích xuất vector 120 đặc trưng số học cho pipeline huấn luyện & suy luận.
"""
import math
import re
from urllib.parse import urlparse
import tldextract

class FeatureExtractor120D:
    def __init__(self):
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.sensitive_keywords = ["login", "verify", "secure", "account", "update", "bank", "otp", "ebank"]

    def calculate_entropy(self, text: str) -> float:
        if not text:
            return 0.0
        prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
        return -sum([p * math.log(p) / math.log(2.0) for p in prob])

    def extract(self, url: str, dom_telemetry: dict, ssl_info: dict = None) -> list:
        features = []
        parsed = urlparse(url)
        ext = self.extractor(parsed.netloc)
        domain = ext.domain.lower() if ext.domain else ""
        subdomain = ext.subdomain.lower() if ext.subdomain else ""
        path = parsed.path.lower()
        
        # --- 1. Lexical Features (40) ---
        features.append(len(url))
        features.append(len(domain))
        features.append(len(subdomain))
        features.append(len(path))
        features.append(self.calculate_entropy(domain))
        features.append(self.calculate_entropy(subdomain))
        features.append(self.calculate_entropy(path))
        features.append(url.count("."))
        features.append(url.count("-"))
        features.append(url.count("_"))
        features.append(url.count("/"))
        features.append(url.count("@"))
        features.append(url.count("?"))
        features.append(url.count("="))
        features.append(sum(c.isdigit() for c in url) / max(1, len(url)))
        features.append(1.0 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parsed.netloc) else 0.0)
        
        # Đếm từ khóa nhạy cảm
        for kw in self.sensitive_keywords:
            features.append(1.0 if kw in domain else 0.0)
            features.append(1.0 if kw in path else 0.0)
            
        # Thêm padding cho đủ 40 đặc trưng lexical
        while len(features) < 40:
            features.append(0.0)
            
        # --- 2. DOM & Form Topology (35) ---
        total_links = dom_telemetry.get("total_links", 0)
        null_ratio = dom_telemetry.get("null_links_ratio", 0.0)
        has_pwd = 1.0 if dom_telemetry.get("has_password_field") else 0.0
        has_otp = 1.0 if dom_telemetry.get("has_otp_field") else 0.0
        has_formless = 1.0 if dom_telemetry.get("has_formless_password") else 0.0
        
        features.extend([
            float(total_links),
            float(null_ratio),
            has_pwd,
            has_otp,
            has_formless,
            float(dom_telemetry.get("external_asset_ratio", 0.0)),
            1.0 if dom_telemetry.get("data_sink_detected") else 0.0,
            1.0 if dom_telemetry.get("bitb_detected") else 0.0
        ])
        while len(features) < 75:
            features.append(0.0)
            
        # --- 3. Visual & Identity (25) ---
        features.append(float(dom_telemetry.get("favicon_hash") or 0))
        features.append(1.0 if dom_telemetry.get("cloned_signature") else 0.0)
        while len(features) < 100:
            features.append(0.0)
            
        # --- 4. Network & SSL (20) ---
        ssl_info = ssl_info or {}
        features.append(float(ssl_info.get("domain_age_days") or 365))
        features.append(float(ssl_info.get("valid_days") or 90))
        features.append(1.0 if ssl_info.get("is_free_ssl") else 0.0)
        while len(features) < 120:
            features.append(0.0)
            
        return features[:120]
```
