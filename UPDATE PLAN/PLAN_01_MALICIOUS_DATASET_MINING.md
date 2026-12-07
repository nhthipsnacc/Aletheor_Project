# PLAN 01: THU THẬP & LƯU TRỮ 200.000+ MẪU ĐỘC HẠI THỰC CHIẾN (MALICIOUS DATASET MINING)
> **Mục tiêu:** Xây dựng hệ thống tự động cào, xác thực, chụp ảnh snapshot DOM và lưu trữ hơn 200.000 mẫu website lừa đảo đang hoạt động thực tế từ các liên minh an ninh mạng toàn cầu.  
> **Thư mục lưu:** `C:\Users\Administrator\Downloads\PLAN_01_MALICIOUS_DATASET_MINING.md`

---

## 1. CÁC NGUỒN CUNG CẤP DỮ LIỆU ĐỘC HẠI CHÍNH THỨC (INTEL THREAT FEEDS)

Để mô hình không bị thiên lệch (bias) về một dạng tấn công duy nhất, pipeline phải thu thập đồng thời từ 5 nguồn dữ liệu mở quốc tế lớn nhất:

| Nguồn Feed | Tần suất cập nhật | Loại mối đe dọa chủ đạo | Định dạng dữ liệu | URL API / Tải về |
|---|:---:|---|:---:|---|
| **PhishTank** (Cisco Talos) | Mỗi 1 giờ | Mạo danh thương hiệu, đánh cắp thông tin đăng nhập ngân hàng, mạng xã hội | JSON / CSV / XML | `https://data.phishtank.com/data/online-valid.json` |
| **OpenPhish Community** | Mỗi 6 giờ | Zero-day phishing, credential harvesting tinh vi | Text Stream | `https://openphish.com/feed.txt` |
| **URLhaus** (Abuse.ch) | Thời gian thực (Websocket/API) | Malware payload, C&C server, Exploit kits, phishing landing | CSV / JSON | `https://urlhaus.abuse.ch/downloads/csv_recent/` |
| **ThreatFox** (Abuse.ch) | Thời gian thực | IOC botnet, reverse proxy phishing, reverse tunnel | API JSON | `https://threatfox-api.abuse.ch/api/v1/` |
| **AlienVault OTX (AT&T)** | Hàng ngày | Pulse cộng đồng an ninh toàn cầu, chiến dịch APT mạo danh chính phủ | REST API | `https://otx.alienvault.com/api/v1/pulses/subscribed` |

---

## 2. KIẾN TRÚC BỘ THU THẬP TỰ ĐỘNG (ASYNCHRONOUS THREAT HARVESTER)

```
[ Threat Feeds API ] ──► [ Feed Ingestion & Deduplication ]
                                    │
                                    ▼
                         [ Proxy / Worker Queue ]
                                    │
                  ┌─────────────────┴─────────────────┐
                  ▼                                   ▼
      [ Async HTTP/TLS Prober ]            [ Playwright DOM Snapshotter ]
      • Bóc tách HTTP status               • Bóc tách cây DOM hoàn chỉnh
      • Ghi nhận chuỗi Redirect            • Trích xuất ô input & đích form
      • Lưu thông tin chứng thư SSL        • Tính Shodan MurmurHash3 Favicon
                  │                                   │
                  └─────────────────┬─────────────────┘
                                    │
                                    ▼
                 [ Schema Sanitizer & Privacy Guard ]
                                    │
                                    ▼
            [ Apache Parquet Database: `malicious_telemetry.parquet` ]
```

### Nguyên tắc cách ly an toàn tuyệt đối (Safety & Isolation Guidelines):
1. **Chế độ Sandbox cô lập**: Trình duyệt thu thập chạy trên môi trường không chứa cookie, không đăng nhập tài khoản thực, không có quyền truy cập ổ đĩa máy chủ ngoài thư mục tạm.
2. **Ngắt tải mã nhị phân**: Chặn tải các file `.exe`, `.dll`, `.apk`, `.iso`, `.zip` để bảo vệ hạ tầng máy chủ cào dữ liệu.
3. **Tuân thủ chuẩn PDPA**: Không gửi thông tin nhạy cảm vào form của hacker, chỉ đọc siêu dữ liệu thẻ DOM.

---

## 3. ĐẶC TẢ LƯU TRỮ DỮ LIỆU (DATABASE SCHEMA - APACHE PARQUET)

Mỗi mẫu lừa đảo thu thập thành công được chuẩn hóa thành 1 bản ghi có cấu trúc:

```json
{
  "sample_id": "mal_phish_20261028_0001",
  "source_feed": "phishtank",
  "harvested_at": "2026-10-28T14:30:00Z",
  "initial_url": "http://vietcombank-login-online.xyz/auth",
  "final_url": "http://vietcombank-login-online.xyz/auth/step2.php",
  "redirect_hops": 1,
  "http_status": 200,
  "ip_address": "103.28.14.55",
  "asn_number": "AS135905",
  "asn_country": "VN",
  "tls_info": {
    "has_ssl": false,
    "issuer": null,
    "valid_days": null
  },
  "dom_structural_metadata": {
    "title": "VCB Digibank - Ngân hàng Ngoại thương Việt Nam",
    "has_password": true,
    "has_otp": true,
    "has_formless_password": true,
    "form_actions": ["https://api.telegram.org/bot712391/sendMessage"],
    "total_links": 42,
    "null_links_ratio": 0.81,
    "external_asset_ratio": 0.95,
    "favicon_murmur3": -1123498877,
    "cloned_signature_detected": true
  },
  "raw_dom_summary": "<html lang='vi'>... (tối đa 15.000 ký tự HTML cấu trúc)",
  "ground_truth_label": 1
}
```

---

## 4. MÃ NGUỒN PIPELINE THU THẬP TỰ ĐỘNG (`harvest_malicious_feeds.py`)

Kỹ sư triển khai lưu tệp sau vào thư mục quản trị crawler:

```python
"""
Harvester tự động kéo feed PhishTank & OpenPhish, phân tích DOM và xuất file Parquet.
Yêu cầu: pip install aiohttp beautifulsoup4 mmh3 pyarrow pandas tldextract
"""
import asyncio
import aiohttp
import mmh3
import json
import time
import pandas as pd
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin

PHISHTANK_JSON_URL = "http://data.phishtank.com/data/online-valid.json"
OPENPHISH_URL = "https://openphish.com/feed.txt"

async def inspect_threat_url(session, url):
    try:
        t0 = time.perf_counter()
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8), allow_redirects=True, ssl=False) as resp:
            if resp.status != 200:
                return None
            html = await resp.text(errors="ignore")
            final_url = str(resp.url)
            
            soup = BeautifulSoup(html[:100000], "html.parser")
            
            # Trích xuất biểu mẫu
            forms = soup.find_all("form")
            form_actions = [urljoin(final_url, f.get("action", "")) for f in forms if f.get("action")]
            
            # Ô mật khẩu & OTP
            has_pwd = bool(soup.find("input", {"type": "password"}))
            has_otp = any("otp" in (i.get("name", "") + i.get("id", "")).lower() for i in soup.find_all("input"))
            
            # Tính toán liên kết
            links = soup.find_all("a")
            null_links = [a for a in links if a.get("href", "") in ("", "#", "javascript:void(0)", "javascript:;")]
            null_ratio = len(null_links) / len(links) if links else 0.0

            return {
                "initial_url": url,
                "final_url": final_url,
                "title": (soup.title.string or "")[:200] if soup.title else "",
                "has_password": has_pwd,
                "has_otp": has_otp,
                "form_actions": form_actions,
                "null_links_ratio": round(null_ratio, 3),
                "total_links": len(links),
                "html_snippet": html[:10000],
                "ground_truth_label": 1
            }
    except Exception:
        return None

async def main():
    async with aiohttp.ClientSession(headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}) as session:
        print("[*] Đang kéo OpenPhish feed...")
        async with session.get(OPENPHISH_URL) as r:
            lines = (await r.text()).splitlines()
        
        urls = [l.strip() for l in lines if l.strip().startswith("http")][:1000]
        print(f"[*] Thu thập {len(urls)} URLs. Bắt đầu phân tích song song...")
        
        tasks = [inspect_threat_url(session, u) for u in urls]
        results = [res for res in await asyncio.gather(*tasks) if res is not None]
        
        df = pd.DataFrame(results)
        df.to_parquet("malicious_telemetry.parquet", index=False)
        print(f"[✓] Đã lưu {len(df)} mẫu lừa đảo còn sống vào malicious_telemetry.parquet!")

if __name__ == "__main__":
    asyncio.run(main())
```

---

## 5. KẾ HOẠCH BẢO TRÌ & LÀM GIÀU DỮ LIỆU HÀNG TUẦN
1. **Lịch chạy Cron Job**: Thiết lập chạy crawler lúc 02:00 sáng mỗi ngày, thu nạp trung bình 3.000 – 5.000 mẫu lừa đảo zero-day mới.
2. **Khử trùng lặp (De-duplication)**: Nhóm theo Root Domain và hàm băm cấu trúc DOM để chỉ giữ lại tối đa 3 trang khác nhau cho cùng một chiến dịch tấn công (tránh over-fitting vào một mẫu template).
3. **Mục tiêu quy mô**: Đạt mốc **200.000 mẫu lừa đảo đa dạng** trong vòng 30 ngày.
