"""
### File: backend/test_advanced_pipeline.py
ALETHEOR AI - Comprehensive Verification Test Suite for Advanced Security Pipeline
Validates:
  1. Mathematical Domain Similarity (Typosquatting & Homoglyph Attacks)
  2. Favicon MurmurHash3 Visual Identity Matching & Parasitic Hotlink
  3. Multilingual Semantic Intent & Sportsbook Odds Mechanics
  4. Global Threat Intelligence Bloom Filter / Hash-Prefix Lookup
  5. Infrastructure & Disposable TLD / Dyndns Forensics
  6. Zero-False-Positive Guarantee on Legitimate Portals
"""

import sys
import unittest
from pathlib import Path
from fastapi.testclient import TestClient

from main import app

# Ensure Windows stdout prints UTF-8 safely
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

client = TestClient(app)


class TestAdvancedSecurityPipeline(unittest.TestCase):

    def test_01_mathematical_typosquatting(self):
        """Validates detection of brand domain typosquatting and combosquatting."""
        payload = {
            "url": "https://vietcombankk.xyz/login",
            "hostname": "vietcombankk.xyz",
            "pathname": "/login",
            "title": "Vietcombank E-Banking",
            "has_password_field": True,
            "has_otp_field": True,
            "form_destinations": [{"action": "/submit", "method": "POST", "has_password": True}]
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertLessEqual(data["trust_score"], 10)
        badges = [r["badge"] for r in data["reasons"]]
        self.assertTrue("TYPOSQUATTING_DOMAIN" in badges or "BRAND_IMPERSONATION" in badges)

    def test_02_idn_homoglyph_attack(self):
        """Validates detection of Unicode homoglyphs (Cyrillic lookalikes)."""
        # 'а' in 'vіetcombank' is Cyrillic
        payload = {
            "url": "https://vіetcombank.com/auth",
            "hostname": "vіetcombank.com",
            "pathname": "/auth",
            "title": "VCB Portal",
            "has_password_field": True,
            "form_destinations": [{"action": "/auth", "method": "POST", "has_password": True}]
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertLessEqual(data["trust_score"], 10)

    def test_03_favicon_visual_spoofing(self):
        """Validates detection of official bank favicon MurmurHash3 on hostile domain."""
        # Vietcombank favicon hash: -1123498877
        payload = {
            "url": "https://secure-auth-update99.cc/vcb",
            "hostname": "secure-auth-update99.cc",
            "pathname": "/vcb",
            "title": "Customer Verification",
            "favicon_hash": -1123498877,
            "has_password_field": True,
            "form_destinations": [{"action": "/exfiltrate", "method": "POST", "has_password": True}]
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertLessEqual(data["trust_score"], 10)
        badges = [r["badge"] for r in data["reasons"]]
        self.assertIn("FAVICON_VISUAL_SPOOFING", badges)

    def test_04_parasitic_favicon_hotlink(self):
        """Validates detection of direct hotlinking to bank's official favicon from fake domain."""
        payload = {
            "url": "https://online-ebanking-service.info/login",
            "hostname": "online-ebanking-service.info",
            "pathname": "/login",
            "title": "Portal",
            "favicon_url": "https://www.vietcombank.com.vn/favicon.ico",
            "has_password_field": True,
            "form_destinations": [{"action": "/submit", "method": "POST", "has_password": True}]
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        badges = [r["badge"] for r in data["reasons"]]
        self.assertIn("PARASITIC_FAVICON_HOTLINK", badges)

    def test_05_multilingual_gambling_with_odds(self):
        """Validates detection of illegal sports betting with odds patterns in English/Vietnamese."""
        payload = {
            "url": "https://bet999-asia.net/sportsbook",
            "hostname": "bet999-asia.net",
            "pathname": "/sportsbook",
            "title": "Live Sportsbook & VIP Casino",
            "has_password_field": False,
            "gambling_text_sample": (
                "Kèo nhà cái Asian Handicap chấp -0.5/1 tỷ lệ kèo tài xỉu 2.5 hoàn trả cược 1.5%. "
                "Sảnh cược Saba Sports Pragmatic Play nổ hũ nạp rút tiền qua ví USDT TRC20."
            )
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertEqual(data["trust_score"], 15)
        self.assertEqual(data["threat_type"], "ILLICIT_GAMBLING_PLATFORM")

    def test_06_malay_indonesian_gambling(self):
        """Validates detection of Southeast Asian gambling operations (Malay/Indonesian)."""
        payload = {
            "url": "https://slotgacor-vip.club/main",
            "hostname": "slotgacor-vip.club",
            "pathname": "/main",
            "title": "Situs Judi Slot Gacor Maxwin Terpercaya",
            "has_password_field": False,
            "gambling_text_sample": "Agen judi slot gacor bandar togel deposit pulsa tanpa potongan live casino pragmatic play."
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertEqual(data["trust_score"], 15)
        self.assertEqual(data["threat_type"], "ILLICIT_GAMBLING_PLATFORM")

    def test_07_ponzi_task_brushing_scam(self):
        """Validates semantic intent classification on order brushing / task investment fraud."""
        payload = {
            "url": "https://nhiemvu-kiemtien-online.biz/home",
            "hostname": "nhiemvu-kiemtien-online.biz",
            "pathname": "/home",
            "title": "Tuyển Cộng Tác Viên Giật Đơn Hàng Tại Nhà",
            "has_password_field": False,
            "gambling_text_sample": (
                "Tuyển cộng tác viên làm nhiệm vụ xử lý đơn hàng hoa hồng 30% mỗi ngày. "
                "Nạp tiền làm nhiệm vụ giật đơn rút tiền ngay, chuyên gia kéo lệnh bao lỗ 100%."
            )
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertEqual(data["trust_score"], 15)
        self.assertEqual(data["threat_type"], "PONZI_FINANCIAL_FRAUD")

    def test_08_threat_intelligence_feed_hit(self):
        """Validates 0ms local Bloom Filter match against known global malware/phishing feeds."""
        payload = {
            "url": "https://maybank2u-secure-login.cc/auth",
            "hostname": "maybank2u-secure-login.cc",
            "pathname": "/auth",
            "title": "Maybank2u Online Banking",
            "has_password_field": True,
            "form_destinations": [{"action": "/steal", "method": "POST", "has_password": True}]
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertEqual(data["trust_score"], 5)
        self.assertEqual(data["threat_type"], "KNOWN_MALICIOUS_THREAT_INTEL")

    def test_09_legitimate_clean_store_zero_false_positive(self):
        """Validates that a newly created genuine store is classified as SAFE (90 points)."""
        payload = {
            "url": "https://saigon-coffee-roastery.vn/checkout",
            "hostname": "saigon-coffee-roastery.vn",
            "pathname": "/checkout",
            "title": "Saigon Coffee Roastery - Giỏ Hàng & Thanh Toán",
            "canonical_url": "https://saigon-coffee-roastery.vn/checkout",
            "og_url": "https://saigon-coffee-roastery.vn/checkout",
            "og_site_name": "Saigon Coffee Roastery",
            "has_password_field": False,
            "has_otp_field": False,
            "form_destinations": [{"action": "/process-order", "method": "POST", "has_password": False}],
            "total_links": 25,
            "null_links_ratio": 0.05,
            "external_asset_ratio": 0.1,
            "gambling_text_sample": "Cà phê hạt rang mộc nguyên chất Robusta & Arabica, bảo hành hương vị, chính sách đổi trả trong 7 ngày."
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "SAFE")
        self.assertEqual(data["trust_score"], 90)
        badges = [r["badge"] for r in data["reasons"]]
        self.assertIn("SELF_CONSISTENT_IDENTITY", badges)

    def test_10_legitimate_government_portal(self):
        """Validates government public portal without false positives."""
        payload = {
            "url": "https://dichvucong.gov.vn/p/home/dvc-tthc-dich-vu-cong-truc-tuyen.html",
            "hostname": "dichvucong.gov.vn",
            "pathname": "/p/home/dvc-tthc-dich-vu-cong-truc-tuyen.html",
            "title": "Cổng Dịch Vụ Công Quốc Gia",
            "canonical_url": "https://dichvucong.gov.vn/",
            "og_url": "https://dichvucong.gov.vn/",
            "has_password_field": True,
            "has_otp_field": True,
            "form_destinations": [{"action": "https://dichvucong.gov.vn/login", "method": "POST", "has_password": True}],
            "total_links": 60,
            "null_links_ratio": 0.02
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "SAFE")
        self.assertEqual(data["trust_score"], 95)

    def test_11_google_search_snippet_exemption(self):
        """Validates that search engine pages (Google) with gambling query results are exempt from overlay blocking."""
        payload = {
            "url": "https://www.google.com/search?q=c%C3%A1+c%C6%B0%E1%BB%A3c+b%C3%B3ng+%C4%91%C3%A1+t%C3%A0i+x%E1%BB%89u",
            "hostname": "www.google.com",
            "pathname": "/search",
            "title": "cá cược bóng đá tài xỉu - Tìm trên Google",
            "canonical_url": "https://www.google.com/search",
            "has_password_field": False,
            "has_otp_field": False,
            "form_destinations": [],
            "gambling_text_sample": (
                "Kết quả tìm kiếm: Nhà cái uy tín tỷ lệ kèo cá cược bóng đá saba sports pragmatic play nổ hũ tài xỉu. "
                "Top 10 trang cá cược trực tuyến hoàn trả cược cao nhất."
            )
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "SAFE")
        self.assertEqual(data["trust_score"], 95)
        badges = [r["badge"] for r in data["reasons"]]
        # Google.com is now in Trusted Platform whitelist, so it gets TRUSTED_PLATFORM_EXEMPTION
        self.assertIn("TRUSTED_PLATFORM_EXEMPTION", badges)


    def test_12_educational_domain_exemption(self):
        """Validates automatic whitelist for educational institution domains."""
        payload = {
            "url": "https://oj.truongsaoviet.edu.vn/",
            "hostname": "oj.truongsaoviet.edu.vn",
            "pathname": "/",
            "title": "Online Judge - Trường Sao Việt",
            "canonical_url": "https://oj.truongsaoviet.edu.vn/",
            "has_password_field": True,
            "has_otp_field": False,
            "form_destinations": [{"action": "https://oj.truongsaoviet.edu.vn/login", "method": "POST", "has_password": True}],
            "total_links": 40,
            "null_links_ratio": 0.05
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "SAFE")
        self.assertEqual(data["trust_score"], 95)
        badges = [r["badge"] for r in data["reasons"]]
        self.assertIn("EDUCATIONAL_INSTITUTION_EXEMPTION", badges)

    def test_13_educational_exemption_bypasses_all_layers(self):
        """Validates that even a malicious-looking payload on an .edu domain is fully exempted."""
        payload = {
            "url": "https://portal.hcmut.edu.vn/",
            "hostname": "portal.hcmut.edu.vn",
            "pathname": "/",
            "title": "HCMUT Portal",
            "has_password_field": True,
            "has_otp_field": True,
            "favicon_hash": -1123498877,
            "form_destinations": [{"action": "http://103.28.14.55/collect", "method": "POST", "has_password": True}],
            "gambling_text_sample": "Sòng bạc trực tuyến nổ hũ tài xỉu vòng cược hoàn trả cược live casino"
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "SAFE")
        self.assertEqual(data["trust_score"], 95)
        self.assertEqual(data["threat_type"], "NONE")

    def test_14_edu_lookalike_domain_not_exempted(self):
        """Validates that a hostile domain abusing the edu keyword is NOT exempted."""
        payload = {
            "url": "https://x.edu.vn.evil.com/login",
            "hostname": "x.edu.vn.evil.com",
            "pathname": "/login",
            "title": "Vietcombank Login",
            "has_password_field": True,
            "form_destinations": [{"action": "http://103.28.14.55/collect", "method": "POST", "has_password": True}]
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertNotEqual(data["threat_type"], "NONE")


    def test_15_trusted_platform_zalo_exemption(self):
        """Validates the pluggable trusted platform whitelist for Zalo web client."""
        for url in ("https://chat.zalo.me/", "https://zalo.me/pc"):
            payload = {
                "url": url,
                "hostname": url.replace("https://", "").split("/")[0],
                "pathname": "/",
                "title": "Zalo - Nhắn tin nhanh",
                "has_password_field": True,
                "has_otp_field": True,
                "form_destinations": [{"action": "https://chat.zalo.me/api/login", "method": "POST", "has_password": True}],
                "external_asset_ratio": 0.65,
                "null_links_ratio": 0.30,
                "total_links": 120
            }
            res = client.post("/api/v1/inspect/dom", json=payload)
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertEqual(data["verdict"], "SAFE", f"Failed for {url}")
            self.assertEqual(data["trust_score"], 95)
            badges = [r["badge"] for r in data["reasons"]]
            self.assertIn("TRUSTED_PLATFORM_EXEMPTION", badges)

    def test_16_zalo_lookalike_domain_not_exempted(self):
        """Validates that domains abusing the zalo keyword are NOT exempted."""
        payload = {
            "url": "https://zalo.me.login-verify.evil.com/",
            "hostname": "zalo.me.login-verify.evil.com",
            "pathname": "/",
            "title": "Zalo Login",
            "has_password_field": True,
            "form_destinations": [{"action": "http://103.28.14.55/collect", "method": "POST", "has_password": True}]
        }
        res = client.post("/api/v1/inspect/dom", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "DANGER")
        self.assertNotEqual(data["threat_type"], "NONE")


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestAdvancedSecurityPipeline)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
