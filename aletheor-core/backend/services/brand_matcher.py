"""
### File: backend/services/brand_matcher.py
ALETHEOR AI - Context-Aware Dynamic Brand Safety Engine (Tier 1)
Evaluates brand references with pure situational heuristics (no hardcoded media whitelists).
Distinguishes between legitimate informational mentions (App stores, news, blogs, searches)
and genuine phishing attacks (domain typosquatting, credential harvesting traps).
"""

from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import tldextract

from config import (
    BRAND_WHITELIST,
    PORTAL_LOGIN_TITLES,
    PENALTY_CREDENTIAL_TRAP,
    PENALTY_DOMAIN_TYPOSQUATTING,
)


class BrandMatcher:
    def __init__(self) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)

    def extract_domains(self, url: str) -> Dict[str, str]:
        """
        Extracts both full hostname and registered root domain safely.
        """
        try:
            parsed = urlparse(url)
            netloc = parsed.netloc or parsed.path.split('/')[0]
            host = netloc.split(':')[0].strip().lower()

            if not host:
                return {"host": "unknown", "root_domain": "unknown", "subdomain": ""}

            if host in ("localhost", "127.0.0.1", "0.0.0.0"):
                return {"host": host, "root_domain": host, "subdomain": ""}

            ext = self.extractor(host)
            root = f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else host
            return {"host": host, "root_domain": root, "subdomain": ext.subdomain.lower()}
        except Exception:
            return {"host": "unknown", "root_domain": "unknown", "subdomain": ""}

    def inspect(
        self,
        url: str,
        title: str,
        text_snippet: str,
        has_sensitive_fields: bool = False,
        form_findings: Optional[List[Dict[str, str]]] = None
    ) -> Dict[str, Any]:
        """
        Inspects page context using universal threat heuristics.
        Zero dependency on static media/news whitelists.
        """
        domain_info = self.extract_domains(url)
        root_domain = domain_info["root_domain"]
        full_host = domain_info["host"]

        content_to_check = f"{title} {text_snippet}".lower()
        title_lower = title.lower()

        for brand in BRAND_WHITELIST:
            brand_name = brand["name"]
            keywords = brand["keywords"]
            official_domains = [d.lower() for d in brand["official_domains"]]

            # Check if this brand is referenced in host, title or content
            matched_keyword = None
            for kw in keywords:
                if kw in full_host or kw in content_to_check:
                    matched_keyword = kw
                    break

            if not matched_keyword:
                continue

            # Case 1: Official Authorized Brand Domain
            is_official = any(
                root_domain == off_domain or root_domain.endswith(f".{off_domain}")
                for off_domain in official_domains
            )

            if is_official:
                return {
                    "matched_brand": brand_name,
                    "is_impersonation": False,
                    "is_legitimate": True,
                    "root_domain": root_domain,
                    "penalty": 0,
                    "badge": "OFFICIAL_BRAND",
                    "detail": f"Trang web chính thức được xác thực của {brand_name} ({root_domain})."
                }

            # Case 2: Domain Typosquatting / Subdomain Spoofing
            # The attacker explicitly places the brand's name inside the hostname/subdomain (e.g., vietcombank-login.xyz)
            brand_in_hostname = any(kw in full_host for kw in keywords if len(kw) >= 4)
            if brand_in_hostname and not is_official:
                return {
                    "matched_brand": brand_name,
                    "is_impersonation": True,
                    "is_legitimate": False,
                    "root_domain": root_domain,
                    "penalty": PENALTY_DOMAIN_TYPOSQUATTING,
                    "badge": "DOMAIN_SPOOFING",
                    "detail": (
                        f"Phát hiện thủ đoạn lừa đảo giả mạo tên miền! Tên miền '{full_host}' chứa từ khóa "
                        f"của {brand_name} nhưng máy chủ không thuộc quyền quản lý của đơn vị chính thức "
                        f"({', '.join(official_domains[:2])})."
                    )
                }

            # Case 3: Informational / Third-party Mention (App Stores, News, Reviews, Search Engines)
            # Universal Rule: If the page does NOT collect passwords or OTPs, it CANNOT steal credentials.
            if not has_sensitive_fields:
                return {
                    "matched_brand": brand_name,
                    "is_impersonation": False,
                    "is_legitimate": False,
                    "root_domain": root_domain,
                    "penalty": 0,
                    "badge": "INFORMATIONAL_CONTENT",
                    "detail": (
                        f"Trang web đề cập đến thương hiệu {brand_name} nhưng không chứa bất kỳ ô nhập mật khẩu "
                        f"hay mã OTP nào. Xác nhận an toàn đối với dữ liệu cá nhân."
                    )
                }

            # Case 4: Active Credential Harvesting Trap (Password / OTP field exists on unofficial site)
            # Differentiate between a fake bank login portal vs a normal website having its own user login
            has_form_anomaly = bool(form_findings and len(form_findings) > 0)
            is_claiming_banking_portal = any(pt in title_lower for pt in PORTAL_LOGIN_TITLES) or (matched_keyword in title_lower and any(w in title_lower for w in ["login", "đăng nhập", "xác thực", "otp", "smart banking"]))

            if has_form_anomaly or is_claiming_banking_portal:
                return {
                    "matched_brand": brand_name,
                    "is_impersonation": True,
                    "is_legitimate": False,
                    "root_domain": root_domain,
                    "penalty": PENALTY_CREDENTIAL_TRAP,
                    "badge": "BRAND_CREDENTIAL_TRAP",
                    "detail": (
                        f"Phát hiện bẫy đánh cắp tài khoản! Trang web thu thập mật khẩu/mã OTP dưới danh nghĩa "
                        f"{brand_name} trên tên miền không được ủy quyền '{root_domain}'."
                    )
                }

            # If it's a regular site with its own login that merely mentions the brand (e.g., e-commerce payment note)
            return {
                "matched_brand": brand_name,
                "is_impersonation": False,
                "is_legitimate": False,
                "root_domain": root_domain,
                "penalty": 0,
                "badge": "NEUTRAL_CONTEXT",
                "detail": f"Nội dung nhắc đến {brand_name} trong ngữ cảnh giao dịch thông thường."
            }

        # No brand referenced in database
        return {
            "matched_brand": None,
            "is_impersonation": False,
            "is_legitimate": False,
            "root_domain": root_domain,
            "penalty": 0,
            "badge": "NEUTRAL_DOMAIN",
            "detail": f"Tên miền '{root_domain}' không nằm trong diện đối soát ngân hàng trọng điểm."
        }
