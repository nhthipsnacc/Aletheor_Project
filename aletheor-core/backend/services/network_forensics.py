from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import tldextract
import re


# Dynamic DNS and disposable domain providers commonly abused by threat actors
SUSPICIOUS_DYNAMIC_DNS_DOMAINS = [
    "duckdns.org", "ngrok.io", "ngrok-free.app", "loca.lt",
    "serveo.net", "pagekite.me", "no-ip.com", "ddns.net",
    "freeddns.org", "zapto.org", "biz.st", "hopto.org"
]

# TLDs heavily correlated with disposable spam/phishing infrastructures
DISPOSABLE_TLDS = [
    "top", "xyz", "click", "rest", "buzz", "gq", "cf", "tk", "ml", "ga",
    "icu", "monster", "cfd", "sbs", "cam", "beauty", "hair", "skin"
]

# High-risk TLDs for institutional domains (government, banking, fintech)
HIGH_RISK_TLDS_FOR_INSTITUTIONS = [
    "bank", "secure", "vpn", "trust", "xyz", "online", "site", "club"
]

# Valid free SSL/TLS issuers (Let's Encrypt, Zerossl) used legitimately by small sites
VALID_FREE_SSL_ISSUERS = [
    "Let's Encrypt", "ZeroSSL", "SSL DIY", "FakeKPI",
    "Buypass Free SSL", "Google Trust Services", "Amazon Trust Services"
]

# Infrastructure patterns indicating suspicious hosting
SUSPICIOUS_HOSTING_PATTERNS = [
    r'(?:\d{1,3}\.){4}\d{1,3}',  # Raw IP address
    r'(?:subdomain\.|\d{1,3}\.){2,}\d{1,3}',  # Multiple subdomains
    r'(?:\.\d{1,3}){3}'  # Multiple dotted quads in subdomain
]
class NetworkForensics:
    """
    Forensics on host infrastructure, dynamic DNS tunneling, and SSL/domain age risks.
    Includes advanced heuristics for zero-day phishing detection modeled after Kaspersky.
    """

    def __init__(self) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)

    def analyze(
        self,
        url: str,
        has_sensitive_fields: bool = False,
        estimated_domain_age_days: Optional[int] = None,
        ssl_issuer: Optional[str] = None,
        is_institutional_domain: bool = False
    ) -> Dict[str, Any]:
        """
        Analyzes host infrastructure risk with advanced heuristics for zero-day phishing detection.
        """
        try:
            parsed = urlparse(url)
            host = (parsed.netloc or parsed.path.split('/')[0]).split(':')[0].strip().lower()
            if not host:
                return {"has_network_risk": False, "penalty": 0, "findings": []}

            ext = self.extractor(host)
            root_domain = f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else host
            tld = ext.suffix.lower() if ext.suffix else ""

            findings: List[Dict[str, str]] = []
            penalty = 0

            # 1. Dynamic DNS & Temporary Tunnel Detection (Original)
            is_dyndns = any(host == dyn or host.endswith(f".{dyn}") for dyn in SUSPICIOUS_DYNAMIC_DNS_DOMAINS)
            if is_dyndns:
                penalty += 60
                findings.append({
                    "badge": "DYNAMIC_DNS_TUNNEL",
                    "detail": (
                        f"Trang web vận hành trên dịch vụ Dynamic DNS / Reverse Tunnel tạm thời ({host}). "
                        f"Kỹ thuật này thường được kẻ tấn công dùng để vượt tường lửa và lẩn trốn điều tra."
                    )
                })

            # 2. High-Risk TLD for Institutional Domains (NEW - Kaspersky inspired)
            if is_institutional_domain and tld in HIGH_RISK_TLDS_FOR_INSTITUTIONS:
                penalty += 75
                findings.append({
                    "badge": "INSTITUTIONAL_HIGH_RISK_TLD",
                    "detail": (
                        f"Tên miền '.{tld}' không được khuyến nghị cho tổ chức tài chính/chính phủ. "
                        f"Thường được sử dụng trong các cuộc tấn công lừa đảo nhắm mục tiêu vào các tổ chức này."
                    )
                })

            # 3. Free SSL Issuer Analysis (NEW - Look for free/anonymous issuers on institutional domains)
            if is_institutional_domain and ssl_issuer and ssl_issuer not in VALID_FREE_SSL_ISSUERS:
                penalty += 40
                findings.append({
                    "badge": "FREE_SSL_ANOMALY",
                    "detail": (
                        f"Miền .{tld} đang sử dụng chứng chỉ SSL từ {ssl_issuer}. "
                        f"Các tổ chức chính thống thường sử dụng chứng chỉ thương mại có trách nhiệm xác thực (RA) cao hơn."
                    )
                })

            # 4. Suspicious Hosting Patterns (NEW - IP address, complex subdomains)
            is_suspicious_ip = bool(re.search(r'(?:\d{1,3}\.){4}\d{1,3}', host))
            is_complex_subdomain = host.count('.') >= 4 or host.startswith('subdomain.')

            if is_suspicious_ip:
                penalty += 50
                findings.append({
                    "badge": "RAW_IP_HOSTING",
                    "detail": (
                        f"Trang web được lưu trữ trực tiếp trên địa chỉ IP {host} thay vì tên miền. "
                        f"Các trang web lừa đảo thường sử dụng lưu trữ IP để tránh nhận diện tên miền và nhanh chóng thay đổi máy chủ."
                    )
                })

            if is_complex_subdomain:
                penalty += 35
                findings.append({
                    "badge": "COMPLEX_SUBDOMAIN_STRUCTURE",
                    "detail": (
                        f"Cấu trúc tên miền phức tạp (nhiều subdomain) ({host}) cho thấy dấu hiệu của "
                        f"cơ sở hạ tầng lẩn trốn hoặc nền tảng lưu trữ chia sẻ với nhiều tên miền bị nghi ngờ."
                    )
                })

            # 5. Disposable TLD combined with Sensitive Input Fields (Original)
            if tld in DISPOSABLE_TLDS and has_sensitive_fields:
                penalty += 45
                findings.append({
                    "badge": "HIGH_RISK_TLD_CREDENTIAL_TRAP",
                    "detail": (
                        f"Tên miền sử dụng phần mở rộng giá rẻ/rủi ro cao (.{tld}) kết hợp thu thập mật khẩu/OTP. "
                        f"Độ rủi ro lừa đảo cao."
                    )
                })

            # 6. Newly Registered Domain (NRD) Anomaly (< 30 days) - Enhanced
            if estimated_domain_age_days is not None:
                if estimated_domain_age_days < 30:
                    if has_sensitive_fields:
                        penalty += 70
                        findings.append({
                            "badge": "NEWLY_REGISTERED_DOMAIN_TRAP",
                            "detail": (
                                f"Tên miền mới được đăng ký ({estimated_domain_age_days} ngày) nhưng đã thiết lập form "
                                f"thu thập mật khẩu/thông tin cá nhân nhạy cảm. "
                                f"Các trang web phishing thường sử dụng tên miền mới để tránh các hệ thống blacklist."
                            )
                        })
                    else:
                        penalty += 25
                        findings.append({
                            "badge": "NEWLY_REGISTERED_DOMAIN",
                            "detail": f"Tên miền mới được khởi tạo gần đây ({estimated_domain_age_days} ngày)."
                        })

            # 7. Domain Age + Institutional Value Proposition (NEW - Enhanced Kaspersky-style)
            if is_institutional_domain and estimated_domain_age_days is not None:
                if estimated_domain_age_days < 180:  # Less than 6 months
                    penalty += 60
                    findings.append({
                        "badge": "INFANT_INSTITUTIONAL_DOMAIN",
                        "detail": (
                            f"Tên miền chính phủ/tài chính chỉ mới ({estimated_domain_age_days} ngày) rất đáng ngờ. "
                            f"Các tổ chức chính thống thường sử dụng tên miền có niên hạn ít nhất 1-2 năm."
                        )
                    })

            # 8. Multi-Level Typosquatting Pattern (NEW - Enhanced domain similarity integration)
            is_multi_level = host.count('.') >= 3
            if is_multi_level:
                penalty += 30
                findings.append({
                    "badge": "MULTI_LEVEL_TYPOSQUATTING",
                    "detail": (
                        f"Cấu trúc subdomain lồng nhau ({host}) cho thấy dấu hiệu của các chiến dịch "
                        f"typosquatting đa tầng được thiết kế để lừa người dùng."
                    )
                })

            return {
                "has_network_risk": len(findings) > 0,
                "is_dyndns": is_dyndns,
                "is_suspicious_ip": is_suspicious_ip,
                "is_multi_level": is_multi_level,
                "penalty": penalty,
                "findings": findings
            }
        except Exception:
            return {"has_network_risk": False, "penalty": 0, "findings": []}
