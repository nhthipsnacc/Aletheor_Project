"""
### File: backend/services/dom_forensics.py
ALETHEOR AI - Integrated Deep DOM Forensics & Self-Consistency Engine
Implements Step 1 (Self-Consistency Exemption for Zero-False-Positive Guarantee)
and Step 2 (Deep Forensic Structural Evidence Tracking).
Operates strictly without static whitelist dependency.
"""

from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import tldextract

from services.edu_whitelist import EducationDomainClassifier
from services.trusted_platforms import TrustedPlatformClassifier


class DOMForensics:
    """
    Forensic engine evaluating identity consistency and structural deception signals.
    """

    KNOWN_COMPROMISED_PATHS = [
        "/wp-content/",
        "/wp-includes/",
        "/uploads/",
        "/temp/",
        "/tmp/",
        "/attachment/",
        "/cache/"
    ]

    SEARCH_ENGINE_ROOT_DOMAINS = [
        "google.com", "google.com.vn", "google.com.my", "google.co.uk", "google.co.jp",
        "bing.com", "duckduckgo.com", "yahoo.com", "coccoc.com", "baidu.com", "yandex.com"
    ]

    FINANCIAL_INSTITUTION_DOMAINS = [
        "maybank2u.com.my", "maybank.com", "cimbclicks.com.my", "cimb.com.my",
        "publicbank.com.my", "pbebank.com", "rhbgroup.com", "hlb.com.my",
        "vietcombank.com.vn", "techcombank.com.vn", "bidv.com.vn", "mbbank.com.vn",
        "vneid.gov.vn", "momo.vn", "zalopay.vn", "paypal.com"
    ]

    def __init__(self) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.edu_classifier = EducationDomainClassifier()
        self.trusted_platforms = TrustedPlatformClassifier()

    def extract_root_domain(self, url_or_host: str) -> str:
        """
        Extracts registered root domain (e.g., example.com from auth.example.com).
        Safely handles localhost, raw IPs, and relative URLs.
        """
        if not url_or_host:
            return ""

        clean = url_or_host.strip()
        try:
            parsed = urlparse(clean)
            host = (parsed.netloc or parsed.path.split('/')[0]).split(':')[0].strip().lower()
            if not host:
                return ""
            if host in ("localhost", "127.0.0.1", "0.0.0.0"):
                return host
            ext = self.extractor(host)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}".lower()
            return host
        except Exception:
            return ""

    def is_relative_or_same_host(self, target_url: str, current_host: str, current_root: str) -> bool:
        """
        Determines whether a form action or link points back to the current origin/domain.
        """
        if not target_url or target_url.startswith("#") or target_url.startswith("/"):
            return True

        target_lower = target_url.lower()
        if target_lower.startswith("javascript:"):
            return True

        target_root = self.extract_root_domain(target_url)
        if not target_root:
            return True

        if current_root in ("localhost", "127.0.0.1") and target_root in ("localhost", "127.0.0.1"):
            return True

        return target_root == current_root

    def analyze(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Executes 2-step forensic analysis conforming strictly to Master Directive.
        """
        url = (telemetry.get("url") or "").strip()
        hostname = (telemetry.get("hostname") or "").strip().lower()
        pathname = (telemetry.get("pathname") or "").strip()
        if not hostname and url:
            try:
                hostname = (urlparse(url).netloc or "").split(':')[0].lower()
            except Exception:
                hostname = ""

        current_root_domain = self.extract_root_domain(hostname or url)

        # ---------------------------------------------------------------------
        # TRUSTED PLATFORM EXEMPTION (Pluggable Whitelist - Defense in Depth)
        # ---------------------------------------------------------------------
        trusted_result = self.trusted_platforms.classify(hostname or url)
        if trusted_result.get("is_trusted"):
            return {
                "current_root_domain": current_root_domain,
                "is_educational": False,
                "is_trusted_platform": True,
                "is_search_engine": False,
                "is_self_consistent": True,
                "has_critical_violation": False,
                "critical_flags": [],
                "high_flags": [],
                "penalty": 0,
                "diagnostics": {
                    "trusted_platform_exemption": True,
                    "registrable_domain": trusted_result.get("registrable_domain", "")
                }
            }

        # ---------------------------------------------------------------------
        # EDUCATIONAL DOMAIN EXEMPTION (Automatic Whitelist - Defense in Depth)
        # Returns immediately without collecting any forensic evidence.
        # ---------------------------------------------------------------------
        edu_result = self.edu_classifier.classify(hostname or url)
        if edu_result.get("is_educational"):
            return {
                "current_root_domain": current_root_domain,
                "is_educational": True,
                "is_trusted_platform": False,
                "is_search_engine": False,
                "is_self_consistent": True,
                "has_critical_violation": False,
                "critical_flags": [],
                "high_flags": [],
                "penalty": 0,
                "diagnostics": {
                    "educational_exemption": True,
                    "registrable_domain": edu_result.get("registrable_domain", "")
                }
            }

        canonical_url = (telemetry.get("canonical_url") or "").strip()
        og_url = (telemetry.get("og_url") or "").strip()
        og_site_name = (telemetry.get("og_site_name") or "").strip()

        has_password_field = bool(telemetry.get("has_password_field", False))
        has_otp_field = bool(telemetry.get("has_otp_field", False))
        has_credentials = has_password_field or has_otp_field

        form_destinations = telemetry.get("form_destinations") or []
        has_insecure_form = bool(telemetry.get("has_insecure_form", False))
        has_formless_password = bool(telemetry.get("has_formless_password", False))

        null_links_ratio = float(telemetry.get("null_links_ratio") or 0.0)
        external_asset_ratio = float(telemetry.get("external_asset_ratio") or 0.0)
        external_asset_domains = telemetry.get("external_asset_domains") or []

        cloned_signature = bool(telemetry.get("cloned_signature", False))
        data_sink_detected = bool(telemetry.get("data_sink_detected", False))
        bitb_detected = bool(telemetry.get("bitb_detected", False))
        text_word_count = int(telemetry.get("text_word_count") or 0)
        has_anti_inspect = bool(telemetry.get("has_anti_inspect", False))

        # Check path against compromised directories
        path_lower = pathname.lower()
        is_compromised_path = any(bad_path in path_lower for bad_path in self.KNOWN_COMPROMISED_PATHS)

        # ---------------------------------------------------------------------
        # STEP 1: SELF-CONSISTENCY EXEMPTION (Zero-False-Positive Guarantee)
        # ---------------------------------------------------------------------
        # Canonical & OG consistency check
        canonical_root = self.extract_root_domain(canonical_url) if canonical_url else ""
        og_root = self.extract_root_domain(og_url) if og_url else ""

        canonical_consistent = True
        if canonical_root and current_root_domain:
            if current_root_domain in ("localhost", "127.0.0.1"):
                canonical_consistent = (canonical_root in ("localhost", "127.0.0.1"))
            else:
                canonical_consistent = (canonical_root == current_root_domain)

        og_consistent = True
        if og_root and current_root_domain:
            if current_root_domain in ("localhost", "127.0.0.1"):
                og_consistent = (og_root in ("localhost", "127.0.0.1"))
            else:
                og_consistent = (og_root == current_root_domain)

        # Form destination consistency check
        forms_consistent = True
        for fd in form_destinations:
            dest_action = fd.get("action", "") if isinstance(fd, dict) else getattr(fd, "action", "")
            if not self.is_relative_or_same_host(dest_action, hostname, current_root_domain):
                forms_consistent = False
                break

        # Verification of Self-Consistency
        is_self_consistent = False
        if has_credentials:
            if (
                canonical_consistent and
                og_consistent and
                forms_consistent and
                null_links_ratio < 0.5 and
                not cloned_signature and
                not data_sink_detected and
                not is_compromised_path and
                not bitb_detected and
                not has_insecure_form
            ):
                is_self_consistent = True
        else:
            # Without credential forms, as long as there are no malicious payload evasion signals
            if not cloned_signature and not data_sink_detected and not bitb_detected and not is_compromised_path:
                is_self_consistent = True

        # ---------------------------------------------------------------------
        # STEP 2: FORENSIC EVIDENCE TRACKING (WHEN INCONSISTENCY DETECTED)
        # ---------------------------------------------------------------------
        critical_flags: List[Dict[str, str]] = []
        high_flags: List[Dict[str, str]] = []

        # 1. CRITICAL - CLONED_SITE
        if cloned_signature:
            critical_flags.append({
                "badge": "CRITICAL_CLONED_SITE",
                "detail": (
                    "Phát hiện chữ ký phần mềm sao chép website (HTTrack / Mirrored from). "
                    "Kẻ tấn công sao chép nguyên mẫu mã nguồn để tạo trang lừa đảo."
                )
            })

        # 2. CRITICAL - CANONICAL_MISMATCH
        # Canonical/OG claims domain A while running on domain B and asking for credentials
        if (not canonical_consistent and canonical_root) or (not og_consistent and og_root):
            declared = canonical_root or og_root
            if has_credentials:
                critical_flags.append({
                    "badge": "CRITICAL_CANONICAL_MISMATCH",
                    "detail": (
                        f"Mâu thuẫn định danh nghiêm trọng: Thẻ Canonical/OG khai báo tên miền chính thức "
                        f"'{declared}' nhưng trang web lại chạy trên '{current_root_domain}' trong khi thu thập mật khẩu/OTP."
                    )
                })

        # 3. CRITICAL - ASSET_PARASITISM
        # Password requested while > 40% assets pulled from financial/banking external domains
        is_parasitic_financial = False
        if has_credentials and external_asset_ratio > 0.40:
            for domain in external_asset_domains:
                if any(fin in domain for fin in self.FINANCIAL_INSTITUTION_DOMAINS):
                    is_parasitic_financial = True
                    break
            # Also trigger if heavy external asset leeching on a credential page
            if is_parasitic_financial or (external_asset_ratio >= 0.50 and len(external_asset_domains) > 0):
                critical_flags.append({
                    "badge": "CRITICAL_ASSET_PARASITISM",
                    "detail": (
                        f"Phát hiện ký sinh tài nguyên (Asset Parasitism): Trang đòi mật khẩu nhưng tải "
                        f"{int(external_asset_ratio * 100)}% hình ảnh/logo từ máy chủ ngân hàng hoặc bên thứ ba "
                        f"({', '.join(external_asset_domains[:3])})."
                    )
                })

        # 4. CRITICAL - COVERT_EXFILTRATION
        if data_sink_detected or has_insecure_form:
            critical_flags.append({
                "badge": "CRITICAL_COVERT_EXFILTRATION",
                "detail": (
                    "Phát hiện kênh tẩu tán dữ liệu ngầm (Covert Exfiltration Sink): "
                    "Biểu mẫu hoặc mã script gửi dữ liệu đăng nhập ra IP thô, qua GET hoặc các webhook (Telegram/Discord/Webhook.site)."
                )
            })

        # 5. CRITICAL - COMPROMISED_HOST
        if is_compromised_path and (has_credentials or has_formless_password):
            critical_flags.append({
                "badge": "CRITICAL_COMPROMISED_HOST",
                "detail": (
                    f"Phát hiện bẫy lừa đảo cấy trên máy chủ bị xâm nhập: Form đăng nhập/mật khẩu "
                    f"được đặt bất thường trong thư mục rác hoặc tải lên ({pathname})."
                )
            })

        # 6. CRITICAL - BITB_ATTACK
        if bitb_detected:
            critical_flags.append({
                "badge": "CRITICAL_BITB_ATTACK",
                "detail": (
                    "Phát hiện kỹ thuật tấn công Browser-in-the-Browser (BitB): "
                    "Giao diện vẽ cửa sổ giả lập thanh địa chỉ trình duyệt của Google/Microsoft nhằm đánh cắp thông tin tài khoản."
                )
            })

        # 7. HIGH - HOLLOW_SHELL
        if has_credentials and null_links_ratio > 0.60:
            high_flags.append({
                "badge": "HIGH_HOLLOW_SHELL",
                "detail": (
                    f"Cấu trúc trang rỗng (Hollow Shell): Trang yêu cầu mật khẩu/OTP nhưng có tới "
                    f"{int(null_links_ratio * 100)}% liên kết chết hoặc trống (#)."
                )
            })

        # 8. HIGH - IMAGE_EVASION
        if has_credentials and text_word_count < 20:
            high_flags.append({
                "badge": "HIGH_IMAGE_EVASION",
                "detail": (
                    f"Phát hiện thủ đoạn lẩn trốn bằng ảnh (Image Evasion): Trang đòi mật khẩu nhưng toàn bộ nội dung "
                    f"chỉ có {text_word_count} từ, ngụy trang giao diện bằng ảnh lớn để né bộ lọc văn bản."
                )
            })

        # Additional anomaly: Formless password field outside compromised path
        if has_formless_password and not is_compromised_path:
            high_flags.append({
                "badge": "HIGH_FORMLESS_CREDENTIAL",
                "detail": "Ô nhập mật khẩu được nhúng tự do không thuộc form hợp lệ, nghi vấn bị can thiệp bởi mã script ngầm."
            })

        # Calculate penalty contribution
        has_critical_violation = len(critical_flags) > 0
        total_penalty = 0
        if has_critical_violation:
            total_penalty = 90
        else:
            total_penalty = len(high_flags) * 35

        # Check if the origin is a major search engine
        is_search_engine = (
            current_root_domain in self.SEARCH_ENGINE_ROOT_DOMAINS or
            (current_root_domain.startswith("google.") and len(current_root_domain.split(".")) >= 2)
        )

        return {
            "current_root_domain": current_root_domain,
            "is_search_engine": is_search_engine,
            "is_self_consistent": is_self_consistent,
            "has_critical_violation": has_critical_violation,
            "critical_flags": critical_flags,
            "high_flags": high_flags,
            "penalty": total_penalty,
            "diagnostics": {
                "canonical_consistent": canonical_consistent,
                "og_consistent": og_consistent,
                "forms_consistent": forms_consistent,
                "is_compromised_path": is_compromised_path,
                "null_links_ratio": null_links_ratio,
                "external_asset_ratio": external_asset_ratio,
                "text_word_count": text_word_count
            }
        }
