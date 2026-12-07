"""
### File: backend/services/form_analyzer.py
ALETHEOR AI - Form & Credential Leak Tracker (Tier 2)
Analyzes structural form metadata, destination targets, and credential harvest traps
WITHOUT inspecting or storing user input values (strict compliance with PDPA Malaysia 2010).
"""

from typing import List, Dict, Any, Optional
from urllib.parse import urlparse, urljoin
import tldextract

from config import (
    RAW_IP_REGEX,
    SUSPICIOUS_WEBHOOK_DOMAINS,
    PENALTY_RAW_IP_FORM_ACTION,
    PENALTY_WEBHOOK_EXFILTRATION,
    PENALTY_CROSS_ORIGIN_SENSITIVE_FORM,
)

# Legitimate third-party single-sign-on (SSO) destinations that shouldn't trigger cross-origin alerts
SAFE_OAUTH_PROVIDERS = [
    "accounts.google.com",
    "appleid.apple.com",
    "login.microsoftonline.com",
    "login.live.com",
    "login.yahoo.com",
    "facebook.com",
    "github.com",
    "gitlab.com",
    "auth0.com",
    "okta.com",
    "firebaseapp.com",
    "auth.atlassian.com",
    "sso.slack.com",
    "discord.com/oauth2",
    "accounts.spotify.com",
    "accounts.zoho.com",
    "id.viettel.vn",
    "sso.vnpay.vn",
    "sso.zns.io"
]


class FormAnalyzer:
    def __init__(self) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)

    def _extract_domain(self, url: str) -> str:
        try:
            parsed = urlparse(url)
            host = (parsed.netloc or "").split(':')[0].strip().lower()
            if not host:
                return ""
            if host in ("localhost", "127.0.0.1"):
                return host
            ext = self.extractor(host)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}".lower()
            return host
        except Exception:
            return ""

    def analyze_forms(self, page_url: str, forms: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Evaluates all forms present on the page against credential harvesting patterns.
        """
        page_root_domain = self._extract_domain(page_url)

        findings: List[Dict[str, str]] = []
        total_penalty = 0
        is_critical_danger = False
        has_sensitive_fields = False

        if not forms:
            return {
                "has_forms": False,
                "is_critical_danger": False,
                "has_sensitive_fields": False,
                "penalty": 0,
                "findings": []
            }

        for idx, form in enumerate(forms, 1):
            raw_action = (form.get("action") or "").strip()
            method = (form.get("method") or "GET").upper()
            has_password = bool(form.get("has_password", False))
            has_otp = bool(form.get("has_otp", False))
            sensitive_fields = form.get("sensitive_fields", [])

            form_is_sensitive = has_password or has_otp or len(sensitive_fields) > 0
            if form_is_sensitive:
                has_sensitive_fields = True

            # Resolve relative action URLs against the current page URL
            resolved_action = urljoin(page_url, raw_action) if raw_action else page_url
            action_lower = resolved_action.lower()
            action_root_domain = self._extract_domain(resolved_action)

            # Check 1: Form action submits directly to a Raw IP Address
            if RAW_IP_REGEX.match(resolved_action):
                penalty = PENALTY_RAW_IP_FORM_ACTION
                total_penalty = max(total_penalty, penalty)
                is_critical_danger = True
                findings.append({
                    "badge": "RAW_IP_DESTINATION",
                    "detail": (
                        f"Form thu thập thông tin đang chuyển hướng dữ liệu trực tiếp về địa chỉ IP thô ({resolved_action}). "
                        f"Đây là hành vi kinh điển của các server lừa đảo/C2 phishing."
                    )
                })

            # Check 2: Form action points to known exfiltration webhooks (Telegram/Discord/temporary tunnel)
            for webhook in SUSPICIOUS_WEBHOOK_DOMAINS:
                if webhook in action_lower:
                    penalty = PENALTY_WEBHOOK_EXFILTRATION
                    total_penalty = max(total_penalty, penalty)
                    is_critical_danger = True
                    findings.append({
                        "badge": "WEBHOOK_EXFILTRATION",
                        "detail": (
                            f"Form gửi dữ liệu qua kênh trung gian nguy hiểm ({webhook}). "
                            f"Kẻ tấn công thường sử dụng kênh này để tẩu tán mật khẩu/OTP tức thì."
                        )
                    })
                    break

            # Check 3: Form collects passwords or OTP but submits to an unrelated third-party domain
            if form_is_sensitive and action_root_domain:
                # If page is localhost and action is localhost/relative, allow it
                is_same_origin = (
                    page_root_domain == action_root_domain or
                    (page_root_domain in ("localhost", "127.0.0.1") and action_root_domain in ("localhost", "127.0.0.1"))
                )

                is_sso = any(sso in action_lower for sso in SAFE_OAUTH_PROVIDERS)

                if not is_same_origin and not is_sso:
                    penalty = PENALTY_CROSS_ORIGIN_SENSITIVE_FORM
                    total_penalty = max(total_penalty, penalty)
                    if form_is_sensitive:
                        is_critical_danger = True
                    findings.append({
                        "badge": "UNAUTHORIZED_DATA_SINK",
                        "detail": (
                            f"Ô nhập thông tin nhạy cảm (Mật khẩu/OTP) gửi dữ liệu sang máy chủ lạ "
                            f"'{action_root_domain}', khác hoàn toàn tên miền trang hiện tại '{page_root_domain}'."
                        )
                    })

            # Check 4: Form collecting credentials over unencrypted HTTP
            if form_is_sensitive and resolved_action.startswith("http://") and not resolved_action.startswith("http://localhost"):
                total_penalty = max(total_penalty, 40)
                findings.append({
                    "badge": "INSECURE_HTTP_SUBMIT",
                    "detail": "Form gửi thông tin xác thực qua giao thức HTTP không mã hóa (dễ bị chặn bắt gói tin)."
                })

        return {
            "has_forms": True,
            "is_critical_danger": is_critical_danger,
            "has_sensitive_fields": has_sensitive_fields,
            "penalty": total_penalty,
            "findings": findings
        }
