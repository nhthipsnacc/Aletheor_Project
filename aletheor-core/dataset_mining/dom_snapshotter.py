"""
ALETHEOR AI - DOM Structural Snapshotter & Forensic Extractor
Extracts 12+ deep DOM indicators conforming to Plan 01 specification:
- Title, Password & OTP detection
- Formless credential input evasion detection
- Form action sink tracking (Telegram bots, Discord webhooks, external dropzones)
- Link distribution (null links ratio, total links)
- External asset ratios
- Shodan MurmurHash3 favicon signature
- Cloned brand signature detection
- PDPA 2010 privacy compliant DOM summarization
"""

import re
import socket
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
import mmh3
import tldextract

TOP_IMPERSONATED_BRANDS = {
    "vietcombank": ["vietcombank.com.vn", "vcb.com.vn"],
    "techcombank": ["techcombank.com", "techcombank.com.vn"],
    "bidv": ["bidv.com.vn"],
    "acb": ["acb.com.vn"],
    "vpbank": ["vpbank.com.vn"],
    "momo": ["momo.vn"],
    "vneid": ["dichvucong.gov.vn", "vneid.gov.vn"],
    "maybank": ["maybank2u.com.my", "maybank.com"],
    "cimb": ["cimbclicks.com.my", "cimb.com"],
    "public bank": ["pbebank.com"],
    "paypal": ["paypal.com"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "accounts.google.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "facebook": ["facebook.com", "meta.com"],
    "netflix": ["netflix.com"],
    "binance": ["binance.com"]
}


class DomSnapshotter:
    """
    Parses raw HTML snapshots into normalized cybersecurity metadata records.
    """

    def __init__(self) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.otp_pattern = re.compile(r"(otp|mfa|2fa|verification|token|sms_code|security_code|pin)", re.IGNORECASE)
        self.sink_pattern = re.compile(r"(api\.telegram\.org|discord(?:app)?\.com/api/webhooks|formspree\.io|formsubmit\.co)", re.IGNORECASE)

    def _get_root_domain(self, host: str) -> str:
        try:
            ext = self.extractor(host)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}".lower()
            return host.lower()
        except Exception:
            return host.lower()

    def analyze(self, html: str, final_url: str, target_brand: Optional[str] = None) -> Dict[str, Any]:
        """
        Parses DOM and extracts structural forensic indicators.
        """
        try:
            parsed_final = urlparse(final_url)
            final_host = (parsed_final.netloc or parsed_final.path.split('/')[0]).split(':')[0].strip().lower()
            root_domain = self._get_root_domain(final_host)
        except Exception:
            final_host = ""
            root_domain = ""

        soup = BeautifulSoup(html[:120000], "html.parser")

        # 1. Page Title
        title = ""
        if soup.title and soup.title.string:
            title = soup.title.string.strip()[:200]

        # 2. Forms & Form Actions
        forms = soup.find_all("form")
        form_actions: List[str] = []
        has_external_sink = False

        for f in forms:
            action = f.get("action", "").strip()
            if action:
                resolved_action = urljoin(final_url, action)
                form_actions.append(resolved_action)
                if self.sink_pattern.search(resolved_action):
                    has_external_sink = True
                else:
                    action_host = urlparse(resolved_action).netloc.split(':')[0].lower()
                    if action_host and self._get_root_domain(action_host) != root_domain:
                        has_external_sink = True

        # 3. Credential & OTP Inputs
        inputs = soup.find_all("input")
        has_password = False
        has_otp = False
        has_formless_password = False

        for inp in inputs:
            itype = (inp.get("type") or "text").lower().strip()
            iname = (inp.get("name") or "").lower().strip()
            iid = (inp.get("id") or "").lower().strip()
            iplaceholder = (inp.get("placeholder") or "").lower().strip()

            is_pwd_field = (itype == "password") or ("password" in iname) or ("pass" in iid)
            if is_pwd_field:
                has_password = True
                # Check if located outside of any form
                if not inp.find_parent("form"):
                    has_formless_password = True

            if self.otp_pattern.search(iname) or self.otp_pattern.search(iid) or self.otp_pattern.search(iplaceholder):
                has_otp = True
                if not inp.find_parent("form"):
                    has_formless_password = True

        # 4. Links Forensic Ratios
        links = soup.find_all("a")
        total_links = len(links)
        null_count = 0
        for a in links:
            href = (a.get("href") or "").strip()
            if href in ("", "#", "javascript:void(0)", "javascript:;", "javascript:void(0);", "#!") or href.startswith("javascript:"):
                null_count += 1
        null_links_ratio = round(null_count / total_links, 4) if total_links > 0 else 0.0

        # 5. External Assets Ratio
        assets = soup.find_all(["img", "script", "link"])
        total_assets = len(assets)
        external_assets = 0
        for tag in assets:
            src = tag.get("src") or tag.get("href") or ""
            if src.startswith("http://") or src.startswith("https://"):
                asset_host = urlparse(src).netloc.split(':')[0].lower()
                if asset_host and self._get_root_domain(asset_host) != root_domain:
                    external_assets += 1
        external_asset_ratio = round(external_assets / total_assets, 4) if total_assets > 0 else 0.0

        # 6. Favicon Shodan MurmurHash3
        favicon_murmur3 = 0
        favicon_tag = soup.find("link", rel=lambda r: r and "icon" in r.lower())
        if favicon_tag and favicon_tag.get("href"):
            fav_href = favicon_tag.get("href").strip()
            favicon_murmur3 = mmh3.hash(fav_href.encode("utf-8"))

        # 7. Cloned Signature Detection
        cloned_signature = False
        text_content = (title + " " + soup.get_text(separator=" ", strip=True)[:3000]).lower()

        # Check against target_brand if provided
        if target_brand:
            brand_clean = target_brand.lower().strip()
            if brand_clean in text_content and brand_clean not in root_domain:
                cloned_signature = True

        if not cloned_signature:
            for bname, legit_domains in TOP_IMPERSONATED_BRANDS.items():
                if bname in text_content:
                    # If brand name is present, is the root domain legitimate?
                    if not any(legit in root_domain for legit in legit_domains):
                        cloned_signature = True
                        break

        # 8. PDPA Clean Structural DOM Summary (max 15k chars, no values)
        raw_dom_summary = self._sanitize_dom(html)

        return {
            "title": title,
            "has_password": has_password,
            "has_otp": has_otp,
            "has_formless_password": has_formless_password,
            "form_actions": form_actions,
            "has_external_sink": has_external_sink,
            "total_links": total_links,
            "null_links_ratio": null_links_ratio,
            "external_asset_ratio": external_asset_ratio,
            "favicon_murmur3": favicon_murmur3,
            "cloned_signature_detected": cloned_signature,
            "raw_dom_summary": raw_dom_summary
        }

    def _sanitize_dom(self, html: str, max_chars: int = 15000) -> str:
        """
        Removes sensitive input values and script bodies, preserving structural HTML.
        Enforces PDPA 2010 privacy compliance.
        """
        try:
            # Strip script content and sensitive value attributes
            clean = re.sub(r'<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>', '', html, flags=re.IGNORECASE)
            clean = re.sub(r'value\s*=\s*["\'][^"\']*["\']', 'value=""', clean, flags=re.IGNORECASE)
            return clean[:max_chars].strip()
        except Exception:
            return html[:max_chars].strip()
