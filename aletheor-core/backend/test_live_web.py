"""
### File: backend/test_live_web.py
ALETHEOR AI - Real-World Live Web Forensics & Threat Inspector
Fetches actual, live websites from the internet, extracts DOM structural telemetry
(title, forms, canonical, favicon, text snippet, links) strictly preserving PDPA rules,
and sends them to the local Aletheor AI engine (http://127.0.0.1:8000/api/v1/inspect/dom).

Usage:
  # Run on built-in suite of real-world websites:
  python test_live_web.py

  # Test any specific live URL on the internet:
  python test_live_web.py <URL>
"""

import sys
import re
import json
import urllib.parse
from html.parser import HTMLParser
from typing import Dict, Any, List, Optional
import requests

# Ensure Windows stdout prints UTF-8 safely
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

API_ENDPOINT = "http://127.0.0.1:8000/api/v1/inspect/dom"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"


class DOMStructureExtractor(HTMLParser):
    """
    Parses real-world HTML to extract structural telemetry identical to extension/content.js.
    STRICTLY PDPA 2010 COMPLIANT: Never extracts or touches input values.
    """

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.title = ""
        self._in_title = False
        self.canonical_url = ""
        self.og_url = ""
        self.og_site_name = ""
        self.favicon_url = ""
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None
        self.has_password_field = False
        self.has_otp_field = False
        self.has_formless_password = False
        self.total_links = 0
        self.null_links_count = 0
        self.external_assets_count = 0
        self.text_chunks: List[str] = []
        self._skip_text_tags = {"script", "style", "noscript", "svg"}
        self._current_tag = ""

        parsed = urllib.parse.urlparse(base_url)
        self.base_host = (parsed.netloc or "").split(":")[0].lower()

    def handle_starttag(self, tag: str, attrs: List[tuple]):
        self._current_tag = tag.lower()
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        if tag == "title":
            self._in_title = True

        elif tag == "link":
            rel = attr_dict.get("rel", "").lower()
            href = attr_dict.get("href", "")
            if "canonical" in rel and href:
                self.canonical_url = urllib.parse.urljoin(self.base_url, href)
            if ("icon" in rel or "shortcut icon" in rel) and href and not self.favicon_url:
                self.favicon_url = urllib.parse.urljoin(self.base_url, href)

        elif tag == "meta":
            prop = attr_dict.get("property", "").lower() or attr_dict.get("name", "").lower()
            content = attr_dict.get("content", "")
            if prop == "og:url" and content:
                self.og_url = urllib.parse.urljoin(self.base_url, content)
            elif prop == "og:site_name" and content:
                self.og_site_name = content

        elif tag == "form":
            action = attr_dict.get("action", "")
            resolved_action = urllib.parse.urljoin(self.base_url, action) if action else self.base_url
            self._current_form = {
                "action": resolved_action,
                "method": attr_dict.get("method", "GET").upper(),
                "has_password": False,
                "has_otp": False,
                "sensitive_fields": []
            }

        elif tag == "input":
            itype = attr_dict.get("type", "text").lower()
            iname = attr_dict.get("name", "").lower()
            iid = attr_dict.get("id", "").lower()
            iplaceholder = attr_dict.get("placeholder", "").lower()

            if itype == "password":
                self.has_password_field = True
                if self._current_form is not None:
                    self._current_form["has_password"] = True
                    self._current_form["sensitive_fields"].append("password")
                else:
                    self.has_formless_password = True

            combined_str = f"{iname} {iid} {iplaceholder}"
            if re.search(r"\b(otp|pin|tac|cccd|smart_otp|cvv)\b", combined_str):
                self.has_otp_field = True
                if self._current_form is not None:
                    self._current_form["has_otp"] = True
                    self._current_form["sensitive_fields"].append("otp")

        elif tag == "a":
            self.total_links += 1
            href = attr_dict.get("href", "").strip()
            if not href or href == "#" or href.startswith("#") or href.startswith("javascript:"):
                self.null_links_count += 1

        elif tag in ("img", "script"):
            src = attr_dict.get("src", "").strip()
            if src.startswith("http://") or src.startswith("https://"):
                src_host = urllib.parse.urlparse(src).netloc.split(":")[0].lower()
                if src_host and src_host != self.base_host:
                    self.external_assets_count += 1

    def handle_endtag(self, tag: str):
        if tag.lower() == "title":
            self._in_title = False
        elif tag.lower() == "form":
            if self._current_form is not None:
                self.forms.append(self._current_form)
                self._current_form = None
        self._current_tag = ""

    def handle_data(self, data: str):
        text = data.strip()
        if self._in_title:
            self.title += " " + text
        elif self._current_tag not in self._skip_text_tags and text:
            self.text_chunks.append(text)


def extract_live_telemetry(url: str) -> Optional[Dict[str, Any]]:
    """
    Fetches real webpage over HTTPS and constructs standard DomInspectionRequest payload.
    """
    clean_url = url.strip()
    if not clean_url.startswith("http://") and not clean_url.startswith("https://"):
        clean_url = "https://" + clean_url

    parsed = urllib.parse.urlparse(clean_url)
    hostname = (parsed.netloc or "").split(":")[0].lower()
    pathname = parsed.path or "/"

    print(f"[*] Đang kết nối và tải mã nguồn thực tế từ: {clean_url}")
    try:
        resp = requests.get(
            clean_url,
            headers={"User-Agent": USER_AGENT, "Accept-Language": "vi,en-US;q=0.9,en;q=0.8"},
            timeout=10,
            verify=True
        )
        final_url = resp.url
        html_content = resp.text
    except Exception as e:
        print(f"[!] Không thể kết nối tới {clean_url}: {e}")
        return None

    parser = DOMStructureExtractor(final_url)
    try:
        parser.feed(html_content)
    except Exception:
        pass

    full_text = " ".join(parser.text_chunks)
    null_ratio = round(parser.null_links_count / parser.total_links, 3) if parser.total_links > 0 else 0.0

    form_destinations = [
        {"action": f["action"], "method": f["method"], "has_password": f["has_password"]}
        for f in parser.forms
    ]

    payload = {
        "url": final_url,
        "hostname": hostname,
        "pathname": pathname,
        "protocol": parsed.scheme + ":",
        "title": parser.title.strip(),
        "canonical_url": parser.canonical_url,
        "og_url": parser.og_url,
        "og_site_name": parser.og_site_name,
        "favicon_url": parser.favicon_url,
        "has_password_field": parser.has_password_field,
        "has_otp_field": parser.has_otp_field,
        "has_formless_password": parser.has_formless_password,
        "form_destinations": form_destinations,
        "total_links": parser.total_links,
        "null_links_ratio": null_ratio,
        "text_word_count": len(full_text.split()),
        "gambling_text_sample": full_text[:3000],
        "text_snippet": full_text[:500]
    }
    return payload


def inspect_live_url(url: str):
    """Fetches real URL and evaluates it against local Aletheor AI engine."""
    payload = extract_live_telemetry(url)
    if not payload:
        return

    print(f"[*] Tiêu đề trang: '{payload['title'][:60]}...'")
    print(f"[*] Thu thập: {payload['total_links']} liên kết | {len(payload['form_destinations'])} form | Có mật khẩu: {payload['has_password_field']}")
    print(f"[*] Đang gửi payload phân tích về Aletheor Core Engine (Port 8000)...")

    try:
        res = requests.post(API_ENDPOINT, json=payload, timeout=5)
        if res.status_code != 200:
            print(f"[!] Server trả về mã lỗi: {res.status_code} - {res.text}")
            return

        data = res.json()
        verdict = data.get("verdict", "UNKNOWN")
        trust_score = data.get("trust_score", 0)
        threat_type = data.get("threat_type", "NONE")
        reasons = data.get("reasons", [])
        action = data.get("recommended_action", "")

        color = "\033[92m" if verdict == "SAFE" else ("\033[91m" if verdict == "DANGER" else "\033[93m")
        reset = "\033[0m"

        print("-" * 75)
        print(f" KẾT QUẢ GIÁM ĐỊNH AN NINH: {color}{verdict} (Trust Score: {trust_score}/100){reset}")
        print(f" Loại rủi ro: {threat_type}")
        print(f" Khuyến nghị: {action}")
        print(" Chi tiết các lý do giải thích (Explainable AI Reasons):")
        for r in reasons:
            print(f"   [•] [{r.get('badge')}] {r.get('detail')}")
        print("-" * 75)
        print()

    except Exception as e:
        print(f"[!] Lỗi khi gọi API Aletheor Core: {e}")


# Real-world target websites for verification across categories
REAL_WORLD_BENCHMARK_SITES = [
    # 1. Official Legitimate Banking & Fintech
    "https://www.vietcombank.com.vn",
    "https://www.maybank2u.com.my",
    "https://techcombank.com",
    # 2. Official Government Portals
    "https://dichvucong.gov.vn",
    "https://vneid.gov.vn",
    # 3. Legitimate E-Commerce / Business
    "https://zalora.com.my",
    "https://shopee.vn",
    # 4. Search Engine Page
    "https://www.google.com/search?q=c%C3%A1+c%C6%B0%E1%BB%A3c+b%C3%B3ng+%C4%91%C3%A1",
    # 5. Live / Popular Online Gambling Mirrors
    "https://shbet0.com",
    "https://789bet.run",
    "https://kubet88.win",
    "https://f8bet.top"
]


if __name__ == "__main__":
    if len(sys.argv) > 1:
        target_url = sys.argv[1]
        print(f"===========================================================================")
        print(f"  ALETHEOR AI - KIỂM TRA TRANG WEB THỰC TẾ: {target_url}")
        print(f"===========================================================================\n")
        inspect_live_url(target_url)
    else:
        print(f"===========================================================================")
        print(f"  ALETHEOR AI - BỘ KIỂM TRA WEB THẬT TRÊN INTERNET (LIVE WEB AUDIT)")
        print(f"===========================================================================\n")
        for site in REAL_WORLD_BENCHMARK_SITES:
            inspect_live_url(site)
