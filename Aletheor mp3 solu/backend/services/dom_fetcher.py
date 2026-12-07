"""
### File: backend/services/dom_fetcher.py
ALETHEOR SMS CHECKER - Safe Web Telemetry Fetcher
Tải trang web công khai và trích xuất siêu dữ liệu cấu trúc DOM theo đúng chuẩn
PDPA 2010 (không bao giờ đọc giá trị trường nhập của người dùng), đồng thời áp dụng
lớp bảo vệ chống SSRF trước khi kết nối.
"""

import ipaddress
import re
import socket
import urllib.parse
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

import requests

from config import settings

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
)

BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".lan", ".home.arpa")


class DOMStructureExtractor(HTMLParser):
    """Trích xuất telemetry cấu trúc DOM tương đương extension/content.js."""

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

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        self._current_tag = tag.lower()
        attr_dict = {key.lower(): (value or "") for key, value in attrs}

        if tag == "title":
            self._in_title = True
        elif tag == "link":
            rel = attr_dict.get("rel", "").lower()
            href = attr_dict.get("href", "")
            if "canonical" in rel and href:
                self.canonical_url = urllib.parse.urljoin(self.base_url, href)
            if ("icon" in rel) and href and not self.favicon_url:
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
            resolved = urllib.parse.urljoin(self.base_url, action) if action else self.base_url
            self._current_form = {
                "action": resolved,
                "method": attr_dict.get("method", "GET").upper(),
                "has_password": False,
                "has_otp": False,
                "sensitive_fields": [],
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
            combined = f"{iname} {iid} {iplaceholder}"
            if re.search(r"\b(otp|pin|tac|cccd|smart_otp|cvv)\b", combined):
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


def _is_private_address(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )


def is_safe_public_url(url: str) -> Tuple[bool, str]:
    """Kiểm tra URL có thuộc mạng công cộng hay không (chống SSRF)."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False, "URL không hợp lệ"
    if parsed.scheme not in ("http", "https"):
        return False, f"Chỉ hỗ trợ http/https, nhận được '{parsed.scheme}'"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "URL không có tên miền"
    if settings.ALLOW_PRIVATE_NETWORK_FETCH:
        return True, ""
    if host in ("localhost", "localhost.localdomain") or host.endswith(BLOCKED_HOST_SUFFIXES):
        return False, "Tên miền nội bộ bị chặn"
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, "Không phân giải được tên miền"
    for info in infos:
        address = info[4][0]
        if _is_private_address(address):
            return False, f"Địa chỉ nội bộ bị chặn ({address})"
    return True, ""


def fetch_dom_telemetry(url: str) -> Dict[str, Any]:
    """Tải trang và trả về payload tương thích DomInspectionRequest của Aletheor Core."""
    clean_url = url.strip()
    if not clean_url.startswith(("http://", "https://")):
        clean_url = "https://" + clean_url

    safe, reason = is_safe_public_url(clean_url)
    if not safe:
        return {"ok": False, "error": reason, "url": clean_url}

    current = clean_url
    response = None
    try:
        for _ in range(settings.MAX_REDIRECTS + 1):
            response = requests.get(
                current,
                headers={"User-Agent": USER_AGENT, "Accept-Language": "vi,en;q=0.8"},
                timeout=settings.FETCH_TIMEOUT,
                allow_redirects=False,
                verify=True,
                stream=True,
            )
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("Location")
                response.close()
                if not location:
                    return {"ok": False, "error": "Chuyển hướng không có đích", "url": current}
                current = urllib.parse.urljoin(current, location)
                safe, reason = is_safe_public_url(current)
                if not safe:
                    return {"ok": False, "error": f"Chuyển hướng tới đích không an toàn: {reason}", "url": current}
                continue
            break
        if response is None:
            return {"ok": False, "error": "Không tải được trang", "url": clean_url}

        content_type = (response.headers.get("Content-Type") or "").lower()
        if content_type and not any(token in content_type for token in ("html", "text", "xml", "json")):
            response.close()
            return {"ok": False, "error": f"Định dạng không phải HTML ({content_type.split(';')[0]})", "url": current}

        raw = response.raw.read(settings.FETCH_MAX_BYTES + 1, decode_content=True)
        response.close()
        if len(raw) > settings.FETCH_MAX_BYTES:
            return {"ok": False, "error": "Nội dung trang vượt quá giới hạn kích thước", "url": current}
        html = raw.decode("utf-8", "ignore")
    except requests.exceptions.SSLError as exc:
        return {"ok": False, "error": f"Lỗi chứng chỉ SSL: {exc}"[:200], "url": current}
    except requests.exceptions.RequestException as exc:
        return {"ok": False, "error": f"Lỗi kết nối: {exc}"[:200], "url": current}
    except Exception as exc:
        return {"ok": False, "error": f"Lỗi không xác định: {exc}"[:200], "url": current}

    final_url = current
    parser = DOMStructureExtractor(final_url)
    try:
        parser.feed(html)
    except Exception:
        pass

    parsed = urllib.parse.urlparse(final_url)
    full_text = " ".join(parser.text_chunks)
    null_ratio = round(parser.null_links_count / parser.total_links, 3) if parser.total_links else 0.0
    external_ratio = round(parser.external_assets_count / max(1, parser.total_links), 3)

    payload = {
        "url": final_url,
        "hostname": (parsed.hostname or "").lower(),
        "pathname": parsed.path or "/",
        "protocol": parsed.scheme + ":",
        "title": parser.title.strip()[:300],
        "canonical_url": parser.canonical_url,
        "og_url": parser.og_url,
        "og_site_name": parser.og_site_name,
        "favicon_url": parser.favicon_url,
        "has_password_field": parser.has_password_field,
        "has_otp_field": parser.has_otp_field,
        "has_formless_password": parser.has_formless_password,
        "form_destinations": [
            {"action": item["action"], "method": item["method"], "has_password": item["has_password"]}
            for item in parser.forms
        ],
        "total_links": parser.total_links,
        "null_links_ratio": null_ratio,
        "external_asset_ratio": external_ratio,
        "external_links_ratio": external_ratio,
        "text_word_count": len(full_text.split()),
        "gambling_text_sample": full_text[:3000],
        "text_snippet": full_text[:500],
    }
    return {"ok": True, "payload": payload, "final_url": final_url, "page_title": payload["title"]}
