"""
### File: backend/services/link_extractor.py
ALETHEOR MP3 CHECKER - Spoken Artifact Extraction
Trích xuất liên kết, tên miền, số điện thoại và số tài khoản từ lời nói
(hỗ trợ cả dạng viết lẫn dạng đọc bằng lời) để điều phối sang Aletheor Core.
"""

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, List

from services.spoken_parser import (
    extract_spoken_card_numbers,
    extract_spoken_phone_numbers,
    normalize_spoken_urls,
)

URL_WITH_SCHEME = re.compile(r"\b(?:https?://|ftp://)[^\s<>\"'\)\]}]+", re.IGNORECASE)
WWW_URL = re.compile(r"\bwww\.[^\s<>\"'\)\]}]+", re.IGNORECASE)
BARE_DOMAIN = re.compile(
    r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com\.vn|net\.vn|org\.vn|gov\.vn|edu\.vn|com\.my|net\.my|org\.my|com|net|org|io|co|app|dev|xyz|top|click|link|site|online|live|shop|store|cc|info|biz|me|tv|pro|asia|vn|my|sg|th|ph|id|us|uk|ca|in|jp|kr|cn|eu|de|fr|nl|ru|su|buzz|club|work|icu|cfd|rest|sbs|surf|fit|fun|wang|space|website|press|fun|cn))\b",
    re.IGNORECASE,
)

PHONE_VN = re.compile(r"(?<!\d)(?:\+84|0)(?:\d[ .-]?){8,10}\d(?!\d)")
PHONE_INTL = re.compile(r"(?<!\d)\+\d{8,15}(?!\d)")
CARD_NUMBER = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "adf.ly",
    "shorte.st", "cutt.ly", "rebrand.ly", "tiny.cc", "s.id", "shorturl.at", "rb.gy",
    "lnkd.in", "v.gd", "qr.ae", "t.ly", "short.io", "urlz.fr", "1url.com", "tr.im",
    "spoo.me", "soo.gd", "clck.ru", "u.to", "url.co", "shorturl.com", "za.gl",
}

LOOKALIKE_HINTS = (
    "vn",
    "maybank", "vietcombank", "techcombank", "bidv", "vietinbank", "mbbank", "momo",
    "zalopay", "vneid", "shopee", "cimb", "dbs", "ocbc", "uob", "bca", "mandiri",
    "bni", "bri", "dana", "gopay", "gcash", "tng", "touchngo", "publicbank", "rhb",
)


@dataclass
class ExtractedLink:
    raw: str
    url: str
    host: str
    is_shortener: bool = False
    lookalike_hint: str = ""
    mentions: List[str] = field(default_factory=list)
    spoken: bool = False

    def to_dict(self) -> Dict:
        return {
            "raw": self.raw,
            "url": self.url,
            "host": self.host,
            "is_shortener": self.is_shortener,
            "lookalike_hint": self.lookalike_hint,
            "mentions": list(self.mentions),
            "spoken": self.spoken,
        }


def _clean_trailing(value: str) -> str:
    return value.rstrip(".,;:!?)】]}>\"'`")


def _host_of(url: str) -> str:
    try:
        parsed = urllib.parse.urlparse(url if "://" in url else "https://" + url)
        return (parsed.netloc or "").split("@")[-1].split(":")[0].lower()
    except ValueError:
        return ""


def _lookalike_hint(host: str) -> str:
    for hint in LOOKALIKE_HINTS:
        if hint in host:
            return hint
    return ""


def extract_links(message: str, include_spoken: bool = True) -> List[ExtractedLink]:
    found: Dict[str, ExtractedLink] = {}
    spoken_text = normalize_spoken_urls(message) if include_spoken else ""

    def register(raw: str, candidate: str, spoken: bool = False) -> None:
        cleaned = _clean_trailing(candidate)
        if not cleaned:
            return
        host = _host_of(cleaned)
        if not host or "." not in host:
            return
        key = host.lower()
        if key in found:
            if raw not in found[key].mentions:
                found[key].mentions.append(raw)
            if spoken and not found[key].spoken:
                found[key].spoken = True
            return
        found[key] = ExtractedLink(
            raw=raw,
            url=cleaned,
            host=host,
            is_shortener=host in SHORTENER_HOSTS,
            lookalike_hint=_lookalike_hint(host),
            mentions=[raw],
            spoken=spoken,
        )

    for source_text, spoken in ((message, False), (spoken_text, True)):
        if not source_text:
            continue
        for match in URL_WITH_SCHEME.finditer(source_text):
            register(match.group(0), match.group(0), spoken)
        for match in WWW_URL.finditer(source_text):
            register(match.group(0), "https://" + match.group(0), spoken)
        for match in BARE_DOMAIN.finditer(source_text):
            candidate = match.group(1)
            if candidate.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")):
                continue
            register(candidate, "https://" + candidate, spoken)

    ordered = sorted(found.values(), key=lambda item: (item.is_shortener, len(item.host)))
    return ordered


def extract_phone_numbers(message: str) -> List[str]:
    numbers: List[str] = []
    for pattern in (PHONE_VN, PHONE_INTL):
        for match in pattern.finditer(message):
            value = re.sub(r"[ .-]", "", match.group(0))
            if value and value not in numbers:
                numbers.append(value)
    for value in extract_spoken_phone_numbers(message):
        if value not in numbers:
            numbers.append(value)
    return numbers


def extract_card_like_numbers(message: str) -> List[str]:
    results: List[str] = []
    for match in CARD_NUMBER.finditer(message):
        digits = re.sub(r"[ -]", "", match.group(0))
        if 13 <= len(digits) <= 19 and digits not in results:
            results.append(digits)
    for value in extract_spoken_card_numbers(message):
        if value not in results:
            results.append(value)
    return results


def summarize_artifact_signals(message: str) -> Dict:
    links = extract_links(message)
    return {
        "links": [item.to_dict() for item in links],
        "phone_numbers": extract_phone_numbers(message),
        "card_like_numbers": extract_card_like_numbers(message),
        "has_shortener": any(item.is_shortener for item in links),
    }
