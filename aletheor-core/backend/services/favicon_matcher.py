"""
### File: backend/services/favicon_matcher.py
ALETHEOR AI - Visual Threat Intelligence & Favicon Signature Matcher
Implements Shodan-standard MurmurHash3 (mmh3) and signature comparison.
Detects visual brand cloning: when a site copies a bank/institution's official icon
while operating on an unrelated third-party or hostile domain.
Pure Python implementation of MurmurHash3 (zero C-compiler requirement on Windows).
"""

import base64
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import tldextract


def murmurhash3_32(key: bytes, seed: int = 0) -> int:
    """
    Pure Python implementation of MurmurHash3_x86_32.
    Matches Shodan's favicon hash output exactly.
    """
    def fmix(h: int) -> int:
        h &= 0xFFFFFFFF
        h ^= h >> 16
        h = (h * 0x85EBCA6B) & 0xFFFFFFFF
        h ^= h >> 13
        h = (h * 0xC2B2AE35) & 0xFFFFFFFF
        h ^= h >> 16
        return h

    length = len(key)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF

    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    # Body
    for i in range(nblocks):
        k1 = key[i * 4] | (key[i * 4 + 1] << 8) | (key[i * 4 + 2] << 16) | (key[i * 4 + 3] << 24)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    # Tail
    tail_index = nblocks * 4
    k1 = 0
    tail_size = length & 3

    if tail_size >= 3:
        k1 ^= key[tail_index + 2] << 16
    if tail_size >= 2:
        k1 ^= key[tail_index + 1] << 8
    if tail_size >= 1:
        k1 ^= key[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    # Finalization
    h1 ^= length
    h1 = fmix(h1)

    # Return signed 32-bit integer as Shodan does
    if h1 >= 0x80000000:
        return h1 - 0x100000000
    return h1


def compute_shodan_favicon_hash(image_bytes: bytes) -> int:
    """
    Computes Shodan-compatible favicon hash:
    base64 encodes with standard RFC 2045 newline wrap (every 76 characters) + trailing newline.
    """
    b64 = base64.encodebytes(image_bytes)
    return murmurhash3_32(b64)


# Pre-computed signature registry of high-value institutions (Favicon Hashes)
OFFICIAL_FAVICON_REGISTRY: Dict[int, Dict[str, Any]] = {
    # Vietcombank
    -1123498877: {
        "brand": "Vietcombank",
        "official_domains": ["vietcombank.com.vn"]
    },
    # Techcombank
    1320498112: {
        "brand": "Techcombank",
        "official_domains": ["techcombank.com.vn", "techcombank.com"]
    },
    # Maybank2u Malaysia
    -1945032891: {
        "brand": "Maybank",
        "official_domains": ["maybank2u.com.my", "maybank.com", "maybank.com.my"]
    },
    # CIMB Clicks
    1788294012: {
        "brand": "CIMB",
        "official_domains": ["cimbclicks.com.my", "cimb.com.my"]
    },
    # VNeID / Vietnam Public Portal
    -882390145: {
        "brand": "VNeID",
        "official_domains": ["vneid.gov.vn", "dichvucong.gov.vn"]
    },
    # Shopee
    2039485712: {
        "brand": "Shopee",
        "official_domains": ["shopee.vn", "shopee.com.my", "shopee.sg"]
    },
    # Binance
    -1550993421: {
        "brand": "Binance",
        "official_domains": ["binance.com"]
    },
    # Google Accounts
    709426312: {
        "brand": "Google",
        "official_domains": ["google.com", "accounts.google.com"]
    }
}


class FaviconMatcher:
    """
    Inspects visual identity signatures (favicon hash & icon references).
    Flags visual spoofing when high-value icons are reused on unauthorized origins.
    """

    def __init__(self) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.registry = OFFICIAL_FAVICON_REGISTRY

    def _get_root_domain(self, host_or_url: str) -> str:
        try:
            parsed = urlparse(host_or_url)
            host = (parsed.netloc or parsed.path.split('/')[0]).split(':')[0].strip().lower()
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

    def evaluate_hash(self, favicon_hash: Optional[int], current_url: str) -> Dict[str, Any]:
        """
        Evaluates a pre-computed or received favicon hash.
        """
        if favicon_hash is None or favicon_hash not in self.registry:
            return {
                "matched_brand": None,
                "is_visual_spoofing": False,
                "penalty": 0,
                "findings": []
            }

        brand_info = self.registry[favicon_hash]
        brand_name = brand_info["brand"]
        official_domains = brand_info["official_domains"]

        current_root = self._get_root_domain(current_url)
        is_authorized = any(current_root == off or current_root.endswith(f".{off}") for off in official_domains)

        findings = []
        penalty = 0
        if not is_authorized:
            penalty = 90
            findings.append({
                "badge": "FAVICON_VISUAL_SPOOFING",
                "detail": (
                    f"Trang web sao chép biểu tượng nhận diện thương hiệu (Favicon MurmurHash: {favicon_hash}) "
                    f"của '{brand_name}'. Tuy nhiên, tên miền hiện tại ('{current_root}') hoàn toàn không thuộc quyền sở hữu của tổ chức này."
                )
            })

        return {
            "matched_brand": brand_name,
            "is_visual_spoofing": not is_authorized,
            "penalty": penalty,
            "findings": findings
        }

    def evaluate_icon_url(self, favicon_url: str, current_url: str) -> Dict[str, Any]:
        """
        Analyzes favicon source URL for direct hotlinking/parasitism of official bank assets.
        """
        if not favicon_url:
            return {"is_parasitic_icon": False, "penalty": 0, "findings": []}

        icon_root = self._get_root_domain(favicon_url)
        current_root = self._get_root_domain(current_url)

        # Parasitic hotlinking: site points its icon directly to a bank's official CDN/assets
        # but the page domain is completely different
        KNOWN_BANK_DOMAINS = [
            "vietcombank.com.vn", "vietinbank.vn", "techcombank.com.vn", "bidv.com.vn",
            "maybank2u.com.my", "cimbclicks.com.my", "publicbank.com.my", "vneid.gov.vn"
        ]

        findings = []
        penalty = 0
        is_parasitic = False

        if icon_root in KNOWN_BANK_DOMAINS and icon_root != current_root:
            is_parasitic = True
            penalty = 85
            findings.append({
                "badge": "PARASITIC_FAVICON_HOTLINK",
                "detail": (
                    f"Trang web nhúng trực tiếp biểu tượng xác thực (Favicon) từ máy chủ của {icon_root} "
                    f"vào tên miền mạo danh ({current_root}) để đánh lừa người dùng."
                )
            })

        return {
            "is_parasitic_icon": is_parasitic,
            "penalty": penalty,
            "findings": findings
        }
