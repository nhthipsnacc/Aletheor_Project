"""
### File: backend/services/trusted_platforms.py
ALETHEOR AI - Pluggable Trusted Platform Whitelist Engine
Loads a configurable registry of trusted first-party platform domains
(backend/data/trusted_platforms.json) and grants a full inspection exemption
for exact registrable domain matches.

Security design:
- Matching is performed on the REGISTRABLE DOMAIN (root domain) only.
  A hostile domain such as `zalo.me.evil.com` or `notzalo.me` is therefore
  NOT exempted.
- The registry is a JSON data file, so the security team can extend the
  whitelist without touching the detection logic (Pluggable Architecture).
"""

import json
from pathlib import Path
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import tldextract


DEFAULT_TRUSTED_PLATFORMS: List[Dict[str, Any]] = [
    {
        "id": "zalo",
        "name": "Zalo",
        "root_domains": ["zalo.me"],
        "category": "Messaging Platform (Vietnam)",
        "reason": "Nền tảng nhắn tin chính thức của Việt Nam."
    }
]


class TrustedPlatformClassifier:
    """
    Resolves the trusted platform registry and evaluates URLs against it.
    """

    def __init__(self, registry_path: Optional[Path] = None) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.registry_path = registry_path or (
            Path(__file__).resolve().parent.parent / "data" / "trusted_platforms.json"
        )
        self.platforms: List[Dict[str, Any]] = self._load_registry()
        self._root_index: Dict[str, Dict[str, Any]] = {}
        for platform in self.platforms:
            for domain in platform.get("root_domains", []):
                clean = domain.lower().strip().lstrip(".")
                if clean:
                    self._root_index[clean] = platform

    def _load_registry(self) -> List[Dict[str, Any]]:
        try:
            if self.registry_path.exists():
                with open(self.registry_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                platforms = data.get("platforms", [])
                if platforms:
                    return platforms
        except Exception:
            pass
        return list(DEFAULT_TRUSTED_PLATFORMS)

    def _extract_host(self, url_or_host: str) -> str:
        try:
            raw = (url_or_host or "").strip().lower()
            if not raw:
                return ""
            if "://" in raw:
                raw = raw.split("://", 1)[1]
            raw = raw.split('/')[0].split('?')[0].split('#')[0]
            host = raw.split('@')[-1].split(':')[0]
            if host.startswith("["):
                return ""
            return host
        except Exception:
            return ""

    def _registrable_domain(self, host: str) -> str:
        try:
            ext = self.extractor(host)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}".lower()
            return host.lower()
        except Exception:
            return host.lower()

    def is_trusted(self, url_or_host: str) -> bool:
        """True when the registrable domain belongs to a trusted platform."""
        host = self._extract_host(url_or_host)
        if not host or host in ("localhost", "127.0.0.1", "0.0.0.0"):
            return False
        return self._registrable_domain(host) in self._root_index

    def classify(self, url_or_host: str) -> Dict[str, Any]:
        """Returns a structured exemption decision for explainability."""
        host = self._extract_host(url_or_host)
        registrable = self._registrable_domain(host) if host else ""
        platform = self._root_index.get(registrable)

        if not platform:
            return {
                "is_trusted": False,
                "host": host,
                "registrable_domain": registrable,
                "badge": "",
                "detail": ""
            }

        platform_name = platform.get("name", registrable)
        return {
            "is_trusted": True,
            "host": host,
            "registrable_domain": registrable,
            "platform_name": platform_name,
            "category": platform.get("category", ""),
            "badge": "TRUSTED_PLATFORM_EXEMPTION",
            "detail": (
                f"'{registrable}' là tên miền chính thức của nền tảng {platform_name} "
                f"({platform.get('category', 'Trusted Platform')}). "
                f"Hệ thống Aletheor AI tự động miễn trừ toàn diện mọi lớp kiểm tra an ninh mạng "
                f"theo danh sách whitelist nền tảng tin cậy. "
                f"Lý do: {platform.get('reason', 'Nền tảng uy tín do chủ sản phẩm phê duyệt.')}"
            )
        }
