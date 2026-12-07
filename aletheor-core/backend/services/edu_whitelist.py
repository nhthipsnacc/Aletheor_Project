"""
### File: backend/services/edu_whitelist.py
ALETHEOR AI - Automatic Educational Domain Whitelist Engine
Provides fully automatic detection of academic / educational institution domains
using the IANA Public Suffix List semantics via `tldextract`.

Design principles:
1. AUTOMATIC: No hardcoded brand list required. Any namespace reserved for
   education is recognized globally (e.g. .edu, .edu.vn, .edu.my, .ac.th, .ac.jp).
2. SAFE BY CONSTRUCTION: Only the REGISTRABLE DOMAIN is evaluated, so a hostile
   domain such as `x.edu.vn.evil.com` resolves to `evil.com` and is NOT exempted.
3. ZERO TRUST: Exemption covers the entire inspection pipeline (all forensic,
   brand, gambling, semantic, machine-learning and threat-intelligence layers).

Academic namespace detection logic:
- The public suffix of the registrable domain contains an `edu` label
  (covers .edu, .edu.vn, .edu.my, .edu.au, .edu.ph, .edu.kz ...).
- The public suffix matches the Asian/European academic convention `<ac>.<cctld>`
  (covers .ac.th, .ac.id, .ac.jp, .ac.kr, .ac.in, .ac.uk ...).
- The second-level label of the registrable domain is exactly `edu`
  (covers namespaces where the public suffix list has no wildcard rule,
  e.g. `edu.id`, `edu.uz`, `edu.bj`).
"""

from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import tldextract


# Explicit academic public suffixes that follow neither the `edu` label rule
# nor the `<ac>.<cctld>` rule, but are officially reserved for education.
EXTRA_ACADEMIC_SUFFIXES = {
    "edu", "edu.vn", "edu.my", "edu.ph", "edu.au", "edu.sg", "edu.cn", "edu.kz",
    "edu.tw", "edu.ug", "edu.bd", "edu.mx", "edu.co", "edu.rs", "edu.pk", "edu.in",
    "edu.jo", "edu.om", "edu.sa", "edu.eg", "edu.ng", "edu.gh", "edu.zm", "edu.lk",
    "edu.np", "edu.mm", "edu.kh", "edu.ru", "edu.ge", "edu.am", "edu.mk", "edu.al",
    "edu.hr", "edu.pl", "edu.es", "edu.it", "edu.fr", "edu.de", "edu.cz", "edu.at",
    "ac.th", "ac.id", "ac.jp", "ac.uk", "ac.kr", "ac.in", "ac.nz", "ac.za", "ac.il",
    "ac.tz", "ac.ug", "ac.cn", "ac.mn", "ac.az", "ac.ma", "ac.ci", "ac.ke", "ac.gh",
    "ac.cr", "ac.tj", "ac.uz", "ac.lk", "ac.ir", "ac.ae", "ac.om", "ac.mu", "ac.me"
}

# Two-letter country code top-level domains (for the <ac>.<cctld> convention)
COUNTRY_CODE_TLDS = {
    "th", "id", "jp", "kr", "in", "uk", "nz", "za", "il", "tz", "ug", "cn", "mn",
    "az", "ma", "ci", "ke", "gh", "cr", "tj", "uz", "lk", "ir", "ae", "om", "mu",
    "me", "vn", "my", "ph", "au", "sg", "tr", "br", "mx", "ar", "co", "pe", "cl"
}

# Sub-domain style academic identifiers used in some national registries
ACADEMIC_LABEL_HINTS = {"k12", "sch", "univ", "inst"}


class EducationDomainClassifier:
    """
    Automatically classifies a URL as belonging to an educational institution domain.
    """

    def __init__(self) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)

    def _extract_host(self, url_or_host: str) -> str:
        try:
            raw = (url_or_host or "").strip().lower()
            if not raw:
                return ""
            if "://" in raw:
                raw = raw.split("://", 1)[1]
            raw = raw.split('/')[0].split('?')[0].split('#')[0]
            host = raw.split('@')[-1].split(':')[0]
            if host.startswith("["):  # IPv6 literal
                return ""
            return host
        except Exception:
            return ""

    def is_educational(self, url_or_host: str) -> bool:
        """
        Returns True when the REGISTRABLE DOMAIN of the URL belongs to an
        education-reserved namespace.
        """
        host = self._extract_host(url_or_host)
        if not host or host in ("localhost", "127.0.0.1", "0.0.0.0"):
            return False

        try:
            ext = self.extractor(host)
        except Exception:
            return False

        suffix = (ext.suffix or "").lower()
        domain = (ext.domain or "").lower()

        if not suffix:
            return False

        # Rule 1: Public suffix contains an explicit `edu` label
        # e.g. .edu | .edu.vn | .edu.my | .edu.au | .edu.kz ...
        if "edu" in suffix.split("."):
            return True

        # Rule 2: Public suffix is an explicitly reserved academic namespace
        if suffix in EXTRA_ACADEMIC_SUFFIXES:
            return True

        # Rule 3: Academic convention <ac>.<cctld> (e.g. .ac.th, .ac.jp, .ac.uk)
        parts = suffix.split(".")
        if len(parts) == 2 and parts[0] == "ac" and parts[1] in COUNTRY_CODE_TLDS:
            return True

        # Rule 4: Second-level label of the registrable domain is exactly `edu`
        # Handles namespaces without wildcard PSL rules (e.g. edu.id, edu.uz)
        if domain == "edu":
            return True

        return False

    def classify(self, url_or_host: str) -> Dict[str, Any]:
        """
        Returns a structured classification result for explainability purposes.
        """
        host = self._extract_host(url_or_host)
        is_edu = self.is_educational(url_or_host)
        registrable = ""
        try:
            ext = self.extractor(host)
            if ext.domain and ext.suffix:
                registrable = f"{ext.domain}.{ext.suffix}".lower()
        except Exception:
            pass

        return {
            "is_educational": is_edu,
            "host": host,
            "registrable_domain": registrable,
            "badge": "EDUCATIONAL_INSTITUTION_EXEMPTION" if is_edu else "",
            "detail": (
                f"Tên miền '{registrable or host}' thuộc không gian dành riêng cho tổ chức giáo dục "
                f"(Educational Namespace). Hệ thống Aletheor AI tự động miễn trừ toàn diện mọi lớp kiểm tra "
                f"an ninh mạng theo chính sách Zero-False-Positive cho hạ tầng giáo dục."
                if is_edu else ""
            )
        }
