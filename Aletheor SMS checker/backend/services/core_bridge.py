"""
### File: backend/services/core_bridge.py
ALETHEOR SMS CHECKER - Aletheor Core Bridge
Điều phối liên kết trong tin nhắn sang dịch vụ phân tích của aletheor-core
(POST /api/v1/inspect/dom) kèm phương án dự phòng chạy cục bộ khi core không sẵn sàng.
"""

import json
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

from config import settings
from services.dom_fetcher import fetch_dom_telemetry

BRAND_REGISTRY_CACHE: Optional[Dict[str, Any]] = None

MULTI_LEVEL_SUFFIXES = (
    ".com.vn", ".net.vn", ".org.vn", ".gov.vn", ".edu.vn", ".com.my", ".net.my",
    ".org.my", ".gov.my", ".edu.my", ".co.th", ".com.ph", ".com.co", ".co.id",
)


def load_brand_registry() -> Dict[str, Any]:
    global BRAND_REGISTRY_CACHE
    if BRAND_REGISTRY_CACHE is not None:
        return BRAND_REGISTRY_CACHE
    registry: Dict[str, Any] = {"domains": {}, "brands": []}
    path = Path(settings.BRAND_WHITELIST_PATH)
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            for item in data.get("brands", []):
                name = item.get("brand") or item.get("name") or item.get("id", "")
                domains = [str(value).lower() for value in (item.get("official_root_domains") or [])]
                registry["brands"].append({"id": item.get("id", ""), "name": name, "domains": domains})
                for domain in domains:
                    registry["domains"][domain] = name
    except Exception:
        pass
    BRAND_REGISTRY_CACHE = registry
    return registry


def root_domain(host: str) -> str:
    host = (host or "").lower().split(":")[0]
    for suffix in MULTI_LEVEL_SUFFIXES:
        if host.endswith(suffix):
            return host[: -len(suffix)] + suffix[4:]
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def core_health() -> bool:
    try:
        response = requests.get(
            f"{settings.CORE_BASE_URL}/health", timeout=settings.CORE_HEALTH_TIMEOUT
        )
        return response.status_code == 200
    except requests.exceptions.RequestException:
        return False


def _local_brand_verdict(url: str, title: str) -> Dict[str, Any]:
    registry = load_brand_registry()
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    root = root_domain(host)
    reasons: List[Dict[str, str]] = []
    verdict = "WARNING"
    trust = 60
    threat = "UNVERIFIED_DESTINATION"

    official = registry["domains"].get(root)
    if official:
        verdict = "SAFE"
        trust = 90
        threat = "NONE"
        reasons.append(
            {
                "badge": "OFFICIAL_BRAND_DOMAIN",
                "detail": f"Tên miền {root} thuộc về {official} theo danh bạ thương hiệu chính thức.",
            }
        )
    else:
        for domain, name in registry["domains"].items():
            stem = domain.split(".")[0]
            if stem and len(stem) >= 4 and (stem in root or root.replace("-", "") in domain.replace("-", "")):
                verdict = "DANGER"
                trust = 20
                threat = "BRAND_LOOKALIKE_DOMAIN"
                reasons.append(
                    {
                        "badge": "BRAND_LOOKALIKE_DOMAIN",
                        "detail": f"Tên miền {root} có dấu hiệu mạo danh {name} (tên miền chính thức: {domain}).",
                    }
                )
                break
        else:
            reasons.append(
                {
                    "badge": "ALETHEOR_CORE_UNAVAILABLE",
                    "detail": "Dịch vụ aletheor-core không phản hồi nên chỉ áp dụng đối soát tên miền cục bộ.",
                }
            )
    if title:
        reasons.append(
            {"badge": "PAGE_TITLE", "detail": f"Tiêu đề trang: {title[:160]}"}
        )
    return {
        "verdict": verdict,
        "trust_score": trust,
        "threat_type": threat,
        "reasons": reasons,
        "recommended_action": (
            "Không nhấp vào liên kết này; hãy mở ứng dụng chính thức của tổ chức."
            if verdict == "DANGER"
            else "Mở liên kết trong tab mới và kiểm tra địa chỉ trước khi đăng nhập."
        ),
        "source": "local-fallback",
    }


def _minimal_payload(url: str, title: str = "") -> Dict[str, Any]:
    """Payload tối giản để core vẫn phân tích được tên miền khi không tải được HTML."""
    parsed = urllib.parse.urlparse(url)
    return {
        "url": url,
        "hostname": (parsed.hostname or "").lower(),
        "pathname": parsed.path or "/",
        "protocol": parsed.scheme + ":",
        "title": title[:300],
        "canonical_url": "",
        "og_url": "",
        "og_site_name": "",
        "favicon_url": "",
        "has_password_field": False,
        "has_otp_field": False,
        "has_formless_password": False,
        "form_destinations": [],
        "total_links": 0,
        "null_links_ratio": 0.0,
        "external_asset_ratio": 0.0,
        "external_links_ratio": 0.0,
        "text_word_count": 0,
        "gambling_text_sample": "",
        "text_snippet": "",
    }


def analyze_link(url: str) -> Dict[str, Any]:
    """Phân tích một liên kết bằng aletheor-core, có dự phòng cục bộ."""
    fetch = fetch_dom_telemetry(url)
    if fetch.get("ok"):
        payload = fetch["payload"]
        final_url = fetch["final_url"]
        page_title = fetch.get("page_title", "")
    else:
        payload = _minimal_payload(url)
        final_url = url
        page_title = ""

    try:
        response = requests.post(
            settings.CORE_ENDPOINT, json=payload, timeout=settings.CORE_TIMEOUT
        )
        if response.status_code != 200:
            raise requests.exceptions.HTTPError(f"HTTP {response.status_code}")
        data = response.json()
    except Exception as exc:
        fallback = _local_brand_verdict(final_url, page_title)
        fallback["status"] = "CORE_UNAVAILABLE"
        fallback["reasons"].insert(
            0,
            {
                "badge": "CORE_BRIDGE_ERROR",
                "detail": f"Không gọi được aletheor-core ({str(exc)[:160]}). Đã dùng đối soát tên miền cục bộ.",
            },
        )
        fallback["page_title"] = page_title
        return fallback

    reasons = [
        {"badge": str(item.get("badge", "SIGNAL")), "detail": str(item.get("detail", ""))}
        for item in (data.get("reasons") or [])
    ]
    if not fetch.get("ok"):
        reasons.insert(
            0,
            {
                "badge": "LINK_FETCH_FAILED",
                "detail": f"{str(fetch.get('error', 'Không tải được trang'))[:200]}. Phán quyết dựa trên phân tích tên miền.",
            },
        )
    return {
        "status": "ANALYZED" if fetch.get("ok") else "ANALYZED_NO_DOM",
        "verdict": str(data.get("verdict", "WARNING")).upper(),
        "trust_score": int(data.get("trust_score", 50)),
        "threat_type": str(data.get("threat_type", "UNKNOWN")),
        "reasons": reasons,
        "recommended_action": str(data.get("recommended_action", "")),
        "source": "aletheor-core",
        "page_title": page_title,
    }
