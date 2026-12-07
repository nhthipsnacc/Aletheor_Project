"""Local-only URL string inspection. This module must never perform network I/O."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

TRUSTED_BRANDS = {
    "google": ["google.com"], "vietcombank": ["vietcombank.com.vn"],
    "vcb": ["vietcombank.com.vn"], "microsoft": ["microsoft.com"],
    "facebook": ["facebook.com"], "shopee": ["shopee.vn"],
    "paypal": ["paypal.com"], "apple": ["apple.com"],
}
_ALLOWED = {"http": 80, "https": 443}


def _levenshtein(a: str, b: str) -> int:
    if len(a) > len(b):
        a, b = b, a
    row = list(range(len(a) + 1))
    for i, cb in enumerate(b, 1):
        prev, row[0] = row[0], i
        for j, ca in enumerate(a, 1):
            old = row[j]
            row[j] = min(row[j] + 1, row[j - 1] + 1, prev + (ca != cb))
            prev = old
    return row[-1]


def _brand_lookalikes(host: str) -> list[str]:
    labels = host.lower().rstrip(".").split(".")
    registrable = labels[-2] if len(labels) >= 2 else labels[0]
    findings = []
    for brand, official in TRUSTED_BRANDS.items():
        if host.lower() in official or host.lower().endswith("." + official[0]):
            continue
        if brand in registrable and registrable != brand:
            findings.append(brand)
            continue
        distance = _levenshtein(registrable, brand)
        if 0 < distance <= 2 and abs(len(registrable) - len(brand)) <= 2:
            findings.append(brand)
    return findings


def inspect_url(url: str) -> dict:
    """Inspect URL syntax and brand lookalikes without DNS, WHOIS, TLS, or sockets."""
    raw = url.strip()
    if not raw or any(ord(ch) < 32 or ch == "\\" for ch in raw):
        raise ValueError("URL không hợp lệ: chứa ký tự điều khiển hoặc dấu gạch chéo ngược.")
    candidate = raw if "://" in raw else "https://" + raw
    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValueError("URL không hợp lệ hoặc cổng không hợp lệ.") from exc
    if scheme not in _ALLOWED or not parsed.hostname:
        raise ValueError("URL không hợp lệ: chỉ chấp nhận HTTP/HTTPS có hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL chứa thông tin đăng nhập nhúng; đã từ chối phân tích.")
    if explicit_port is not None and explicit_port != _ALLOWED[scheme]:
        raise ValueError(f"Chỉ chấp nhận cổng chuẩn {_ALLOWED[scheme]} cho {scheme.upper()}; không có kết nối mạng nào được thực hiện.")

    host = parsed.hostname.rstrip(".").lower()
    if not host or len(host) > 253 or "%" in host:
        raise ValueError("Hostname không hợp lệ.")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Hostname Unicode không hợp lệ.") from exc
    if any(not label or len(label) > 63 for label in ascii_host.split(".")):
        raise ValueError("Hostname không hợp lệ.")
    unicode_host = ascii_host.startswith("xn--") or any(ord(ch) > 127 for ch in host)

    # Refuse non-public literal IPs even though this inspector has no network path.
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and not literal.is_global:
        raise ValueError("Từ chối IP literal private/special; URL inspector chỉ phân tích chuỗi cục bộ.")

    flags: list[dict[str, str]] = []
    social_metric = 100
    if unicode_host:
        social_metric = min(social_metric, 20)
        flags.append({"severity": "high", "title": "Tên miền Unicode/Punycode",
                      "detail": f"Hostname hiển thị là {host}; dạng ASCII là {ascii_host}. Ký tự đồng hình có thể giả mạo thương hiệu.", "category": "homograph"})
    lookalikes = _brand_lookalikes(ascii_host)
    if lookalikes:
        social_metric = min(social_metric, 10)
        flags.append({"severity": "critical", "title": "Tên miền gần giống thương hiệu",
                      "detail": "Có dấu hiệu gần giống: " + ", ".join(lookalikes) + ". Đây là so khớp ký tự, không phải xác nhận hành vi phạm pháp.", "category": "typosquatting"})
    if scheme == "http":
        flags.append({"severity": "medium", "title": "URL dùng HTTP",
                      "detail": "Chuỗi URL khai báo HTTP không mã hóa. Aletheor không mở URL để kiểm tra.", "category": "transport_security"})

    social_risk = bool(lookalikes or unicode_host)
    signals = {
        "domain_age": {"status": "UNKNOWN", "source": "local_url_inspection",
                       "reason": "Không truy vấn WHOIS/domain registration.", "confidence": "unknown"},
        "tls": ({"status": "OBSERVED_RISK", "source": "url_scheme",
                 "reason": "URL dùng HTTP; transport không được mã hóa theo scheme khai báo.", "confidence": "high"}
                if scheme == "http" else
                {"status": "UNKNOWN", "source": "local_url_inspection",
                 "reason": "Không thực hiện TLS handshake hoặc kiểm tra chứng thư.", "confidence": "unknown"}),
        "content": {"status": "UNKNOWN", "source": "local_url_inspection",
                    "reason": "Không tải trang hoặc thực thi/đọc nội dung đích.", "confidence": "unknown"},
        "social_engineering": {"status": "OBSERVED_RISK" if social_risk else "CHECKED_CLEAR",
                               "source": "offline_hostname_rules",
                               "reason": ("Phát hiện hostname có dạng gần giống thương hiệu/Unicode."
                                          if social_risk else "Đã kiểm tra hostname theo bộ quy tắc offline; không khớp dấu hiệu đã biết."),
                               "confidence": "medium"},
        "community_trust": {"status": "UNKNOWN", "source": "local_url_inspection",
                             "reason": "Không có nguồn tín nhiệm cộng đồng trong chế độ local-only.", "confidence": "unknown"},
    }
    metrics = {"domain_age": None, "infrastructure": 20 if scheme == "http" else None,
               "code_behavior": None, "social_engineering": social_metric,
               "community_trust": None}
    evidence = {
        "input_url": raw, "hostname": host, "ascii_hostname": ascii_host,
        "scheme": scheme, "explicit_port": explicit_port,
        "network_requests": 0,
        "registration": {"creation_date": None, "age_days": None, "available": False, "status": "not_checked"},
        "dns": {"status": "not_checked", "records": []},
        "tls": {"status": "not_checked"},
        "code_behavior_note": "Không tải trang hay chạy mã; trục hành vi mã chưa được đo.",
        "scope_note": "Chỉ phân tích chuỗi URL tại máy cục bộ. Không DNS, WHOIS, HTTP, TLS, socket, hoặc request tới hostname nhập vào; đích chưa được xác minh.",
        "signals": signals,
        "coverage": {"measured_axes": ["social_engineering"],
                     "errors": {"domain_age": "network_check_disabled",
                                **({} if scheme == "http" else {"infrastructure": "network_check_disabled"}),
                                "code_behavior": "not_observed", "community_trust": "not_available"}},
    }
    return {"metrics": metrics, "flags": flags, "evidence": evidence}
