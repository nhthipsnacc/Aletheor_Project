"""
### File: backend/services/verdict.py
ALETHEOR SMS CHECKER - Verdict Fusion Engine
Hợp nhất phán quyết của mô hình AI với kết quả phân tích liên kết từ aletheor-core
thành một kết luận cuối cùng có thể hành động.
"""

from typing import Any, Dict, List

DANGER_THRESHOLD = 45
WARNING_THRESHOLD = 75

CATEGORY_CAPS = {
    "CREDENTIAL_THEFT": 25,
    "ONLINE_GAMBLING": 20,
    "MALWARE_DOWNLOAD": 25,
    "PHISHING_BRAND_IMPERSONATION": 35,
    "INVESTMENT_PONZI_SCAM": 35,
    "PSYCHOLOGICAL_COERCION": 40,
    "MULTIMODAL_BRAND_SPOOFING": 45,
    "DELIVERY_PAYMENT_SCAM": 55,
}

THREAT_TO_CATEGORY = {
    "CREDENTIAL_HARVESTING_PHISHING": "PHISHING_BRAND_IMPERSONATION",
    "ILLICIT_GAMBLING_PLATFORM": "ONLINE_GAMBLING",
    "PONZI_FINANCIAL_FRAUD": "INVESTMENT_PONZI_SCAM",
    "KNOWN_MALICIOUS_THREAT_INTEL": "MALWARE_DOWNLOAD",
    "BRAND_LOOKALIKE_DOMAIN": "PHISHING_BRAND_IMPERSONATION",
    "HIGH_RISK_ANOMALY": "UNSURE",
    "SUSPICIOUS_STRUCTURE": "UNSURE",
    "UNVERIFIED_DESTINATION": "UNSURE",
}

MANDATORY_ACTIONS = {
    "CREDENTIAL_THEFT": "Tuyệt đối không gửi OTP, mật khẩu, mã PIN, CVV hoặc số thẻ cho người gửi tin nhắn này.",
    "PHISHING_BRAND_IMPERSONATION": "Đối chiếu tên miền chính thức của tổ chức trước khi đăng nhập; không dùng đường dẫn trong tin nhắn.",
    "ONLINE_GAMBLING": "Không nạp tiền, không cài ứng dụng và không mở tài khoản cược từ tin nhắn này.",
    "PSYCHOLOGICAL_COERCION": "Không thực hiện yêu cầu khẩn cấp; kiểm tra lại thông tin qua kênh chính thức của cơ quan chức năng.",
    "INVESTMENT_PONZI_SCAM": "Không chuyển khoản, không đăng ký tài khoản và không trả phí nạp tiền cho tuyến dẫn dắt này.",
    "MALWARE_DOWNLOAD": "Không tải, không cài đặt tệp và không cấp quyền truy cập cho thiết bị.",
    "DELIVERY_PAYMENT_SCAM": "Kiểm tra đơn hàng trực tiếp trên ứng dụng chính thức, không thanh toán phí qua tin nhắn.",
    "MULTIMODAL_BRAND_SPOOFING": "Xác minh lại kênh liên hệ chính thức; cảnh giác với đường dẫn rút gọn và mã QR lạ.",
}


def _dedupe(values: List[str]) -> List[str]:
    seen = set()
    result: List[str] = []
    for value in values:
        key = value.strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        result.append(value.strip())
    return result


def fuse(analysis: Dict[str, Any], link_results: List[Dict[str, Any]], artifacts: Dict[str, Any]) -> Dict[str, Any]:
    score = int(analysis.get("safety_score", 50))
    categories: List[str] = list(analysis.get("categories") or [])
    reasons: List[Dict[str, str]] = list(analysis.get("reasons") or [])
    actions: List[str] = list(analysis.get("recommended_actions") or [])
    notes: List[str] = []

    worst_link_score = None
    link_verdicts = []

    for link in link_results:
        verdict = str(link.get("verdict", "WARNING")).upper()
        trust = link.get("trust_score")
        link_verdicts.append(verdict)
        if isinstance(trust, int):
            worst_link_score = trust if worst_link_score is None else min(worst_link_score, trust)

        threat = str(link.get("threat_type", ""))
        mapped = THREAT_TO_CATEGORY.get(threat)
        if mapped and mapped not in categories:
            categories.append(mapped)
            notes.append(f"Liên kết {link.get('host', '')} bị gắn nhãn {threat}.")

        for reason in link.get("reasons") or []:
            detail = str(reason.get("detail", "")).strip()
            if not detail:
                continue
            reasons.append(
                {
                    "badge": f"CORE::{reason.get('badge', 'SIGNAL')}",
                    "detail": f"{detail} (đích: {link.get('host', '')})",
                }
            )
        link_action = str(link.get("recommended_action", "")).strip()
        if link_action:
            actions.append(f"[{link.get('host', 'link')}] {link_action}")

    if link_results:
        if "DANGER" in link_verdicts:
            score = min(score, (worst_link_score if worst_link_score is not None else 20) - 5)
        elif "WARNING" in link_verdicts and worst_link_score is not None:
            score = min(score, worst_link_score)
        else:
            if worst_link_score is not None:
                score = min(score, worst_link_score + 5)

    if artifacts.get("has_shortener"):
        score = min(score, 60)
        reasons.append(
            {
                "badge": "URL_SHORTENER_REDIRECT",
                "detail": "Tin nhắn chứa liên kết rút gọn, che giấu tên miền đích thật.",
            }
        )

    for category in categories:
        cap = CATEGORY_CAPS.get(category)
        if cap is not None:
            score = min(score, cap)
        mandatory = MANDATORY_ACTIONS.get(category)
        if mandatory:
            actions.append(mandatory)

    if "CREDENTIAL_THEFT" in categories and analysis.get("verdict") == "SAFE":
        notes.append("Phát hiện yêu cầu thông tin bí mật: phán quyết bị hạ xuống DANGER bất kể điểm ban đầu.")

    score = max(0, min(100, score))
    verdict = "SAFE" if score >= WARNING_THRESHOLD else ("WARNING" if score >= DANGER_THRESHOLD else "DANGER")
    risk_level = "LOW" if score >= 75 else ("MEDIUM" if score >= 45 else "HIGH")
    if verdict == "DANGER" and score < 20:
        risk_level = "CRITICAL"

    explanation = analysis.get("explanation", "")
    if notes:
        explanation = (explanation + "\n\n" + "\n".join(f"- {note}" for note in notes)).strip()

    return {
        "verdict": verdict,
        "safety_score": score,
        "risk_level": risk_level,
        "categories": _dedupe(categories),
        "reasons": reasons,
        "recommended_actions": _dedupe(actions),
        "explanation": explanation,
        "summary": analysis.get("summary", ""),
        "sender_analysis": analysis.get("sender_analysis", ""),
        "confidence": analysis.get("confidence", "MEDIUM"),
        "key_signals": analysis.get("key_signals", []),
    }
