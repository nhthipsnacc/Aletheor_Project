"""
### File: backend/services/verdict.py
ALETHEOR MP3 CHECKER - Verdict Fusion Engine

Quyết định cuối cùng dựa trên:
  1. Nhãn do AI gắn (có kèm trích dẫn bằng chứng) - nguồn quyết định chính.
  2. Bằng chứng kỹ thuật từ aletheor-core về các liên kết nói trong lời nói.
  3. Các gợi ý quan sát từ từ khóa - CHỈ để hiển thị, KHÔNG bao giờ cộng/trừ điểm.
"""

from typing import Any, Dict, List

from services.voice_signals import CATEGORY_CAPS, HARD_LABELS, MANDATORY_ACTIONS

DANGER_THRESHOLD = 45
WARNING_THRESHOLD = 75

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


def fuse(
    analysis: Dict[str, Any],
    link_results: List[Dict[str, Any]],
    artifacts: Dict[str, Any],
    observations: List[Dict[str, str]],
) -> Dict[str, Any]:
    score = int(analysis.get("safety_score", 50))
    categories: List[str] = list(analysis.get("categories") or [])
    reasons: List[Dict[str, str]] = list(analysis.get("reasons") or [])
    actions: List[str] = list(analysis.get("recommended_actions") or [])
    evidence: List[Dict[str, str]] = list(analysis.get("evidence") or [])
    notes: List[str] = []
    ai_verdict = str(analysis.get("verdict", "WARNING")).upper()
    ai_used = ai_verdict in {"SAFE", "WARNING", "DANGER"} and categories != ["UNSURE"]

    # 1. Gợi ý từ khoá: hiển thị tham khảo, KHÔNG ảnh hưởng điểm số.
    for item in observations or []:
        reasons.append(
            {
                "badge": f"OBS::{item.get('code', 'HINT')}",
                "detail": item.get("detail", ""),
            }
        )

    # 2. Bằng chứng kỹ thuật từ aletheor-core về các liên kết nói ra.
    worst_link_score = None
    link_verdicts: List[str] = []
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
            notes.append(f"Liên kết {link.get('host', '')} bị aletheor-core gắn nhãn {threat}.")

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
            notes.append("Có liên kết bị aletheor-core đánh giá nguy hiểm.")
        elif "WARNING" in link_verdicts and worst_link_score is not None:
            score = min(score, worst_link_score)

    if artifacts.get("has_shortener"):
        score = min(score, 60)
        reasons.append(
            {
                "badge": "URL_SHORTENER_REDIRECT",
                "detail": "Lời nói có đường dẫn rút gọn, che giấu tên miền đích thật.",
            }
        )

    spoken_links = [item for item in (artifacts.get("links") or []) if item.get("spoken")]
    if spoken_links:
        reasons.append(
            {
                "badge": "SPOKEN_LINK_RECONSTRUCTED",
                "detail": "Tên miền được dựng lại từ cách đọc bằng lời: "
                + ", ".join(str(item.get("host", "")) for item in spoken_links)
                + ". Cần kiểm tra thủ công vì cách đọc có thể gây sai lệch ký tự.",
            }
        )

    phone_numbers = artifacts.get("phone_numbers") or []
    if phone_numbers:
        reasons.append(
            {
                "badge": "SPOKEN_PHONE_NUMBER",
                "detail": "Người gọi nêu số điện thoại trong lời nói: "
                + ", ".join(str(item) for item in phone_numbers[:8])
                + ". Không gọi lại vào số này để xác minh.",
            }
        )

    card_numbers = artifacts.get("card_like_numbers") or []
    if card_numbers:
        reasons.append(
            {
                "badge": "SPOKEN_ACCOUNT_NUMBER",
                "detail": "Lời nói có dãy số dài giống số tài khoản/thẻ. Không cung cấp hoặc chuyển tiền theo hướng dẫn của lời nói này.",
            }
        )

    # 3. Nhãn cứng do AI gắn -> giới hạn điểm. Nhãn mềm -> KHÔNG giới hạn.
    hard_labels = [label for label in categories if label in HARD_LABELS]
    for label in hard_labels:
        cap = CATEGORY_CAPS.get(label)
        if cap is not None:
            score = min(score, cap)
        mandatory = MANDATORY_ACTIONS.get(label)
        if mandatory:
            actions.append(mandatory)

    if hard_labels and "SAFE_LEGITIMATE" in categories:
        notes.append(
            "AI vừa nhận diện nội dung hợp pháp vừa gắn nhãn rủi ro "
            + ", ".join(hard_labels)
            + ": phán quyết được tính theo nhãn rủi ro, hãy đọc phần giải thích và trích dẫn bằng chứng.",
        )

    # 4. AI nói hợp pháp và không gắn nhãn rủi ro cứng -> nâng điểm lên vùng an toàn.
    if ai_used and "SAFE_LEGITIMATE" in categories and not hard_labels and "DANGER" not in link_verdicts:
        score = max(score, 80)
        notes.append("AI nhận diện nội dung hợp pháp và không gắn nhãn rủi ro nào.")

    # 5. Tôn trọng phán quyết của AI khi AI là nguồn quyết định.
    if ai_used:
        if ai_verdict == "DANGER":
            score = min(score, DANGER_THRESHOLD - 1)
        elif ai_verdict == "SAFE" and not hard_labels:
            score = max(score, WARNING_THRESHOLD)

    if not ai_used:
        notes.append(
            "Chưa có phân tích AI: phán quyết hiện chỉ dựa trên bằng chứng kỹ thuật của liên kết, "
            "không kết luận lừa đảo dựa trên từ khóa."
        )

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
        "evidence": evidence,
        "explanation": explanation,
        "summary": analysis.get("summary", ""),
        "caller_analysis": analysis.get("caller_analysis", ""),
        "confidence": analysis.get("confidence", "MEDIUM"),
        "key_signals": analysis.get("key_signals", []),
        "uncertainties": analysis.get("uncertainties", []),
        "ai_decided": ai_used,
    }
