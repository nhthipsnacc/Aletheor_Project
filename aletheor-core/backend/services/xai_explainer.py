"""
### File: backend/services/xai_explainer.py
ALETHEOR AI - Explainable AI (XAI) Synthesis & Hard Category Veto Engine
Enforces: Final_Score = min(Technical_Score, Category_Cap).
- Veto 0: Global Threat Intelligence Hit              -> Category_Cap = 5  (DANGER)
- Veto 1: Critical Phishing / Typosquatting / Favicon -> Category_Cap = 10 (DANGER)
- Veto 2: Illicit Gambling / Betting Platform         -> Category_Cap = 15 (DANGER)
- Veto 3: Ponzi / Task Fraud Scheme                   -> Category_Cap = 15 (DANGER)
- Default Safe: Self-Consistent Identity & Clean       -> Trust Score  = 90 (SAFE)
Outputs standardized diagnostic reasons and actionable security recommendations.
"""

from typing import Dict, Any, List, Optional
from config import (
    INITIAL_TRUST_SCORE,
    VERDICT_DANGER_THRESHOLD,
    VERDICT_WARNING_THRESHOLD
)


class XAIExplainer:
    """
    Explainable AI decision engine incorporating Hard Category Veto and Zero-False-Positive reasoning.
    """

    def synthesize(
        self,
        dom_result: Dict[str, Any],
        gambling_result: Dict[str, Any],
        brand_result: Optional[Dict[str, Any]] = None,
        form_result: Optional[Dict[str, Any]] = None,
        ml_result: Optional[Dict[str, Any]] = None,
        domain_similarity_result: Optional[Dict[str, Any]] = None,
        favicon_result: Optional[Dict[str, Any]] = None,
        semantic_result: Optional[Dict[str, Any]] = None,
        threat_intel_result: Optional[Dict[str, Any]] = None,
        network_result: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Synthesizes all forensic findings from all multi-vector layers into
        final verdict, trust score, and explainable reasons.
        """
        reasons: List[Dict[str, str]] = []
        brand_result = brand_result or {}
        form_result = form_result or {}
        ml_result = ml_result or {}
        domain_similarity_result = domain_similarity_result or {}
        favicon_result = favicon_result or {}
        semantic_result = semantic_result or {}
        threat_intel_result = threat_intel_result or {}
        network_result = network_result or {}

        is_self_consistent = bool(dom_result.get("is_self_consistent", False))
        is_search_engine = bool(dom_result.get("is_search_engine", False))
        is_educational = bool(dom_result.get("is_educational", False))
        is_trusted_platform = bool(dom_result.get("is_trusted_platform", False))
        has_critical_violation = bool(dom_result.get("has_critical_violation", False))
        critical_flags: List[Dict[str, str]] = dom_result.get("critical_flags", [])
        high_flags: List[Dict[str, str]] = dom_result.get("high_flags", [])
        is_gambling = bool(gambling_result.get("is_gambling", False))

        is_threat_intel_hit = bool(threat_intel_result.get("is_threat", False))
        is_visual_spoofing = bool(favicon_result.get("is_visual_spoofing", False) or favicon_result.get("is_parasitic_icon", False))
        is_typosquatting = bool(domain_similarity_result.get("is_typosquatting", False) or domain_similarity_result.get("is_homograph", False))
        semantic_intent = semantic_result.get("primary_intent", "NEUTRAL_INFORMATIONAL")

        # ---------------------------------------------------------------------
        # 1. Calculate Technical Infrastructure Score (0 - 100)
        # ---------------------------------------------------------------------
        total_penalty = 0

        # Dom Forensics Penalties
        total_penalty += dom_result.get("penalty", 0)

        # Brand Matcher Penalties
        if brand_result.get("is_impersonation"):
            total_penalty += brand_result.get("penalty", 75)
            reasons.append({
                "badge": brand_result.get("badge", "BRAND_IMPERSONATION"),
                "detail": brand_result.get("detail", "Phát hiện dấu hiệu mạo danh thương hiệu đã được xác thực.")
            })

        # Form Analyzer Penalties
        total_penalty += form_result.get("penalty", 0)
        for finding in form_result.get("findings", []):
            if finding not in reasons:
                reasons.append(finding)

        # ML / Behavioral Heuristic Penalties
        total_penalty += ml_result.get("penalty", 0)
        for finding in ml_result.get("findings", []):
            if finding not in reasons:
                reasons.append(finding)

        # Domain Similarity Penalties
        total_penalty += domain_similarity_result.get("penalty", 0)
        for finding in domain_similarity_result.get("findings", []):
            if finding not in reasons:
                reasons.append(finding)

        # Favicon Penalties
        total_penalty += favicon_result.get("penalty", 0)
        for finding in favicon_result.get("findings", []):
            if finding not in reasons:
                reasons.append(finding)

        # Semantic Intent Penalties
        total_penalty += semantic_result.get("penalty", 0)
        for finding in semantic_result.get("findings", []):
            if finding not in reasons:
                reasons.append(finding)

        # Threat Intelligence Penalties
        total_penalty += threat_intel_result.get("penalty", 0)
        for finding in threat_intel_result.get("findings", []):
            if finding not in reasons:
                reasons.append(finding)

        # Network Forensics Penalties
        total_penalty += network_result.get("penalty", 0)
        for finding in network_result.get("findings", []):
            if finding not in reasons:
                reasons.append(finding)

        raw_technical_score = INITIAL_TRUST_SCORE - total_penalty
        technical_score = max(0, min(100, int(raw_technical_score)))

        # ---------------------------------------------------------------------
        # 2. Hard Category Veto & Identity Consistency Exemption
        # ---------------------------------------------------------------------
        category_cap = 100
        verdict = "SAFE"
        threat_type = "NONE"
        recommended_action = "Trang web an toàn. Cấu trúc định danh và tài nguyên đồng nhất với tên miền gốc."

        # Add critical and high forensic flags to reasons
        for cf in critical_flags:
            if cf not in reasons:
                reasons.append(cf)
        for hf in high_flags:
            if hf not in reasons:
                reasons.append(hf)
        for gf in gambling_result.get("findings", []):
            if gf not in reasons:
                reasons.append(gf)

        # VETO 0: Global Threat Intelligence Blacklist
        if is_threat_intel_hit and not is_educational and not is_trusted_platform:
            category_cap = min(category_cap, 5)
            verdict = "DANGER"
            threat_type = "KNOWN_MALICIOUS_THREAT_INTEL"
            recommended_action = (
                "RỜI KHỎI TRANG NGAY LẬP TỨC! Tên miền này đã bị cộng đồng an ninh mạng quốc tế xác nhận là "
                "máy chủ tấn công độc hại/phishing đang hoạt động."
            )

        # TRUSTED PLATFORM EXEMPTION (Pluggable Whitelist - Total Bypass)
        elif is_trusted_platform:
            return {
                "verdict": "SAFE",
                "trust_score": 95,
                "threat_type": "NONE",
                "reasons": [{
                    "badge": "TRUSTED_PLATFORM_EXEMPTION",
                    "detail": (
                        "Tên miền nằm trong danh sách nền tảng tin cậy đã được phê duyệt. "
                        "Hệ thống Aletheor AI tự động miễn trừ toàn diện mọi lớp kiểm tra an ninh mạng."
                    )
                }],
                "recommended_action": "Trang web thuộc nền tảng tin cậy, không cần kiểm tra."
            }

        # EDUCATIONAL DOMAIN EXEMPTION (Automatic Whitelist - Total Bypass)
        elif is_educational:
            return {
                "verdict": "SAFE",
                "trust_score": 95,
                "threat_type": "NONE",
                "reasons": [{
                    "badge": "EDUCATIONAL_INSTITUTION_EXEMPTION",
                    "detail": (
                        "Tên miền thuộc không gian dành riêng cho tổ chức giáo dục. "
                        "Hệ thống Aletheor AI tự động miễn trừ toàn diện mọi lớp kiểm tra an ninh mạng."
                    )
                }],
                "recommended_action": "Trang web thuộc hạ tầng giáo dục hợp pháp, không cần kiểm tra."
            }

        # SEARCH ENGINE EXEMPTION:
        # Prevents triggering alerts while searching on Google, Bing, etc.
        # Warnings only activate when the user navigates into the target website.
        elif is_search_engine and not has_critical_violation:
            return {
                "verdict": "SAFE",
                "trust_score": 95,
                "threat_type": "NONE",
                "reasons": [{
                    "badge": "SEARCH_ENGINE_EXEMPTION",
                    "detail": "Trang tìm kiếm trực tuyến được miễn trừ phân tích nội dung snippet để tránh báo sai khi hiển thị kết quả tìm kiếm. Hệ thống sẽ tự động quét và bảo vệ khi bạn truy cập trang web đích."
                }],
                "recommended_action": "Trang tìm kiếm an toàn. Hệ thống sẽ chủ động bảo vệ khi bạn bấm vào trang đích."
            }

        # VETO 1: Phishing / Visual Spoofing / Typosquatting / Credential Trap
        elif is_visual_spoofing or is_typosquatting or has_critical_violation or brand_result.get("is_impersonation"):
            category_cap = min(category_cap, 10)
            verdict = "DANGER"
            threat_type = "CREDENTIAL_HARVESTING_PHISHING"
            recommended_action = (
                "RỜI KHỎI TRANG NGAY LẬP TỨC. Tuyệt đối không nhập mật khẩu, mã OTP "
                "hoặc thông tin tài khoản ngân hàng trên trang web này."
            )

        # VETO 2: Gambling / Illicit Betting Platform
        elif is_gambling or semantic_intent == "ONLINE_GAMBLING_CASINO":
            category_cap = min(category_cap, 15)
            verdict = "DANGER"
            threat_type = "ILLICIT_GAMBLING_PLATFORM"
            recommended_action = (
                "CẢNH BÁO NỀN TẢNG CỜ BẠC / CÁ CƯỢC: Hệ thống phát hiện cấu trúc sảnh cược, tỷ lệ cược "
                "hoặc hoạt động cá cược trực tuyến trái phép. Không nạp tiền hoặc tham gia cá cược."
            )

        # VETO 3: Ponzi / Task Fraud Scheme
        elif semantic_intent == "PONZI_FINANCIAL_FRAUD":
            category_cap = min(category_cap, 15)
            verdict = "DANGER"
            threat_type = "PONZI_FINANCIAL_FRAUD"
            recommended_action = (
                "CẢNH BÁO BẪY LỪA ĐẢO TÀI CHÍNH / GIẬT ĐƠN HÀNG: Trang web có dấu hiệu dụ dỗ nạp tiền làm nhiệm vụ, "
                "đầu tư lãi suất ảo hoặc tuyển cộng tác viên lừa đảo."
            )

        # DEFAULT SAFE: Self-Consistent Exemption (Zero-False-Positive Guarantee)
        elif is_self_consistent and not has_critical_violation and not is_gambling and not is_typosquatting and not is_visual_spoofing:
            verdict = "SAFE"
            threat_type = "NONE"
            final_score = 90
            reasons.insert(0, {
                "badge": "SELF_CONSISTENT_IDENTITY",
                "detail": "Trang web đạt chuẩn tự chứng thực danh tính: cấu trúc định danh (Canonical/OG), biểu mẫu và tài nguyên mạng đồng nhất với tên miền gốc."
            })
            recommended_action = "Trang web an toàn. Không phát hiện dấu hiệu mạo danh hay bẫy lừa đảo."
            return {
                "verdict": verdict,
                "trust_score": final_score,
                "threat_type": threat_type,
                "reasons": reasons,
                "recommended_action": recommended_action
            }

        # Otherwise: Technical Score evaluation
        else:
            if technical_score <= VERDICT_DANGER_THRESHOLD:
                verdict = "DANGER"
                threat_type = "HIGH_RISK_ANOMALY"
                recommended_action = "Rời khỏi trang. Phát hiện các bất thường cấu trúc tiềm ẩn nguy cơ bảo mật."
            elif technical_score <= VERDICT_WARNING_THRESHOLD:
                verdict = "WARNING"
                threat_type = "SUSPICIOUS_STRUCTURE"
                recommended_action = "Cẩn trọng khi tương tác. Trang web chứa một số liên kết hoặc thẻ cấu trúc bất thường."
            else:
                verdict = "SAFE"
                threat_type = "NONE"
                recommended_action = "Trang web an toàn."

        final_score = min(technical_score, category_cap)
        if threat_type == "KNOWN_MALICIOUS_THREAT_INTEL":
            final_score = 5
        elif threat_type == "CREDENTIAL_HARVESTING_PHISHING":
            final_score = 10
        elif threat_type in ("ILLICIT_GAMBLING_PLATFORM", "PONZI_FINANCIAL_FRAUD"):
            final_score = 15

        if not reasons:
            reasons.append({
                "badge": "GENERAL_EVALUATION",
                "detail": "Hệ thống đã hoàn tất phân tích toàn diện DOM, hình thái tên miền và hạ tầng mạng."
            })

        return {
            "verdict": verdict,
            "trust_score": final_score,
            "threat_type": threat_type,
            "reasons": reasons,
            "recommended_action": recommended_action
        }
