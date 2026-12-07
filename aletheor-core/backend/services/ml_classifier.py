"""
### File: backend/services/ml_classifier.py
ALETHEOR AI - High-Capacity Multi-Dimensional Threat Classifier (Tier 3)
Extracts 18 quantitative structural, topological, and behavioral features:
- Domain Anatomy (Length, Subdomains, Raw IP, Shannon Entropy, TLD Risk, Digit Ratio, Hyphen Count)
- Topology & Behavior (External Link Ratio, Null/Dead Link Ratio)
- Credential Traps (Sensitive Inputs, Insecure Forms, Formless Credentials)
- Natural Language & Social Engineering Signals (Word Count, Urgency Coercion, Gambling Signatures, Ponzi Patterns)
Executes inference on production ensemble (Random Forest 300 Trees + HistGradientBoosting).
"""

import math
from pathlib import Path
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import tldextract

from config import (
    HIGH_RISK_TLDS,
    RAW_IP_REGEX,
    URGENCY_KEYWORDS,
    PORTAL_LOGIN_TITLES,
    PENALTY_HIGH_RISK_TLD,
    PENALTY_HIGH_DOMAIN_ENTROPY,
    PENALTY_HIGH_EXTERNAL_LINK_RATIO,
    PENALTY_IP_IN_PAGE_URL,
    PENALTY_URGENCY_MANIPULATION,
    PENALTY_HIGH_DEAD_LINKS,
)

from services.feature_extractor_v2 import FeatureExtractor120D
from services.active_learning import ActiveLearningQueue

try:
    from services.onnx_engine import KasperskyGradeONNXEngine
except ImportError:
    try:
        from .onnx_engine import KasperskyGradeONNXEngine
    except ImportError:
        KasperskyGradeONNXEngine = None


def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon Entropy of a string to detect randomized/DGA domain names."""
    if not text:
        return 0.0
    text_len = len(text)
    freq: Dict[str, int] = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / text_len
        entropy -= p * math.log2(p)
    return round(entropy, 4)


class MLClassifier:
    """
    Production-grade ML inference engine.
    Extracts 18 features and queries the trained Ensemble model (model.joblib).
    """

    def __init__(self, model_dir: Path = None) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.model = None
        self.model_dir = model_dir or Path(__file__).parent.parent / "models"
        self.model_path = self.model_dir / "model.joblib"
        self.onnx_model_path = self.model_dir / "model_v2_kaspersky.onnx"
        self._load_production_model()

        # Initialize Kaspersky-Grade 120D ONNX Engine & Active Learning
        self.onnx_engine = None
        self.feature_extractor_120d = FeatureExtractor120D()
        self.active_learning = ActiveLearningQueue()
        self._load_onnx_engine()

    def _load_onnx_engine(self) -> None:
        try:
            if self.onnx_model_path.exists():
                self.onnx_engine = KasperskyGradeONNXEngine(
                    onnx_model_path=str(self.onnx_model_path)
                )
        except Exception:
            self.onnx_engine = None

    def _load_production_model(self) -> None:
        try:
            import joblib
            if self.model_path.exists():
                self.model = joblib.load(self.model_path)
            else:
                self.model = None
        except Exception:
            self.model = None

    def extract_feature_attributions(
        self,
        vec120: List[float],
        url: str,
        dom_meta: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Explains WHY the 120D machine learning model decided a website is a threat.
        Maps anomalous feature values to human-understandable detection methods & evidence.
        """
        attributions: List[Dict[str, Any]] = []

        if not vec120 or len(vec120) < 120:
            return attributions

        # 1. Method: Form Exfiltration & Credential Harvesting
        if vec120[55] > 0.5:  # has_telegram_sink
            attributions.append({
                "method_id": "form_exfiltration",
                "method_name": "Phân tích Luồng Dữ Liệu Biểu Mẫu",
                "badge": "ML_METHOD_TELEGRAM_SINK",
                "severity": "CRITICAL",
                "detail": "Mô hình phát hiện form gửi lén dữ liệu tới máy chủ Telegram Bot API trái phép."
            })
        if vec120[56] > 0.5:  # has_discord_sink
            attributions.append({
                "method_id": "form_exfiltration",
                "method_name": "Phân tích Luồng Dữ Liệu Biểu Mẫu",
                "badge": "ML_METHOD_DISCORD_SINK",
                "severity": "CRITICAL",
                "detail": "Mô hình phát hiện dữ liệu nhập bị chuyển hướng lén về Discord Webhook."
            })
        if vec120[54] > 0.5:  # form_action_disparity_vector
            attributions.append({
                "method_id": "form_exfiltration",
                "method_name": "Phân tích Luồng Dữ Liệu Biểu Mẫu",
                "badge": "ML_METHOD_ACTION_DISPARITY",
                "severity": "HIGH",
                "detail": "Đích đến của biểu mẫu (form action) trỏ sang tên miền lạ bên ngoài thay vì trang chủ."
            })
        if vec120[52] > 0.5:  # has_formless_password
            attributions.append({
                "method_id": "form_exfiltration",
                "method_name": "Phân tích Luồng Dữ Liệu Biểu Mẫu",
                "badge": "ML_METHOD_FORMLESS_PASSWORD",
                "severity": "HIGH",
                "detail": "Ô nhập mật khẩu được đặt ngoài thẻ form chuẩn (kỹ thuật lẩn trốn bộ lọc bảo mật)."
            })

        # 2. Method: DOM Graph & Cloned Shell Anomaly
        null_ratio = vec120[42]  # null_links_ratio
        if null_ratio >= 0.40:
            attributions.append({
                "method_id": "dom_topology",
                "method_name": "Phân tích Đồ Thị Cấu Trúc DOM",
                "badge": "ML_METHOD_NULL_ANCHORS",
                "severity": "HIGH",
                "detail": f"Tỷ lệ liên kết chết/rỗng đạt {null_ratio*100:.0f}% (liên kết trỏ về '#'), dấu hiệu điển hình của giao diện sao chép."
            })
        ext_asset = vec120[66]  # external_asset_ratio
        if ext_asset >= 0.60:
            attributions.append({
                "method_id": "dom_topology",
                "method_name": "Phân tích Đồ Thị Cấu Trúc DOM",
                "badge": "ML_METHOD_EXTERNAL_ASSETS",
                "severity": "MEDIUM",
                "detail": f"Tỷ lệ tài nguyên ngoại vi đạt {ext_asset*100:.0f}%, tải phụ thuộc từ máy chủ bên ngoài."
            })

        # 3. Method: Lexical Anatomy & Typosquatting
        brand_sim = vec120[39]  # min_damerau_levenshtein_brand_sim
        if brand_sim >= 0.70:
            attributions.append({
                "method_id": "lexical_anatomy",
                "method_name": "Phân tích Hình Thái Tên Miền & Ký Tự",
                "badge": "ML_METHOD_BRAND_LOOKALIKE",
                "severity": "HIGH",
                "detail": f"Độ tương đồng hình thái ký tự đạt {brand_sim*100:.0f}% so với thương hiệu tài chính/ngân hàng chính thức."
            })
        entropy = vec120[6]  # shannon_entropy_domain
        if entropy >= 3.8:
            attributions.append({
                "method_id": "lexical_anatomy",
                "method_name": "Phân tích Hình Thái Tên Miền & Ký Tự",
                "badge": "ML_METHOD_HIGH_ENTROPY",
                "severity": "MEDIUM",
                "detail": f"Độ ngẫu nhiên tên miền cao ({entropy:.2f}), nghi vấn tên miền sinh tự động (DGA)."
            })
        if vec120[29] > 0.5:  # high_risk_tld_flag
            attributions.append({
                "method_id": "lexical_anatomy",
                "method_name": "Phân tích Hình Thái Tên Miền & Ký Tự",
                "badge": "ML_METHOD_RISKY_TLD",
                "severity": "MEDIUM",
                "detail": "Đuôi tên miền (TLD) thuộc nhóm rủi ro cao thường xuyên bị lạm dụng trong tấn công mạng."
            })

        # 4. Method: Visual Identity & Interface Spoofing
        if vec120[77] > 0.5:  # is_visual_spoof_favicon
            attributions.append({
                "method_id": "visual_identity",
                "method_name": "Phân tích Nhận Diện Thị Giác",
                "badge": "ML_METHOD_FAVICON_SPOOF",
                "severity": "CRITICAL",
                "detail": "Biểu tượng Favicon trùng khớp mã băm Shodan của ngân hàng chính thức nhưng lưu trữ trên hạ tầng lạ."
            })
        if vec120[79] > 0.5:  # cloned_signature_detected
            attributions.append({
                "method_id": "visual_identity",
                "method_name": "Phân tích Nhận Diện Thị Giác",
                "badge": "ML_METHOD_CLONED_SIGNATURE",
                "severity": "HIGH",
                "detail": "Phát hiện chữ ký công cụ sao chép website (HTTrack/Teleport) trong cấu trúc trang."
            })
        if vec120[81] > 0.5:  # bitb_fake_window_detected
            attributions.append({
                "method_id": "visual_identity",
                "method_name": "Phân tích Nhận Diện Thị Giác",
                "badge": "ML_METHOD_BITB_ATTACK",
                "severity": "CRITICAL",
                "detail": "Phát hiện kỹ thuật Browser-in-the-Browser (BitB) giả lập thanh địa chỉ trình duyệt."
            })

        # 5. Method: Social Engineering & Natural Language
        if vec120[71] > 0.5:  # social_engineering_urgency_score
            attributions.append({
                "method_id": "social_engineering",
                "method_name": "Phân tích Thao Túng Tâm Lý & Ngôn Ngữ",
                "badge": "ML_METHOD_URGENCY_COERCION",
                "severity": "HIGH",
                "detail": "Phát hiện từ ngữ gây áp lực tâm lý thời gian (khóa tài khoản, khẩn cấp, đình chỉ, 24h)."
            })
        if vec120[72] > 0.5:  # gambling_keywords_score
            attributions.append({
                "method_id": "social_engineering",
                "method_name": "Phân tích Thao Túng Tâm Lý & Ngôn Ngữ",
                "badge": "ML_METHOD_GAMBLING_MARKERS",
                "severity": "HIGH",
                "detail": "Xuất hiện dấu hiệu cá cược, sòng bạc, tài xỉu hoặc tỷ lệ cược nhà cái."
            })

        return attributions

    def scan_social_engineering_urgency(self, text: str) -> List[str]:
        """Scans page content for psychological pressure tactics."""
        matched = []
        text_lower = text.lower()
        for kw in URGENCY_KEYWORDS:
            if kw in text_lower:
                matched.append(kw)
        return matched

    def detect_login_portal_intent(self, title: str, text: str) -> bool:
        title_lower = title.lower()
        return any(kw in title_lower for kw in PORTAL_LOGIN_TITLES)

    def extract_feature_vector(
        self,
        url: str,
        title: str,
        text_snippet: str,
        external_links_ratio: float,
        dead_links_ratio: float,
        has_sensitive_fields: bool,
        num_forms: int,
        has_formless_password: bool = False,
        insecure_form_ratio: float = 0.0,
        text_word_count: int = 0,
        gambling_score: float = 0.0,
        ponzi_score: float = 0.0
    ) -> List[float]:
        """Extracts exact 18-dimensional numerical feature vector."""
        parsed = urlparse(url)
        host = (parsed.netloc or "").split(':')[0].strip().lower()
        ext = self.extractor(host)

        domain_part = ext.domain or host
        tld_part = ext.suffix or ""
        subdomain_part = ext.subdomain or ""

        url_length = float(len(url))
        domain_length = float(len(domain_part))
        subdomain_count = float(len(subdomain_part.split('.'))) if subdomain_part else 0.0
        is_raw_ip = 1.0 if (RAW_IP_REGEX.match(url) or (any(c.isdigit() for c in host.split('.')) and len(host.split('.')) == 4)) else 0.0
        shannon_entropy = calculate_shannon_entropy(domain_part)
        high_risk_tld = 1.0 if tld_part in HIGH_RISK_TLDS else 0.0

        digits = sum(c.isdigit() for c in host)
        digit_ratio = float(digits / len(host)) if host else 0.0
        hyphen_count = float(host.count('-'))

        has_brand_keyword = 1.0 if any(b in host for b in ["bank", "pay", "login", "auth", "verify", "secure"]) else 0.0
        ext_ratio = float(max(0.0, min(1.0, external_links_ratio)))
        null_ratio = float(max(0.0, min(1.0, dead_links_ratio)))
        has_sensitive = 1.0 if has_sensitive_fields else 0.0
        insecure_ratio = float(max(0.0, min(1.0, insecure_form_ratio)))
        formless_pwd = 1.0 if has_formless_password else 0.0

        words = float(text_word_count) if text_word_count > 0 else float(len(text_snippet.split()))
        urgency_matches = len(self.scan_social_engineering_urgency(f"{title} {text_snippet}"))
        urgency_score = float(urgency_matches)

        return [
            url_length, domain_length, subdomain_count, is_raw_ip, shannon_entropy,
            high_risk_tld, digit_ratio, hyphen_count, has_brand_keyword,
            ext_ratio, null_ratio, has_sensitive, insecure_ratio, formless_pwd,
            words, urgency_score, float(gambling_score), float(ponzi_score)
        ]

    def predict(
        self,
        url: str,
        title: str,
        text_snippet: str,
        external_links_ratio: float,
        dead_links_ratio: float,
        has_sensitive_fields: bool,
        num_forms: int,
        has_formless_password: bool = False,
        insecure_form_ratio: float = 0.0,
        text_word_count: int = 0,
        gambling_score: float = 0.0,
        ponzi_score: float = 0.0,
        ssl_issuer: Optional[str] = None,
        estimated_domain_age_days: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Executes ML model inference on 18 features and combines with forensic heuristics.
        """
        findings: List[Dict[str, str]] = []
        penalty = 0

        # Extract 18 features
        feature_vector = self.extract_feature_vector(
            url=url,
            title=title,
            text_snippet=text_snippet,
            external_links_ratio=external_links_ratio,
            dead_links_ratio=dead_links_ratio,
            has_sensitive_fields=has_sensitive_fields,
            num_forms=num_forms,
            has_formless_password=has_formless_password,
            insecure_form_ratio=insecure_form_ratio,
            text_word_count=text_word_count,
            gambling_score=gambling_score,
            ponzi_score=ponzi_score
        )

        # ---------------------------------------------------------------------
        # 1. Kaspersky-Grade 120D ONNX Runtime Engine Inference
        # ---------------------------------------------------------------------
        onnx_result = None
        onnx_prob = 0.0

        if self.onnx_engine is not None:
            try:
                dom_meta = {
                    "title": title,
                    "has_password": has_sensitive_fields,
                    "has_formless_password": has_formless_password,
                    "null_links_ratio": dead_links_ratio,
                    "total_links": 10 if dead_links_ratio > 0 else 0
                }
                ssl_info = {
                    "issuer": ssl_issuer or ("DigiCert / Let's Encrypt" if url.startswith("https") else None),
                    "domain_age_days": estimated_domain_age_days or 365,
                    "valid_days": 365 if url.startswith("https") else 0
                }
                vec120 = self.feature_extractor_120d.extract(
                    url=url,
                    dom_telemetry=dom_meta,
                    ssl_info=ssl_info,
                    html_content=text_snippet
                )
                onnx_result = self.onnx_engine.predict_risk(vec120)
                onnx_prob = onnx_result.get("calibrated_probability", 0.0)

                # Record in Active Learning Queue if prediction falls in uncertainty band
                self.active_learning.record_sample(
                    url=url,
                    probability=onnx_prob,
                    feature_vector_120d=vec120,
                    dom_telemetry=dom_meta
                )

                # Cost-Sensitive thresholding: only flag threat if probability exceeds threshold
                if onnx_result.get("is_threat") and onnx_prob >= 0.70:
                    penalty += int(onnx_prob * 50)
                    findings.append({
                        "badge": "ALETHEOR_ONNX_THREAT_DETECTED",
                        "detail": (
                            f"Mô hình học máy Aletheor ONNX C++ SIMD (120 đặc trưng đa phương thức) "
                            f"xác định nguy cơ độc hại với độ tin cậy hiệu chuẩn {onnx_prob*100:.1f}% "
                            f"(độ trễ {onnx_result['latency_ms']:.2f}ms)."
                        )
                    })
                    # Explain exact contributing methods & features for Explainable AI (XAI)
                    attributions = self.extract_feature_attributions(vec120, url, dom_meta)
                    onnx_result["attributions"] = attributions
                    for attr in attributions:
                        findings.append({
                            "badge": attr["badge"],
                            "detail": f"[{attr['method_name']}] {attr['detail']}"
                        })
            except Exception:
                onnx_result = None

        # ---------------------------------------------------------------------
        # 1.2 Legacy Ensemble Model Inference (Fallback / Co-verification)
        # ---------------------------------------------------------------------
        ml_probability = onnx_prob if onnx_result else 0.0
        if self.model is not None and not onnx_result:
            try:
                probs = self.model.predict_proba([feature_vector])[0]
                ml_probability = float(probs[1]) if len(probs) > 1 else float(probs[0])
            except Exception:
                ml_probability = 0.0

        if ml_probability >= 0.75 and not any(f.get("badge") == "ALETHEOR_ONNX_THREAT_DETECTED" for f in findings):
            penalty += int(ml_probability * 50)
            findings.append({
                "badge": "ML_ENSEMBLE_HIGH_RISK",
                "detail": (
                    f"Mô hình học máy Ensemble (300 cây Random Forest + Gradient Boosting) "
                    f"đoán định nguy cơ độc hại với độ tin cậy {ml_probability*100:.1f}% "
                    f"dựa trên 18 đặc trưng cấu trúc & hành vi."
                )
            })

        # ---------------------------------------------------------------------
        # 2. Forensic Diagnostic Badges (for explainability)
        # ---------------------------------------------------------------------
        entropy = feature_vector[4]
        high_risk_tld = feature_vector[5]
        is_ip = feature_vector[3]
        urgency_score = feature_vector[15]

        if entropy > 3.8 and feature_vector[1] > 8:
            penalty += PENALTY_HIGH_DOMAIN_ENTROPY
            findings.append({
                "badge": "HIGH_ENTROPY_DOMAIN",
                "detail": f"Độ ngẫu nhiên tên miền cao ({entropy:.2f}), nghi vấn tên miền sinh thuật toán tự động (DGA)."
            })

        if high_risk_tld > 0.5:
            penalty += PENALTY_HIGH_RISK_TLD
            findings.append({
                "badge": "HIGH_RISK_TLD",
                "detail": "Đuôi tên miền thuộc nhóm giá rẻ thường xuyên bị lạm dụng trong các chiến dịch tấn công mạng."
            })

        if is_ip > 0.5:
            penalty += PENALTY_IP_IN_PAGE_URL
            findings.append({
                "badge": "IP_HOST_DETECTED",
                "detail": "Trang web truy cập trực tiếp qua địa chỉ IP máy chủ thay vì tên miền chuẩn."
            })

        if urgency_score > 0:
            urgency_matches = self.scan_social_engineering_urgency(f"{title} {text_snippet}")
            penalty += PENALTY_URGENCY_MANIPULATION
            findings.append({
                "badge": "URGENCY_MANIPULATION",
                "detail": (
                    f"Phát hiện dấu hiệu thao túng tâm lý bằng áp lực thời gian/đe dọa "
                    f"('{', '.join(urgency_matches[:2])}')."
                )
            })

        if dead_links_ratio > 0.40 and has_sensitive_fields:
            penalty += PENALTY_HIGH_DEAD_LINKS
            findings.append({
                "badge": "CLONED_TEMPLATE_ANOMALY",
                "detail": f"Tỷ lệ liên kết chết bất thường ({dead_links_ratio*100:.0f}% liên kết trống '#')."
            })

        has_login_intent = self.detect_login_portal_intent(title, text_snippet)

        final_prob = max(ml_probability, min(1.0, (penalty + (20 if has_sensitive_fields else 0)) / 100.0))

        return {
            "phishing_probability": round(final_prob, 3),
            "ml_model_probability": round(ml_probability, 3),
            "is_suspicious": final_prob >= 0.45 or penalty >= 35,
            "has_login_intent": has_login_intent,
            "penalty": penalty,
            "findings": findings,
            "onnx_inference": onnx_result,
            "attributions": onnx_result.get("attributions", []) if onnx_result else []
        }
