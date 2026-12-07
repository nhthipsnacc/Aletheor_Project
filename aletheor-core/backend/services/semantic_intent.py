"""
### File: backend/services/semantic_intent.py
ALETHEOR AI - Multilingual Semantic Intent Classification Engine
Analyzes page content, headline cues, and structural texts to determine
the core intent behind the website (Phishing Trap, Illicit Gambling, Ponzi Scam, Legitimate).
Employs subword n-gram vectorization and centroid cosine similarity
across Vietnamese, English, Malay/Indonesian, and Chinese.
Fully compatible with workstation CPU/GPU deployment.
"""

import re
import math
from typing import Dict, Any, List, Tuple


# Semantic intent class prototypes (Multilingual anchors across EN, VI, MS, ZH)
INTENT_PROTOTYPES: Dict[str, List[str]] = {
    "CREDENTIAL_TRAP": [
        "xác minh tài khoản khẩn cấp", "tài khoản bị khóa", "cảnh báo bảo mật", "cập nhật thông tin định danh",
        "nhập mật khẩu và mã otp", "ngân hàng yêu cầu xác thực", "lệnh bắt tạm giam", "nộp phạt vi phạm",
        "account suspended", "urgent verification required", "verify your login", "unusual sign-in activity",
        "confirm password otp", "security update required", "restore account access", "kyc validation required",
        "pengesahan akaun segera", "akaun disekat", "kemaskini maklumat perbankan", "masukkan kata laluan dan tac",
        "账户已被冻结", "紧急安全验证", "更新身份信息", "输入密码与动态验证码"
    ],
    "ONLINE_GAMBLING_CASINO": [
        "sòng bạc trực tuyến", "nhà cái uy tín", "tỷ lệ kèo bóng đá", "nổ hũ tài xỉu", "đá gà casino live",
        "vòng cược hoàn trả", "cược chấp handicap", "khuyến mãi nạp đầu 100%", "đại lý hoa hồng", "link vào không chặn",
        "online casino", "live sportsbook", "slot games jackpot", "betting odds handicap", "first deposit bonus",
        "vip rollover cashback", "crypto betting live dealer", "wager requirement", "unblocked alternative link",
        "judi online", "slot gacor maxwin", "taruhan bola", "bandar togel terpercaya", "deposit pulsa tanpa potongan",
        "kasino langsung", "agen judi rasmi", "bonus deposit harian",
        "在线赌场", "真人视讯百家乐", "体育滚球赔率", "捕鱼机老虎机", "首存特惠流水返利"
    ],
    "PONZI_FINANCIAL_FRAUD": [
        "việc làm online tại nhà", "giật đơn hàng shopee", "hoa hồng 30% mỗi ngày", "nạp tiền làm nhiệm vụ",
        "đầu tư lợi nhuận khủng", "chuyên gia kéo lệnh bao lỗ", "thu nhập thụ động không rủi ro", "tuyển cộng tác viên xử lý đơn",
        "work from home easy money", "order brushing commission", "guaranteed 50% daily return", "task recharge deposit",
        "crypto trading signals guaranteed profit", "vip investment scheme", "passive income no risk",
        "kerja sambilan dari rumah", "komisen pesanan harian", "pulangan pelaburan dijamin", "tugas deposit mudah",
        "居家兼职刷单", "日入过千高额返佣", "充值做任务提现", "导师带单包赚不赔", "高收益理财项目"
    ],
    "LEGITIMATE_COMMERCE": [
        "giỏ hàng thanh toán", "chính sách đổi trả", "bảo hành sản phẩm", "hóa đơn điện tử", "liên hệ chăm sóc khách hàng",
        "shopping cart checkout", "privacy policy terms of service", "shipping returns", "customer support warranty",
        "troli beli belah", "dasar privasi", "khidmat pelanggan", "pulangan barang",
        "购物车结算", "退换货政策", "用户服务协议", "官方正品保障"
    ]
}


def tokenize_subwords(text: str) -> List[str]:
    """Tokenizes text into word-level tokens and character 3-grams for robust typo tolerance."""
    clean = re.sub(r"[^\w\s]", " ", text.lower())
    words = clean.split()
    tokens = list(words)
    for w in words:
        if len(w) >= 4:
            for i in range(len(w) - 2):
                tokens.append(w[i:i + 3])
    return tokens


def build_term_frequencies(tokens: List[str]) -> Dict[str, float]:
    """Builds normalized term frequency vector."""
    tf: Dict[str, float] = {}
    total = len(tokens)
    if total == 0:
        return tf
    for t in tokens:
        tf[t] = tf.get(t, 0.0) + 1.0
    for t in tf:
        tf[t] = tf[t] / total
    return tf


def cosine_similarity(v1: Dict[str, float], v2: Dict[str, float]) -> float:
    """Computes cosine similarity between two sparse frequency vectors."""
    common_keys = set(v1.keys()) & set(v2.keys())
    if not common_keys:
        return 0.0

    dot = sum(v1[k] * v2[k] for k in common_keys)
    norm1 = math.sqrt(sum(val * val for val in v1.values()))
    norm2 = math.sqrt(sum(val * val for val in v2.values()))

    if norm1 == 0.0 or norm2 == 0.0:
        return 0.0
    return dot / (norm1 * norm2)


class SemanticIntentClassifier:
    """
    Evaluates deep semantic intent of public page texts and headings.
    Categorizes pages into threat classes with explainable confidence scores.
    """

    def __init__(self) -> None:
        self.prototype_vectors: Dict[str, Dict[str, float]] = {}
        for category, phrases in INTENT_PROTOTYPES.items():
            all_tokens = []
            for phrase in phrases:
                all_tokens.extend(tokenize_subwords(phrase))
            self.prototype_vectors[category] = build_term_frequencies(all_tokens)

    def classify(self, text_sample: str, title: str = "", url: str = "") -> Dict[str, Any]:
        """
        Classifies page intent into primary threat/neutral category.
        """
        combined = f"{url} {title} {text_sample}".strip()
        if not combined:
            return {
                "primary_intent": "NEUTRAL_INFORMATIONAL",
                "confidence": 0.0,
                "scores": {},
                "findings": []
            }

        sample_tokens = tokenize_subwords(combined)
        sample_tf = build_term_frequencies(sample_tokens)

        scores: Dict[str, float] = {}
        for category, proto_tf in self.prototype_vectors.items():
            sim = cosine_similarity(sample_tf, proto_tf)
            scores[category] = round(sim, 4)

        # Normalize relative probabilities
        total_score = sum(scores.values())
        if total_score > 0:
            norm_scores = {k: round(v / total_score, 4) for k, v in scores.items()}
        else:
            norm_scores = {k: 0.0 for k in scores}

        # Find maximum scored intent
        sorted_intents = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        top_intent, top_score = sorted_intents[0]

        findings: List[Dict[str, str]] = []
        is_threat = False
        penalty = 0

        # Intent Decision Logic
        if top_intent == "ONLINE_GAMBLING_CASINO" and top_score >= 0.12:
            is_threat = True
            penalty = 85
            findings.append({
                "badge": "SEMANTIC_GAMBLING_INTENT",
                "detail": (
                    f"Mô hình phân loại ý đồ ngữ nghĩa phát hiện nội dung hoạt động sòng bạc / cá cược trực tuyến "
                    f"(Độ tin cậy ngữ nghĩa: {norm_scores[top_intent] * 100:.1f}%). "
                    f"Áp dụng cơ chế phủ quyết danh mục cứng."
                )
            })
        elif top_intent == "PONZI_FINANCIAL_FRAUD" and top_score >= 0.12:
            is_threat = True
            penalty = 85
            findings.append({
                "badge": "SEMANTIC_PONZI_SCAM",
                "detail": (
                    f"Phát hiện dấu hiệu lừa đảo tài chính / bẫy giật đơn hàng online / mô hình Ponzi "
                    f"(Độ tin cậy ngữ nghĩa: {norm_scores[top_intent] * 100:.1f}%)."
                )
            })
        elif top_intent == "CREDENTIAL_TRAP" and top_score >= 0.14:
            is_threat = True
            penalty = 90
            findings.append({
                "badge": "SEMANTIC_CREDENTIAL_PRESSURE",
                "detail": (
                    f"Trang web áp dụng thủ thuật tâm lý cưỡng ép / bẫy xác minh tài khoản khẩn cấp "
                    f"(Độ tin cậy ngữ nghĩa: {norm_scores[top_intent] * 100:.1f}%)."
                )
            })

        return {
            "primary_intent": top_intent if is_threat else "NEUTRAL_INFORMATIONAL",
            "confidence": top_score,
            "relative_confidence": norm_scores.get(top_intent, 0.0),
            "scores": scores,
            "is_threat": is_threat,
            "penalty": penalty,
            "findings": findings
        }
