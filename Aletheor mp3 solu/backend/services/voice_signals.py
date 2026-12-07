"""
### File: backend/services/voice_signals.py
ALETHEOR MP3 CHECKER - Voice Taxonomy & Neutral Observation
(1) TAXONOMY: danh mục nhãn giọng nói kèm mức độ nghiêm trọng và hướng dẫn cho AI.
(2) OBSERVATION: các gợi ý quan sát được từ lời nói (chỉ để tham khảo, TUYỆT ĐỐI không
    cộng/trừ điểm và không tự quyết định phán quyết - quyết định thuộc về AI).

Nguyên tắc: một từ khóa đơn lẻ KHÔNG BAO GIỜ được dùng để kết luận lừa đảo. Cơ quan
chức năng, ngân hàng, bệnh viện, trường học thật cũng nói đủ các từ đó.
"""

import re
from typing import Any, Dict, List, Tuple

from services.text_normalizer import normalize

# Mức độ nghiêm trọng:
#   hard -> nhãn này nếu AI gắn thì phán quyết bị giới hạn điểm tương ứng
#   soft -> nhãn mang tính thông tin, KHÔNG tự giới hạn điểm, KHÔNG tự kết luận lừa đảo
VOICE_TAXONOMY: Dict[str, Dict[str, Any]] = {
    "VOICE_AUTHORITY_IMPERSONATION": {
        "severity": "soft",
        "label": "Mạo danh cơ quan chức năng / nhân viên chính thức",
        "description": "Người gọi tự xưng là cơ quan chức năng, ngân hàng, bệnh viện, công ty.",
        "guidance": "CHỈ gắn nhãn này khi lời nói có dấu hiệu giả dạng cụ thể: yêu cầu OTP/mật khẩu/số thẻ, "
                    "đòi chuyển tiền, đe dọa bắt giữ, dẫn tới kênh/đường dẫn/số điện thoại không chính thức, "
                    "hoặc nội dung trái với quy trình thật của tổ chức đó. "
                    "Tự giới thiệu là cơ quan chức năng KHÔNG phải bằng chứng lừa đảo.",
    },
    "VOICE_LEGAL_THREAT": {
        "severity": "hard",
        "label": "Đe dọa pháp lý, bắt giữ, truy nã",
        "description": "Đe dọa bắt giữ, thu hồi giấy phép, xử phạt để ép nạn nhân hành động.",
        "guidance": "Cần lời đe dọa cụ thể kèm yêu cầu hành động (tiền, OTP, ra làm).",
    },
    "VOICE_CREDENTIAL_REQUEST": {
        "severity": "hard",
        "label": "Yêu cầu thông tin bí mật (OTP / mật khẩu / PIN / số thẻ)",
        "description": "Người gọi đòi người dùng cung cấp mã xác thực, mật khẩu, PIN, CVV, số thẻ, CCCD.",
        "guidance": "Tổ chức tài chính thật KHÔNG bao giờ yêu cầu OTP/mật khẩu qua cuộc gọi. "
                    "Đây là dấu hiệu mạnh, nhưng vẫn cần trích dẫn câu nói cụ thể.",
    },
    "VOICE_PAYMENT_REQUEST": {
        "severity": "hard",
        "label": "Yêu cầu chuyển tiền / nộp phạt / nạp tiền",
        "description": "Người gọi yêu cầu chuyển tiền, nộp phạt, đặt cọc hoặc nạp tiền vào tài khoản khác.",
        "guidance": "Chỉ gắn khi có yêu cầu hành động tài chính rõ ràng từ người gọi.",
    },
    "VOICE_QR_PAYMENT": {
        "severity": "hard",
        "label": "Lừa đảo thanh toán qua mã QR",
        "description": "Bảo người dùng quét mã QR để chuyển tiền hoặc xác minh.",
        "guidance": "Mã QR do người gọi chỉ định luôn là dấu hiệu rủi ro cao.",
    },
    "VOICE_URGENCY": {
        "severity": "soft",
        "label": "Thúc ép thời gian",
        "description": "Người gọi tạo cảm giác phải hành động ngay lập tức.",
        "guidance": "Mốc thời gian mang tính thông báo (giao dịch lúc 14h05, hạn 23/10, nhắc lịch hẹn) "
                    "KHÔNG phải là thúc ép. Chỉ gắn khi thời gian được dùng để ép hành động.",
    },
    "VOICE_ISOLATION": {
        "severity": "hard",
        "label": "Yêu cầu giữ bí mật / cô lập nạn nhân",
        "description": "Dặn không nói với người thân, không cần hỏi ai, giữ kín.",
        "guidance": "Yêu cầu cô lập nạn nhân là dấu hiệu thao túng mạnh.",
    },
    "VOICE_GAMBLING_INVESTMENT": {
        "severity": "hard",
        "label": "Mời cá cược / đầu tư sinh lời / việc làm online",
        "description": "Cam kết lợi nhuận, mời cá cược, mời nạp tiền vào nhà cái, tuyển dụp hoa hồng cao.",
        "guidance": "Cần có lời mời cụ thể kèm điều kiện tài chính.",
    },
    "VOICE_MALWARE_DOWNLOAD": {
        "severity": "hard",
        "label": "Cài ứng dụng / tải tệp",
        "description": "Yêu cầu cài app, tải APK/EXE, cấp quyền truy cập.",
        "guidance": "Cần có yêu cầu cài đặt cụ thể.",
    },
    "VOICE_BRAND_MISREPRESENTATION": {
        "severity": "soft",
        "label": "Nhắc tới thương hiệu tài chính / điện tử",
        "description": "Lời nói nhắc tới ngân hàng, ví điện tử, sàn thương mại điện tử.",
        "guidance": "Chỉ là thông tin tham khảo. Trở thành rủi ro khi đi kèm yêu cầu nhạy cảm "
                    "hoặc đường dẫn lệch với thương hiệu đó.",
    },
    "VOICE_FAKE_AUTHORITY_POLICE_COMMON": {
        "severity": "hard",
        "label": "Kịch bản giả cảnh sát truy nã người nước ngoài",
        "description": "Kịch bản quen thuộc: giả công an truy nã người Trung Quốc, đòi nộp tiền bảo lãnh.",
        "guidance": "Cần có mệnh lệnh truy nã giả kèm yêu cầu nộp tiền.",
    },
    "VOICE_FAMILY_EMERGENCY": {
        "severity": "hard",
        "label": "Giả danh người thân / cấp cứu để xin tiền",
        "description": "Giả người thân đang cấp cứu, tai nạn, cần tiền gấp.",
        "guidance": "Cần có yêu cầu tiền kèm lý do cấp cứu.",
    },
    "PHISHING_BRAND_IMPERSONATION": {
        "severity": "hard",
        "label": "Mạo danh thương hiệu để chiếm thông tin",
        "description": "Dùng thương hiệu tài chính/điện tử để lấy thông tin đăng nhập.",
        "guidance": "Cần có yêu cầu thông tin bí mật hoặc đường dẫn lệch thương hiệu.",
    },
    "ONLINE_GAMBLING": {
        "severity": "hard",
        "label": "Cá cược / sòng bạc trực tuyến",
        "description": "Mời cá cược, nạp tiền vào nhà cái, xổ số.",
        "guidance": "Cần có lời mời tham gia cá cược.",
    },
    "INVESTMENT_PONZI_SCAM": {
        "severity": "hard",
        "label": "Lừa đảo đầu tư / đa cấp",
        "description": "Cam kết lợi nhuận, mô hình đa cấp, việc làm online trả hoa hồng cao.",
        "guidance": "Cần có cam kết lợi nhuận hoặc cơ chế giới thiệu.",
    },
    "PSYCHOLOGICAL_COERCION": {
        "severity": "hard",
        "label": "Thao túng tâm lý",
        "description": "Dùng tâm lý để ép nạn nhân làm theo (quyền lực, hối hận, xấu hổ).",
        "guidance": "Cần có áp lực tâm lý rõ ràng.",
    },
    "CREDENTIAL_THEFT": {
        "severity": "hard",
        "label": "Đánh cắt thông tin đăng nhập",
        "description": "Thu thập OTP, mật khẩu, số thẻ, mã PIN.",
        "guidance": "Tương đương VOICE_CREDENTIAL_REQUEST.",
    },
    "DELIVERY_PAYMENT_SCAM": {
        "severity": "hard",
        "label": "Lừa đảo giao hàng / thanh toán",
        "description": "Giả shipper, COD giả, phí giao hàng, phí xác minh.",
        "guidance": "Cần có yêu cầu thanh toán phụ cho đơn hàng.",
    },
    "MALWARE_DOWNLOAD": {
        "severity": "hard",
        "label": "Phát tánh mã độc",
        "description": "Hướng dẫn cài đặt tệp/ứng dụng độc hại.",
        "guidance": "Cần có yêu cầu cài đặt cụ thể.",
    },
    "MULTIMODAL_BRAND_SPOOFING": {
        "severity": "hard",
        "label": "Giả mạo đa phương thức",
        "description": "Kết hợp giọng nói với đường dẫn, mã QR, ứng dụng, ví điện tử để mạo danh.",
        "guidance": "Cần có tối thiểu hai kênh (giọng nói + link/QR/số điện thoại) cùng trỏ về một thương hiệu.",
    },
    "SAFE_LEGITIMATE": {
        "severity": "none",
        "label": "Nội dung hợp pháp",
        "description": "Thông báo giao dịch, nhắc nhở, hỗ trợ khách hàng, xác nhận lịch hẹn - không đòi hành động nhạy cảm.",
        "guidance": "Gắn nhãn này khi lời nói không chứa yêu cầu nhạy cảm nào và người gọi "
                    "không dẫn dắt tới kênh không chính thức.",
    },
    "UNSURE": {
        "severity": "none",
        "label": "Chưa đủ cơ sở phân loại",
        "description": "Lời nói quá ngắn, mơ hồ hoặc không liên quan tới lừa đảo.",
        "guidance": "Dùng khi lời nói không đủ thông tin để kết luận.",
    },
}

# Nhãn cứng: AI gắn thì phán quyết bị giới hạn điểm
HARD_LABELS = {
    label for label, meta in VOICE_TAXONOMY.items() if meta.get("severity") == "hard"
}

# Trần điểm an toàn (điểm CAO = an toàn) áp dụng cho nhãn cứng do AI gắn
CATEGORY_CAPS: Dict[str, int] = {
    "VOICE_CREDENTIAL_REQUEST": 25,
    "CREDENTIAL_THEFT": 25,
    "VOICE_FAKE_AUTHORITY_POLICE_COMMON": 25,
    "ONLINE_GAMBLING": 20,
    "VOICE_GAMBLING_INVESTMENT": 30,
    "VOICE_MALWARE_DOWNLOAD": 30,
    "MALWARE_DOWNLOAD": 30,
    "VOICE_PAYMENT_REQUEST": 35,
    "VOICE_LEGAL_THREAT": 35,
    "VOICE_QR_PAYMENT": 35,
    "PHISHING_BRAND_IMPERSONATION": 35,
    "INVESTMENT_PONZI_SCAM": 35,
    "PSYCHOLOGICAL_COERCION": 40,
    "MULTIMODAL_BRAND_SPOOFING": 45,
    "VOICE_ISOLATION": 50,
    "VOICE_FAMILY_EMERGENCY": 50,
    "DELIVERY_PAYMENT_SCAM": 55,
}

# Hành động bắt buộc theo nhãn cứng
MANDATORY_ACTIONS: Dict[str, str] = {
    "VOICE_CREDENTIAL_REQUEST": "Tuyệt đối không đọc hoặc cung cấp OTP, mật khẩu, mã PIN, CVV hay số thẻ qua cuộc gọi.",
    "CREDENTIAL_THEFT": "Tuyệt đối không cung cấp thông tin đăng nhập cho người gọi này.",
    "VOICE_PAYMENT_REQUEST": "Không chuyển tiền, không nộp phạt; xác minh lại qua kênh chính thức của tổ chức.",
    "VOICE_QR_PAYMENT": "Không quét mã QR do người lọc cung cấp và không xác nhận giao dịch.",
    "VOICE_LEGAL_THREAT": "Cơ quan chức năng không yêu cầu chuyển tiền qua cuộc gọi; hãy gọi trực tiếp hotline chính thức.",
    "VOICE_AUTHORITY_IMPERSONATION": "Cắm máy, tự tra số hotline của ngân hàng/cơ quan chức năng để xác minh người gọi.",
    "VOICE_ISOLATION": "Báo ngay cho người thân hoặc cơ quan chức năng; lừa đảo thường cố cô lập nạn nhân.",
    "VOICE_GAMBLING_INVESTMENT": "Không nạp tiền, không mở tài khoản cược và không đăng ký dịch vụ 'đầu tư' qua cuộc gọi.",
    "VOICE_MALWARE_DOWNLOAD": "Không cài ứng dụng và không cấp quyền truy cập cho thiết bị.",
    "MALWARE_DOWNLOAD": "Không tải, không cài đặt tệp và không cấp quyền truy cập cho thiết bị.",
    "VOICE_FAKE_AUTHORITY_POLICE_COMMON": "Không nộp tiền, không cung cấp giấy tờ cho người gọi không rõ danh tính.",
    "VOICE_FAMILY_EMERGENCY": "Gọi lại cho người thân bằng số điện thoại đã lưu để xác minh, không giao tiền ngay.",
    "PHISHING_BRAND_IMPERSONATION": "Đối chiếu tên miền chính thức của tổ chức trước khi đăng nhập.",
    "PSYCHOLOGICAL_COERCION": "Không làm theo yêu cầu khẩn cấp; kiểm tra lại qua kênh chính thức.",
    "ONLINE_GAMBLING": "Không nạp tiền, không cài ứng dụng và không mở tài khoản cược.",
    "INVESTMENT_PONZI_SCAM": "Không chuyển khoản, không đăng ký tài khoản và không trả phí nạp tiền.",
    "DELIVERY_PAYMENT_SCAM": "Kiểm tra đơn hàng trực tiếp trên ứng dụng chính thức, không thanh toán phí qua cuộc gọi.",
    "MULTIMODAL_BRAND_SPOOFING": "Xác minh lại kênh liên hệ chính thức; cảnh giác với đường dẫn rút gọn và mã QR lạ.",
}

# Nhãn mang tính thông tin - KHÔNG bao giờ tự giới hạn điểm
SOFT_LABELS = {
    label for label, meta in VOICE_TAXONOMY.items() if meta.get("severity") == "soft"
}

# Từ khóa chỉ để QUAN SÁT (không cộng/trừ điểm, không gắn nhãn quyết định)
OBSERVATION_KEYWORDS: List[Tuple[str, str, str]] = [
    ("authority_terms", r"cong an|cang sat|thue|toan an|nguoi thu|nhan vien|chuyen vien|canh sat giao thong|"
     r"bank|maybank|cimb|dbs|vietcombank|techcombank|bidv|vietinbank|mb bank|momo|shopee|"
     r"polis|polis|pegawai|bank of china|giấy tờ",
     "Lời nói nhắc tới cơ quan chức năng / thương hiệu tài chính."),
    ("credential_terms", r"ma otp|otp|mat khau|passcode|\bpin\b|cvv|so the|cccd|cmnd|ma xac thuc|"
     r"kod otp|kata laluan|pin atm",
     "Lời nói có nhắc tới mã xác thực / mật khẩu / số thẻ."),
    ("payment_terms", r"chuyen khoan|chuyen tien|nop phat|nap tien|dat coc|transfer money|send money|top up",
     "Lời nói có nhắc tới chuyển tiền / nộp phạt."),
    ("urgency_terms", r"gap|ngay lap tuc|trong vong \d+ (gio|phut|ngay)|segera|urgent|immediately|within \d+",
     "Lời nói có nhắc tới mốc thời gian."),
    ("isolation_terms", r"doi nói voi ai|khong noi voi ai|khong can hoi ai|giu kín|don't tell anyone|keep this secret",
     "Lời nói có nhắc tới việc giữ bí mật."),
    ("link_voice_terms", r"truy cap|website|dua den|ung dung tai|download|tai app|quet ma|ma qr|scan",
     "Lời nói có nhắc tới đường dẫn / ứng dụng / mã QR."),
]


def label_for(category: str) -> str:
    meta = VOICE_TAXONOMY.get(category)
    if meta:
        return str(meta["label"])
    return category


def taxonomy_prompt_block() -> str:
    """Khối mô tả danh mục nhãn để đưa vào prompt của AI."""
    lines: List[str] = []
    for label, meta in VOICE_TAXONOMY.items():
        lines.append(f"- {label} ({meta['severity']}): {meta['description']} Dùng khi: {meta['guidance']}")
    return "\n".join(lines)


def observe(transcript: str) -> List[Dict[str, str]]:
    """Ghi nhận các gợi ý quan sát được trong lời nói.

    Kết quả CHỈ để hiển thị tham khảo: không cộng điểm, không trừ điểm, không gắn nhãn
    quyết định. Quyết định cuối cùng do AI đưa ra dựa trên ngữ cảnh đầy đủ.
    """
    haystack = normalize(transcript)
    observations: List[Dict[str, str]] = []
    for code, pattern, note in OBSERVATION_KEYWORDS:
        matches = re.findall(pattern, haystack, flags=re.IGNORECASE)
        if not matches:
            continue
        observations.append(
            {
                "code": code,
                "detail": f"{note} Số lần xuất hiện: {len(matches)}. Đây là gợi ý tham khảo, "
                "không phải bằng chứng - cuộc gọi hợp pháp cũng có thể chứa các từ này.",
            }
        )
    return observations
