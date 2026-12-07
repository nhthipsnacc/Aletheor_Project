"""
### File: backend/services/spoken_parser.py
ALETHEOR MP3 CHECKER - Spoken Form Parser
Biến các cách phát âm bằng lời ("abc dot com", "không chín không một hai ba")
thành dạng viết để tìm tên miền, số điện thoại và số tài khoản trong lời nói.

Mọi hàm đều "best effort": nếu không chắc chắn thì bỏ qua, không bịa dữ liệu.
"""

import re
from typing import Dict, List

# Từ đọc số (sau khi đã bỏ dấu)
DIGIT_TOKENS: Dict[str, int] = {
    "mot": 1,
    "hai": 2,
    "ba": 3,
    "bon": 4,
    "nam": 5,
    "sau": 6,
    "bay": 7,
    "tam": 8,
    "chin": 9,
    "khong": 0,
}

# Từ đọc chữ cái dùng để đánh vần tên miền
LETTER_TOKENS: Dict[str, str] = {
    "a": "a", "â": "a", "ay": "a", "e": "e", "ê": "e", "i": "i", "o": "o", "ô": "o",
    "u": "u", "u": "u", "y": "y", "r": "r", "rờ": "r", "s": "s", "sờ": "s", "t": "t",
    "tê": "t", "v": "v", "vê": "v", "x": "x", "xê": "x", "d": "d", "dê": "d",
    "g": "g", "gờ": "g", "h": "h", "hát": "h", "k": "k", "cờ": "k", "l": "l",
    "lờ": "l", "m": "m", "mờ": "m", "n": "n", "nờ": "n", "p": "p", "pi": "p",
    "q": "q", "u": "u", "w": "w", "x": "x", "y": "y", "z": "z",
}

DOT_TOKENS = {"dot", "cham", "huyen", "diem", "dotcom"}
SLASH_TOKENS = {"slash", "sap x", "sep"}
COLON_TOKENS = {"hai cham", "co lon", "colon", "hai cham moi"}

TOKEN_PATTERN = re.compile(r"[a-z0-9]+(?:[ -][a-z0-9]+)*")

# Các tên miền phổ biến - chỉ dán nhãn khi phần đuôi nằm trong danh sách này
KNOWN_TLDS = {
    "com", "vn", "my", "net", "org", "edu", "gov", "io", "co", "top", "xyz", "link",
    "site", "app", "shop", "store", "cc", "info", "biz", "me", "tv", "pro", "asia",
    "sg", "th", "ph", "id", "us", "uk", "ca", "in", "jp", "kr", "cn", "eu", "de",
    "fr", "nl", "ru", "su", "club", "work", "icu", "cfd", "fun", "live", "online",
    "tech", "space", "website", "press", "gg", "gl", "cloud", "digital", "group",
}

# Từ thường gặp - không được dán vào tên miền để tránh ghép sai
STOPWORDS = {
    "va", "hoac", "hay", "nhu", "ma", "nhung", "nen", "de", "cho", "voi", "ve",
    "tu", "den", "cua", "ban", "toi", "anh", "chi", "em", "minh", "se", "mot",
    "can", "phai", "lam", "nhanh", "ngay", "trong", "vuot", "qua", "khong", "co",
    "gi", "nhe", "ok", "truy", "cap", "vao", "trang", "website", "dia", "chi",
    "nho", "tai", "nhan", "hang", "dung", "link", "duong", "dan", "quay", "lap",
    "the", "gioi", "thu", "mo", "dong", "cua", "nay", "kia", "ban", "cau", "goi",
    "dien", "thoai", "so", "tai", "khoan", "ngan", "hang", "the", "anh", "chi",
    "xin", "vui", "long", "da", "la", "se", "khac", "cua", "nhu", "nay", "roi",
    "please", "the", "this", "that", "your", "our", "their", "with", "from",
    "have", "will", "would", "should", "could", "about", "link", "access",
    "click", "open", "go", "to", "and", "for", "you", "are", "not", "but",
}


def _tokenize(text: str) -> List[str]:
    return [token for token in re.split(r"[\s,;!?()\[\]]+", text) if token]


def fold(text: str) -> str:
    """Bỏ dấu + hạ chữ thường, giữ nguyên dấu chấm và gạch nối."""
    import unicodedata

    if not text:
        return ""
    replaced = text.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFD", replaced)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return stripped.lower()


def _is_digit_token(token: str) -> bool:
    return token in DIGIT_TOKENS or token.isdigit()


def extract_spoken_digit_runs(text: str) -> List[str]:
    """Tìm các chuỗi số được đọc bằng lời, ví dụ "khong chin mot hai ba bon nam sau bay chin"."""
    tokens = _tokenize(fold(text))
    results: List[str] = []
    current: List[str] = []
    for token in tokens:
        if _is_digit_token(token):
            current.append(token)
            continue
        if len(current) >= 3:
            digits = "".join(str(DIGIT_TOKENS.get(item, item)) for item in current)
            results.append(digits)
        current = []
    if len(current) >= 3:
        digits = "".join(str(DIGIT_TOKENS.get(item, item)) for item in current)
        results.append(digits)
    return results


def extract_spoken_phone_numbers(text: str) -> List[str]:
    """Số điện thoại đọc bằng lời: chuỗi 9-11 chữ số."""
    numbers: List[str] = []
    for digits in extract_spoken_digit_runs(text):
        if 9 <= len(digits) <= 11 and digits not in numbers:
            numbers.append(digits)
    return numbers


def extract_spoken_card_numbers(text: str) -> List[str]:
    """Số tài khoản / số thẻ đọc bằng lời: chuỗi 12-19 chữ số."""
    numbers: List[str] = []
    for digits in extract_spoken_digit_runs(text):
        if 12 <= len(digits) <= 19 and digits not in numbers:
            numbers.append(digits)
    return numbers


def _is_label_token(token: str) -> bool:
    """Một từ có thể là nhãn của tên miền (abc, vietcombank, verify...)."""
    if len(token) < 2 or len(token) > 32:
        return False
    if token in STOPWORDS:
        return False
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9-]*", token))


def normalize_spoken_urls(text: str) -> str:
    """Chuẩn hoá cách đọc tên miền: "abc dot com" -> "abc.com", "h t t p s" -> "https"."""
    if not text:
        return ""
    folded = fold(text)
    tokens = folded.split()

    # 1. Ghép các mẫu đánh vần đặc biệt trước.
    joined = " ".join(tokens)
    joined = re.sub(r"\bh\s+t\s+t\s+p\s+s\b", " https ", joined)
    joined = re.sub(r"\bh\s+t\s+t\s+p\b", " http ", joined)
    joined = re.sub(r"\bw\s+w\s+w\b", " www ", joined)
    joined = re.sub(r"\bhai\s+cham\b", " : ", joined)
    joined = re.sub(r"\bco\s+lon\b", " : ", joined)
    joined = re.sub(r"\bsap\s+x\b", " / ", joined)

    # 2. Thay các từ khóa dấu câu.
    out: List[str] = []
    for token in joined.split():
        if token in DOT_TOKENS:
            out.append(".")
        elif token in SLASH_TOKENS:
            out.append("/")
        elif token in COLON_TOKENS:
            out.append(":")
        else:
            out.append(token)

    # 3. Dán nhãn tên miền bị tách: "abc . com" -> "abc.com", "secure vietcombank . com" -> "securevietcombank.com"
    result_tokens: List[str] = []
    index = 0
    while index < len(out):
        token = out[index]
        if token == "." and index + 1 < len(out):
            tld = out[index + 1].strip(".,!?")
            if tld in KNOWN_TLDS:
                run: List[str] = []
                while result_tokens and len(run) < 3 and _is_label_token(result_tokens[-1]):
                    run.insert(0, result_tokens.pop())
                label = "".join(run)
                result_tokens.append(f"{label}.{tld}" if label else f".{tld}")
                index += 2
                continue
        result_tokens.append(token)
        index += 1
    result = " ".join(result_tokens)

    # 4. Dán scheme: "https : / / abc.com" -> "https://abc.com"
    result = re.sub(r"(https?)\s*:\s*/\s*/\s*", r"\1://", result)
    result = re.sub(r"(?<![\w.])(www)\s*\.\s*", r"\1.", result)
    return result


def reconstruct_spelled_domains(text: str) -> List[str]:
    """Dựng lại tên miền từ cách đánh vần từng chữ, ví dụ "c o m vi n t" -> "com.vint"."""
    tokens = _tokenize(fold(text))
    domains: List[str] = []
    index = 0
    while index < len(tokens) - 1:
        window = tokens[index:index + 4]
        letters = "".join(LETTER_TOKENS.get(token, "") for token in window)
        if len(letters) == len(window) and len(letters) >= 3:
            # Chuỗi chữ cái liên tiếp, kiểm tra đoạn kế tiếp có phải TLD không
            tail = "".join(tokens[index + 4:index + 8])
            if tail.startswith(".") or ".com" in tail or tail.startswith(" com"):
                candidate = letters + tail
                domains.append(candidate.strip())
                index += 4
                continue
        index += 1
    return domains
