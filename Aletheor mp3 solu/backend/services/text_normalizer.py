"""
### File: backend/services/text_normalizer.py
ALETHEOR SMS CHECKER - Text Normalization
Chuẩn hóa nội dung tin nhắn: bỏ dấu tiếng Việt, hạ chữ thường, loại ký tự ẩn,
giúp bộ quy tắc cục bộ bắt được nội dung viết không dấu hoặc làm lạ ký tự.
"""

import re
import unicodedata

ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
PUNCT_MAP = {
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
    "\u2013": "-", "\u2014": "-", "\u2026": "...", "\u00a0": " ",
}


def fold_diacritics(text: str) -> str:
    """Chuyển chữ có dấu về dạng ASCII (đ -> d)."""
    text = text.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def normalize(text: str) -> str:
    """Chuẩn hóa toàn diện cho việc so khớp mẫu."""
    if not text:
        return ""
    cleaned = ZERO_WIDTH.sub("", text)
    for source, target in PUNCT_MAP.items():
        cleaned = cleaned.replace(source, target)
    cleaned = fold_diacritics(cleaned)
    cleaned = cleaned.lower()
    cleaned = re.sub(r"([a-z])\s*:\s*([a-z])", r"\1\2", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.strip()


def collapse_for_similarity(text: str) -> str:
    """Bỏ khoảng trắng và ký tự phân tách để so khớp chịu được lỗi gõ."""
    return re.sub(r"[^a-z0-9]", "", normalize(text))
