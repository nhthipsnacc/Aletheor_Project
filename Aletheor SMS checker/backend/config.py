"""
### File: backend/config.py
ALETHEOR SMS CHECKER - Runtime Configuration
Environment-driven settings for the Gemini AI analyser and the Aletheor Core bridge.
"""

import os
from pathlib import Path
from typing import List

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"


def load_env_file(path: Path = ENV_FILE) -> None:
    if not path.exists():
        return
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return
    for line in raw.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#") or "=" not in entry:
            continue
        key, value = entry.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


load_env_file()


def _as_bool(value: str, default: bool = False) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"} if value else default


class Settings:
    APP_NAME = "Aletheor SMS Checker"
    VERSION = "1.0.0"
    HOST = os.getenv("SMS_CHECKER_HOST", "127.0.0.1")
    PORT = int(os.getenv("SMS_CHECKER_PORT", "8100"))

    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
    GEMINI_FALLBACK_MODELS: List[str] = [
        item.strip()
        for item in os.getenv("GEMINI_FALLBACK_MODELS", "gemini-2.0-flash,gemini-1.5-flash").split(",")
        if item.strip()
    ]
    GEMINI_TIMEOUT = int(os.getenv("GEMINI_TIMEOUT", "25"))
    GEMINI_MAX_CHARS = int(os.getenv("GEMINI_MAX_CHARS", "6000"))

    CORE_BASE_URL = os.getenv("ALETHEOR_CORE_URL", "http://127.0.0.1:8000").rstrip("/")
    CORE_ENDPOINT = f"{CORE_BASE_URL}/api/v1/inspect/dom"
    CORE_TIMEOUT = float(os.getenv("ALETHEOR_CORE_TIMEOUT", "12"))
    CORE_HEALTH_TIMEOUT = float(os.getenv("ALETHEOR_CORE_HEALTH_TIMEOUT", "3"))

    FETCH_TIMEOUT = float(os.getenv("LINK_FETCH_TIMEOUT", "8"))
    FETCH_MAX_BYTES = int(os.getenv("LINK_FETCH_MAX_BYTES", str(2 * 1024 * 1024)))
    MAX_REDIRECTS = int(os.getenv("LINK_FETCH_MAX_REDIRECTS", "3"))
    ALLOW_PRIVATE_NETWORK_FETCH = _as_bool(os.getenv("ALLOW_PRIVATE_NETWORK_FETCH", "false"))

    MAX_LINKS = int(os.getenv("MAX_LINKS_TO_SCAN", "5"))
    MAX_MESSAGE_CHARS = int(os.getenv("MAX_MESSAGE_CHARS", "8000"))
    MAX_SENDER_CHARS = int(os.getenv("MAX_SENDER_CHARS", "120"))

    BRAND_WHITELIST_PATH = os.getenv(
        "ALETHEOR_BRAND_WHITELIST",
        str(BASE_DIR.parent / "aletheor-core" / "backend" / "data" / "brand_whitelist.json"),
    )

    DISCLAIMER = (
        "Kết quả là đánh giá tự động dựa trên phân tích nội dung và hạ tầng kỹ thuật, "
        "KHÔNG thay thế việc xác minh trực tiếp với tổ chức phát hành qua kênh chính thức. "
        "Luôn kiểm tra lại qua ứng dụng chính thức, số hotline hoặc website chính thức của tổ chức."
    )

    @classmethod
    def ai_ready(cls) -> bool:
        return bool(cls.GEMINI_API_KEY)


settings = Settings()
