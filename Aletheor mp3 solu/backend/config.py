"""
### File: backend/config.py
ALETHEOR MP3 CHECKER - Runtime Configuration
Cấu hình cho bộ phân tích lừa đảo bằng giọng nói (file âm thanh mp3/wav/m4a...):
chuyển giọng nói thành văn bản (Gemini Audio hoặc Groq Whisper), trích xuất tín hiệu
ngôn ngữ giọng nói, điều phối liên kết về aletheor-core và hợp nhất phán quyết.
"""

import os
from pathlib import Path
from typing import Dict, List, Optional

BACKEND_DIR = Path(__file__).resolve().parent
BASE_DIR = BACKEND_DIR.parent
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
    APP_NAME = "Aletheor MP3 Checker"
    VERSION = "1.1.0"
    HOST = os.getenv("MP3_CHECKER_HOST", "127.0.0.1")
    PORT = int(os.getenv("MP3_CHECKER_PORT", "8200"))

    # --- Danh sách model người dùng được chọn (dùng cho cả chuyển giọng nói và phân tích) ---
    MODEL_CHOICES: List[Dict[str, str]] = [
        {"id": "gemini-3.1-flash-lite", "label": "Gemini 3.1 Flash Lite"},
        {"id": "gemini-3.8-flash", "label": "Gemini 3.8 Flash"},
        {"id": "gemini-3.5-flash-lite", "label": "Gemini 3.5 Flash Lite"},
    ]
    DEFAULT_MODEL = "gemini-3.1-flash-lite"

    # --- Gemini (phân tích ngôn ngữ + chuyển giọng nói thành chữ) ---
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL = os.getenv("GEMINI_MODEL", DEFAULT_MODEL).strip()
    GEMINI_AUDIO_MODEL = os.getenv("GEMINI_AUDIO_MODEL", "gemini-3.5-flash-lite").strip()
    GEMINI_FALLBACK_MODELS: List[str] = [
        item.strip()
        for item in os.getenv("GEMINI_FALLBACK_MODELS", "gemini-3.5-flash-lite,gemini-3.5-flash").split(",")
        if item.strip()
    ]
    GEMINI_AUDIO_FALLBACK_MODELS: List[str] = [
        item.strip()
        for item in os.getenv(
            "GEMINI_AUDIO_FALLBACK_MODELS", "gemini-3.8-flash,gemini-3.5-flash"
        ).split(",")
        if item.strip()
    ]
    # Timeout cho một lần gọi AI. Giữ ngắn để không mất thời gian chờ khi model bị quá tải;
    # khi timeout sẽ chuyển sang phương án dự phòng thay vì thử lần lượt các model khác.
    GEMINI_TIMEOUT = int(os.getenv("GEMINI_TIMEOUT", "30"))
    GEMINI_AUDIO_TIMEOUT = int(os.getenv("GEMINI_AUDIO_TIMEOUT", "90"))
    GEMINI_MAX_CHARS = int(os.getenv("GEMINI_MAX_CHARS", "8000"))
    GEMINI_MAX_OUTPUT_TOKENS = int(os.getenv("GEMINI_MAX_OUTPUT_TOKENS", "2048"))
    # Tổng ngân sách thời gian cho bước phân tích AI: dùng để thử model dự phòng khi model
    # chính bị quá tải, nhưng không kéo dài vô hạn nếu dịch vụ đang gặp sự cố.
    ANALYSIS_TOTAL_BUDGET_SEC = float(os.getenv("ANALYSIS_TOTAL_BUDGET_SEC", "70"))
    AI_RETRY_BACKOFF_SEC = float(os.getenv("AI_RETRY_BACKOFF_SEC", "1.5"))
    # Ngân sách thời gian cho toàn bộ phân tích liên kết (giây). Link nào hết giờ sẽ dùng
    # kết quả đối soát tên miền cục bộ - phán quyết vẫn được hợp nhất như bình thường.
    LINK_ANALYSIS_BUDGET_SEC = float(os.getenv("LINK_ANALYSIS_BUDGET_SEC", "12"))
    LINK_ANALYSIS_WORKERS = int(os.getenv("LINK_ANALYSIS_WORKERS", "4"))

    # --- Cache kết quả theo nội dung (tái dùng đúng nội dung thì trả ngay) ---
    CACHE_ENABLED = _as_bool(os.getenv("CACHE_ENABLED", "true"))
    CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "900"))
    CACHE_MAX_ENTRIES = int(os.getenv("CACHE_MAX_ENTRIES", "64"))

    # --- Chuẩn bị âm thanh trước khi chuyển giọng nói ---
    TRIM_SILENCE = _as_bool(os.getenv("TRIM_SILENCE", "true"))
    SILENCE_THRESHOLD = float(os.getenv("SILENCE_THRESHOLD", "0.006"))
    SILENCE_MAX_TRIM_RATIO = float(os.getenv("SILENCE_MAX_TRIM_RATIO", "0.45"))

    # --- Groq Whisper (phương án dự phòng cho bước chuyển giọng nói thành chữ) ---
    GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()
    GROQ_API_URL = os.getenv("GROQ_API_URL", "https://api.groq.com/openai/v1/audio/transcriptions").strip()
    GROQ_MODEL = os.getenv("GROQ_MODEL", "whisper-large-v3").strip()
    GROQ_TIMEOUT = int(os.getenv("GROQ_TIMEOUT", "120"))

    # --- Aletheor Core (phân tích liên kết trong lời nói) ---
    CORE_BASE_URL = os.getenv("ALETHEOR_CORE_URL", "http://127.0.0.1:8000").rstrip("/")
    CORE_ENDPOINT = f"{CORE_BASE_URL}/api/v1/inspect/dom"
    CORE_TIMEOUT = float(os.getenv("ALETHEOR_CORE_TIMEOUT", "12"))
    CORE_HEALTH_TIMEOUT = float(os.getenv("ALETHEOR_CORE_HEALTH_TIMEOUT", "3"))

    # --- Giới hạn xử lý tệp âm thanh ---
    MAX_AUDIO_BYTES = int(os.getenv("MAX_AUDIO_BYTES", str(20 * 1024 * 1024)))
    ALLOWED_AUDIO_EXTENSIONS: List[str] = [
        item.strip().lower().lstrip(".")
        for item in os.getenv(
            "ALLOWED_AUDIO_EXTENSIONS", "mp3,m4a,mp4,wav,ogg,oga,opus,webm,flac,aac,amr"
        ).split(",")
        if item.strip()
    ]
    MAX_TRANSCRIPT_CHARS = int(os.getenv("MAX_TRANSCRIPT_CHARS", "12000"))
    MAX_LINKS = int(os.getenv("MAX_LINKS_TO_SCAN", "5"))
    MAX_PHONES = int(os.getenv("MAX_PHONES_TO_SCAN", "8"))

    # --- Bảo mật khi tải trang đích ---
    FETCH_TIMEOUT = float(os.getenv("LINK_FETCH_TIMEOUT", "8"))
    FETCH_MAX_BYTES = int(os.getenv("LINK_FETCH_MAX_BYTES", str(2 * 1024 * 1024)))
    MAX_REDIRECTS = int(os.getenv("LINK_FETCH_MAX_REDIRECTS", "3"))
    ALLOW_PRIVATE_NETWORK_FETCH = _as_bool(os.getenv("ALLOW_PRIVATE_NETWORK_FETCH", "false"))

    BRAND_WHITELIST_PATH = os.getenv(
        "ALETHEOR_BRAND_WHITELIST",
        str(BASE_DIR.parent / "aletheor-core" / "backend" / "data" / "brand_whitelist.json"),
    )

    DISCLAIMER = (
        "Kết quả là đánh giá tự động dựa trên nội dung lời nói, dấu hiệu hành vi và hạ tầng kỹ thuật, "
        "KHÔNG thay thế việc xác minh trực tiếp với tổ chức phát hành qua kênh chính thức. "
        "Nếu có nghi ngờ lừa đảo: không cung cấp OTP/mật khẩu, không chuyển tiền, "
        "gọi trực tiếp hotline hoặc ứng dụng chính thức của tổ chức."
    )

    @classmethod
    def ai_ready(cls) -> bool:
        return bool(cls.GEMINI_API_KEY)

    @classmethod
    def groq_ready(cls) -> bool:
        return bool(cls.GROQ_API_KEY)

    @classmethod
    def transcribe_ready(cls) -> bool:
        """Có ít nhất một backend chuyển giọng nói thành văn bản."""
        return bool(cls.GEMINI_API_KEY or cls.GROQ_API_KEY)

    @classmethod
    def model_choices(cls) -> List[Dict[str, str]]:
        """Danh sách model người dùng được chọn (kèm nhãn hiển thị)."""
        return [dict(item) for item in cls.MODEL_CHOICES]

    @classmethod
    def resolve_model(cls, value: Optional[str]) -> str:
        """Chuẩn hoá model do người dùng chọn; model lạ sẽ dùng model mặc định."""
        candidate = (value or "").strip()
        allowed = {item["id"] for item in cls.MODEL_CHOICES}
        if candidate in allowed:
            return candidate
        if candidate and candidate == cls.GEMINI_MODEL:
            return candidate
        return cls.DEFAULT_MODEL

    @classmethod
    def fallback_models(cls, primary: str) -> List[str]:
        """Chuỗi model dự phòng: các model còn lại trong danh sách, theo thứ tự ưu tiên."""
        chain = [item["id"] for item in cls.MODEL_CHOICES if item["id"] != primary]
        for extra in cls.GEMINI_FALLBACK_MODELS:
            if extra and extra not in chain and extra != primary:
                chain.append(extra)
        return chain


settings = Settings()
