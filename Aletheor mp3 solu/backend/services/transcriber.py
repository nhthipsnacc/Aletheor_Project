"""
### File: backend/services/transcriber.py
ALETHEOR MP3 CHECKER - Speech-to-Text Bridge
Chuyển tệp âm thanh thành văn bản bằng Gemini (audio inline) hoặc Groq Whisper,
kèm phương án dự phòng để người dùng tự chép lời nói khi không có khóa API.
"""

import base64
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

import requests

from config import settings
from services import audio_prep, cache

API_ROOT = "https://generativelanguage.googleapis.com/v1beta/models"

MIME_TYPES = {
    "mp3": "audio/mpeg",
    "wav": "audio/wav",
    "m4a": "audio/mp4",
    "mp4": "audio/mp4",
    "ogg": "audio/ogg",
    "oga": "audio/ogg",
    "opus": "audio/opus",
    "webm": "audio/webm",
    "flac": "audio/flac",
    "aac": "audio/aac",
    "amr": "audio/amr",
}

TRANSCRIBE_PROMPT = """Bạn là chuyên gia chép lời thoại. Nhiệm vụ duy nhất là chép lại TOÀN BỘ lời nói trong tệp âm thanh đính kèm.

QUY TẮC:
1. Chép nguyên văn, giữ nguyên thứ tự, không dịch, không tóm tắt, không thêm bình luận.
2. Giữ đúng chính tả, viết hoa chữ đầu câu và dấu câu ở mức hợp lý.
3. Nếu lời nói có nhắc tên miền, số điện thoại hoặc số tài khoản, chép lại đúng như cách đọc (ví dụ "abc dot com", "số 09 01 23 45 67").
4. Nếu tệp không có lời nói người (chỉ nhạc, tiếng động, im lặng), trả về chuỗi rỗng.
5. Nếu có nhiều người nói, ghi rõ tên gọi tạm dạng "Người gọi:" và "Người nhận:" đúng chỗ chuyển lời.
6. Nếu là giọng máy tổng hợp, đánh dấu bằng [giọng máy] ở đầu transcript.
7. Nếu là hội thoại tự động của ngân hàng/cơ quan chức năng, đánh dấu bằng [hội thoại tự động] ở đầu transcript.

Trả về đúng định dạng JSON được yêu cầu."""

RESPONSE_SCHEMA: Dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "transcript": {"type": "STRING"},
        "language": {"type": "STRING"},
        "is_robotic_voice": {"type": "BOOLEAN"},
        "confidence": {"type": "STRING", "enum": ["LOW", "MEDIUM", "HIGH"]},
        "notes": {"type": "STRING"},
    },
    "required": ["transcript", "language"],
}


def _extract_json(text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    cleaned = text.strip()
    cleaned = cleaned.replace("```json", "").replace("```", "").strip()
    candidates = [cleaned]
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        candidates.append(cleaned[start:end + 1])
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, TypeError):
            continue
    return None


def mime_for(filename: str) -> str:
    extension = os.path.splitext(filename or "")[1].lower().lstrip(".")
    return MIME_TYPES.get(extension, "audio/mpeg")


def _gemini_transcribe(data: bytes, filename: str) -> Dict[str, Any]:
    payload = {
        "contents": [
            {
                "role": "user",
                "parts": [
                    {"text": TRANSCRIBE_PROMPT},
                    {
                        "inline_data": {
                            "mime_type": mime_for(filename),
                            "data": base64.b64encode(data).decode("ascii"),
                        }
                    },
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.0,
            "maxOutputTokens": 4096,
            "responseMimeType": "application/json",
            "responseSchema": RESPONSE_SCHEMA,
        },
    }
    request = urllib.request.Request(
        f"{API_ROOT}/{settings.GEMINI_AUDIO_MODEL}:generateContent",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": settings.GEMINI_API_KEY},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=settings.GEMINI_AUDIO_TIMEOUT) as response:
        body = json.loads(response.read(8_000_000))
    for candidate in body.get("candidates") or []:
        for part in ((candidate.get("content") or {}).get("parts") or []):
            parsed = _extract_json(part.get("text") or "")
            if parsed:
                return {
                    "transcript": str(parsed.get("transcript", "")).strip(),
                    "language": str(parsed.get("language", "")).strip(),
                    "is_robotic_voice": bool(parsed.get("is_robotic_voice")),
                    "confidence": str(parsed.get("confidence", "MEDIUM")).upper(),
                    "notes": str(parsed.get("notes", "")).strip(),
                }
    raise ValueError("Không đọc được kết quả chép lời thoại từ Gemini.")


def _groq_transcribe(data: bytes, filename: str) -> Dict[str, Any]:
    files = {"file": (filename or "audio.mp3", data, mime_for(filename))}
    form = {
        "model": settings.GROQ_MODEL,
        "response_format": "json",
        "temperature": "0",
    }
    response = requests.post(
        settings.GROQ_API_URL,
        files=files,
        data=form,
        headers={"Authorization": f"Bearer {settings.GROQ_API_KEY}"},
        timeout=settings.GROQ_TIMEOUT,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Groq trả về HTTP {response.status_code}: {response.text[:200]}")
    body = response.json()
    return {
        "transcript": str(body.get("text", "")).strip(),
        "language": str(body.get("language", "")).strip(),
        "is_robotic_voice": False,
        "confidence": "MEDIUM",
        "notes": "",
    }


def available_backends() -> List[str]:
    backends: List[str] = []
    if settings.ai_ready():
        backends.append("gemini-audio")
    if settings.groq_ready():
        backends.append("groq-whisper")
    return backends


def transcribe(
    data: bytes,
    filename: str,
    consent_ai: bool,
    preferred: str = "auto",
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """Chuyển giọng nói thành văn bản.

    `model` là model do người dùng chọn (dùng cho cả bước chép lời).
    Trả về: {"ok", "transcript", "language", "backend", "error", "attempts"}
    """
    started = time.perf_counter()
    attempts: List[Dict[str, str]] = []
    primary_model = settings.resolve_model(model)
    result: Dict[str, Any] = {
        "ok": False,
        "transcript": "",
        "language": "",
        "backend": "none",
        "error": "",
        "attempts": attempts,
        "is_robotic_voice": False,
        "confidence": "LOW",
        "requested_model": primary_model,
    }

    if not consent_ai:
        result["error"] = "Người dùng chưa đồng ý gửi tệp âm thanh tới dịch vụ AI bên ngoài."
        return result

    if not settings.transcribe_ready():
        result["error"] = (
            "Chưa cấu hình GEMINI_API_KEY hoặc GROQ_API_KEY trong file .env. "
            "Hãy dùng chế độ chép lời thủ công để phân tích."
        )
        return result

    # Cache theo nội dung tệp: tệp giống nhau thì không gọi lại dịch vụ AI.
    cache_key = cache.make_key("stt", data, primary_model, settings.GROQ_MODEL)
    cached = cache.get(cache_key)
    if cached is not None:
        cached = dict(cached)
        cached["cache_hit"] = True
        cached["latency_ms"] = int((time.perf_counter() - started) * 1000)
        return cached

    # Cắt đoạn im lặng (chỉ WAV) để rút ngắn thời gian xử lý của dịch vụ AI.
    prepared, prep_info = audio_prep.trim_silence(data, filename)
    result["audio_prep"] = prep_info

    gemini_limit = int(os.getenv("GEMINI_AUDIO_MAX_BYTES", str(14 * 1024 * 1024)))
    candidates: List[Tuple[str, Any]] = []
    order = preferred.lower() if preferred else "auto"

    def push_gemini() -> None:
        # Model do người dùng chọn được ưu tiên, sau đó tới các model còn lại.
        models = [primary_model] + [
            item for item in settings.fallback_models(primary_model) if item != primary_model
        ]
        for item in models:
            candidates.append(("gemini-audio", item))

    def push_groq() -> None:
        candidates.append(("groq-whisper", settings.GROQ_MODEL))

    if order == "groq-whisper" and settings.groq_ready():
        push_groq()
    if order == "gemini-audio" and settings.ai_ready():
        push_gemini()

    if order in ("auto", "", None):
        if settings.ai_ready() and len(data) <= gemini_limit:
            push_gemini()
        if settings.groq_ready():
            push_groq()
        if settings.ai_ready() and len(data) > gemini_limit:
            push_gemini()

    for backend, model in candidates:
        try:
            if backend == "gemini-audio":
                if not settings.ai_ready():
                    continue
                parsed = _gemini_transcribe(prepared, filename)
            else:
                if not settings.groq_ready():
                    continue
                parsed = _groq_transcribe(prepared, filename)
            result.update(
                {
                    "ok": True,
                    "transcript": parsed.get("transcript", ""),
                    "language": parsed.get("language", ""),
                    "backend": f"{backend}:{model}",
                    "is_robotic_voice": bool(parsed.get("is_robotic_voice")),
                    "confidence": parsed.get("confidence", "MEDIUM"),
                    "notes": parsed.get("notes", ""),
                    "latency_ms": int((time.perf_counter() - started) * 1000),
                    "cache_hit": False,
                }
            )
            cache.set(
                cache.make_key("stt", data, model),
                {key: value for key, value in result.items() if key != "latency_ms"},
            )
            return result
        except urllib.error.HTTPError as exc:
            detail = f"HTTP {exc.code}"
            try:
                detail += f" {exc.read(300).decode('utf-8', 'ignore')}"
            except Exception:
                pass
            attempts.append({"backend": f"{backend}:{model}", "error": detail})
            if exc.code in (400, 401, 403):
                continue
            if exc.code in (404, 429, 503):
                # Model đang quá tải / không tồn tại -> thử model tiếp theo (lỗi xảy ra nhanh).
                continue
            break
        except urllib.error.URLError as exc:
            attempts.append({"backend": f"{backend}:{model}", "error": str(exc)[:200]})
            break
        except TimeoutError:
            attempts.append({"backend": f"{backend}:{model}", "error": "timeout"})
            break
        except (ValueError, KeyError, OSError,
                requests.exceptions.RequestException, RuntimeError) as exc:
            attempts.append({"backend": f"{backend}:{model}", "error": str(exc)[:200]})
            break

    result["error"] = (
        "Không chuyển được giọng nói thành văn bản: "
        + (attempts[-1]["error"] if attempts else "không có backend khả dụng")
        + ". Hãy thử chế độ chép lời thủ công."
    )
    return result
