"""
### File: backend/services/cache.py
ALETHEOR MP3 CHECKER - Content Cache
Cache TTL + LRU theo nội dung (hash) để tệp/lời nói giống nhau không phải gọi lại AI.
Tác động tốc độ rõ rệt cho các ca kiểm thử lặp lại, KHÔNG thay đổi kết quả trả về
vì cùng đầu vào luôn cho cùng kết quả.
"""

import hashlib
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple

from config import settings

_LOCK = threading.Lock()
_STORE: "OrderedDict[str, Tuple[float, Any]]" = OrderedDict()


def make_key(*parts: Any) -> str:
    raw = "\u241f".join(str(part) for part in parts)
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()


def get(key: str) -> Optional[Any]:
    if not settings.CACHE_ENABLED:
        return None
    now = time.time()
    with _LOCK:
        entry = _STORE.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if expires_at < now:
            _STORE.pop(key, None)
            return None
        _STORE.move_to_end(key)
        return value


def set(key: str, value: Any) -> None:
    if not settings.CACHE_ENABLED:
        return
    now = time.time()
    with _LOCK:
        _STORE[key] = (now + settings.CACHE_TTL_SECONDS, value)
        _STORE.move_to_end(key)
        while len(_STORE) > settings.CACHE_MAX_ENTRIES:
            _STORE.popitem(last=False)


def stats() -> Dict[str, Any]:
    with _LOCK:
        return {
            "entries": len(_STORE),
            "ttl_seconds": settings.CACHE_TTL_SECONDS,
            "enabled": settings.CACHE_ENABLED,
        }


def clear() -> None:
    with _LOCK:
        _STORE.clear()
