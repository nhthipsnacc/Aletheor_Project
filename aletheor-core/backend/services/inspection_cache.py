"""
### File: backend/services/inspection_cache.py
ALETHEOR AI - High-Performance LRU Cache for Inspection Results
Implements a thread-safe, time-bounded LRU cache with configurable TTL
to avoid redundant backend computations for recently inspected URLs.
"""

import time
import hashlib
from typing import Dict, Any, Optional, Tuple
from collections import OrderedDict
import threading


class InspectionCache:
    """
    Thread-safe LRU cache with TTL for inspection results.
    Key: SHA-256 hash of normalized URL (scheme + host + path)
    Value: (result_dict, expiry_timestamp)
    """

    def __init__(self, max_size: int = 1000, default_ttl_seconds: int = 300) -> None:
        self._cache: "OrderedDict[str, Tuple[Dict[str, Any], float]]" = OrderedDict()
        self._max_size = max_size
        self._default_ttl = default_ttl_seconds
        self._lock = threading.RLock()

    def _make_key(self, url: str) -> str:
        """Create a normalized cache key from URL."""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url.strip().lower())
            # Normalize: scheme + netloc + path (ignore query/fragment)
            normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        except Exception:
            normalized = url.strip().lower()
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    def get(self, url: str) -> Optional[Dict[str, Any]]:
        """Retrieve cached result if not expired."""
        key = self._make_key(url)
        with self._lock:
            if key not in self._cache:
                return None
            result, expiry = self._cache[key]
            if time.time() > expiry:
                del self._cache[key]
                return None
            # Move to end (most recently used)
            self._cache.move_to_end(key)
            return result

    def set(self, url: str, result: Dict[str, Any], ttl: Optional[int] = None) -> None:
        """Store result in cache with TTL."""
        key = self._make_key(url)
        expiry = time.time() + (ttl or self._default_ttl)
        with self._lock:
            # Evict expired entries first
            self._evict_expired()
            # If key exists, update and move to end
            if key in self._cache:
                self._cache[key] = (result, expiry)
                self._cache.move_to_end(key)
            else:
                # Evict LRU if at capacity
                if len(self._cache) >= self._max_size:
                    self._cache.popitem(last=False)
                self._cache[key] = (result, expiry)

    def _evict_expired(self) -> None:
        """Remove all expired entries."""
        now = time.time()
        expired_keys = [k for k, (_, exp) in self._cache.items() if now > exp]
        for k in expired_keys:
            del self._cache[k]

    def clear(self) -> None:
        """Clear all cache entries."""
        with self._lock:
            self._cache.clear()

    def stats(self) -> Dict[str, Any]:
        """Return cache statistics."""
        with self._lock:
            self._evict_expired()
            return {
                "size": len(self._cache),
                "max_size": self._max_size,
                "hit_ratio": 0.0  # Would need hit/miss counters for accurate ratio
            }


# Global singleton instance
inspection_cache = InspectionCache(max_size=2000, default_ttl_seconds=300)