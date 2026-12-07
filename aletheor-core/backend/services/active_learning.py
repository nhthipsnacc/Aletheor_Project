"""
ALETHEOR AI — Active Learning Closed Loop (Plan 05 Implementation)
Captures uncertain predictions (0.35 <= P <= 0.75) into an isolated quarantine queue,
enforces PDPA 2010 privacy sanitization, and manages scheduled re-training triggers.
"""

import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional

logger = logging.getLogger("AletheorActiveLearning")


class ActiveLearningQueue:
    """
    Manages telemetry samples that fall in the uncertainty boundary (0.35 <= P <= 0.75).
    """

    def __init__(
        self,
        queue_file: Optional[str] = None,
        uncertain_low: float = 0.35,
        uncertain_high: float = 0.75,
        batch_retrain_threshold: int = 50
    ):
        base_dir = Path(__file__).resolve().parent.parent
        self.queue_file = queue_file or str(base_dir / "data" / "active_learning_queue.json")
        self.uncertain_low = uncertain_low
        self.uncertain_high = uncertain_high
        self.batch_retrain_threshold = batch_retrain_threshold
        self._ensure_storage()

    def _ensure_storage(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.queue_file)), exist_ok=True)
        if not os.path.exists(self.queue_file):
            with open(self.queue_file, "w", encoding="utf-8") as f:
                json.dump([], f)

    def is_uncertain(self, probability: float) -> bool:
        """Returns True if prediction confidence falls in the uncertainty band."""
        return self.uncertain_low <= probability <= self.uncertain_high

    def record_sample(
        self,
        url: str,
        probability: float,
        feature_vector_120d: Optional[List[float]] = None,
        dom_telemetry: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Quarantines an uncertain sample into the Active Learning Queue (PDPA sanitized).
        """
        if not self.is_uncertain(probability):
            return False

        try:
            with open(self.queue_file, "r", encoding="utf-8") as f:
                queue_data = json.load(f)
        except Exception:
            queue_data = []

        # Deduplicate by URL
        if any(item.get("url") == url for item in queue_data):
            return False

        record = {
            "queue_id": f"al_{int(time.time())}_{len(queue_data):04d}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "url": url,
            "predicted_probability": round(probability, 4),
            "feature_vector_120d": feature_vector_120d[:120] if feature_vector_120d else [],
            "dom_summary_sanitized": {
                "title": (dom_telemetry or {}).get("title", ""),
                "has_password": (dom_telemetry or {}).get("has_password", False),
                "null_links_ratio": (dom_telemetry or {}).get("null_links_ratio", 0.0)
            },
            "status": "pending_relabel"
        }

        queue_data.append(record)

        with open(self.queue_file, "w", encoding="utf-8") as f:
            json.dump(queue_data, f, indent=2)

        logger.info("[!] Quarantined uncertain sample into Active Learning Queue: %s (P=%.3f)", url, probability)
        return True

    def get_queue_stats(self) -> Dict[str, Any]:
        try:
            with open(self.queue_file, "r", encoding="utf-8") as f:
                queue_data = json.load(f)
        except Exception:
            queue_data = []

        return {
            "total_pending_samples": len(queue_data),
            "uncertainty_band": [self.uncertain_low, self.uncertain_high],
            "batch_retrain_threshold": self.batch_retrain_threshold,
            "ready_for_retraining": len(queue_data) >= self.batch_retrain_threshold
        }
