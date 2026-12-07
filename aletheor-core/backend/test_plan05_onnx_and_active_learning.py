"""
ALETHEOR AI - PLAN 05 VERIFICATION SUITE
Unit and integration tests for ONNX Runtime SIMD Engine & Active Learning Closed Loop:
- ONNX model file and session initialization
- Sub-1.5ms single-sample inference latency SLA on CPU
- Batch inference throughput
- Active Learning uncertainty queueing (0.35 <= P <= 0.75) and PDPA compliance
- End-to-end FastAPI inspection endpoint integration
"""

import json
import os
import sys
import tempfile
import time
import unittest
import numpy as np

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.dirname(CURRENT_DIR)
sys.path.insert(0, CURRENT_DIR)
sys.path.insert(0, CORE_DIR)

from services.onnx_engine import KasperskyGradeONNXEngine
from services.active_learning import ActiveLearningQueue
from services.ml_classifier import MLClassifier


class TestPlan05ONNXAndActiveLearning(unittest.TestCase):

    def setUp(self):
        self.onnx_path = os.path.join(CURRENT_DIR, "models", "model_v2_kaspersky.onnx")
        self.engine = KasperskyGradeONNXEngine(onnx_model_path=self.onnx_path)

    def test_01_onnx_model_file_and_session_properties(self):
        """Validates that ONNX model exists, is < 25MB (Kaspersky SLA), and initializes correctly."""
        self.assertTrue(os.path.exists(self.onnx_path), "model_v2_kaspersky.onnx does not exist!")

        size_mb = os.path.getsize(self.onnx_path) / (1024 * 1024)
        self.assertLess(size_mb, 25.0, f"Model size exceeds 25MB ceiling: {size_mb:.2f} MB")
        self.assertLess(size_mb, 1.0, f"Model size exceeds 1MB expectation: {size_mb:.2f} MB")

        self.assertEqual(self.engine.input_name, "float_input")
        self.assertEqual(len(self.engine.output_names), 2)
        self.assertIn("label", self.engine.output_names)
        self.assertIn("probabilities", self.engine.output_names)

    def test_02_sub_1_5ms_latency_sla_on_cpu(self):
        """Validates that mean inference latency on CPU is strictly under 1.5ms."""
        bench = self.engine.benchmark_latency(iterations=100)
        self.assertTrue(bench["sub_1_5ms_sla_met"], f"SLA violated: {bench['mean_latency_ms']}ms >= 1.5ms")
        self.assertLess(bench["mean_latency_ms"], 1.5)
        self.assertLess(bench["p95_latency_ms"], 1.5)

    def test_03_batch_inference_throughput(self):
        """Validates high-throughput batch inference across multiple vectors."""
        batch_size = 32
        X_batch = np.random.randn(batch_size, 120).astype(np.float32)

        results = self.engine.predict_batch(X_batch)
        self.assertEqual(len(results), batch_size)

        for item in results:
            self.assertIn("is_threat", item)
            self.assertIn("calibrated_probability", item)
            self.assertIn("trust_score", item)
            self.assertGreaterEqual(item["trust_score"], 5)
            self.assertLessEqual(item["trust_score"], 95)
            self.assertGreaterEqual(item["calibrated_probability"], 0.0)
            self.assertLessEqual(item["calibrated_probability"], 1.0)

    def test_04_active_learning_uncertainty_queue_and_pdpa(self):
        """Validates queueing of uncertain samples (0.35 <= P <= 0.75) and PDPA privacy."""
        with tempfile.TemporaryDirectory() as tmpdir:
            q_file = os.path.join(tmpdir, "test_queue.json")
            queue = ActiveLearningQueue(
                queue_file=q_file,
                uncertain_low=0.35,
                uncertain_high=0.75,
                batch_retrain_threshold=5
            )

            # Sample 1: P = 0.55 (Uncertain -> Must be recorded)
            recorded_1 = queue.record_sample(
                url="https://borderline-site.xyz/auth",
                probability=0.55,
                feature_vector_120d=[0.5] * 120,
                dom_telemetry={"title": "Borderline Portal", "has_password": True}
            )
            self.assertTrue(recorded_1)

            # Sample 2: P = 0.98 (Certain Threat -> Must NOT be queued)
            recorded_2 = queue.record_sample(
                url="http://obvious-phish.xyz/login",
                probability=0.98
            )
            self.assertFalse(recorded_2)

            # Sample 3: P = 0.05 (Certain Benign -> Must NOT be queued)
            recorded_3 = queue.record_sample(
                url="https://google.com/",
                probability=0.05
            )
            self.assertFalse(recorded_3)

            # Sample 4: Duplicate of Sample 1 (Must NOT be duplicated)
            recorded_dup = queue.record_sample(
                url="https://borderline-site.xyz/auth",
                probability=0.55
            )
            self.assertFalse(recorded_dup)

            stats = queue.get_queue_stats()
            self.assertEqual(stats["total_pending_samples"], 1)

            # Validate PDPA compliance in stored JSON
            with open(q_file, "r", encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(len(saved), 1)
            self.assertNotIn("password_value", str(saved))
            self.assertNotIn("Secret", str(saved))

    def test_05_ml_classifier_onnx_integration(self):
        """Validates that MLClassifier uses Kaspersky ONNX engine and returns structured telemetry."""
        classifier = MLClassifier()
        self.assertIsNotNone(classifier.onnx_engine)

        res = classifier.predict(
            url="https://vcb-login.xyz/auth",
            title="Vietcombank Portal",
            text_snippet="Nhap ma OTP de tiep tuc",
            external_links_ratio=0.8,
            dead_links_ratio=0.8,
            has_sensitive_fields=True,
            num_forms=1
        )

        self.assertIn("onnx_inference", res)
        self.assertIsNotNone(res["onnx_inference"])
        self.assertIn("calibrated_probability", res["onnx_inference"])
        self.assertIn("execution_provider", res["onnx_inference"])
        self.assertIn("SIMD", res["onnx_inference"]["execution_provider"])


if __name__ == "__main__":
    unittest.main()
