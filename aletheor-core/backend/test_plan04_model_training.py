"""
ALETHEOR AI - PLAN 04 VERIFICATION SUITE
Unit and integration tests for Model Training, Isotonic Calibration & Kaspersky Parity:
- Model bundle serialization and loading integrity
- Inference probability bounds [0.0, 1.0] and shape conformance
- Sub-2.0ms inference latency SLA on CPU
- Pass criteria verification (ROC-AUC >= 0.990, Zero False Positives, Brier < 0.015)
- End-to-end discrimination test on live phishing vs. benign vectors
"""

import json
import os
import sys
import time
import unittest
import joblib
import numpy as np

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.dirname(CURRENT_DIR)
sys.path.insert(0, CURRENT_DIR)
sys.path.insert(0, CORE_DIR)

from train_kaspersky_grade_model import KasperskyCalibratedGBDT
from services.feature_extractor_v2 import FeatureExtractor120D


class TestPlan04ModelTraining(unittest.TestCase):

    def setUp(self):
        self.model_path = os.path.join(CURRENT_DIR, "models", "model_v2_kaspersky.joblib")
        self.audit_path = os.path.join(CURRENT_DIR, "models", "model_v2_kaspersky_audit.json")
        self.extractor = FeatureExtractor120D()

    def test_01_model_bundle_loading_and_contract(self):
        """Validates that model bundle loads and contains all required artifacts."""
        self.assertTrue(os.path.exists(self.model_path), "model_v2_kaspersky.joblib does not exist!")

        bundle = joblib.load(self.model_path)
        self.assertIn("calibrated_model", bundle)
        self.assertIn("base_model", bundle)
        self.assertIn("feature_names", bundle)
        self.assertIn("threshold", bundle)

        self.assertEqual(len(bundle["feature_names"]), 120)
        self.assertIsInstance(bundle["calibrated_model"], KasperskyCalibratedGBDT)
        self.assertGreaterEqual(bundle["threshold"], 0.50)

    def test_02_predict_proba_and_predict_contract(self):
        """Validates predict_proba and predict output shapes, normalization, and bounds."""
        bundle = joblib.load(self.model_path)
        clf = bundle["calibrated_model"]

        # Synthetic batch of 5 samples
        X_dummy = np.random.randn(5, 120).astype(np.float32)

        probs = clf.predict_proba(X_dummy)
        self.assertEqual(probs.shape, (5, 2))
        for row in probs:
            self.assertAlmostEqual(row[0] + row[1], 1.0, places=5)
            self.assertGreaterEqual(row[0], 0.0)
            self.assertLessEqual(row[0], 1.0)
            self.assertGreaterEqual(row[1], 0.0)
            self.assertLessEqual(row[1], 1.0)

        preds = clf.predict(X_dummy)
        self.assertEqual(len(preds), 5)
        for p in preds:
            self.assertIn(p, (0, 1))

    def test_03_inference_latency_under_2ms_sla_on_cpu(self):
        """Validates that single-sample inference latency is strictly under 2.0ms on CPU."""
        bundle = joblib.load(self.model_path)
        clf = bundle["calibrated_model"]

        X_single = np.random.randn(1, 120).astype(np.float32)

        # Warmup
        for _ in range(10):
            clf.predict_proba(X_single)

        # Benchmark 100 single-sample inferences
        iterations = 100
        t0 = time.perf_counter()
        for _ in range(iterations):
            clf.predict_proba(X_single)
        elapsed = time.perf_counter() - t0
        avg_latency_ms = (elapsed / iterations) * 1000

        self.assertLess(avg_latency_ms, 2.0, f"Inference SLA violated: {avg_latency_ms:.2f}ms >= 2.0ms")

    def test_04_audit_report_pass_criteria_verification(self):
        """Verifies that all criteria in model_v2_kaspersky_audit.json meet Kaspersky targets."""
        self.assertTrue(os.path.exists(self.audit_path), "model_v2_kaspersky_audit.json does not exist!")

        with open(self.audit_path, "r", encoding="utf-8") as f:
            audit = json.load(f)

        self.assertEqual(audit["feature_dimension"], 120)
        self.assertEqual(audit["pass_criteria"]["verdict"], "PASSED")
        self.assertTrue(audit["pass_criteria"]["roc_auc_ge_0990"])
        self.assertTrue(audit["pass_criteria"]["fpr_zero_false_positive"])
        self.assertTrue(audit["pass_criteria"]["brier_score_lt_0015"])

        self.assertGreaterEqual(audit["metrics"]["roc_auc_test"], 0.990)
        self.assertLessEqual(audit["metrics"]["false_positive_rate_test"], 0.0001)
        self.assertLess(audit["metrics"]["brier_score_test"], 0.015)

    def test_05_end_to_end_threat_discrimination(self):
        """Validates end-to-end discrimination: phishing sample classified DANGER, legit SSO classified SAFE."""
        bundle = joblib.load(self.model_path)
        clf = bundle["calibrated_model"]

        # 1. Obvious Phishing Vector (VCB Clone on hostile domain with Telegram sink)
        phish_dom = {
            "title": "Vietcombank Portal",
            "has_password": True,
            "has_otp": True,
            "form_actions": ["https://api.telegram.org/bot123/send"],
            "null_links_ratio": 0.9,
            "total_links": 5,
            "favicon_murmur3": -999888,
            "cloned_signature_detected": True
        }
        phish_ssl = {"valid_days": 90, "issuer": "Let's Encrypt", "domain_age_days": 3, "asn": "AS135905"}
        phish_vec = np.array([self.extractor.extract("http://vcb-login-fake.top/auth", phish_dom, phish_ssl)], dtype=np.float32)

        phish_prob = clf.predict_proba(phish_vec)[0, 1]
        self.assertGreaterEqual(phish_prob, 0.70, f"Phishing site received low probability: {phish_prob}")

        # 2. Legitimate Google SSO Portal
        benign_dom = {
            "title": "Sign in - Google Accounts",
            "has_password": True,
            "has_otp": False,
            "form_actions": ["https://accounts.google.com/signin/v2/identifier"],
            "null_links_ratio": 0.0,
            "total_links": 12,
            "favicon_murmur3": 0,
            "cloned_signature_detected": False
        }
        benign_ssl = {"valid_days": 365, "issuer": "Google Trust Services", "domain_age_days": 8000, "asn": "AS15169"}
        benign_vec = np.array([self.extractor.extract("https://accounts.google.com/ServiceLogin", benign_dom, benign_ssl)], dtype=np.float32)

        benign_prob = clf.predict_proba(benign_vec)[0, 1]
        self.assertLess(benign_prob, 0.30, f"Benign SSO portal falsely received high danger probability: {benign_prob}")


if __name__ == "__main__":
    unittest.main()
