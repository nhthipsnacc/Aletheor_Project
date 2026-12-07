"""
ALETHEOR AI - PLAN 03 VERIFICATION SUITE
Unit and integration tests for 120-Dimensional Multi-Modal Feature Engineering:
- Dimension invariance: exactly 120 float features extracted per sample
- Group completeness: 40 Lexical, 35 DOM, 25 Visual, 20 Network/SSL
- Latency SLA validation: average extraction time < 15.0ms on CPU
- Parquet feature dataset schema & metadata validation
- Zero domain leakage on combined 120D feature matrix
"""

import json
import math
import os
import sys
import time
import unittest
import pandas as pd

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.dirname(CURRENT_DIR)
sys.path.insert(0, CURRENT_DIR)
sys.path.insert(0, CORE_DIR)

from services.feature_extractor_v2 import FeatureExtractor120D
from dataset_mining.data_splitter import DomainGroupedSplitter


class TestPlan03FeatureEngineering(unittest.TestCase):

    def setUp(self):
        self.extractor = FeatureExtractor120D()
        self.splitter = DomainGroupedSplitter(seed=42)

    def test_01_feature_vector_dimension_and_finite_values(self):
        """Validates that extracted vector has length 120 and contains only finite floats."""
        url = "https://secure-vcb-portal.xyz/login.php?step=otp"
        dom = {
            "title": "Vietcombank Digibank Login",
            "has_password": True,
            "has_otp": True,
            "has_formless_password": True,
            "null_links_ratio": 0.85,
            "total_links": 25,
            "external_asset_ratio": 0.9,
            "form_actions": ["https://api.telegram.org/bot12345/send"],
            "favicon_murmur3": -123456789,
            "cloned_signature_detected": True
        }
        ssl = {
            "valid_days": 90,
            "issuer": "Let's Encrypt Authority X3",
            "domain_age_days": 5,
            "asn": "AS135905"
        }

        vec = self.extractor.extract(url, dom, ssl)
        self.assertEqual(len(vec), 120, f"Expected 120 features, got {len(vec)}")

        for idx, val in enumerate(vec):
            self.assertIsInstance(val, (int, float), f"Feature {idx} ({self.extractor.FEATURE_NAMES[idx]}) is not float")
            self.assertFalse(math.isnan(val), f"Feature {idx} is NaN")
            self.assertFalse(math.isinf(val), f"Feature {idx} is Inf")

    def test_02_group_count_integrity(self):
        """Validates that all 4 groups match exact specification counts (40 + 35 + 25 + 20 = 120)."""
        names = self.extractor.FEATURE_NAMES
        self.assertEqual(len(names), 120)

        # Lexical (0..39)
        lexical = names[0:40]
        self.assertEqual(len(lexical), 40)
        self.assertIn("shannon_entropy_url", lexical)
        self.assertIn("min_damerau_levenshtein_brand_sim", lexical)

        # DOM & Form (40..74)
        dom_group = names[40:75]
        self.assertEqual(len(dom_group), 35)
        self.assertIn("has_formless_password", dom_group)
        self.assertIn("has_telegram_sink", dom_group)

        # Visual (75..99)
        visual = names[75:100]
        self.assertEqual(len(visual), 25)
        self.assertIn("favicon_murmur3_hash", visual)
        self.assertIn("bitb_fake_window_detected", visual)

        # Network/SSL (100..119)
        network = names[100:120]
        self.assertEqual(len(network), 20)
        self.assertIn("cert_valid_days", network)
        self.assertIn("asn_reputation_penalty", network)

    def test_03_sub_15ms_latency_sla_on_cpu(self):
        """Validates that average feature extraction latency is strictly under 15ms on CPU."""
        url = "https://ebank.vietcombank.com.vn/auth/login"
        html = """
        <html>
        <head><title>Vietcombank Digibank</title></head>
        <body>
            <form action="/auth/verify" method="POST">
                <input type="text" name="username">
                <input type="password" name="password">
                <button type="submit">Đăng nhập</button>
            </form>
            <a href="/help">Trợ giúp</a>
        </body>
        </html>
        """
        dom = {"total_links": 1, "null_links_ratio": 0.0, "has_password": True}

        # Warm-up run
        _ = self.extractor.extract(url, dom, html_content=html)

        # Benchmark 50 runs
        iterations = 50
        t0 = time.perf_counter()
        for _ in range(iterations):
            self.extractor.extract(url, dom, html_content=html)
        elapsed = time.perf_counter() - t0
        avg_ms = (elapsed / iterations) * 1000

        self.assertLess(avg_ms, 15.0, f"Latency SLA violated: {avg_ms:.2f}ms >= 15.0ms")

    def test_04_dataset_and_metadata_file_integrity(self):
        """Validates features_120d_dataset.parquet and feature_metadata_120d.json."""
        parquet_path = os.path.join(CORE_DIR, "dataset_mining", "data", "features_120d_dataset.parquet")
        json_path = os.path.join(CORE_DIR, "backend", "models", "feature_metadata_120d.json")

        self.assertTrue(os.path.exists(parquet_path), "features_120d_dataset.parquet does not exist!")
        self.assertTrue(os.path.exists(json_path), "feature_metadata_120d.json does not exist!")

        # Check metadata JSON
        with open(json_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.assertEqual(meta["feature_count"], 120)
        self.assertEqual(meta["group_counts"]["lexical_url"], 40)
        self.assertEqual(meta["group_counts"]["dom_form_topology"], 35)
        self.assertEqual(meta["group_counts"]["visual_identity"], 25)
        self.assertEqual(meta["group_counts"]["network_ssl_infrastructure"], 20)
        self.assertTrue(meta["extraction_benchmark"]["latency_target_met"])

        # Check Parquet DataFrame
        df = pd.read_parquet(parquet_path)
        self.assertGreaterEqual(len(df), 100)
        self.assertIn("ground_truth_label", df.columns)
        self.assertIn("split_group", df.columns)

        for col in self.extractor.FEATURE_NAMES:
            self.assertIn(col, df.columns, f"Feature column missing: {col}")

        # Check Zero Leakage
        leakage = self.splitter.verify_no_leakage(df)
        self.assertTrue(leakage["valid"], "Data leakage detected across splits in feature dataset!")


if __name__ == "__main__":
    unittest.main()
