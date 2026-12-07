"""
ALETHEOR AI - PLAN 02 VERIFICATION SUITE
Unit and integration tests for Benign & Hard Negative Dataset Mining:
- Stratified Tranco 1M sampling (Top, Mid, Tail)
- 5 Hard-Negative category representation (SSO, Cloud, Gov/Edu, SPA, E-Commerce)
- Zero Domain Leakage verification in Domain Grouped Splitter
- Parquet storage schema & label integrity (ground_truth_label = 0)
"""

import os
import sys
import unittest
import pandas as pd
import pyarrow.parquet as pq

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.dirname(CURRENT_DIR)
sys.path.insert(0, CORE_DIR)

from dataset_mining.benign_harvester import BenignHarvester, HARD_NEGATIVE_CATALOG
from dataset_mining.data_splitter import DomainGroupedSplitter


class TestPlan02BenignDatasetMining(unittest.TestCase):

    def setUp(self):
        self.harvester = BenignHarvester()
        self.splitter = DomainGroupedSplitter(seed=42)

    def test_01_tranco_stratified_sampling(self):
        """Validates stratified sampling from Tranco 1M (Top, Mid, Tail)."""
        samples = self.harvester.get_stratified_tranco_samples(top_count=10, mid_count=10, tail_count=10)
        self.assertEqual(len(samples), 30)

        categories = [s.category for s in samples]
        self.assertEqual(categories.count("tranco_top"), 10)
        self.assertEqual(categories.count("tranco_mid"), 10)
        self.assertEqual(categories.count("tranco_tail"), 10)

    def test_02_hard_negative_5_categories_coverage(self):
        """Validates that all 5 specialized hard-negative categories are defined and loaded."""
        targets = self.harvester.get_hard_negative_targets()
        expected_cats = {
            "hard_negative_sso",
            "hard_negative_cloud",
            "hard_negative_gov_edu",
            "hard_negative_spa",
            "hard_negative_ecommerce"
        }
        loaded_cats = set(t.category for t in targets)
        self.assertEqual(expected_cats, loaded_cats)
        self.assertGreater(len(targets), 40)

    def test_03_zero_data_leakage_grouped_splitter(self):
        """Validates that subdomains of the same root domain are NEVER split across train/val/test."""
        # Simulated test cases with shared root domains
        test_data = [
            {"domain": "login.microsoftonline.com", "category": "hard_negative_sso"},
            {"domain": "portal.microsoftonline.com", "category": "hard_negative_sso"},
            {"domain": "auth.microsoftonline.com", "category": "hard_negative_sso"},
            {"domain": "accounts.google.com", "category": "hard_negative_sso"},
            {"domain": "myaccount.google.com", "category": "hard_negative_sso"},
            {"domain": "vcbdigibank.vietcombank.com.vn", "category": "hard_negative_sso"},
            {"domain": "vietcombank.com.vn", "category": "hard_negative_sso"},
            {"domain": "dichvucong.gov.vn", "category": "hard_negative_gov_edu"},
            {"domain": "hust.edu.vn", "category": "hard_negative_gov_edu"},
            {"domain": "app.shopify.com", "category": "hard_negative_ecommerce"},
            {"domain": "admin.shopify.com", "category": "hard_negative_ecommerce"},
            {"domain": "notion.so", "category": "hard_negative_spa"},
            {"domain": "figma.com", "category": "hard_negative_spa"},
            {"domain": "canva.com", "category": "hard_negative_spa"},
            {"domain": "linear.app", "category": "hard_negative_spa"}
        ]
        df = pd.DataFrame(test_data)
        df_split = self.splitter.split_dataframe(df, domain_col="domain")

        # 1. Check all subdomains of microsoftonline.com have the EXACT same split_group
        ms_splits = df_split[df_split["domain"].str.contains("microsoftonline.com")]["split_group"].unique()
        self.assertEqual(len(ms_splits), 1, f"Data leakage detected! Subdomains split across: {ms_splits}")

        # 2. Check all subdomains of google.com have the EXACT same split_group
        google_splits = df_split[df_split["domain"].str.contains("google.com")]["split_group"].unique()
        self.assertEqual(len(google_splits), 1, f"Data leakage detected! Subdomains split across: {google_splits}")

        # 3. Check all subdomains of shopify.com have the EXACT same split_group
        shopify_splits = df_split[df_split["domain"].str.contains("shopify.com")]["split_group"].unique()
        self.assertEqual(len(shopify_splits), 1, f"Data leakage detected! Subdomains split across: {shopify_splits}")

        # 4. Check global leakage audit
        audit = self.splitter.verify_no_leakage(df_split)
        self.assertTrue(audit["valid"])
        self.assertFalse(audit["has_leakage"])
        for pair, count in audit["leakage_counts"].items():
            self.assertEqual(count, 0, f"Domain overlap found in {pair}")

    def test_04_production_benign_dataset_integrity(self):
        """Validates the generated benign_hard_negatives.parquet file."""
        parquet_path = os.path.join(CORE_DIR, "dataset_mining", "data", "benign_hard_negatives.parquet")
        self.assertTrue(os.path.exists(parquet_path), "benign_hard_negatives.parquet not found!")

        df = pd.read_parquet(parquet_path)
        self.assertGreaterEqual(len(df), 50, "Expected at least 50 benign samples in production file.")

        # Conformance to Plan 02: 100% label 0
        self.assertTrue((df["ground_truth_label"] == 0).all(), "All records must have ground_truth_label = 0.")

        # Required columns present
        expected_cols = [
            "sample_id", "source_feed", "category", "domain", "root_domain",
            "url", "title", "http_status", "has_password", "has_otp",
            "form_actions", "null_links_ratio", "total_links",
            "raw_dom_summary", "ground_truth_label", "split_group"
        ]
        for col in expected_cols:
            self.assertIn(col, df.columns, f"Missing required column: {col}")

        # Verify zero domain leakage on actual production dataset
        audit = self.splitter.verify_no_leakage(df)
        self.assertTrue(audit["valid"], f"Production dataset has domain leakage: {audit['leakage_counts']}")

        # Verify presence of multiple hard negative categories
        categories = set(df["category"].unique())
        self.assertTrue(any("hard_negative" in c for c in categories), "No hard negative categories found in dataset.")


if __name__ == "__main__":
    unittest.main()
