"""
ALETHEOR AI - Leak-Free Domain Grouped Data Splitter (Plan 02 Specification)
Partitions datasets into Train (70%), Validation (15%), Test (15%), and Time/Holdout sets
strictly by Registrable Domain (eTLD+1) using tldextract.
Guarantees zero domain overlap between training and evaluation splits (anti data leakage).
"""

import hashlib
import logging
from typing import Dict, Any, List, Set, Tuple
import pandas as pd
import tldextract

logger = logging.getLogger("dataset_mining.data_splitter")


class DomainGroupedSplitter:
    """
    Splits cybersecurity datasets by Registrable Domain to eliminate data leakage.
    """

    def __init__(self, seed: int = 42) -> None:
        self.seed = seed
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)

    def extract_root_domain(self, domain_or_url: str) -> str:
        try:
            raw = str(domain_or_url).strip().lower()
            if "://" in raw:
                raw = raw.split("://", 1)[1]
            raw = raw.split('/')[0].split(':')[0]
            ext = self.extractor(raw)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}".lower()
            return raw
        except Exception:
            return str(domain_or_url).lower()

    def split_dataframe(
        self,
        df: pd.DataFrame,
        domain_col: str = "domain",
        train_ratio: float = 0.70,
        val_ratio: float = 0.15,
        test_ratio: float = 0.15,
        holdout_ratio: float = 0.05
    ) -> pd.DataFrame:
        """
        Assigns 'split_group' to each row based on the hash of its root domain.
        """
        if df.empty:
            return df

        df = df.copy()
        root_domains = df[domain_col].apply(self.extract_root_domain)
        df["root_domain"] = root_domains

        unique_roots = sorted(list(set(root_domains.unique())))

        # Deterministic domain-to-split mapping using SHA-256 hash
        domain_split_map: Dict[str, str] = {}
        for root in unique_roots:
            h = hashlib.sha256(f"{self.seed}_{root}".encode("utf-8")).hexdigest()
            val = int(h[:8], 16) / 0xFFFFFFFF

            # Time/holdout check (5% separate holdout)
            if val < holdout_ratio:
                group = "holdout"
            elif val < holdout_ratio + train_ratio:
                group = "train"
            elif val < holdout_ratio + train_ratio + val_ratio:
                group = "val"
            else:
                group = "test"

            domain_split_map[root] = group

        df["split_group"] = df["root_domain"].map(domain_split_map)
        return df

    def verify_no_leakage(self, df: pd.DataFrame) -> Dict[str, Any]:
        """
        Verifies that no root domain exists in more than one split partition.
        """
        if "split_group" not in df.columns or "root_domain" not in df.columns:
            return {"valid": False, "error": "Missing 'split_group' or 'root_domain'"}

        train_domains = set(df[df["split_group"] == "train"]["root_domain"].unique())
        val_domains = set(df[df["split_group"] == "val"]["root_domain"].unique())
        test_domains = set(df[df["split_group"] == "test"]["root_domain"].unique())
        holdout_domains = set(df[df["split_group"] == "holdout"]["root_domain"].unique())

        intersections = {
            "train_val": len(train_domains & val_domains),
            "train_test": len(train_domains & test_domains),
            "train_holdout": len(train_domains & holdout_domains),
            "val_test": len(val_domains & test_domains),
            "val_holdout": len(val_domains & holdout_domains),
            "test_holdout": len(test_domains & holdout_domains)
        }

        has_leakage = any(count > 0 for count in intersections.values())

        split_counts = df["split_group"].value_counts().to_dict()
        category_dist = {}
        if "category" in df.columns:
            category_dist = pd.crosstab(df["category"], df["split_group"]).to_dict()

        return {
            "valid": not has_leakage,
            "has_leakage": has_leakage,
            "leakage_counts": intersections,
            "split_counts": split_counts,
            "total_samples": len(df),
            "total_unique_root_domains": df["root_domain"].nunique(),
            "category_distribution": category_dist
        }
