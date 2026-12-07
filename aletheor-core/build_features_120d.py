"""
ALETHEOR AI — 120-Dimensional Multi-Modal Feature Extraction Pipeline (Plan 03)
Reads malicious_telemetry.parquet (Plan 01) and benign_hard_negatives.parquet (Plan 02),
computes 120-dimensional feature vectors in parallel, and exports features_120d_dataset.parquet.

Usage:
    python build_features_120d.py
"""

import json
import logging
import os
import sys
import time
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

# Path resolution
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(BASE_DIR, "backend"))
sys.path.insert(0, BASE_DIR)

from backend.services.feature_extractor_v2 import FeatureExtractor120D
from dataset_mining.data_splitter import DomainGroupedSplitter

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("AletheorFeatureBuilder")


def parse_json_safely(val):
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str) and val.strip().startswith("{") or str(val).strip().startswith("["):
        try:
            return json.loads(val)
        except Exception:
            return {}
    return {}


def build_120d_dataset(
    malicious_parquet: str,
    benign_parquet: str,
    output_parquet: str,
    metadata_json_output: str
):
    logger.info("=" * 70)
    logger.info("ALETHEOR AI — BUILDING 120-DIMENSIONAL FEATURE MATRIX (PLAN 03)")
    logger.info("Malicious Source: %s", malicious_parquet)
    logger.info("Benign Source: %s", benign_parquet)
    logger.info("Output Destination: %s", output_parquet)
    logger.info("=" * 70)

    extractor = FeatureExtractor120D()
    splitter = DomainGroupedSplitter(seed=42)

    # 1. Load Parquet datasets
    df_mal = pd.read_parquet(malicious_parquet) if os.path.exists(malicious_parquet) else pd.DataFrame()
    df_ben = pd.read_parquet(benign_parquet) if os.path.exists(benign_parquet) else pd.DataFrame()

    logger.info("Loaded %d malicious records, %d benign records.", len(df_mal), len(df_ben))
    if df_mal.empty and df_ben.empty:
        logger.error("No input records found in Parquet sources!")
        return

    records = []

    # Process Malicious Records
    t0 = time.perf_counter()
    for _, row in df_mal.iterrows():
        url = str(row.get("final_url") or row.get("initial_url") or "")
        dom_meta = parse_json_safely(row.get("dom_structural_metadata"))
        tls_info = parse_json_safely(row.get("tls_info"))
        raw_dom = str(row.get("raw_dom_summary") or "")

        vec = extractor.extract(
            url=url,
            dom_telemetry=dom_meta,
            ssl_info=tls_info,
            html_content=raw_dom
        )

        domain = url.split('/')[2] if '://' in url else url
        records.append({
            "sample_id": str(row.get("sample_id", "")),
            "source_feed": str(row.get("source_feed", "malicious_feed")),
            "domain": domain,
            "url": url,
            "ground_truth_label": 1,
            "features": vec
        })

    # Process Benign Records
    for _, row in df_ben.iterrows():
        url = str(row.get("url") or f"https://{row.get('domain')}")
        raw_dom = str(row.get("raw_dom_summary") or "")
        dom_meta = {
            "title": str(row.get("title", "")),
            "has_password": bool(row.get("has_password", False)),
            "has_otp": bool(row.get("has_otp", False)),
            "null_links_ratio": float(row.get("null_links_ratio", 0.0)),
            "total_links": int(row.get("total_links", 0)),
            "form_actions": parse_json_safely(row.get("form_actions")),
            "http_status": int(row.get("http_status", 200))
        }

        vec = extractor.extract(
            url=url,
            dom_telemetry=dom_meta,
            ssl_info={"valid_days": 365, "issuer": "DigiCert / Let's Encrypt"},
            html_content=raw_dom
        )

        records.append({
            "sample_id": str(row.get("sample_id", "")),
            "source_feed": str(row.get("source_feed", "benign_miner")),
            "domain": str(row.get("domain", "")),
            "url": url,
            "ground_truth_label": 0,
            "features": vec
        })

    elapsed = time.perf_counter() - t0
    avg_latency_ms = (elapsed / max(1, len(records))) * 1000
    logger.info("Feature extraction complete in %.3fs for %d records (Average: %.2f ms/record).", elapsed, len(records), avg_latency_ms)

    # 2. Expand 120 features into explicit columns
    rows = []
    feat_names = extractor.FEATURE_NAMES
    for r in records:
        row_dict = {
            "sample_id": r["sample_id"],
            "source_feed": r["source_feed"],
            "domain": r["domain"],
            "url": r["url"],
            "ground_truth_label": r["ground_truth_label"]
        }
        for i, fname in enumerate(feat_names):
            row_dict[fname] = float(r["features"][i])
        rows.append(row_dict)

    df_feats = pd.DataFrame(rows)

    # 3. Apply Leak-Free Domain Grouped Split on the Combined Dataset
    df_split = splitter.split_dataframe(
        df_feats,
        domain_col="domain",
        train_ratio=0.70,
        val_ratio=0.15,
        test_ratio=0.15,
        holdout_ratio=0.05
    )

    leak_check = splitter.verify_no_leakage(df_split)
    logger.info("=" * 70)
    logger.info("DATA SPLIT INTEGRITY VERIFICATION:")
    logger.info("  Zero Leakage Verified: %s", leak_check["valid"])
    logger.info("  Split distribution: %s", leak_check["split_counts"])
    logger.info("  Total Unique Root Domains: %d", leak_check["total_unique_root_domains"])
    logger.info("=" * 70)

    # 4. Save to Parquet
    os.makedirs(os.path.dirname(os.path.abspath(output_parquet)), exist_ok=True)
    df_split.to_parquet(output_parquet, index=False, compression="snappy")
    logger.info("[✓] Wrote 120-D feature dataset to: %s", output_parquet)

    # Mirror copy to backend/data/
    backend_data_dir = os.path.join(BASE_DIR, "backend", "data")
    if os.path.isdir(backend_data_dir):
        mirror_path = os.path.join(backend_data_dir, os.path.basename(output_parquet))
        df_split.to_parquet(mirror_path, index=False, compression="snappy")
        logger.info("[✓] Mirrored dataset copy to: %s", mirror_path)

    # 5. Export Feature Metadata JSON (Plan 03 Specification)
    metadata = {
        "feature_count": 120,
        "feature_names": feat_names,
        "feature_groups": {
            "lexical_url": feat_names[0:40],
            "dom_form_topology": feat_names[40:75],
            "visual_identity": feat_names[75:100],
            "network_ssl_infrastructure": feat_names[100:120]
        },
        "group_counts": {
            "lexical_url": 40,
            "dom_form_topology": 35,
            "visual_identity": 25,
            "network_ssl_infrastructure": 20
        },
        "extraction_benchmark": {
            "total_samples": len(df_split),
            "total_elapsed_seconds": round(elapsed, 4),
            "average_latency_ms": round(avg_latency_ms, 2),
            "latency_target_met": (avg_latency_ms < 15.0)
        }
    }

    os.makedirs(os.path.dirname(os.path.abspath(metadata_json_output)), exist_ok=True)
    with open(metadata_json_output, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    logger.info("[✓] Exported feature metadata to: %s", metadata_json_output)


if __name__ == "__main__":
    mal_p = os.path.join(BASE_DIR, "dataset_mining", "data", "malicious_telemetry.parquet")
    ben_p = os.path.join(BASE_DIR, "dataset_mining", "data", "benign_hard_negatives.parquet")
    out_p = os.path.join(BASE_DIR, "dataset_mining", "data", "features_120d_dataset.parquet")
    meta_p = os.path.join(BASE_DIR, "backend", "models", "feature_metadata_120d.json")

    build_120d_dataset(mal_p, ben_p, out_p, meta_p)
