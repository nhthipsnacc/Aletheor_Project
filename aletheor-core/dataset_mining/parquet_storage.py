"""
ALETHEOR AI - Apache Parquet Threat Telemetry Storage
Serializes, validates, and appends threat records adhering to Plan 01 schema:
- sample_id (str)
- source_feed (str)
- harvested_at (str)
- initial_url (str)
- final_url (str)
- redirect_hops (int)
- http_status (int)
- ip_address (str)
- asn_number (str)
- asn_country (str)
- tls_info (json str)
- dom_structural_metadata (json str)
- raw_dom_summary (str)
- ground_truth_label (int: 1)
"""

import json
import os
import logging
from typing import List, Dict, Any, Optional
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

logger = logging.getLogger("dataset_mining.parquet_storage")

PARQUET_SCHEMA = pa.schema([
    ("sample_id", pa.string()),
    ("source_feed", pa.string()),
    ("harvested_at", pa.string()),
    ("initial_url", pa.string()),
    ("final_url", pa.string()),
    ("redirect_hops", pa.int32()),
    ("http_status", pa.int32()),
    ("ip_address", pa.string()),
    ("asn_number", pa.string()),
    ("asn_country", pa.string()),
    ("tls_info", pa.string()),
    ("dom_structural_metadata", pa.string()),
    ("raw_dom_summary", pa.string()),
    ("ground_truth_label", pa.int32())
])


class ParquetStorage:
    """
    Manages Apache Parquet storage for malicious telemetry datasets.
    """

    def __init__(self, filepath: str) -> None:
        self.filepath = filepath

    def save(self, records: List[Dict[str, Any]], append: bool = True) -> int:
        if not records:
            logger.warning("No records to save to Parquet.")
            return 0

        # Normalize and serialize json fields if necessary
        normalized: List[Dict[str, Any]] = []
        for r in records:
            tls_str = json.dumps(r.get("tls_info", {})) if isinstance(r.get("tls_info"), (dict, list)) else str(r.get("tls_info") or "{}")
            dom_meta_str = json.dumps(r.get("dom_structural_metadata", {})) if isinstance(r.get("dom_structural_metadata"), (dict, list)) else str(r.get("dom_structural_metadata") or "{}")

            normalized.append({
                "sample_id": str(r.get("sample_id", "")),
                "source_feed": str(r.get("source_feed", "unknown")),
                "harvested_at": str(r.get("harvested_at", "")),
                "initial_url": str(r.get("initial_url", "")),
                "final_url": str(r.get("final_url", "")),
                "redirect_hops": int(r.get("redirect_hops", 0)),
                "http_status": int(r.get("http_status", 200)),
                "ip_address": str(r.get("ip_address", "0.0.0.0")),
                "asn_number": str(r.get("asn_number", "AS0")),
                "asn_country": str(r.get("asn_country", "XX")),
                "tls_info": tls_str,
                "dom_structural_metadata": dom_meta_str,
                "raw_dom_summary": str(r.get("raw_dom_summary", "")),
                "ground_truth_label": int(r.get("ground_truth_label", 1))
            })

        df_new = pd.DataFrame(normalized)

        if append and os.path.exists(self.filepath):
            try:
                df_existing = pd.read_parquet(self.filepath)
                df_combined = pd.concat([df_existing, df_new], ignore_index=True)
                # Deduplicate by initial_url or final_url
                df_combined = df_combined.drop_duplicates(subset=["initial_url"]).reset_index(drop=True)
            except Exception as e:
                logger.warning("Could not read existing parquet for append: %s. Overwriting.", e)
                df_combined = df_new
        else:
            df_combined = df_new

        # Ensure directory exists
        os.makedirs(os.path.dirname(os.path.abspath(self.filepath)), exist_ok=True)

        table = pa.Table.from_pandas(df_combined, schema=PARQUET_SCHEMA, preserve_index=False)
        pq.write_table(table, self.filepath, compression="snappy")
        logger.info("Successfully wrote %d records to %s", len(df_combined), self.filepath)
        return len(df_combined)

    def load(self) -> pd.DataFrame:
        if not os.path.exists(self.filepath):
            return pd.DataFrame()
        return pd.read_parquet(self.filepath)

    def validate_schema(self) -> Dict[str, Any]:
        """
        Validates parquet file schema and basic statistics.
        """
        if not os.path.exists(self.filepath):
            return {"valid": False, "error": "File does not exist"}

        try:
            df = pd.read_parquet(self.filepath)
            expected_cols = [f.name for f in PARQUET_SCHEMA]
            missing = [c for c in expected_cols if c not in df.columns]
            if missing:
                return {"valid": False, "error": f"Missing columns: {missing}"}

            total_records = len(df)
            live_ratio = (df["http_status"] == 200).mean() if total_records > 0 else 0.0
            label_ratio = (df["ground_truth_label"] == 1).mean() if total_records > 0 else 0.0

            return {
                "valid": True,
                "total_records": total_records,
                "http_200_ratio": round(float(live_ratio), 4),
                "ground_truth_label_1_ratio": round(float(label_ratio), 4),
                "unique_domains": df["final_url"].apply(lambda u: u.split('/')[2] if '://' in u else u).nunique(),
                "feeds": df["source_feed"].value_counts().to_dict()
            }
        except Exception as exc:
            return {"valid": False, "error": str(exc)}
