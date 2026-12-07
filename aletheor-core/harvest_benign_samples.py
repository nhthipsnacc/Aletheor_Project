"""
ALETHEOR AI — Kaspersky-Grade Benign & Hard Negative Miner (Plan 02 Implementation)
Automated stratified sampling of Tranco 1M combined with 5 specialized Hard-Negative groups,
DOM indicator extraction, Leak-Free Domain Grouped Splitting, and Apache Parquet export.

Usage:
    python harvest_benign_samples.py --top 100 --mid 100 --tail 100 --concurrency 25
"""

import argparse
import asyncio
import datetime
import logging
import os
import shutil
import sys
import uuid
import aiohttp
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

# Module path resolution
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dataset_mining.benign_harvester import BenignHarvester, BenignTarget
from dataset_mining.data_splitter import DomainGroupedSplitter

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("AletheorBenignMiner")

BENIGN_PARQUET_SCHEMA = pa.schema([
    ("sample_id", pa.string()),
    ("source_feed", pa.string()),
    ("category", pa.string()),
    ("domain", pa.string()),
    ("root_domain", pa.string()),
    ("url", pa.string()),
    ("title", pa.string()),
    ("http_status", pa.int32()),
    ("has_password", pa.bool_()),
    ("has_otp", pa.bool_()),
    ("form_actions", pa.string()),
    ("null_links_ratio", pa.float64()),
    ("total_links", pa.int32()),
    ("raw_dom_summary", pa.string()),
    ("ground_truth_label", pa.int32()),
    ("split_group", pa.string())
])


async def process_benign_target(
    session: aiohttp.ClientSession,
    target: BenignTarget,
    harvester: BenignHarvester,
    semaphore: asyncio.Semaphore,
    idx: int,
    timeout: float
) -> dict:
    async with semaphore:
        record = await harvester.crawl_target(session, target, timeout=timeout)
        if not record:
            return None

        record["sample_id"] = f"benign_{target.category}_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')}_{idx:05d}"
        return record


async def run_benign_miner(args):
    logger.info("=" * 70)
    logger.info("ALETHEOR AI — BENIGN & HARD NEGATIVE MINING PIPELINE (PLAN 02)")
    logger.info("Stratified Tranco: Top=%d, Mid=%d, Tail=%d | Concurrency=%d", args.top, args.mid, args.tail, args.concurrency)
    logger.info("Destination Parquet: %s", args.output)
    logger.info("=" * 70)

    harvester = BenignHarvester()
    splitter = DomainGroupedSplitter(seed=args.seed)

    # 1. Gather all targets
    targets: list[BenignTarget] = []
    # Stratified Tranco
    tranco_targets = harvester.get_stratified_tranco_samples(
        top_count=args.top,
        mid_count=args.mid,
        tail_count=args.tail
    )
    targets.extend(tranco_targets)

    # Hard Negatives (SSO, Cloud, Gov/Edu, SPA, E-Commerce)
    hard_negatives = harvester.get_hard_negative_targets()
    targets.extend(hard_negatives)

    logger.info("Total targets queued for probing: %d", len(targets))

    # 2. Asynchronous Crawl & DOM Extraction
    semaphore = asyncio.Semaphore(args.concurrency)
    connector = aiohttp.TCPConnector(ssl=False, limit=args.concurrency * 2)

    crawled_records = []
    async with aiohttp.ClientSession(
        connector=connector,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    ) as session:
        tasks = [
            process_benign_target(session, t, harvester, semaphore, idx, args.timeout)
            for idx, t in enumerate(targets)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, dict):
                crawled_records.append(r)

    logger.info("Successfully probed & extracted DOM from %d live benign/hard-negative sites.", len(crawled_records))

    # 3. Ingest local clean lab templates
    template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mock_phishing_lab", "templates")
    clean_lab_records = harvester.get_local_clean_lab_samples(template_dir)
    logger.info("Ingested %d verified clean local testbed templates.", len(clean_lab_records))
    crawled_records.extend(clean_lab_records)

    if not crawled_records:
        logger.warning("No records collected. Exiting.")
        return

    # 4. Convert to DataFrame & Apply Leak-Free Domain Grouped Split
    df = pd.DataFrame(crawled_records)
    # Ensure form_actions is serialized string for Parquet
    df["form_actions"] = df["form_actions"].apply(lambda fa: str(fa) if fa is not None else "[]")

    df_split = splitter.split_dataframe(
        df,
        domain_col="domain",
        train_ratio=0.70,
        val_ratio=0.15,
        test_ratio=0.15,
        holdout_ratio=0.05
    )

    # 5. Verify Zero Domain Leakage
    leak_check = splitter.verify_no_leakage(df_split)
    logger.info("=" * 70)
    logger.info("LEAK-FREE GROUPED SPLIT AUDIT:")
    logger.info("  Zero Leakage Verified: %s", leak_check["valid"])
    logger.info("  Intersections between splits: %s", leak_check["leakage_counts"])
    logger.info("  Split distribution: %s", leak_check["split_counts"])
    logger.info("  Total Unique Root Domains: %d", leak_check["total_unique_root_domains"])
    logger.info("=" * 70)

    # 6. Save to Apache Parquet
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    table = pa.Table.from_pandas(df_split, schema=BENIGN_PARQUET_SCHEMA, preserve_index=False)
    pq.write_table(table, args.output, compression="snappy")
    logger.info("[✓] Saved %d benign & hard-negative samples to: %s", len(df_split), args.output)

    # Mirror copy to backend/data/
    backend_data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend", "data")
    if os.path.isdir(backend_data_dir):
        mirror_path = os.path.join(backend_data_dir, os.path.basename(args.output))
        shutil.copyfile(args.output, mirror_path)
        logger.info("[✓] Mirrored dataset copy to: %s", mirror_path)


def main():
    parser = argparse.ArgumentParser(description="Aletheor Benign & Hard-Negative Miner (Plan 02)")
    parser.add_argument("--top", type=int, default=100, help="Tranco Top Tier sample count")
    parser.add_argument("--mid", type=int, default=100, help="Tranco Mid Tier sample count")
    parser.add_argument("--tail", type=int, default=100, help="Tranco Tail Tier sample count")
    parser.add_argument("--concurrency", type=int, default=25, help="Concurrent workers")
    parser.add_argument("--timeout", type=float, default=5.0, help="HTTP probe timeout in seconds")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for deterministic split")
    parser.add_argument("--output", type=str, default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "dataset_mining", "data", "benign_hard_negatives.parquet"))

    args = parser.parse_args()

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def quiet_exception_handler(l, context):
        msg = str(context.get("exception", "")) + " " + str(context.get("message", ""))
        if "gaierror" in msg or "getaddrinfo" in msg or "ClientConnectorError" in msg:
            return
        l.default_exception_handler(context)

    loop.set_exception_handler(quiet_exception_handler)
    try:
        loop.run_until_complete(run_benign_miner(args))
    finally:
        loop.close()


if __name__ == "__main__":
    main()
