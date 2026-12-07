"""
ALETHEOR AI — Kaspersky-Grade Malicious Dataset Harvester (Plan 01 Implementation)
Automated asynchronous crawling, DOM snapshotting, SSL metadata extraction,
and Apache Parquet serialization for active phishing and threat intelligence feeds.

Usage:
    python harvest_malicious_feeds.py --limit 300 --concurrency 25
"""

import argparse
import asyncio
import datetime
import glob
import logging
import os
import shutil
import sys
import uuid
import aiohttp

# Ensure module path resolution
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dataset_mining.feed_harvester import FeedHarvester, ThreatTarget
from dataset_mining.async_prober import AsyncProber
from dataset_mining.dom_snapshotter import DomSnapshotter
from dataset_mining.parquet_storage import ParquetStorage

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("AletheorThreatMiner")


async def process_threat_target(
    session: aiohttp.ClientSession,
    target: ThreatTarget,
    prober: AsyncProber,
    snapshotter: DomSnapshotter,
    semaphore: asyncio.Semaphore,
    index: int
) -> dict:
    async with semaphore:
        probe_res = await prober.probe(session, target.url)
        if not probe_res.is_live or not probe_res.html_content:
            return None

        # DOM forensic extraction
        dom_meta = snapshotter.analyze(
            html=probe_res.html_content,
            final_url=probe_res.final_url,
            target_brand=target.target_brand
        )

        sample_id = f"mal_{target.source_feed}_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')}_{index:05d}_{uuid.uuid4().hex[:6]}"
        harvested_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

        record = {
            "sample_id": sample_id,
            "source_feed": target.source_feed,
            "harvested_at": harvested_at,
            "initial_url": probe_res.initial_url,
            "final_url": probe_res.final_url,
            "redirect_hops": probe_res.redirect_hops,
            "http_status": probe_res.http_status,
            "ip_address": probe_res.ip_address,
            "asn_number": probe_res.asn_number,
            "asn_country": probe_res.asn_country,
            "tls_info": probe_res.tls_info,
            "dom_structural_metadata": dom_meta,
            "raw_dom_summary": dom_meta["raw_dom_summary"],
            "ground_truth_label": 1
        }
        return record


def harvest_local_mock_lab_samples(snapshotter: DomSnapshotter, template_dir: str) -> list:
    """
    Ingests controlled mock phishing lab templates as high-fidelity ground-truth samples
    representing all critical threat vectors (VCB, Maybank, BitB, Gambling, Formless).
    """
    records = []
    if not os.path.isdir(template_dir):
        return records

    html_files = glob.glob(os.path.join(template_dir, "*.html"))
    for idx, fpath in enumerate(html_files):
        fname = os.path.basename(fpath).lower()
        # Skip clean samples in mock lab for malicious dataset
        if "clean" in fname:
            continue

        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                html = f.read()

            target_brand = None
            if "vcb" in fname:
                target_brand = "vietcombank"
            elif "maybank" in fname:
                target_brand = "maybank"
            elif "casino" in fname:
                target_brand = "casino"
            elif "google" in fname:
                target_brand = "google"

            mock_url = f"http://malicious-lab-fixture.example/threats/{fname}"
            dom_meta = snapshotter.analyze(html, mock_url, target_brand)

            records.append({
                "sample_id": f"mal_mocklab_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')}_{idx:04d}",
                "source_feed": "mock_phishing_lab",
                "harvested_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "initial_url": mock_url,
                "final_url": mock_url,
                "redirect_hops": 0,
                "http_status": 200,
                "ip_address": "127.0.0.1",
                "asn_number": "AS135905",
                "asn_country": "VN",
                "tls_info": {"has_ssl": False, "issuer": None, "valid_days": None},
                "dom_structural_metadata": dom_meta,
                "raw_dom_summary": dom_meta["raw_dom_summary"],
                "ground_truth_label": 1
            })
        except Exception as e:
            logger.warning("Error processing mock template %s: %s", fname, e)

    return records


async def run_harvester(args):
    logger.info("=" * 70)
    logger.info("ALETHEOR AI — MALICIOUS DATASET MINING PIPELINE (PLAN 01)")
    logger.info("Target Limit: %d URLs per feed | Concurrency: %d | Timeout: %.1fs", args.limit, args.concurrency, args.timeout)
    logger.info("Output Destination: %s", args.output)
    logger.info("=" * 70)

    harvester = FeedHarvester(max_per_domain=args.max_per_domain)
    prober = AsyncProber(timeout_seconds=args.timeout)
    snapshotter = DomSnapshotter()
    storage = ParquetStorage(args.output)

    # 1. Harvest target URLs from threat feeds
    targets = []
    if args.feed == "all":
        targets = await harvester.harvest_all_feeds(limit_per_feed=args.limit)
    else:
        async with aiohttp.ClientSession() as s:
            targets = await harvester.fetch_feed_urls(s, args.feed, limit=args.limit)

    logger.info("Total unique threat candidates collected from feeds: %d", len(targets))

    # 2. Probe targets asynchronously with bounded semaphore
    semaphore = asyncio.Semaphore(args.concurrency)
    probed_records = []

    connector = aiohttp.TCPConnector(ssl=False, limit=args.concurrency * 2)
    async with aiohttp.ClientSession(
        connector=connector,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    ) as probe_session:
        tasks = [
            process_threat_target(probe_session, target, prober, snapshotter, semaphore, idx)
            for idx, target in enumerate(targets)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, dict):
                probed_records.append(r)

    logger.info("Successfully probed & verified %d live malicious web targets.", len(probed_records))

    # 3. Add lab fixtures if requested
    if args.include_lab:
        template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mock_phishing_lab", "templates")
        lab_records = harvest_local_mock_lab_samples(snapshotter, template_dir)
        logger.info("Ingested %d high-fidelity mock phishing threat templates.", len(lab_records))
        probed_records.extend(lab_records)

    # 4. Save to Parquet
    if probed_records:
        total_saved = storage.save(probed_records, append=True)
        logger.info("[✓] Wrote total %d records into Parquet database: %s", total_saved, args.output)

        # Mirror copy to backend/data/ for backend availability
        backend_data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend", "data")
        if os.path.isdir(backend_data_dir):
            mirror_path = os.path.join(backend_data_dir, os.path.basename(args.output))
            shutil.copyfile(args.output, mirror_path)
            logger.info("[✓] Mirrored dataset copy to: %s", mirror_path)

        # Validate Schema and stats
        stats = storage.validate_schema()
        logger.info("=" * 70)
        logger.info("DATASET VALIDATION SUMMARY:")
        for k, v in stats.items():
            logger.info("  %s: %s", k, v)
        logger.info("=" * 70)
    else:
        logger.warning("No live targets were successfully captured during this run.")


def main():
    parser = argparse.ArgumentParser(description="Aletheor Malicious Threat Dataset Harvester (Plan 01)")
    parser.add_argument("--feed", choices=["all", "openphish", "phishtank", "phishing_database"], default="all")
    parser.add_argument("--limit", type=int, default=150, help="Max candidates per feed")
    parser.add_argument("--concurrency", type=int, default=20, help="Async worker concurrency")
    parser.add_argument("--timeout", type=float, default=6.0, help="HTTP probe timeout in seconds")
    parser.add_argument("--max-per-domain", type=int, default=3, help="Max targets per root domain")
    parser.add_argument("--output", type=str, default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "dataset_mining", "data", "malicious_telemetry.parquet"))
    parser.add_argument("--include-lab", action="store_true", default=True, help="Include mock lab attack templates")
    parser.add_argument("--cron-info", action="store_true", help="Display Plan 01 Cron schedule details")

    args = parser.parse_args()

    if args.cron_info:
        print("Plan 01 Cron Recommendation: 0 2 * * * python harvest_malicious_feeds.py --limit 3000")
        return

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def quiet_exception_handler(l, context):
        msg = str(context.get("exception", "")) + " " + str(context.get("message", ""))
        if "gaierror" in msg or "getaddrinfo" in msg:
            return
        l.default_exception_handler(context)

    loop.set_exception_handler(quiet_exception_handler)
    try:
        loop.run_until_complete(run_harvester(args))
    finally:
        loop.close()


if __name__ == "__main__":
    main()
