"""
ALETHEOR AI - Threat Intelligence Feed Harvester
Fetches verified malicious URLs from OpenPhish, PhishTank, Phishing.Database,
and Aletheor Threat Feeds with deduplication and domain distribution caps.
"""

import asyncio
import csv
import io
import logging
from dataclasses import dataclass
from typing import List, Dict, Set, Optional, AsyncGenerator
from urllib.parse import urlparse
import aiohttp
import tldextract

logger = logging.getLogger("dataset_mining.feed_harvester")

FEED_SOURCES = {
    "openphish": {
        "url": "https://openphish.com/feed.txt",
        "format": "txt",
        "desc": "OpenPhish Community Zero-Day Phishing Feed"
    },
    "phishtank": {
        "url": "http://data.phishtank.com/data/online-valid.csv",
        "format": "csv",
        "desc": "PhishTank Verified Active Phishing Database"
    },
    "phishing_database": {
        "url": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
        "format": "txt",
        "desc": "MitchellKrogza Phishing.Database Active Feeds"
    }
}

DEFAULT_USER_AGENT = "AletheorThreatMiner/2.0 (+https://aletheor.ai; security-research@aletheor.ai)"


@dataclass
class ThreatTarget:
    url: str
    source_feed: str
    target_brand: Optional[str] = None


class FeedHarvester:
    """
    Asynchronously ingests, cleans, deduplicates, and balances threat feed entries.
    """

    def __init__(self, max_per_domain: int = 5) -> None:
        self.max_per_domain = max_per_domain
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.domain_counts: Dict[str, int] = {}
        self.seen_urls: Set[str] = set()

    def _get_root_domain(self, url: str) -> str:
        try:
            parsed = urlparse(url)
            netloc = (parsed.netloc or parsed.path.split('/')[0]).split(':')[0].lower().strip()
            ext = self.extractor(netloc)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}"
            return netloc
        except Exception:
            return ""

    def is_candidate_acceptable(self, url: str) -> bool:
        clean_url = url.strip()
        if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
            return False
        if clean_url in self.seen_urls:
            return False

        root = self._get_root_domain(clean_url)
        if not root:
            return False

        count = self.domain_counts.get(root, 0)
        if count >= self.max_per_domain:
            return False

        return True

    def register_candidate(self, url: str) -> None:
        clean_url = url.strip()
        root = self._get_root_domain(clean_url)
        self.seen_urls.add(clean_url)
        self.domain_counts[root] = self.domain_counts.get(root, 0) + 1

    async def fetch_feed_urls(self, session: aiohttp.ClientSession, feed_name: str, limit: int = 1000) -> List[ThreatTarget]:
        if feed_name not in FEED_SOURCES:
            logger.warning("Feed '%s' not recognized.", feed_name)
            return []

        cfg = FEED_SOURCES[feed_name]
        results: List[ThreatTarget] = []
        headers = {"User-Agent": DEFAULT_USER_AGENT}

        try:
            logger.info("Fetching threat feed: %s (%s)", feed_name, cfg["url"])
            async with session.get(cfg["url"], headers=headers, timeout=aiohttp.ClientTimeout(total=45)) as resp:
                if resp.status != 200:
                    logger.warning("Feed %s returned status %d", feed_name, resp.status)
                    return []

                content = await resp.text(errors="ignore")

                if cfg["format"] == "txt":
                    lines = content.splitlines()
                    for line in lines:
                        u = line.strip()
                        if self.is_candidate_acceptable(u):
                            self.register_candidate(u)
                            results.append(ThreatTarget(url=u, source_feed=feed_name))
                            if len(results) >= limit:
                                break

                elif cfg["format"] == "csv":
                    reader = csv.DictReader(io.StringIO(content))
                    for row in reader:
                        u = row.get("url", "").strip()
                        target = row.get("target", "").strip() or None
                        if self.is_candidate_acceptable(u):
                            self.register_candidate(u)
                            results.append(ThreatTarget(url=u, source_feed=feed_name, target_brand=target))
                            if len(results) >= limit:
                                break

            logger.info("Harvested %d unique URLs from feed: %s", len(results), feed_name)
        except Exception as exc:
            logger.error("Error harvesting feed %s: %s", feed_name, exc)

        return results

    async def harvest_all_feeds(self, limit_per_feed: int = 1000) -> List[ThreatTarget]:
        all_targets: List[ThreatTarget] = []
        async with aiohttp.ClientSession() as session:
            tasks = [self.fetch_feed_urls(session, name, limit=limit_per_feed) for name in FEED_SOURCES.keys()]
            feeds_results = await asyncio.gather(*tasks, return_exceptions=True)
            for res in feeds_results:
                if isinstance(res, list):
                    all_targets.extend(res)
        return all_targets
