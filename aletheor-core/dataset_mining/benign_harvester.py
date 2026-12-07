"""
ALETHEOR AI - Benign & Hard Negative Dataset Harvester (Plan 02)
Stratified sampling from Tranco Top 1M combined with 5 specialized Hard-Negative groups:
1. Federated Login & SSO Portals
2. Public Cloud Hosting Subdomains
3. Government & Educational Institutions
4. Modern Single Page Applications (SPA) & Micro-Frontends
5. Small E-Commerce Stores & Shopping Cart Checkouts
"""

import asyncio
import glob
import logging
import os
import random
from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Set
from urllib.parse import urlparse, urljoin
import aiohttp
from bs4 import BeautifulSoup
import tldextract

logger = logging.getLogger("dataset_mining.benign_harvester")

HARD_NEGATIVE_CATALOG = {
    "hard_negative_sso": [
        "https://accounts.google.com",
        "https://login.microsoftonline.com",
        "https://appleid.apple.com",
        "https://auth0.com",
        "https://okta.com",
        "https://auth.atlassian.com",
        "https://github.com/login",
        "https://gitlab.com/users/sign_in",
        "https://vcbdigibank.vietcombank.com.vn",
        "https://www.maybank2u.com.my",
        "https://www.cimbclicks.com.my",
        "https://identity.pingone.com",
        "https://sso.godaddy.com"
    ],
    "hard_negative_cloud": [
        "https://workers.cloudflare.com",
        "https://pages.cloudflare.com",
        "https://firebase.google.com",
        "https://vercel.com",
        "https://netlify.com",
        "https://render.com",
        "https://fly.io",
        "https://supabase.com"
    ],
    "hard_negative_gov_edu": [
        "https://dichvucong.gov.vn",
        "https://chinhphu.vn",
        "https://malaysia.gov.my",
        "https://www.gov.uk",
        "https://vnu.edu.vn",
        "https://hust.edu.vn",
        "https://www.um.edu.my",
        "https://www.usm.my",
        "https://www.chula.ac.th",
        "https://nus.edu.sg",
        "https://mit.edu",
        "https://stanford.edu"
    ],
    "hard_negative_spa": [
        "https://notion.so",
        "https://www.figma.com",
        "https://www.canva.com",
        "https://linear.app",
        "https://trello.com",
        "https://slack.com",
        "https://asana.com",
        "https://miro.com"
    ],
    "hard_negative_ecommerce": [
        "https://www.shopify.com",
        "https://woocommerce.com",
        "https://www.haravan.com",
        "https://www.sapo.vn",
        "https://shopee.vn",
        "https://lazada.vn",
        "https://tiki.vn",
        "https://shopee.com.my"
    ]
}


@dataclass
class BenignTarget:
    url: str
    domain: str
    category: str


class BenignHarvester:
    """
    Orchestrates stratified benign sampling from Tranco Top 1M and Hard-Negative groups.
    """

    def __init__(self, tranco_path: Optional[str] = None) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.tranco_path = tranco_path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "backend", "data", "top_1m_whitelist.txt"
        )

    def _get_root_domain(self, host: str) -> str:
        ext = self.extractor(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
        return host.lower()

    def get_stratified_tranco_samples(
        self,
        top_count: int = 100,
        mid_count: int = 100,
        tail_count: int = 100
    ) -> List[BenignTarget]:
        """
        Samples domains from Tranco 1M across Top (1-50k), Mid (50k-200k), and Tail (200k-1M).
        """
        if not os.path.exists(self.tranco_path):
            logger.warning("Tranco file not found at %s. Using default baseline.", self.tranco_path)
            return []

        targets: List[BenignTarget] = []
        with open(self.tranco_path, "r", encoding="utf-8", errors="ignore") as f:
            all_domains = [line.strip().lower() for line in f if line.strip()]

        total = len(all_domains)
        logger.info("Loaded %d total domains from Tranco 1M list.", total)

        # 1. Top Tier (1 - 50k)
        top_slice = all_domains[:min(50000, total)]
        for d in random.sample(top_slice, min(top_count, len(top_slice))):
            targets.append(BenignTarget(url=f"https://{d}", domain=d, category="tranco_top"))

        # 2. Mid Tier (50k - 200k)
        if total > 50000:
            mid_slice = all_domains[50000:min(200000, total)]
            for d in random.sample(mid_slice, min(mid_count, len(mid_slice))):
                targets.append(BenignTarget(url=f"https://{d}", domain=d, category="tranco_mid"))

        # 3. Tail Tier (200k - 1M)
        if total > 200000:
            tail_slice = all_domains[200000:total]
            for d in random.sample(tail_slice, min(tail_count, len(tail_slice))):
                targets.append(BenignTarget(url=f"https://{d}", domain=d, category="tranco_tail"))

        logger.info("Sampled %d stratified Tranco targets.", len(targets))
        return targets

    def get_hard_negative_targets(self) -> List[BenignTarget]:
        """
        Loads all 5 curated Hard-Negative groups.
        """
        targets: List[BenignTarget] = []
        for cat, urls in HARD_NEGATIVE_CATALOG.items():
            for u in urls:
                parsed = urlparse(u)
                domain = parsed.netloc or parsed.path
                targets.append(BenignTarget(url=u, domain=domain, category=cat))
        logger.info("Loaded %d hard-negative targets across 5 categories.", len(targets))
        return targets

    def get_local_clean_lab_samples(self, template_dir: str) -> List[Dict[str, Any]]:
        """
        Ingests local verified clean templates (e.g. clean_store, clean_startup).
        """
        records = []
        if not os.path.isdir(template_dir):
            return records

        html_files = glob.glob(os.path.join(template_dir, "*.html"))
        for idx, fpath in enumerate(html_files):
            fname = os.path.basename(fpath).lower()
            if "clean" not in fname:
                continue

            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    html = f.read()

                mock_domain = f"clean-{fname.replace('.html', '')}.example"
                mock_url = f"https://{mock_domain}/"

                soup = BeautifulSoup(html[:100000], "html.parser")
                forms = soup.find_all("form")
                form_actions = [urljoin(mock_url, f.get("action", "")) for f in forms if f.get("action")]

                has_pwd = bool(soup.find("input", {"type": "password"}))
                has_otp = any("otp" in (i.get("name", "") + i.get("id", "")).lower() for i in soup.find_all("input"))

                links = soup.find_all("a")
                null_links = [a for a in links if a.get("href", "") in ("", "#", "javascript:void(0)")]
                null_ratio = round(len(null_links) / len(links), 4) if links else 0.0

                records.append({
                    "sample_id": f"benign_lab_{idx:04d}",
                    "source_feed": "mock_clean_lab",
                    "category": "hard_negative_ecommerce" if "store" in fname else "hard_negative_spa",
                    "domain": mock_domain,
                    "url": mock_url,
                    "title": (soup.title.string or "")[:200] if soup.title else "",
                    "http_status": 200,
                    "has_password": has_pwd,
                    "has_otp": has_otp,
                    "form_actions": form_actions,
                    "null_links_ratio": null_ratio,
                    "total_links": len(links),
                    "raw_dom_summary": html[:15000],
                    "ground_truth_label": 0
                })
            except Exception as e:
                logger.warning("Error reading clean lab template %s: %s", fname, e)

        return records

    async def crawl_target(self, session: aiohttp.ClientSession, target: BenignTarget, timeout: float = 6.0) -> Optional[Dict[str, Any]]:
        """
        Asynchronously probes benign/hard-negative target and extracts DOM indicators.
        """
        try:
            async with session.get(
                target.url,
                timeout=aiohttp.ClientTimeout(total=timeout),
                allow_redirects=True,
                ssl=False
            ) as resp:
                if resp.status not in (200, 301, 302):
                    return None

                html = await resp.text(errors="ignore")
                soup = BeautifulSoup(html[:120000], "html.parser")

                forms = soup.find_all("form")
                final_url = str(resp.url)
                form_actions = [urljoin(final_url, f.get("action", "")) for f in forms if f.get("action")]

                has_pwd = bool(soup.find("input", {"type": "password"}))
                has_otp = any("otp" in (i.get("name", "") + i.get("id", "")).lower() for i in soup.find_all("input"))

                links = soup.find_all("a")
                null_links = [a for a in links if a.get("href", "") in ("", "#", "javascript:void(0)", "javascript:;")]
                null_ratio = round(len(null_links) / len(links), 4) if links else 0.0

                title = (soup.title.string or "")[:200] if soup.title else ""

                return {
                    "source_feed": "benign_miner",
                    "category": target.category,
                    "domain": target.domain,
                    "url": final_url,
                    "title": title,
                    "http_status": resp.status,
                    "has_password": has_pwd,
                    "has_otp": has_otp,
                    "form_actions": form_actions,
                    "null_links_ratio": null_ratio,
                    "total_links": len(links),
                    "raw_dom_summary": html[:15000],
                    "ground_truth_label": 0
                }
        except Exception:
            return None
