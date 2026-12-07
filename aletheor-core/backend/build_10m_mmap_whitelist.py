"""
### File: backend/build_10m_mmap_whitelist.py
Downloads and builds the 10 Million domain Memory-Mapped Binary Whitelist.
Outputs:
1. backend/data/top_50k_hot_whitelist.txt  (Top 50k plain text hot cache)
2. backend/data/top_10m_sorted_hashes.bin  (Sorted 64-bit SHA-256 binary array, ~76MB)
"""

import urllib.request
import zipfile
import io
import os
import sys
import time
import hashlib
import array
from pathlib import Path

# Ensure UTF-8 output on Windows
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

DATA_DIR = Path(__file__).resolve().parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

HOT_CACHE_FILE = DATA_DIR / "top_50k_hot_whitelist.txt"
BIN_HASHES_FILE = DATA_DIR / "top_10m_sorted_hashes.bin"
TEMP_ZIP_PATH = DATA_DIR / "top10milliondomains.csv.zip"

URL = "https://openpagerank.keywordseverywhere.com/downloads/top10milliondomains.csv.zip"

UGC_EXCLUSIONS = {
    "github.io", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "glitch.me", "pages.dev", "ngrok.io", "ngrok-free.app", "loca.lt",
    "serveo.net", "duckdns.org", "no-ip.com", "ddns.net", "bit.ly",
    "tinyurl.com", "is.gd", "t.co", "cutt.ly", "s3.amazonaws.com",
    "storage.googleapis.com", "azurewebsites.net", "appspot.com",
    "wixsite.com", "weebly.com", "wordpress.com", "000webhostapp.com",
    "blogspot.com", "sites.google.com",
    "evil.com", "example.com", "example.org", "example.net", "test.com"
}


def download_zip() -> Path:
    if TEMP_ZIP_PATH.exists() and os.path.getsize(TEMP_ZIP_PATH) > 50 * 1024 * 1024:
        print(f"[*] Reusing existing zip: {TEMP_ZIP_PATH} ({os.path.getsize(TEMP_ZIP_PATH) / 1024 / 1024:.2f} MB)")
        return TEMP_ZIP_PATH

    print(f"[*] Downloading 10M dataset from {URL}...")
    start = time.perf_counter()
    req = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        with open(TEMP_ZIP_PATH, "wb") as f_out:
            while chunk := resp.read(1024 * 1024):  # 1MB chunks
                f_out.write(chunk)
    elapsed = time.perf_counter() - start
    print(f"[*] Download completed in {elapsed:.2f}s ({os.path.getsize(TEMP_ZIP_PATH) / 1024 / 1024:.2f} MB)")
    return TEMP_ZIP_PATH


def domain_to_hash64(domain: str) -> int:
    """Computes big-endian 64-bit integer hash from first 8 bytes of SHA-256."""
    return int.from_bytes(hashlib.sha256(domain.encode("utf-8")).digest()[:8], "big")


def process_dataset(zip_path: Path):
    print("[*] Processing 10,000,000 domains...")
    t_start = time.perf_counter()

    hot_50k = []
    # Use array('Q') for 64-bit unsigned integers (memory compact)
    hash_array = array.array('Q')

    with zipfile.ZipFile(zip_path) as z:
        csv_name = z.namelist()[0]
        print(f"[*] Extracting and hashing from '{csv_name}'...")
        with z.open(csv_name) as f:
            header_checked = False
            valid_count = 0

            for line in f:
                line_str = line.decode("utf-8", errors="ignore").strip()
                if not line_str:
                    continue

                if not header_checked:
                    header_checked = True
                    if "domain" in line_str.lower() or "rank" in line_str.lower():
                        continue

                parts = line_str.split(",")
                # DomCop / Open Page Rank CSV format is: Rank,Domain,Open Page Rank,...
                domain = parts[1].strip().strip('"').strip("'").lower() if len(parts) >= 2 else parts[0].strip().lower()

                if not domain or domain in UGC_EXCLUSIONS:
                    continue

                valid_count += 1
                if valid_count <= 50000:
                    hot_50k.append(domain)

                # Compute 64-bit hash and append
                h64 = domain_to_hash64(domain)
                hash_array.append(h64)

                if valid_count % 2000000 == 0:
                    print(f"    - Processed {valid_count:,} domains...")

    t_read = time.perf_counter() - t_start
    print(f"[*] Read & hashed {valid_count:,} domains in {t_read:.2f}s.")

    # 1. Save Hot 50K Cache
    with open(HOT_CACHE_FILE, "w", encoding="utf-8") as f_hot:
        for d in hot_50k:
            f_hot.write(d + "\n")
    print(f"[*] Saved Hot Cache: {HOT_CACHE_FILE} ({len(hot_50k):,} domains)")

    # 2. Sort 64-bit hashes
    print("[*] Sorting 64-bit binary hashes...")
    t_sort = time.perf_counter()
    # Convert to list to sort (Timsort in C is highly optimized)
    py_list = hash_array.tolist()
    py_list.sort()
    # Remove any rare duplicates
    unique_hashes = array.array('Q')
    last = None
    for h in py_list:
        if h != last:
            unique_hashes.append(h)
            last = h
    del py_list
    del hash_array

    print(f"[*] Sorted {len(unique_hashes):,} unique hashes in {time.perf_counter() - t_sort:.2f}s.")

    # 3. Write binary mmap array
    print(f"[*] Writing binary array to: {BIN_HASHES_FILE}...")
    t_write = time.perf_counter()
    with open(BIN_HASHES_FILE, "wb") as f_bin:
        unique_hashes.tofile(f_bin)
    file_size_mb = os.path.getsize(BIN_HASHES_FILE) / 1024 / 1024
    print(f"[*] Successfully wrote {BIN_HASHES_FILE} ({file_size_mb:.2f} MB) in {time.perf_counter() - t_write:.2f}s.")

    total_time = time.perf_counter() - t_start
    print(f"[✓] TOTAL BUILD TIME: {total_time:.2f}s for {valid_count:,} domains!")


if __name__ == "__main__":
    zip_path = download_zip()
    process_dataset(zip_path)
