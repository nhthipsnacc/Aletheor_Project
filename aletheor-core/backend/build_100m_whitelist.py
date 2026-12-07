"""
### File: backend/build_100m_whitelist.py
Processes 100,000,000 domains from C:\\Users\\Administrator\\Downloads\\top-100m-domains.csv
Applies UGC/Dynamic DNS security filtering.
Deduplicates all items and outputs:
1. backend/data/top_50k_hot_whitelist.txt   (Top 50k resident hot cache)
2. backend/data/top_100m_sorted_hashes.bin  (Memory-mapped sorted uint64 array, deduplicated)
"""

import sys
import os
import time
import hashlib
import array
import heapq
import struct
from pathlib import Path

# Ensure UTF-8 output on Windows
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

SOURCE_CSV = Path(r"C:\Users\Administrator\Downloads\top-100m-domains.csv")
DATA_DIR = Path(__file__).resolve().parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

HOT_CACHE_FILE = DATA_DIR / "top_50k_hot_whitelist.txt"
FINAL_BIN_FILE = DATA_DIR / "top_100m_sorted_hashes.bin"

CHUNK_SIZE = 25_000_000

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


def domain_to_hash64(domain: str) -> int:
    return int.from_bytes(hashlib.sha256(domain.encode("utf-8")).digest()[:8], "big")


def save_chunk(chunk_hashes: list, chunk_id: int) -> Path:
    t0 = time.perf_counter()
    chunk_hashes.sort()
    # Deduplicate within chunk
    dedup = array.array("Q")
    last = None
    for h in chunk_hashes:
        if h != last:
            dedup.append(h)
            last = h
    del chunk_hashes

    chunk_file = DATA_DIR / f"temp_chunk_{chunk_id}.bin"
    with open(chunk_file, "wb") as f:
        dedup.tofile(f)
    elapsed = time.perf_counter() - t0
    print(f"    -> Saved Chunk {chunk_id}: {len(dedup):,} unique hashes ({os.path.getsize(chunk_file) / 1024 / 1024:.1f} MB) in {elapsed:.2f}s")
    return chunk_file


def chunk_reader(chunk_path: Path):
    with open(chunk_path, "rb") as f:
        while raw := f.read(64 * 1024):  # 8192 hashes per read
            for i in range(0, len(raw), 8):
                yield struct.unpack_from("<Q", raw, i)[0]


def main():
    if not SOURCE_CSV.exists():
        print(f"[!] Source file not found: {SOURCE_CSV}")
        return

    print("=" * 80)
    print(f"ALETHEOR AI - 100 MILLION DOMAIN DEDUPLICATION & BUILD PIPELINE")
    print(f"Source: {SOURCE_CSV} ({os.path.getsize(SOURCE_CSV) / 1024 / 1024:.2f} MB)")
    print("=" * 80)

    t_global = time.perf_counter()
    chunk_files = []
    current_hashes = []
    hot_50k = []
    chunk_id = 0
    total_raw_lines = 0
    filtered_ugc_count = 0

    print("[*] Stage 1: Reading, filtering UGC, and chunked sorting...")
    t_read = time.perf_counter()

    with open(SOURCE_CSV, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_raw_lines += 1
            domain = line.strip().lower()
            if not domain:
                continue

            # Strip any trailing dot or quotes
            domain = domain.rstrip(".").strip('"').strip("'")
            if "," in domain:
                domain = domain.split(",")[0].strip()

            if not domain:
                continue

            if domain in UGC_EXCLUSIONS:
                filtered_ugc_count += 1
                continue

            if len(hot_50k) < 50000:
                hot_50k.append(domain)

            current_hashes.append(domain_to_hash64(domain))

            if len(current_hashes) >= CHUNK_SIZE:
                chunk_id += 1
                print(f"[*] Processing Chunk {chunk_id} ({CHUNK_SIZE:,} domains)...")
                cf = save_chunk(current_hashes, chunk_id)
                chunk_files.append(cf)
                current_hashes = []

            if total_raw_lines % 10_000_000 == 0:
                print(f"    - Processed {total_raw_lines:,} lines ({time.perf_counter() - t_read:.1f}s)...")

    # Flush remainder
    if current_hashes:
        chunk_id += 1
        print(f"[*] Processing final Chunk {chunk_id} ({len(current_hashes):,} domains)...")
        cf = save_chunk(current_hashes, chunk_id)
        chunk_files.append(cf)
        current_hashes = []

    print(f"[*] Stage 1 Complete in {time.perf_counter() - t_read:.2f}s.")
    print(f"    - Total raw lines: {total_raw_lines:,}")
    print(f"    - Filtered UGC/threat domains: {filtered_ugc_count:,}")

    # Write Hot 50K Cache
    print(f"[*] Saving Top 50,000 Hot Cache to: {HOT_CACHE_FILE}...")
    with open(HOT_CACHE_FILE, "w", encoding="utf-8") as f_hot:
        for d in hot_50k:
            f_hot.write(d + "\n")

    # Stage 2: Multi-way stream merge and deduplication
    print(f"[*] Stage 2: Multi-way stream merge & deduplicating {len(chunk_files)} chunks into {FINAL_BIN_FILE.name}...")
    t_merge = time.perf_counter()

    readers = [chunk_reader(cf) for cf in chunk_files]
    total_unique_count = 0
    last_val = None
    out_buf = array.array("Q")

    with open(FINAL_BIN_FILE, "wb") as f_out:
        for val in heapq.merge(*readers):
            if val != last_val:
                out_buf.append(val)
                last_val = val
                if len(out_buf) >= 1_000_000:
                    out_buf.tofile(f_out)
                    total_unique_count += len(out_buf)
                    out_buf = array.array("Q")
                    if total_unique_count % 10_000_000 == 0:
                        print(f"    - Merged & deduplicated {total_unique_count:,} unique domains...")

        if out_buf:
            out_buf.tofile(f_out)
            total_unique_count += len(out_buf)

    t_merge_elapsed = time.perf_counter() - t_merge
    final_size_mb = os.path.getsize(FINAL_BIN_FILE) / 1024 / 1024
    print(f"[*] Stage 2 Complete in {t_merge_elapsed:.2f}s.")
    print(f"[✓] TOTAL UNIQUE DOMAINS SAVED: {total_unique_count:,}")
    print(f"[✓] FINAL BINARY SIZE: {final_size_mb:.2f} MB ({final_size_mb / 1024:.2f} GB)")

    # Clean up temporary chunk files
    print("[*] Cleaning up temporary chunk files...")
    for cf in chunk_files:
        try:
            if cf.exists():
                os.remove(cf)
        except Exception:
            pass

    t_total = time.perf_counter() - t_global
    print("=" * 80)
    print(f"BUILD COMPLETED IN {t_total:.2f}s ({t_total / 60:.2f} minutes)!")
    print(f"100M Whitelist ready at: {FINAL_BIN_FILE}")
    print("=" * 80)


if __name__ == "__main__":
    main()
