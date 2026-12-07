"""
Build clean top_1m_whitelist.txt from 1mWhiteList.csv
"""

import time
import os

source_csv = r"C:\Users\Administrator\Documents\Aletheor\1mWhiteList.csv"
target_txt = r"C:\Users\Administrator\Documents\Aletheor\aletheor-core\backend\data\top_1m_whitelist.txt"

print(f"Reading from: {source_csv}")
start = time.perf_counter()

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

count = 0
with open(source_csv, "r", encoding="utf-8", errors="ignore") as f_in:
    with open(target_txt, "w", encoding="utf-8") as f_out:
        for line in f_in:
            line = line.strip()
            if not line or "," not in line:
                continue
            parts = line.split(",", 1)
            domain = parts[1].strip().lower()
            if domain and domain not in UGC_EXCLUSIONS:
                f_out.write(domain + "\n")
                count += 1

elapsed = time.perf_counter() - start
size_mb = os.path.getsize(target_txt) / 1024 / 1024
print(f"Wrote {count} domains to {target_txt} ({size_mb:.2f} MB) in {elapsed:.3f}s")
