"""
Script to download official Tranco Top 1M list, extract Top 100,000 domains,
exclude UGC/free subdomains/dynamic DNS, and write to backend data and extension files.
"""

import urllib.request
import zipfile
import io
import os
import tldextract

print("Downloading official Tranco top-1m.csv.zip...")
url = "https://tranco-list.eu/top-1m.csv.zip"
req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})

with urllib.request.urlopen(req, timeout=90) as resp:
    data = resp.read()

print(f"Downloaded {len(data) / 1024 / 1024:.2f} MB. Processing...")

# Exclude hosting services where anyone can register arbitrary subdomains
UGC_EXCLUSIONS = {
    "github.io", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "glitch.me", "pages.dev", "ngrok.io", "ngrok-free.app", "loca.lt",
    "serveo.net", "duckdns.org", "no-ip.com", "ddns.net", "bit.ly",
    "tinyurl.com", "is.gd", "t.co", "cutt.ly", "s3.amazonaws.com",
    "storage.googleapis.com", "azurewebsites.net", "appspot.com",
    "wixsite.com", "weebly.com", "wordpress.com", "000webhostapp.com",
    "blogspot.com", "sites.google.com"
}

top_100k = []
top_10k = []

with zipfile.ZipFile(io.BytesIO(data)) as z:
    with z.open("top-1m.csv") as f:
        count = 0
        for line in f:
            line_str = line.decode("utf-8", errors="ignore").strip()
            if not line_str or "," not in line_str:
                continue
            parts = line_str.split(",", 1)
            domain = parts[1].strip().lower()

            if domain in UGC_EXCLUSIONS:
                continue

            top_100k.append(domain)
            count += 1
            if count <= 10000:
                top_10k.append(domain)
            if count >= 100000:
                break

out_100k = r"C:\Users\Administrator\Documents\Aletheor\aletheor-core\backend\data\top_100k_whitelist.txt"
with open(out_100k, "w", encoding="utf-8") as f:
    for d in top_100k:
        f.write(d + "\n")

print(f"Successfully generated: {out_100k} ({len(top_100k)} domains, {os.path.getsize(out_100k) / 1024 / 1024:.2f} MB)")

out_10k_js = r"C:\Users\Administrator\Documents\Aletheor\aletheor-core\extension\top_10k_whitelist.js"
with open(out_10k_js, "w", encoding="utf-8") as f:
    f.write("// Top 10,000 Global Domains Whitelist (Tranco Hardened)\n")
    f.write("const TRANCO_TOP_10K = new Set([\n")
    for d in top_10k:
        f.write(f'  "{d}",\n')
    f.write("]);\n")

print(f"Successfully generated: {out_10k_js} ({len(top_10k)} domains, {os.path.getsize(out_10k_js) / 1024:.1f} KB)")
