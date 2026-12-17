"""Build the labelled eval set from FREE public feeds. We only download the feed *lists*; no URL is ever visited.

  malicious (label 1): OpenPhish community feed (live phishing URLs)
  benign    (label 0): Tranco top sites, with hard-negative paths such as /login

  python -m scripts.build_dataset --n 100

(URLhaus is no longer used: abuse.ch retired its old download endpoint.)
If a download is blocked, save the file manually into data/ as openphish_raw.txt / tranco_raw.csv and re-run.
LIMITATIONS (put these in your README): Tranco top sites are easy negatives; OpenPhish only covers phishing."""
import argparse
import csv
import io
import random
import zipfile
from pathlib import Path

import requests

DATA = Path(__file__).resolve().parent.parent / "data"
OPENPHISH = "https://openphish.com/feed.txt"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
PATHS = ["/", "/", "/login", "/signin", "/account/settings", "/products", "/about", "/help/contact"]
HEADERS = {"User-Agent": "sentinelai-eval/1.0"}


def fetch_openphish():
    raw = DATA / "openphish_raw.txt"
    if not raw.exists():
        r = requests.get(OPENPHISH, timeout=60, headers=HEADERS)
        r.raise_for_status()
        raw.write_bytes(r.content)
    text = raw.read_bytes().decode("utf-8", errors="ignore")
    return [l.strip() for l in text.splitlines() if l.strip().startswith("http")]


def fetch_tranco(top=5000):
    raw = DATA / "tranco_raw.csv"
    if not raw.exists():
        r = requests.get(TRANCO, timeout=120, headers=HEADERS)
        r.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(r.content)) as z:
            raw.write_bytes(z.read(z.namelist()[0]))  # bytes: no Windows newline mangling
    domains = []
    for line in raw.read_bytes().decode("utf-8", errors="ignore").splitlines():
        parts = line.strip().split(",")
        if len(parts) >= 2 and parts[1].strip():  # skip blank / malformed rows
            domains.append(parts[1].strip())
        if len(domains) >= top:
            break
    return domains


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100, help="URLs per class")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    DATA.mkdir(exist_ok=True)

    mal = fetch_openphish()
    if not mal:
        raise SystemExit("OpenPhish feed was empty. Save https://openphish.com/feed.txt as data/openphish_raw.txt and re-run.")
    rnd.shuffle(mal)
    mal = mal[: a.n]
    if len(mal) < a.n:
        print(f"WARN: feed only had {len(mal)} URLs (wanted {a.n})")

    doms = fetch_tranco()
    rnd.shuffle(doms)
    ben = [f"https://{d}{rnd.choice(PATHS)}" for d in doms[: len(mal)]]  # keep classes balanced

    with open(DATA / "eval_urls.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "label"])
        for u in mal:
            w.writerow([u, 1])
        for u in ben:
            w.writerow([u, 0])
    print(f"wrote data/eval_urls.csv  malicious={len(mal)} benign={len(ben)}  (DO NOT open these URLs)")


if __name__ == "__main__":
    main()