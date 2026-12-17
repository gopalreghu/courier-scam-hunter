"""Downloads the feeds. Only the lists are downloaded, nothing in them gets opened.

    python -m scamhunt collect               # refresh data/raw (~30 MB) and keep a dated copy of the daily feeds
    python -m scamhunt collect --daily-only  # just the small daily feeds, for a scheduled task
"""

import shutil
import urllib.request
from datetime import date
from pathlib import Path

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}

BIG = {
    "phishing_database/ALL-phishing-links.tar.gz": "https://phish.co.za/latest/ALL-phishing-links.tar.gz",
    "phishing_database/ALL-phishing-domains.tar.gz": "https://phish.co.za/latest/ALL-phishing-domains.tar.gz",
    "tranco/top-1m.csv.zip": "https://tranco-list.eu/top-1m.csv.zip",
    "tranco/list_id.txt": "https://tranco-list.eu/top-1m-id",
    "public_suffix_list.dat": "https://publicsuffix.org/list/public_suffix_list.dat",
}
DAILY = {
    "phishing_database/phishing-links-ACTIVE.txt": "https://phish.co.za/latest/phishing-links-ACTIVE.txt",
    "openphish/feed.txt": "https://openphish.com/feed.txt",
    "phishunt/feed.json": "https://phishunt.io/feed.json",
}


def _get(url, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=300) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)
    return dest.stat().st_size


def collect(raw, snapshots, daily_only=False):
    raw, snapshots = Path(raw), Path(snapshots)
    files = dict(DAILY) if daily_only else {**BIG, **DAILY}
    for rel, url in files.items():
        try:
            n = _get(url, raw / rel)
            print(f"  ok   {rel:48s} {n / 1e6:7.2f} MB")
        except Exception as e:                                   # one dead feed shouldn't stop the rest
            print(f"  FAIL {rel:48s} {e}")
    day = snapshots / date.today().isoformat()
    for rel in DAILY:
        if (raw / rel).exists():
            (day / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(raw / rel, day / rel)
    print(f"today's feeds also saved in {day}")
