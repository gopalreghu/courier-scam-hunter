"""Usage:
    python -m scamhunt check "http://canadapost-redelivery.top/pay"   # one or more links, offline
    python -m scamhunt check --file links.txt
    python -m scamhunt build                                            # hunt + model -> reports/
    python -m scamhunt prepare                                          # data/raw -> data/processed
    python -m scamhunt collect [--daily-only]                           # download the feeds
"""

import argparse
import json
import sys
from pathlib import Path

from .pipeline import PROCESSED, ROOT, build, load_model, load_psl


def main(argv=None):
    ap = argparse.ArgumentParser(prog="scamhunt",
                                 description="Spot fake courier websites from the address alone.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check links (text only - nothing is opened)")
    c.add_argument("urls", nargs="*")
    c.add_argument("--file", help="a text file with one link per line")
    c.add_argument("--json", action="store_true")
    b = sub.add_parser("build", help="run the hunt and the model, write reports/")
    b.add_argument("--out", default=str(ROOT / "reports"))
    b.add_argument("--repeats", type=int, default=5)
    p = sub.add_parser("prepare", help="turn data/raw into data/processed")
    p.add_argument("--raw", default=str(ROOT / "data" / "raw"))
    k = sub.add_parser("collect", help="download the free feeds into data/raw")
    k.add_argument("--daily-only", action="store_true")
    a = ap.parse_args(argv)

    if a.cmd == "check":
        from .check import check, format_result
        urls = list(a.urls)
        if a.file:
            urls += [l.strip() for l in Path(a.file).read_text(encoding="utf-8").splitlines() if l.strip()]
        if not urls:
            ap.error("give at least one link")
        psl, model = load_psl(), load_model()
        res = [check(u, psl, model) for u in urls]
        print(json.dumps(res, indent=1) if a.json else "\n\n".join(format_result(r) for r in res))
    elif a.cmd == "build":
        s = build(Path(a.out), repeats=a.repeats)
        print(f"courier scam addresses: {s['courier_hosts']:,} of {s['phishing_hosts']:,}; model recall "
              f"{s['recall']:.1%}, false alarms {s['false_alarm']:.1%}. Wrote {a.out}/RESULTS.md")
    elif a.cmd == "prepare":
        from .sources import prepare
        m = prepare(Path(a.raw), PROCESSED)
        print(f"prepared: {m['phishing_hosts_total']:,} phishing hosts, {m['tranco_domains']:,} normal domains")
    elif a.cmd == "collect":
        from .collect import collect
        collect(ROOT / "data" / "raw", ROOT / "data" / "snapshots", daily_only=a.daily_only)


if __name__ == "__main__":
    sys.exit(main())
