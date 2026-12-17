"""Reads the raw feeds into one small table of courier-related hosts.

Expected layout (created by scripts/download_data.py or `python -m scamhunt collect`):

    data/raw/phishing_database/ALL-phishing-links.tar.gz    every phishing link ever listed (Phishing.Database)
    data/raw/phishing_database/ALL-phishing-domains.tar.gz  every phishing host ever listed
    data/raw/phishing_database/phishing-links-ACTIVE.txt    links still online at the last check
    data/raw/openphish/feed.txt                             OpenPhish community feed (today's, non-commercial use)
    data/raw/phishunt/feed.json                             phishunt.io feed (today's, with the targeted company)
    data/raw/tranco/top-1m.csv.zip                          Tranco top 1M sites
    data/raw/public_suffix_list.dat                         Public Suffix List
"""

import io
import json
import re
import tarfile
import zipfile
from pathlib import Path

import pandas as pd

from .brands import ALL_OFFICIAL, find_brand
from .urls import PublicSuffixList, host_of, is_ip


def _tar_lines(path):
    out = []
    with tarfile.open(path, "r:gz") as tf:
        for m in tf.getmembers():
            if m.isfile():
                out += tf.extractfile(m).read().decode("utf-8", "ignore").split()
    return out


def load_raw(raw):
    raw = Path(raw)
    pdb = raw / "phishing_database"
    hist = _tar_lines(pdb / "ALL-phishing-links.tar.gz") + _tar_lines(pdb / "ALL-phishing-domains.tar.gz")
    active = (pdb / "phishing-links-ACTIVE.txt").read_text("utf-8", "ignore").split()
    openphish = (raw / "openphish" / "feed.txt").read_text("utf-8", "ignore").split()
    phishunt = json.loads((raw / "phishunt" / "feed.json").read_text("utf-8"))
    with zipfile.ZipFile(raw / "tranco" / "top-1m.csv.zip") as z:
        tranco = pd.read_csv(io.BytesIO(z.read(z.namelist()[0])), header=None, names=["rank", "domain"])
    tranco_id = (raw / "tranco" / "list_id.txt").read_text().strip() if (raw / "tranco" / "list_id.txt").exists() else ""
    return dict(hist=hist, active=active, openphish=openphish, phishunt=phishunt, tranco=tranco,
                tranco_id=tranco_id)


# an official address used as decoration inside someone else's: usps.com-redelivery.top, www.canadapost.ca.track-help.info
_OFFICIAL_INSIDE = re.compile(r"(?:^|\.)(" + "|".join(re.escape(d) for d in sorted(ALL_OFFICIAL,
                                                                                   key=len, reverse=True))
                              + r")[.\-]")


def describe(host, psl):
    sub, label, suffix = psl.split(host)
    b_lab, how_lab = find_brand(label) if label else (None, None)
    b_sub, how_sub = find_brand(sub) if sub else (None, None)
    rd = f"{label}.{suffix}" if label and suffix else host
    off = ALL_OFFICIAL.get(rd)
    fake_prefix = None
    if not off:
        m = _OFFICIAL_INSIDE.search(host)
        if m:
            fake_prefix = ALL_OFFICIAL[m.group(1)]
    return dict(host=host, sub=sub, label=label, suffix=suffix, registered_domain=rd,
                private=psl.is_private(suffix) if suffix else False, ip=is_ip(host),
                brand_label=b_lab, how_label=how_lab, brand_sub=b_sub, how_sub=how_sub,
                official=off, fake_official_prefix=fake_prefix)


def prepare(raw, out):
    """Build data/processed/courier_hosts.csv.gz (+ phishunt_labels.csv, sources.json)."""
    raw, out = Path(raw), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    psl = PublicSuffixList.load(raw / "public_suffix_list.dat")
    d = load_raw(raw)

    sets = {}
    sets["hist"] = {h for h in map(host_of, d["hist"]) if h}
    sets["active"] = {h for h in map(host_of, d["active"]) if h}
    sets["openphish"] = {h for h in map(host_of, d["openphish"]) if h}
    ph = pd.DataFrame(d["phishunt"])
    ph["host"] = [host_of(u) or host_of(dm) for u, dm in zip(ph["url"], ph["domain"])]
    sets["phishunt"] = set(ph["host"].dropna()) - {""}
    phishing_hosts = set().union(*sets.values())

    rows = []
    for h in phishing_hosts:
        r = describe(h, psl)
        if r["brand_label"] or r["brand_sub"] or r["official"] or r["fake_official_prefix"]:
            rows.append(r)
    df = pd.DataFrame(rows)
    for k, s in sets.items():
        df[k] = df["host"].isin(s)
    comp = ph.drop_duplicates("host").set_index("host")["company"]
    df["phishunt_company"] = df["host"].map(comp)
    df["source"] = "phishing"

    tr = d["tranco"]
    trows = []
    for rank, dom in zip(tr["rank"], tr["domain"]):
        dom = str(dom).lower()
        sub, label, suffix = psl.split(dom)
        if not label:
            continue                                   # the entry is itself a hosting suffix (github.io, pages.dev)
        b, how = find_brand(label)
        off = ALL_OFFICIAL.get(f"{label}.{suffix}")
        if b or off:
            r = describe(dom, psl)
            r["tranco_rank"] = int(rank)
            trows.append(r)
    t = pd.DataFrame(trows)
    t["source"] = "tranco"
    for k in sets:
        t[k] = False
    rd_phish = {psl.registered_domain(h) for h in phishing_hosts}
    t["in_phishing_lists"] = t["registered_domain"].isin(rd_phish)
    tranco_rd = set(tr["domain"].astype(str).str.lower())
    df["registered_in_tranco"] = df["registered_domain"].isin(tranco_rd)
    both = pd.concat([df, t], ignore_index=True)
    both.to_csv(out / "courier_hosts.csv.gz", index=False, compression="gzip")

    ph[["host", "url", "company", "date"]].to_csv(out / "phishunt_labels.csv", index=False)

    # how common each lure word is across all normal websites, for the "which words do scammers use" comparison
    from .features import LURES
    labels = pd.Series([psl.split(str(x))[1] for x in tr["domain"]])
    lure_rate = {w: float(labels.str.contains(w, regex=False).mean()) for w in LURES}
    tld_share = (tr["domain"].astype(str).str.rsplit(".", n=1).str[-1].value_counts(normalize=True).head(300).to_dict())

    meta = dict(
        phishing_hosts_total=len(phishing_hosts),
        hist_hosts=len(sets["hist"]), active_hosts=len(sets["active"]),
        openphish_hosts=len(sets["openphish"]), phishunt_hosts=len(sets["phishunt"]),
        openphish_urls=len(d["openphish"]), phishunt_records=len(ph),
        phishunt_dates=sorted(ph["date"].astype(str).str[:10].unique().tolist()),
        tranco_domains=len(tr), tranco_list_id=d["tranco_id"],
        tranco_lure_rate=lure_rate, tranco_tld_share=tld_share,
        phishing_tld_share=pd.Series([h.rsplit(".", 1)[-1] for h in phishing_hosts if not is_ip(h)])
        .value_counts(normalize=True).head(300).to_dict(),
    )
    (out / "sources.json").write_text(json.dumps(meta, indent=1))
    return meta
