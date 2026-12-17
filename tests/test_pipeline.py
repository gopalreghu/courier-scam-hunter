import io
import json
import tarfile
import zipfile
from pathlib import Path

import pandas as pd

from scamhunt import hunt, model as M
from scamhunt.sources import prepare

ROOT = Path(__file__).resolve().parent.parent


def _tar(path, name, lines):
    data = "\n".join(lines).encode()
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))


def test_prepare_on_tiny_feeds(tmp_path):
    raw = tmp_path / "raw"
    (raw / "phishing_database").mkdir(parents=True)
    (raw / "openphish").mkdir()
    (raw / "phishunt").mkdir()
    (raw / "tranco").mkdir()
    (raw / "public_suffix_list.dat").write_text((ROOT / "data" / "public_suffix_list.dat").read_text("utf-8"), "utf-8")
    _tar(raw / "phishing_database" / "ALL-phishing-links.tar.gz", "links.lst",
         ["http://canadapost-redelivery.top/pay", "https://usps.com-track.top/x", "https://paypal-login.xyz"])
    _tar(raw / "phishing_database" / "ALL-phishing-domains.tar.gz", "domains.lst", ["dhl-track.pages.dev"])
    (raw / "phishing_database" / "phishing-links-ACTIVE.txt").write_text("https://usps.com-track.top/x\n")
    (raw / "openphish" / "feed.txt").write_text("https://evri-parcel.icu/\n")
    (raw / "phishunt" / "feed.json").write_text(json.dumps([{"url": "https://dpd-fee.club",
                                                             "domain": "dpd-fee.club",
                                                             "company": "dpd", "date": "2026-12-07"}]))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top-1m.csv", "1,google.com\n2,canadapost.ca\n3,gls-france.com\n4,github.io\n")
    (raw / "tranco" / "top-1m.csv.zip").write_bytes(buf.getvalue())

    meta = prepare(raw, tmp_path / "out")
    h = pd.read_csv(tmp_path / "out" / "courier_hosts.csv.gz")
    ph = h[h["source"] == "phishing"].set_index("host")
    assert set(ph.index) == {"canadapost-redelivery.top", "usps.com-track.top", "dhl-track.pages.dev",
                             "evri-parcel.icu",
                             "dpd-fee.club"}                              # paypal one is not a courier
    assert ph.loc["usps.com-track.top", "fake_official_prefix"] == "USPS"
    assert bool(ph.loc["usps.com-track.top", "active"])
    assert bool(ph.loc["dhl-track.pages.dev", "private"])
    tr = h[h["source"] == "tranco"].set_index("registered_domain")
    assert tr.loc["canadapost.ca", "official"] == "Canada Post"
    assert "gls-france.com" in tr.index and "github.io" not in tr.index
    assert meta["phishing_hosts_total"] == 6

    s = hunt.courier_scams(h)
    assert s.set_index("host")["tactic"].to_dict() == {
        "canadapost-redelivery.top": "lookalike", "usps.com-track.top": "fake_prefix",
        "dhl-track.pages.dev": "free_hosting", "evri-parcel.icu": "lookalike", "dpd-fee.club": "lookalike"}


def test_labelled_domains_are_clean():
    hosts = pd.read_csv(ROOT / "data" / "processed" / "courier_hosts.csv.gz", low_memory=False)
    d = M.labelled_domains(hosts)
    assert d["registered_domain"].is_unique
    assert not set(d[d.y == 1].registered_domain) & set(d[d.y == 0].registered_domain)
    from scamhunt.brands import ALL_OFFICIAL
    assert not set(d["registered_domain"]) & set(ALL_OFFICIAL)                              # official sites never used
    assert d["y"].sum() > 500 and (d["y"] == 0).sum() > 100


def test_cross_validation_keeps_groups_apart():
    hosts = pd.read_csv(ROOT / "data" / "processed" / "courier_hosts.csv.gz", low_memory=False)
    d = M.labelled_domains(hosts)
    from sklearn.model_selection import StratifiedGroupKFold
    for tr, te in StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=0).split(d, d["y"], d["group"]):
        assert not set(d.iloc[tr]["group"]) & set(d.iloc[te]["group"])
    summ, _ = M.cross_validate(d, repeats=1)
    lg = summ.set_index("model").loc["logistic"]
    assert lg["roc_auc"] > 0.85
