"""Courier scams in the phishing data: which brands, which tricks, which TLDs and lure words."""

import pandas as pd

from .brands import CANADIAN, COURIERS
from .features import LURES

TACTICS = {
    "fake_prefix": "Real address used as a disguise (usps.com-redelivery.top)",
    "lookalike": "Look-alike domain (canadapost-redelivery.top)",
    "free_hosting": "Free website-builder or hosting site (canadapost-track.pages.dev)",
    "subdomain": "Courier name in the front part of someone else's domain (dhl.random-site.com)",
}


def courier_scams(hosts):
    """Every phishing host that uses a courier's name, with its brand and trick."""
    h = hosts[(hosts["source"] == "phishing") & hosts["official"].isna()].copy()
    for c in ["private", "ip"]:
        h[c] = h[c].fillna(False).astype(bool)
    h["brand"] = h["fake_official_prefix"].fillna(h["brand_label"]).fillna(h["brand_sub"])
    h = h[h["brand"].notna()]
    tactic = pd.Series("subdomain", index=h.index)
    tactic[h["brand_label"].notna() & h["private"]] = "free_hosting"
    tactic[h["brand_label"].notna() & ~h["private"]] = "lookalike"
    tactic[h["fake_official_prefix"].notna()] = "fake_prefix"
    h["tactic"] = tactic
    h["how"] = h["how_label"].where(h["tactic"].isin(["lookalike", "free_hosting"]))
    h["tld"] = h["suffix"].astype(str).str.rsplit(".", n=1).str[-1]
    h["canadian"] = h["brand"].isin(CANADIAN)
    return h


def brand_table(s):
    t = (s.groupby("brand").agg(hosts=("host", "nunique"), domains=("registered_domain", "nunique"),
                                 still_online=("active", "sum"))
           .sort_values("domains", ascending=False).reset_index())
    t["canadian"] = t["brand"].isin(CANADIAN)
    t["share_of_domains"] = t["domains"] / s["registered_domain"].nunique()
    return t


def tactic_table(s):
    t = s.groupby("tactic").agg(hosts=("host", "nunique"), domains=("registered_domain",
                                                                    "nunique")).reset_index()
    t["share_of_hosts"] = t["hosts"] / s["host"].nunique()
    t["description"] = t["tactic"].map(TACTICS)
    look = s[s["tactic"] == "lookalike"]
    hows = look.groupby("how")["registered_domain"].nunique().rename("domains").reset_index()
    hows["share_of_lookalikes"] = hows["domains"] / hows["domains"].sum()
    return t.sort_values("hosts", ascending=False), hows.sort_values("domains", ascending=False)


def tld_table(s, meta, top=12):
    d = s[s["tactic"] != "free_hosting"].drop_duplicates("registered_domain")
    share = d["tld"].value_counts(normalize=True)
    normal = pd.Series(meta["tranco_tld_share"])
    t = pd.DataFrame({"scam_share": share, "normal_share": normal}).fillna(0.0)
    t = t.sort_values("scam_share", ascending=False).head(top)
    t["times_more_common"] = t["scam_share"] / t["normal_share"].where(t["normal_share"] > 0)
    return t.reset_index(names="tld")


def lure_table(s, meta, top=15):
    d = s.drop_duplicates("host")
    text = (d["sub"].fillna("") + "." + d["label"].fillna("")).str.lower()
    names = sorted({n for _, (_, ns) in COURIERS.items() for n in ns}, key=len, reverse=True)
    text = text.str.replace("|".join(names), " ",
                            regex=True)      # 'post' inside 'canadapost' is the brand, not a lure
    rows = []
    for w in LURES:
        k = int(text.str.contains(w, regex=False).sum())
        normal = meta["tranco_lure_rate"].get(w, 0.0)
        rows.append({"word": w, "scam_hosts": k, "scam_share": k / len(d), "normal_share": normal,
                     "times_more_common": (k / len(d)) / normal if normal > 0 else float("nan")})
    t = pd.DataFrame(rows)
    return t[t["scam_hosts"] >= 10].sort_values("scam_share", ascending=False).head(top)


def canada_table(s):
    c = s[s["canadian"]]
    by = (c.groupby(["brand", "tactic"]).agg(hosts=("host", "nunique"),
                                             domains=("registered_domain", "nunique"))
            .reset_index())
    ex = c.drop_duplicates("registered_domain").sort_values(["brand", "tactic"])[["brand", "tactic",
                                                                                  "how", "host"]]
    return by, ex


def feed_snapshot(hosts, s, meta):
    rows = []
    for feed, total in [("openphish", meta["openphish_hosts"]), ("phishunt", meta["phishunt_hosts"]),
                        ("active", meta["active_hosts"]), ("hist", meta["hist_hosts"])]:
        k = int(s[s[feed].fillna(False).astype(bool)]["host"].nunique())
        rows.append({"feed": feed, "hosts": total, "courier_hosts": k,
                     "courier_share": k / total if total else 0})
    return pd.DataFrame(rows)


PHISHUNT_COURIER = {"usps": "USPS", "dpd": "DPD", "fedex": "FedEx", "dhl": "DHL", "gls": "GLS",
                    "correos": "Correos",
                    "evri": "Evri", "royalmail": "Royal Mail", "canadapost": "Canada Post",
                    "inpost": "InPost",
                    "postnl": "PostNL", "auspost": "Australia Post", "anpost": "An Post", "ups": "UPS",
                    "purolator": "Purolator", "laposte": "La Poste / Colissimo",
                    "colissimo": "La Poste / Colissimo",
                    "postnord": "PostNord", "bpost": "bpost", "correios": "Correios (Brazil)", "seur": "SEUR"}


def detection_check(labels, psl):
    """Compare our brand guess (from the URL) with phishunt's label (from the page)."""
    from .brands import find_brand
    from .urls import path_of

    def detect(host, url, use_path):
        sub, label, _ = psl.split(str(host))
        b = find_brand(label)[0] or find_brand(sub)[0]
        if not b and use_path:
            b = find_brand(path_of(str(url)).replace("/", "."))[0]
        return b

    lab = labels.copy()
    lab["truth"] = lab["company"].map(PHISHUNT_COURIER)
    out = {}
    for name, use_path in [("address_only", False), ("address_and_path", True)]:
        lab["found"] = [detect(h, u, use_path) for h, u in zip(lab["host"], lab["url"])]
        is_c = lab["truth"].notna()
        found = lab["found"].notna()
        out[name] = {
            "courier_scams_in_feed": int(is_c.sum()),
            "found": int((is_c & found).sum()),
            "recall": float((is_c & found).sum() / is_c.sum()) if is_c.sum() else float("nan"),
            "flagged": int(found.sum()),
            "flagged_and_courier": int((found & is_c).sum()),
            "flagged_same_brand": int((found & (lab["found"] == lab["truth"])).sum()),
            "missed_examples": lab[is_c & ~found]["url"].head(12).tolist(),
        }
    out["non_courier_brands_sharing_feed"] = sorted(set(labels["company"].dropna()) - set(PHISHUNT_COURIER))
    return out
