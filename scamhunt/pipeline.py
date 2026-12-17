"""`python -m scamhunt build`: the hunt + the model, written to reports/."""

import json
import pickle
import time
from pathlib import Path

import pandas as pd

from . import hunt, model as M, report as R
from .urls import PublicSuffixList, defang

ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "data" / "processed"
PSL_PATH = ROOT / "data" / "public_suffix_list.dat"
MODEL_PATH = ROOT / "models" / "courier_model.pkl"
SHIPPED_MODEL = "logistic"  # fewer false positives than boosting at the same recall (see RESULTS.md)


def load_psl():
    raw = ROOT / "data" / "raw" / "public_suffix_list.dat"
    return PublicSuffixList.load(raw if raw.exists() else PSL_PATH)


def train_and_save(processed=PROCESSED):
    hosts = pd.read_csv(processed / "courier_hosts.csv.gz", low_memory=False)
    d = M.labelled_domains(hosts)
    m = M.fit_final(d, SHIPPED_MODEL)
    MODEL_PATH.parent.mkdir(exist_ok=True)
    MODEL_PATH.write_bytes(pickle.dumps(m))
    return m


def load_model():
    try:
        return pickle.loads(MODEL_PATH.read_bytes())
    except Exception:                       # missing, or saved by another scikit-learn version: retrain (~2 s)
        return train_and_save()


def build(out, processed=PROCESSED, repeats=5):
    t0 = time.time()
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    hosts = pd.read_csv(processed / "courier_hosts.csv.gz", low_memory=False)
    meta = json.loads((processed / "sources.json").read_text())
    labels = pd.read_csv(processed / "phishunt_labels.csv")
    psl = load_psl()

    # hunt
    s = hunt.courier_scams(hosts)
    bt = hunt.brand_table(s)
    tt, hows = hunt.tactic_table(s)
    tl = hunt.tld_table(s, meta)
    lt = hunt.lure_table(s, meta)
    cby, cex = hunt.canada_table(s)
    feeds = hunt.feed_snapshot(hosts, s, meta)
    det = hunt.detection_check(labels, psl)
    for name, t in [("brands", bt), ("tactics", tt), ("lookalike_methods", hows), ("tlds", tl),
                    ("lure_words", lt),
                    ("canada_by_brand", cby), ("feeds", feeds)]:
        t.to_csv(out / f"{name}.csv", index=False)
    ex = cex.copy()
    ex["host"] = ex["host"].map(defang)
    ex.to_csv(out / "canada_examples_defanged.csv", index=False)
    R.chart_brands(bt, out / "brands.png")
    R.chart_tactics(tt, out / "tactics.png")
    R.chart_words(lt, out / "lure_words.png")
    R.chart_tlds(tl, out / "tlds.png")

    # model
    d = M.labelled_domains(hosts)
    cv, oof = M.cross_validate(d, repeats=repeats)
    cv.to_csv(out / "model_cv.csv", index=False)
    oof.to_csv(out / "model_out_of_fold_scores.csv", index=False)
    R.chart_model(cv, out / "model.png")
    lobo = M.leave_one_brand_out(d, SHIPPED_MODEL)
    lobo.to_csv(out / "model_leave_one_brand_out.csv", index=False)
    fresh = M.fresh_test(d, SHIPPED_MODEL)
    final = M.fit_final(d, SHIPPED_MODEL)
    MODEL_PATH.parent.mkdir(exist_ok=True)
    MODEL_PATH.write_bytes(pickle.dumps(final))
    off = M.official_check(final)
    off.to_csv(out / "model_official_domains.csv", index=False)

    # exact 95% intervals for the shipped model's repeat-0 numbers
    y = oof["y"].to_numpy()
    flag = oof[f"score_{SHIPPED_MODEL}"].to_numpy() >= M.THRESHOLD
    k_r, n_r = int(flag[y == 1].sum()), int((y == 1).sum())
    k_f, n_f = int(flag[y == 0].sum()), int((y == 0).sum())
    ci_r, ci_f = M.exact_ci(k_r, n_r), M.exact_ci(k_f, n_f)
    fp_examples = oof[(oof["y"] == 0) & flag]["registered_domain"].head(12).tolist()
    fn_examples = oof[(oof["y"] == 1) & ~flag]["registered_domain"].head(12).tolist()

    summary = dict(
        phishing_hosts=meta["phishing_hosts_total"], courier_hosts=int(s["host"].nunique()),
        courier_domains=int(s["registered_domain"].nunique()),
        courier_share=s["host"].nunique() / meta["phishing_hosts_total"],
        canadian_hosts=int(s[s["canadian"]]["host"].nunique()),
        canadian_domains=int(s[s["canadian"]]["registered_domain"].nunique()),
        top_brand=bt.iloc[0]["brand"], top_brand_share=float(bt.iloc[0]["share_of_domains"]),
        model=SHIPPED_MODEL, n_scam=n_r, n_real=n_f, recall=k_r / n_r, recall_ci=ci_r,
        false_alarm=k_f / n_f, false_alarm_ci=ci_f,
        fresh=fresh, official_flagged_without_allowlist=int((off["score"] >= M.THRESHOLD).sum()),
        official_total=len(off),
        detection=det, repeats=repeats, seconds=round(time.time() - t0, 1),
    )
    (out / "summary.json").write_text(json.dumps(summary, indent=1, default=str))
    _write_md(out, meta, s, bt, tt, hows, tl, lt, cby, cex, feeds, det, cv, lobo, fresh, off,
              summary, fp_examples, fn_examples)
    return summary


def _tbl(df):
    cols = list(df.columns)
    lines = ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join(str(r[c]) for c in cols) + " |")
    return "\n".join(lines)


def _write_md(out, meta, s, bt, tt, hows, tl, lt, cby, cex, feeds, det, cv, lobo, fresh, off, S,
              fp_ex, fn_ex):
    P = R.fmt_pct
    b = bt.head(15).assign(share=lambda x: x["share_of_domains"].map(P))[["brand", "domains",
                                                                          "hosts", "share", "still_online"]]
    t = tt.assign(share=lambda x: x["share_of_hosts"].map(lambda v: P(v, 0)))[["description",
                                                                               "hosts", "domains", "share"]]
    h = hows.assign(share=lambda x: x["share_of_lookalikes"].map(lambda v: P(v, 0)))
    tl2 = tl.assign(scam=lambda x: x["scam_share"].map(P),
                    normal=lambda x: x["normal_share"].map(lambda v: P(v, 2)),
                    ratio=lambda x: x["times_more_common"].map(lambda v: "n/a" if pd.isna(v) else f"{v:,.1f}x"))[["tld", "scam", "normal", "ratio"]]
    lt2 = lt.assign(scam=lambda x: x["scam_share"].map(P),
                    normal=lambda x: x["normal_share"].map(lambda v: P(v, 2)),
                    ratio=lambda x: x["times_more_common"].map(lambda v: "n/a" if pd.isna(v) else f"{v:,.0f}x"))[["word", "scam_hosts", "scam", "normal", "ratio"]]
    fd = feeds.assign(share=lambda x: x["courier_share"].map(P))
    fd["feed"] = fd["feed"].map({"openphish": "OpenPhish (today)", "phishunt": "phishunt.io (today)",
                                 "active": "Phishing.Database, still online",
                                 "hist": "Phishing.Database, all time"})
    cvt = cv.assign(recall=lambda x: x["recall"].map(P), false_alarms=lambda x: x["false_alarm_rate"].map(P),
                    roc_auc=lambda x: x["roc_auc"].map(lambda v: "n/a" if pd.isna(v) else f"{v:.3f}"),
                    avg_precision=lambda x: x["avg_precision"].map(lambda v: "n/a" if pd.isna(v) else f"{v:.3f}"))[
        ["model", "recall", "false_alarms", "roc_auc", "avg_precision"]]
    lb = lobo.assign(recall=lambda x: x["recall"].map(P),
                     false_alarms=lambda x: x["false_alarm_rate"].map(P))[
        ["brand", "n_scam", "n_real", "recall", "false_alarms"]]
    ca = cex.groupby("brand").head(6).assign(host=lambda x: x["host"].map(defang))
    da, dp = det["address_only"], det["address_and_path"]
    off_flag = off[off["score"] >= 0.5]["registered_domain"].tolist()
    md = f"""# Courier Scam Hunter: results

All numbers come from `python -m scamhunt build` on free public lists (downloaded {', '.join(meta['phishunt_dates'])};
Tranco list `{meta['tranco_list_id']}`). Addresses were only handled as text and no scam site was opened. Addresses in
this file are defanged (`hxxp`, `[.]`) so they can't be clicked.

## 1. Courier scams in the lists

* {S['phishing_hosts']:,} different phishing web addresses (hosts) across all the lists.
* {S['courier_hosts']:,} ({P(S['courier_share'], 2)}) put a courier's name in the address, spread over
  {S['courier_domains']:,} different domains. This undercounts courier scams: many use a random address and only show the
  logo on the page (see section 6).
* {S['top_brand']} is in {P(S['top_brand_share'], 0)} of the courier scam domains.

{_tbl(fd.rename(columns={"hosts": "addresses in feed", "courier_hosts": "courier addresses"})[["feed", "addresses in feed", "courier addresses", "share"]])}

![brands](brands.png)

{_tbl(b)}

`still_online` = addresses also on Phishing.Database's ACTIVE list (still answering at its last check).

## 2. Tactics

![tactics](tactics.png)

{_tbl(t)}

How the look-alike domains spell the courier's name:

{_tbl(h[["how", "domains", "share"]])}

`word` = the name as its own word (`canadapost-redelivery`), `glued` = stuck to other words (`uspsredelivery`),
`typo` = one letter off (`purolatr`), `leet` = digits for letters (`canadap0st`).

## 3. Common words and endings

![words](lure_words.png)

{_tbl(lt2)}

`normal` = share of the top 1 million normal domain names containing the same word.

![tlds](tlds.png)

{_tbl(tl2)}

## 4. Canada

{S['canadian_hosts']:,} addresses ({S['canadian_domains']:,} domains) copy Canada Post, Purolator or Intelcom.

{_tbl(cby)}

Examples (defanged):

{_tbl(ca[["brand", "tactic", "how", "host"]].fillna(""))}

## 5. Model

The simple rule (a courier's name in a domain the courier doesn't own) catches every look-alike, but it also flags
real sites such as country sites, partner companies and businesses whose names just contain the letters. The model
reads only the domain name (length, digits, hyphens, scam words, ending, how the brand is spelled) and learns which
look-alikes are scams.

* Scams: {S['n_scam']:,} look-alike domains from the phishing lists. Real: {S['n_real']:,} domains from the top-1M
  Tranco list that mention a courier but the courier doesn't own (and that are on no phishing list).
* Test: 5-fold cross-validation, repeated {S['repeats']} times, with
  near-identical names (same name apart from digits) always kept in the same fold. Cut-off 0.5.

![model](model.png)

{_tbl(cvt)}

Shipped model ({S['model']}): catches {P(S['recall'])} of scam look-alikes (95% CI {P(S['recall_ci'][0])}-{P(S['recall_ci'][1])})
and wrongly flags {P(S['false_alarm'])} of real look-alike sites (95% CI {P(S['false_alarm_ci'][0])}-{P(S['false_alarm_ci'][1])}).
It's used instead of gradient boosting because it had fewer false positives here (see the table) and is easier to
explain.

* Real sites it still flags (out-of-fold): {', '.join(defang(x) for x in fp_ex) or 'none'}
* Scams it misses (out-of-fold): {', '.join(defang(x) for x in fn_ex) or 'none'}

Leave-one-courier-out (trained without any domain of one courier, then tested on that courier):

{_tbl(lb)}

New scams: trained on the historical lists only, then tested on the look-alike domains that first appeared in
today's OpenPhish / phishunt feeds: caught {fresh['caught']} of {fresh['n_fresh']} (95% CI {P(fresh['ci95'][0], 0)}-{P(fresh['ci95'][1], 0)}).
Small sample, running `collect` daily would grow it. Domains: {', '.join(defang(x) for x in fresh['domains'])}.

Official sites: the checker has an allowlist of {S['official_total']} official courier domains, so they always come
back as official. Without the allowlist the model alone would flag {S['official_flagged_without_allowlist']} of them
({', '.join(off_flag) or 'none'}).

## 6. Comparison with phishunt.io

phishunt.io opens every page and records which company it copies, while this project only reads the address.

* phishunt lists {da['courier_scams_in_feed']} courier scams today. From the host name alone the courier is named for
  {da['found']} ({P(da['recall'], 0)}), and adding the rest of the link (path) raises it to {dp['found']} ({P(dp['recall'], 0)}).
* Everything flagged here as a courier was also labelled a courier by phishunt: {da['flagged_and_courier']} of {da['flagged']}
  ({da['flagged_same_brand']} the same courier).
* Missed ones use addresses without the brand, e.g. {', '.join(defang(x) for x in da['missed_examples'][:5])}.

Reading the address is precise but misses {P(1 - da['recall'], 0)} of courier scams (those that keep the brand
out of the host name).

## Limits

* The phishing lists are crowd-sourced and have some mistakes, and Tranco's top 1M can contain a few scam sites too.
* "Real" examples are popular sites. How the model does on small, unpopular but honest sites is unknown.
* The model's score is only good for ranking. In real life most links that mention a courier are not in
  any list, so the real-world share of scams among flagged links is unknown.
* The courier list and official domains are hand-made (in `scamhunt/brands.py`) and not complete.

Run time: {S['seconds']} s.
"""
    (out / "RESULTS.md").write_text(md)
