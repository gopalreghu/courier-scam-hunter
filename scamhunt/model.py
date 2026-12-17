"""Scam look-alike domains vs real sites that mention a courier.

The naive rule (courier name in a domain they don't own) catches every scam but also flags
dpd.ru, gls-france.com, correosexpress.com etc. Unit is one registered domain. Scams come from
the phishing lists, real sites from the Tranco top 1M. Free hosting and brand-in-subdomain
cases are handled by rules in check.py since Tranco has no normal sites like that.
"""

import re

import numpy as np
import pandas as pd
from scipy.stats import beta
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, OrdinalEncoder, StandardScaler

from .brands import ALL_OFFICIAL, find_brand
from .features import CATEGORICAL, NUMERIC, frame

THRESHOLD = 0.5  # balanced class weights, so 0.5 is the cut-off


def labelled_domains(hosts):
    """One row per registered domain: y=1 scam look-alike, y=0 real site that mentions a courier."""
    h = hosts.copy()
    for c in ["private", "ip", "hist", "active", "openphish", "phishunt", "registered_in_tranco",
              "in_phishing_lists"]:
        if c in h:
            h[c] = h[c].fillna(False).astype(bool)
    base = h["brand_label"].notna() & h["official"].isna() & ~h["private"] & ~h["ip"]
    ph = h[base & (h["source"] == "phishing") & ~h["registered_in_tranco"]]
    pos = (ph.groupby("registered_domain")
             .agg(label=("label", "first"), suffix=("suffix", "first"), brand=("brand_label", "first"),
                  how=("how_label", "first"), hist=("hist", "any"), active=("active", "any"),
                  openphish=("openphish", "any"), phishunt=("phishunt", "any"))
             .reset_index())
    pos["y"] = 1
    tr = h[base & (h["source"] == "tranco") & ~h["in_phishing_lists"]]
    neg = tr.rename(columns={"brand_label": "brand", "how_label": "how"})[
        ["registered_domain", "label", "suffix", "brand", "how",
         "tranco_rank"]].drop_duplicates("registered_domain")
    neg["y"] = 0
    d = pd.concat([pos, neg], ignore_index=True)
    d["fresh"] = (d["y"] == 1) & ~d["hist"].fillna(False).astype(bool)
    # near-identical names (usps-track1.top, usps-track2.top; lacoste.com, lacoste.ru) share a group so they never
    # sit on both sides of a train/test split
    d["group"] = d["label"].map(lambda s: re.sub(r"\d+", "", s).strip("-"))
    return d


def make_model(kind):
    if kind == "logistic":
        pre = ColumnTransformer([("num", StandardScaler(), NUMERIC),
                                 ("tld", OneHotEncoder(handle_unknown="infrequent_if_exist",
                                                       min_frequency=10), CATEGORICAL)])
        clf = LogisticRegression(C=0.3, class_weight="balanced", max_iter=3000)
    elif kind == "gbm":
        pre = ColumnTransformer([("num", "passthrough", NUMERIC),
                                 ("tld", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1,
                                                        min_frequency=10), CATEGORICAL)])
        clf = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, max_leaf_nodes=15,
                                             l2_regularization=1.0,
                                             class_weight="balanced", categorical_features=[len(NUMERIC)],
                                             random_state=0)
    else:
        raise ValueError(kind)
    return Pipeline([("pre", pre), ("clf", clf)])


def rule_scores(d):
    X = frame(d.rename(columns={"brand": "brand_label", "how": "how_label"}))
    cheap = ~X["tld"].isin(["com", "net", "org"]) & ~X["suffix_is_cc"].astype(bool)
    return {
        "naive rule (courier name in a domain it doesn't own)": np.ones(len(d)),
        "simple rule (+ a scam word, a digit, a typo or an unusual ending)":
            ((X["lure_count"] > 0) | (X["n_digits"] > 0) | X["how_typo"].astype(bool) | X["how_leet"].astype(bool)
             | cheap).astype(float).to_numpy(),
    }


def _metrics(y, s):
    y = np.asarray(y)
    s = np.asarray(s, dtype=float)
    flag = s >= THRESHOLD
    out = {"n_scam": int(y.sum()), "n_real": int((1 - y).sum()),
           "recall": float(flag[y == 1].mean()) if y.sum() else np.nan,
           "false_alarm_rate": float(flag[y == 0].mean()) if (1 - y).sum() else np.nan}
    if 0 < y.sum() < len(y) and len(np.unique(s)) > 1:
        out["roc_auc"] = float(roc_auc_score(y, s))
        out["avg_precision"] = float(average_precision_score(y, s))
    return out


def cross_validate(d, repeats=5, folds=5):
    """Grouped, stratified k-fold repeated with different shuffles. Returns (summary, out-of-fold scores of repeat 0)."""
    X = frame(d.rename(columns={"brand": "brand_label", "how": "how_label"}))
    y = d["y"].to_numpy()
    rows, oof0 = [], None
    for kind in ["logistic", "gbm"]:
        for r in range(repeats):
            oof = np.zeros(len(d))
            cv = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=r)
            for tr, te in cv.split(X, y, d["group"]):
                m = make_model(kind).fit(X.iloc[tr], y[tr])
                oof[te] = m.predict_proba(X.iloc[te])[:, 1]
            rows.append({"model": kind, "repeat": r, **_metrics(y, oof)})
            if r == 0:
                oof0 = d[["registered_domain", "y", "brand", "how", "fresh"]].copy() if oof0 is None else oof0
                oof0[f"score_{kind}"] = oof
    for name, s in rule_scores(d).items():
        rows.append({"model": name, "repeat": 0, **_metrics(y, s)})
    res = pd.DataFrame(rows)
    summ = res.groupby("model", sort=False).agg(
        recall=("recall", "mean"), recall_sd=("recall", "std"),
        false_alarm_rate=("false_alarm_rate", "mean"), false_alarm_sd=("false_alarm_rate", "std"),
        roc_auc=("roc_auc", "mean"), roc_auc_sd=("roc_auc", "std"),
        avg_precision=("avg_precision", "mean"), n_scam=("n_scam", "first"), n_real=("n_real",
                                                                                     "first")).reset_index()
    return summ, oof0


def leave_one_brand_out(d, kind, min_scams=15):
    X = frame(d.rename(columns={"brand": "brand_label", "how": "how_label"}))
    y = d["y"].to_numpy()
    rows = []
    counts = d[d["y"] == 1]["brand"].value_counts()
    for b in counts[counts >= min_scams].index:
        te = (d["brand"] == b).to_numpy()
        m = make_model(kind).fit(X[~te], y[~te])
        s = m.predict_proba(X[te])[:, 1]
        rows.append({"brand": b, **_metrics(y[te], s)})
    return pd.DataFrame(rows)


def exact_ci(k, n, a=0.05):
    lo = beta.ppf(a / 2, k, n - k + 1) if k > 0 else 0.0
    hi = beta.ppf(1 - a / 2, k + 1, n - k) if k < n else 1.0
    return float(lo), float(hi)


def fresh_test(d, kind):
    """Train on the historical lists, test on scams that first showed up in today's OpenPhish/phishunt feeds."""
    X = frame(d.rename(columns={"brand": "brand_label", "how": "how_label"}))
    y = d["y"].to_numpy()
    fresh = d["fresh"].to_numpy()
    fresh_groups = set(d.loc[fresh, "group"])
    train = ~fresh & ~d["group"].isin(fresh_groups).to_numpy()      # also drop look-alike siblings of the fresh ones
    m = make_model(kind).fit(X[train], y[train])
    s = m.predict_proba(X[fresh])[:, 1] if fresh.any() else np.array([])
    k, n = int((s >= THRESHOLD).sum()), int(fresh.sum())
    return {"n_fresh": n, "caught": k, "recall": k / n if n else np.nan,
            "ci95": exact_ci(k, n) if n else (np.nan, np.nan),
            "domains": d.loc[fresh, "registered_domain"].tolist(), "scores": s.round(3).tolist()}


def official_check(model):
    """Scores the official courier domains with the model only (no allowlist)."""
    rows = []
    for dom, brand in ALL_OFFICIAL.items():
        label, suffix = dom.split(".", 1)
        b, how = find_brand(label)
        rows.append({"registered_domain": dom, "brand": brand, "label": label, "suffix": suffix,
                     "brand_label": b or brand, "how_label": how or "word"})
    o = pd.DataFrame(rows)
    o["score"] = model.predict_proba(frame(o))[:, 1]
    return o


def fit_final(d, kind):
    X = frame(d.rename(columns={"brand": "brand_label", "how": "how_label"}))
    return make_model(kind).fit(X, d["y"].to_numpy())
