"""Features from the domain name."""

import math
from collections import Counter

import pandas as pd

from .brands import COURIERS, find_brand

LURES = ["track", "trace", "deliver", "redeliver", "parcel", "package", "pkg", "ship", "express",
         "post", "fee", "pay",
         "custom", "duty", "tax", "update", "verify", "secure", "login", "account", "confirm", "reschedule",
         "address", "notice", "status", "info", "help", "support", "service", "online", "center", "official",
         "free", "claim", "refund", "invoice", "colis", "livraison", "paket", "pakket", "envio", "spedizion"]
HOME_SUFFIX = {b: {d.split(".", 1)[1] for d in off} for b, (off, _) in COURIERS.items()}
SHORT_BRANDS = {b for b, (_, ns) in COURIERS.items() if all(len(n) <= 3 for n in ns)}
NUMERIC = ["how_word", "how_glued", "how_typo", "how_leet", "short_brand", "whole_label",
           "label_len", "extra_len",
           "n_hyphens", "n_digits", "digit_frac", "n_parts", "lure_count", "entropy", "vowel_frac",
           "max_consonant_run",
           "punycode", "suffix_labels", "suffix_is_com", "suffix_is_cc",
           "suffix_is_brand_home"] + [f"lure_{w}" for w in LURES]
CATEGORICAL = ["tld"]


def _entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _max_consonant_run(s):
    best = cur = 0
    for ch in s:
        if ch.isalpha() and ch not in "aeiouy":
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


def domain_features(label, suffix, brand=None, how=None):
    """Features of a registered domain (label + suffix), e.g. 'canadapost-redelivery' + 'top'."""
    if brand is None:
        brand, how = find_brand(label)
    names = COURIERS[brand][1] if brand else [""]
    core = label.replace("-", "")
    letters = [c for c in core if c.isalpha()]
    f = {
        "how_word": how == "word", "how_glued": how == "glued", "how_typo": how == "typo",
        "how_leet": how == "leet",
        "short_brand": brand in SHORT_BRANDS,
        "whole_label": label in names,
        "label_len": len(label),
        "extra_len": max(0, len(core) - min(len(n) for n in names)),
        "n_hyphens": label.count("-"),
        "n_digits": sum(c.isdigit() for c in label),
        "digit_frac": sum(c.isdigit() for c in label) / max(1, len(label)),
        "n_parts": len([p for p in label.split("-") if p]),
        "entropy": _entropy(core),
        "vowel_frac": sum(c in "aeiou" for c in letters) / max(1, len(letters)),
        "max_consonant_run": _max_consonant_run(core),
        "punycode": label.startswith("xn--"),
        "suffix_labels": suffix.count(".") + 1,
        "suffix_is_com": suffix == "com",
        "suffix_is_cc": len(suffix.rsplit(".", 1)[-1]) == 2,
        "suffix_is_brand_home": bool(brand) and suffix in HOME_SUFFIX.get(brand, set()),
        "tld": suffix.rsplit(".", 1)[-1],
    }
    lures = 0
    for w in LURES:
        hit = w in label
        f[f"lure_{w}"] = hit
        lures += hit
    f["lure_count"] = lures
    return f


def frame(df):
    rows = [domain_features(l, s, b, h) for l, s, b, h in zip(df["label"], df["suffix"],
                                                              df["brand_label"], df["how_label"])]
    X = pd.DataFrame(rows, index=df.index)
    X[NUMERIC] = X[NUMERIC].astype(float)
    return X
