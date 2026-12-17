"""Verdict for a single URL, from the address text only."""

import re

import pandas as pd

from .brands import ALL_OFFICIAL, COURIERS, find_brand
from .features import LURES, domain_features
from .model import THRESHOLD
from .sources import _OFFICIAL_INSIDE
from .urls import defang, host_of, is_ip, path_of, refang

COMMON_ENDINGS = {"com", "net", "org"}


def _real(brand):
    return ", ".join(sorted(COURIERS[brand][0])[:4])


def _lures(label):
    names = sorted({n for _, (_, ns) in COURIERS.items() for n in ns}, key=len, reverse=True)
    text = re.sub("|".join(names), " ", label)
    found = [w for w in LURES if w in text]
    return [w for w in found if not any(w != o and w in o for o in found)]      # 'deliver' is part of 'redeliver'


def check(url, psl, model):
    """Rules first (official, disguised official address, free hosting, name in the front part), then the model."""
    url = refang(url)
    host = host_of(url)
    out = {"input": defang(url.strip()), "host": defang(host), "verdict": "", "risk": None,
           "brand": None, "reasons": []}
    R = out["reasons"]
    if not host:
        out["verdict"] = "not a web address"
        return out
    if host.startswith("xn--") or ".xn--" in host:
        try:
            shown = host.encode().decode("idna")
        except UnicodeError:
            shown = host
        R.append(f"uses special look-alike letters (shows as '{defang(shown)}'), a common trick to copy a brand name")
    path = path_of(url).replace("/", ".")
    if is_ip(host):
        b = find_brand(path)[0]
        out["brand"] = b
        out["verdict"] = "high risk" if b else "no courier name found"
        if b:
            R.append(f"mentions {b} but the link goes to a bare number address ({defang(host)}), not a website name")
            R.append(f"{b}'s real site: {_real(b)}")
        return out
    sub, label, suffix = psl.split(host)
    rd = f"{label}.{suffix}" if label else host
    off = ALL_OFFICIAL.get(rd)
    if off:
        out.update(brand=off, verdict="official site")
        R.append(f"{rd} is {off}'s real website")
        return out
    m = _OFFICIAL_INSIDE.search(host)
    if m:
        b = ALL_OFFICIAL[m.group(1)]
        out.update(brand=b, verdict="high risk")
        R.append(f"starts with {b}'s real address '{m.group(1)}', but the site really belongs to {defang(rd)}")
        R.append(f"{b}'s real site: {_real(b)}")
        return out
    b_lab, how = find_brand(label)
    b_sub, _ = find_brand(sub) if sub else (None, None)
    if b_lab and psl.is_private(suffix):
        out.update(brand=b_lab, verdict="high risk")
        R.append(f"a {b_lab} page on the free hosting service '{suffix}' - couriers don't run their sites there")
        R.append(f"{b_lab}'s real site: {_real(b_lab)}")
        return out
    if b_lab:
        f = domain_features(label, suffix, b_lab, how)
        p = float(model.predict_proba(pd.DataFrame([f]))[:, 1][0])
        out.update(brand=b_lab, risk=min(99, round(100 * p)),
                   verdict="high risk" if p >= THRESHOLD else "suspicious")
        R.append({"word": f"uses the name '{b_lab}' in a domain {b_lab} doesn't own",
                  "glued": f"glues the {b_lab} name to other words in a domain {b_lab} doesn't own",
                  "typo": f"spelled one letter off {b_lab}",
                  "leet": f"spells {b_lab} with digits instead of letters"}[how])
        lures = _lures(label)
        if lures:
            R.append("scam-style words in the name: " + ", ".join(lures))
        if f["n_digits"] and not label.startswith("xn--"):
            R.append(f"{int(f['n_digits'])} digit(s) in the name")
        tld = f["tld"]
        if tld not in COMMON_ENDINGS and len(tld) != 2:
            R.append(f"unusual ending '.{tld}', popular with cheap throwaway domains")
        if p < THRESHOLD:
            R.append("the model thinks it looks more like a normal site that happens to mention the courier "
                     "(e.g. a local business or a courier's country site) - still, only trust the official address")
        R.append(f"{b_lab}'s real site: {_real(b_lab)}")
        return out
    if b_sub:
        out.update(brand=b_sub, verdict="high risk")
        R.append(f"'{b_sub}' only appears in the front part; the site really belongs to {defang(rd)}")
        R.append(f"{b_sub}'s real site: {_real(b_sub)}")
        return out
    b_path = find_brand(path)[0]
    if b_path:
        out.update(brand=b_path, verdict="suspicious", risk=None)
        R.append(f"mentions {b_path} in the link's path, but the site is {defang(rd)}, not {b_path}")
        R.append(f"{b_path}'s real site: {_real(b_path)}")
        return out
    out["verdict"] = "no courier name found"
    R.append("this tool only spots courier look-alikes; it can't tell you a link is safe")
    return out


def format_result(r):
    risk = f" (model score {r['risk']}/100)" if r["risk"] is not None else ""
    lines = [f"{r['input']}", f"  verdict: {r['verdict'].upper()}{risk}"]
    lines += [f"  - {x}" for x in r["reasons"]]
    return "\n".join(lines)
