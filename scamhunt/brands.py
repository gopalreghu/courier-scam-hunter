"""Courier brands, their official domains, and matching brand names inside a host."""

import re
import string

# brand: (official registered domains, names to look for)
COURIERS = {
    "Canada Post": ({"canadapost.ca", "postescanada.ca", "canadapost-postescanada.ca"},
                    ["canadapost", "postescanada", "postecanada"]),
    "Purolator": ({"purolator.com", "purolator.ca"}, ["purolator"]),
    "Intelcom": ({"intelcom.ca", "dragonflyshipping.ca", "dragonflyshipping.com"}, ["intelcom"]),
    "UPS": ({"ups.com", "upsstore.com", "theupsstore.com", "ups-scs.com"}, ["ups"]),
    "FedEx": ({"fedex.com", "fedex.ca"}, ["fedex"]),
    "DHL": ({"dhl.com", "dhl.de", "dhl.co.uk", "dhl.fr", "dhl.nl", "dhl.ca", "dhl.es", "dhl.it",
             "dhlparcel.nl",
             "dhlparcel.co.uk", "dhl.com.au", "dhl.pl", "dhl.at", "dhl.ch", "dhl.be"}, ["dhl"]),
    "USPS": ({"usps.com", "usps.gov", "uspis.gov"}, ["usps"]),
    "Royal Mail": ({"royalmail.com", "royalmail.co.uk", "royalmailgroup.com", "parcelforce.com"},
                   ["royalmail", "parcelforce"]),
    "Evri": ({"evri.com", "myhermes.co.uk", "hermesworld.com"}, ["evri", "myhermes"]),
    "Australia Post": ({"auspost.com.au", "startrack.com.au"}, ["auspost", "australiapost"]),
    "PostNL": ({"postnl.nl", "postnl.com", "postnl.be"}, ["postnl"]),
    "La Poste / Colissimo": ({"laposte.fr", "laposte.net", "colissimo.fr", "chronopost.fr"},
                             ["laposte", "colissimo", "chronopost"]),
    "Correos": ({"correos.es", "correos.com"}, ["correos"]),
    "Correios (Brazil)": ({"correios.com.br"}, ["correios"]),
    "Poste Italiane": ({"poste.it", "posteitaliane.it"}, ["posteitaliane"]),
    "Deutsche Post": ({"deutschepost.de"}, ["deutschepost"]),
    "DPD": ({"dpd.com", "dpd.co.uk", "dpd.de", "dpd.fr", "dpd.ie", "dpd.pl", "dpd.nl", "dpd.be",
             "dpdlocal.co.uk"},
            ["dpd"]),
    "GLS": ({"gls-group.com", "gls-group.eu", "gls-italy.com", "gls-spain.es", "gls-pakete.de"}, ["gls"]),
    "InPost": ({"inpost.pl", "inpost.eu", "inpost.co.uk", "inpost.it", "inpost.es"}, ["inpost"]),
    "An Post": ({"anpost.com", "anpost.ie"}, ["anpost"]),
    "NZ Post": ({"nzpost.co.nz"}, ["nzpost"]),
    "Swiss Post": ({"post.ch", "swisspost.ch"}, ["swisspost"]),
    "PostNord": ({"postnord.com", "postnord.se", "postnord.dk", "postnord.no", "postnord.fi"}, ["postnord"]),
    "bpost": ({"bpost.be"}, ["bpost"]),
    "Singapore Post": ({"singpost.com"}, ["singpost"]),
    "Japan Post": ({"japanpost.jp"}, ["japanpost"]),
    "Aramex": ({"aramex.com"}, ["aramex"]),
    "Yodel": ({"yodel.co.uk"}, ["yodel"]),
}

CANADIAN = {"Canada Post", "Purolator", "Intelcom"}

WORD_ONLY_MAX = 6  # short names (ups, usps, fedex, bpost, anpost ...) only count as a whole word or glued
                       # to a scam word (upstrack, myuspsfee), inside other words it's usually a coincidence
TYPO_MIN = 7  # typo matching only for longer names, short ones hit too many real words
TYPO_STOP = {"correo", "correas", "signpost", "intercom", "intelco", "postcard", "japanese", "lapostal",
             "lacoste", "coreos", "swissport"}          # real words and famous names one letter off a courier

# Words scammers glue onto a brand name: dhlexpress, upstrack, uspsredelivery, canadaposthelp
GLUE = ["track", "tracking", "trace", "delivery", "deliver", "redelivery", "redeliver", "parcel",
        "parcels", "package",
        "packages", "pkg", "express", "post", "postal", "office", "ship", "shipping", "shipment",
        "pay", "payment",
        "fee", "fees", "customs", "custom", "duty", "help", "support", "service", "services",
        "care", "info", "online",
        "portal", "update", "notice", "alert", "pending", "status", "secure", "verify", "login",
        "account", "address",
        "confirm", "mail", "invoice", "reschedule", "collect", "depot", "hub", "cargo", "logistics",
        "logistic",
        "global", "intl", "center", "centre", "site", "web", "app", "net", "home", "now", "my",
        "get", "go", "the",
        "ca", "us", "usa", "uk", "de", "fr", "au", "nz", "ie", "eu", "es", "it", "pl", "nl", "be",
        "ch", "id", "en"]
_GLUE = "(?:" + "|".join(sorted(GLUE, key=len, reverse=True)) + r"|\d)"
_GLUE_RE = re.compile(_GLUE)

_NAMES = {n: b for b, (_, ns) in COURIERS.items() for n in ns}
_SHORTN = sorted((n for n in _NAMES if len(n) <= WORD_ONLY_MAX), key=len, reverse=True)
_LONGN = sorted((n for n in _NAMES if len(n) > WORD_ONLY_MAX), key=len, reverse=True)
_SHORT_GLUED = re.compile(rf"^(?:{_GLUE}+({'|'.join(_SHORTN)}){_GLUE}*|({'|'.join(_SHORTN)}){_GLUE}+)$")
_LONG_RE = re.compile("|".join(re.escape(n) for n in _LONGN))
# short names that no ordinary word starts with, so "starts the word" is enough: uspssmartlocker, dpdvipr, fedexsv
PREFIX_OK = ["usps", "fedex", "dpd", "dhl", "gls", "bpost", "inpost", "anpost", "postnl", "nzpost", "aramex"]
_PREFIX_RE = re.compile(rf"^({'|'.join(PREFIX_OK)})[a-z0-9]+$")
_LEET = [str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}),
         str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})]
_ALPHA = string.ascii_lowercase + string.digits


def _one_edit_variants(w):
    out = set()
    for i in range(len(w) + 1):
        for c in _ALPHA:
            out.add(w[:i] + c + w[i:])                                   # insertion
    for i in range(len(w)):
        out.add(w[:i] + w[i + 1:])                                       # deletion
        for c in _ALPHA:
            out.add(w[:i] + c + w[i + 1:])                               # substitution
        if i + 1 < len(w):
            out.add(w[:i] + w[i + 1] + w[i] + w[i + 2:])                 # swapped neighbours
    out.discard(w)
    return out


_TYPO = {}
for _n in _LONGN:
    if len(_n) >= TYPO_MIN:
        for v in _one_edit_variants(_n):
            if v not in TYPO_STOP and v not in _NAMES:
                _TYPO.setdefault(v, _NAMES[_n])


def tokens(text):
    return [t for t in re.split(r"[.\-_]", text.lower()) if t]


def _plain(text, allow_prefix=True):
    toks = tokens(text)
    for t in toks:
        if t in _NAMES:
            return _NAMES[t], "word"
    for t in toks:
        m = _LONG_RE.search(t)
        if m:
            return _NAMES[m.group(0)], "glued"
    m = _LONG_RE.search("".join(toks))
    if m:
        return _NAMES[m.group(0)], "glued"
    for t in toks:
        if len(t) > 40:
            continue
        m = _SHORT_GLUED.match(t)
        if m:
            return _NAMES[m.group(1) or m.group(2)], "glued"
    for t in toks if allow_prefix else []:
        m = _PREFIX_RE.match(t)
        if m:
            return _NAMES[m.group(1)], "glued"
    return None, None


_LEAD_RE = re.compile(rf"^{_GLUE}+")
_TRAIL_RE = re.compile(rf"{_GLUE}+$")


def _cores(t):
    """The token, plus the token with scam words peeled off the front and/or back (canadapots-help -> canadapots)."""
    out = {t}
    m = _LEAD_RE.match(t)
    lead = t[m.end():] if m and m.end() < len(t) else t
    out.add(lead)
    for c in (t, lead):
        m = _TRAIL_RE.search(c)
        if m and m.start() > 0:
            out.add(c[: m.start()])
    return out


def _typo(text):
    for t in tokens(text):
        if len(t) < TYPO_MIN - 1 or len(t) > 40:
            continue
        for c in _cores(t):
            b = _TYPO.get(c)
            if b:
                return b
    return None


def find_brand(text):
    """Which courier does this piece of a web address mention, and how?

    Returns (brand, how). how is one of:
      'word'  - the name as its own word      (canadapost-redelivery, ups-fee)
      'glued' - the name stuck to other words (canadaposthelp, myuspsfee)
      'typo'  - one letter off                (purolatr, royalmial, canadapots)
      'leet'  - digits for letters            (canadap0st, u5ps)
    """
    text = text.lower()
    b, how = _plain(text)
    if b:
        return b, how
    if any(c in text for c in "013457@$"):
        for table in _LEET:
            d = text.translate(table)
            if d != text:
                b, _ = _plain(d, allow_prefix=False)     # digits after a short name are usually just digits
                if b:
                    return b, "leet"
    b = _typo(text)
    if b:
        return b, "typo"
    return None, None


def official_brand(registered_domain):
    for brand, (official, _) in COURIERS.items():
        if registered_domain in official:
            return brand
    return None


ALL_OFFICIAL = {d: b for b, (off, _) in COURIERS.items() for d in off}
