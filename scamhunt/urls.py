"""URL helpers: host, registered domain (Public Suffix List) and defanging. No network access."""

import re
from pathlib import Path
from urllib.parse import urlsplit


class PublicSuffixList:
    """Minimal Public Suffix List implementation (normal, wildcard and exception rules)."""

    def __init__(self, text):
        self.rules, self.wild, self.exc = set(), set(), set()
        self.private: set[str] = set()          # suffixes run by companies (github.io, pages.dev, ...)
        private = False
        for line in text.splitlines():
            line = line.strip().lower()
            if "===begin private domains===" in line:
                private = True
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0]
            if rule.startswith("!"):
                self.exc.add(rule[1:])
            elif rule.startswith("*."):
                self.wild.add(rule[2:])
                if private:
                    self.private.add(rule[2:])
            else:
                self.rules.add(rule)
                if private:
                    self.private.add(rule)

    @classmethod
    def load(cls, path):
        return cls(Path(path).read_text(encoding="utf-8"))

    def suffix(self, host):
        labels = host.split(".")
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exc:
                return ".".join(labels[i + 1:])
            if cand in self.rules:
                return cand
            if i + 1 < len(labels) and ".".join(labels[i + 1:]) in self.wild:
                return cand
        return labels[-1]

    def split(self, host):
        """host -> (subdomain part, registered label, public suffix).
        'track.canadapost-help.co.uk' -> ('track', 'canadapost-help', 'co.uk')"""
        host = host.lower().strip(".")
        if not host or is_ip(host):
            return "", host, ""
        suf = self.suffix(host)
        if host == suf:
            return "", "", suf
        rest = host[: -len(suf) - 1].split(".")
        return ".".join(rest[:-1]), rest[-1], suf

    def is_private(self, suffix):
        """True for free hosting suffixes like pages.dev, github.io, netlify.app."""
        if suffix in self.private:
            return True
        parts = suffix.split(".")
        return len(parts) > 1 and ".".join(parts[1:]) in self.private and suffix not in self.rules

    def registered_domain(self, host):
        """'canadapost-track.example.co.uk' -> 'example.co.uk'; 'scam.pages.dev' -> 'scam.pages.dev'."""
        host = host.lower().strip(".")
        if not host or is_ip(host):
            return host
        suf = self.suffix(host)
        rest = host[: -len(suf)].rstrip(".") if host != suf else ""
        if not rest:
            return host
        return f"{rest.split('.')[-1]}.{suf}"


def is_ip(host):
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host)) or ":" in host


def host_of(url):
    """Host from a URL or bare domain, lowercased, without port, 'www.' kept (it's part of the host)."""
    u = url.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", u, re.IGNORECASE):
        u = "http://" + u
    try:
        h = urlsplit(u).hostname or ""
    except ValueError:
        return ""
    try:
        h = h.encode("ascii").decode()                       # already ASCII
    except UnicodeEncodeError:
        try:
            h = h.encode("idna").decode()                     # unicode look-alike domains -> punycode
        except UnicodeError:
            return ""
    return h.lower().strip(".")


def path_of(url):
    u = url.strip()
    if "://" not in u:
        u = "http://" + u
    try:
        s = urlsplit(u)
    except ValueError:
        return ""
    return (s.path + ("?" + s.query if s.query else "")).lower()


def refang(s):
    """Undo defanging so pasted warnings can be checked: hxxps://x[.]com -> https://x.com"""
    s = s.strip()
    for a, b in [("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":"), ("[://]", "://")]:
        s = s.replace(a, b)
    return re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)


def defang(s):
    """Make an address unclickable for reports: https://x.com -> hxxps://x[.]com"""
    return s.replace("http", "hxxp").replace(".", "[.]")
