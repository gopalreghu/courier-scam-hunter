from scamhunt.urls import PublicSuffixList, defang, host_of, path_of, refang

TINY = """
// ===BEGIN ICANN DOMAINS===
com
uk
co.uk
*.ck
!www.ck
// ===BEGIN PRIVATE DOMAINS===
pages.dev
"""


def test_tiny_psl_rules():
    p = PublicSuffixList(TINY)
    assert p.split("track.canadapost-help.co.uk") == ("track", "canadapost-help", "co.uk")
    assert p.registered_domain("a.b.example.com") == "example.com"
    assert p.registered_domain("x.foo.ck") == "x.foo.ck"            # wildcard: foo.ck is a public suffix
    assert p.registered_domain("a.www.ck") == "www.ck"              # exception rule
    assert p.split("scam.pages.dev") == ("", "scam", "pages.dev")
    assert p.is_private("pages.dev") and not p.is_private("co.uk")


def test_real_psl(psl):
    assert psl.split("canadapost-track.netlify.app")[2] == "netlify.app"
    assert psl.is_private("netlify.app")
    assert psl.registered_domain("tools.usps.com") == "usps.com"


def test_host_and_path():
    assert host_of("HTTPS://WWW.Example.COM:8443/a?b=1") == "www.example.com"
    assert host_of("example.com/path") == "example.com"
    assert host_of("http://cañadapost.com").startswith("xn--")
    assert path_of("https://x.com/Track?id=1") == "/track?id=1"


def test_defang_round_trip():
    u = "https://canadapost-help.top/pay"
    assert defang(u) == "hxxps://canadapost-help[.]top/pay"
    assert refang(defang(u)) == u
