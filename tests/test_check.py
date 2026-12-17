from scamhunt.check import check


def verdict(url, psl, model):
    return check(url, psl, model)["verdict"]


def test_official(psl, model):
    r = check("https://www.canadapost-postescanada.ca/track", psl, model)
    assert r["verdict"] == "official site" and r["brand"] == "Canada Post"


def test_rules(psl, model):
    assert verdict("http://usps.com-track-update.top/verify", psl,
                   model) == "high risk"     # real address as disguise
    assert verdict("https://dhl-tracking.pages.dev", psl, model) == "high risk"            # free hosting
    assert verdict("https://dhl.random-shop.com/pay", psl,
                   model) == "high risk"           # name only in the front part
    assert verdict("http://192.168.4.2/fedex/pay", psl,
                   model) == "high risk"              # bare number address
    assert verdict("http://viewpackagetracking.com/usps", psl,
                   model) == "suspicious"      # name only in the path


def test_model_path(psl, model):
    r = check("hxxps://canadapost-redelivery[.]top/pay", psl,
              model)                       # defanged input works too
    assert r["verdict"] == "high risk" and r["risk"] >= 50
    assert "[.]" in r["input"]                                                             # output stays unclickable


def test_no_courier(psl, model):
    assert verdict("https://google.com", psl, model) == "no courier name found"
    assert verdict("not a url at all ::", psl, model) in {"not a web address", "no courier name found"}
