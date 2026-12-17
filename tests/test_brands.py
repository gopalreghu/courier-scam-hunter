import pytest

from scamhunt.brands import find_brand, official_brand

CASES = {
    "canadapost-redelivery": ("Canada Post", "word"),
    "uspsredelivery": ("USPS", "glued"),
    "myuspsfee": ("USPS", "glued"),
    "dhlexpress": ("DHL", "glued"),
    "purolatr-track": ("Purolator", "typo"),
    "royalmial": ("Royal Mail", "typo"),
    "canadap0st": ("Canada Post", "leet"),
    "u5ps-fee": ("USPS", "leet"),
    "evri-parcel": ("Evri", "word"),
    # ordinary words and names that must NOT match
    "startups": (None, None), "upset": (None, None), "intercom": (None, None), "lacoste": (None, None),
    "tradingpost": (None, None), "bellcanadahosting": (None, None), "g1584674684": (None, None),
}


@pytest.mark.parametrize("text,expected", CASES.items())
def test_find_brand(text, expected):
    assert find_brand(text) == expected


def test_long_digit_runs_are_fast():
    import time
    t = time.time()
    find_brand("a" + "1234567890" * 4 + "x-" + "track" * 8 + "zz")
    assert time.time() - t < 0.5


def test_official():
    assert official_brand("canadapost.ca") == "Canada Post"
    assert official_brand("canadapost-help.ca") is None
