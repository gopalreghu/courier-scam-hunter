# Courier Scam Hunter

Finds fake courier sites (the "your parcel couldn't be delivered, pay $1.99 to reschedule" kind) in public phishing
feeds and flags them from the URL alone. It never loads any of the scam pages. URLs are treated as strings and defanged in all output (`hxxps://x[.]com`).

## Findings

Feeds downloaded 7-8 Dec 2026.

- 4,461 of 508,348 phishing addresses (0.9%) contain a courier name, across 4,138 domains. Among sites that were still
  online it's 6.0%.
- USPS is in 46% of courier scam domains, then DHL, DPD, Royal Mail and Evri.
- 202 addresses copy Canada Post or Purolator. The 176 Purolator ones are all one live campaign, `puroletor[.]com-pay???[.]vip`.
- Tactics: real domain as a prefix (`usps[.]com-redelivery[.]top`) 39%, courier name as a subdomain 30%, look-alike
  domain 26%, free site builders 5%.
- 44% use `.top`, vs 0.5% of normal sites. "track" is in 36% of them and "redeliver" is about 5,000x more common than
  in normal domains.

### Model

Logistic regression on features of the domain name. Positives are look-alike domains from the feeds. Negatives are
Tranco top 1M domains that contain a courier name but don't belong to the courier and aren't on any feed (country
sites, partners, gls-france.com etc.). It catches 84% of the 1,039 look-alike domains with a 13% false positive rate on
the 186 negatives, ROC AUC 0.92 (grouped 5-fold CV, repeated 5 times). The naive "brand in someone else's domain" rule flags every one of them,
scams and negatives alike.

### Check against phishunt.io

phishunt.io labels scams from the page content. It had 28 courier scams that day. From the hostname alone the tool
named the right courier for 75% of them, 89% with the path. All 21 links it flagged were real courier scams. URLs
without a brand name in them are out of reach for this approach.

[reports/RESULTS.md](reports/RESULTS.md) has all the tables, plus leave-one-brand-out and a test on that day's new scams.

![brands](reports/brands.png)
![tactics](reports/tactics.png)
![model](reports/model.png)

## Usage

Python 3.10+ (built on 3.13, CI uses 3.12)

```bash
git clone https://github.com/gopalreghu/courier-scam-hunter.git
cd courier-scam-hunter
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

python -m scamhunt check "hxxps://canadapost-redelivery[.]top/pay" "https://www.canadapost-postescanada.ca/track"
```

```
hxxps://canadapost-redelivery[.]top/pay
  verdict: HIGH RISK (model score 99/100)
  - uses the name 'Canada Post' in a domain Canada Post doesn't own
  - scam-style words in the name: redeliver
  - unusual ending '.top', popular with cheap throwaway domains
  - Canada Post's real site: canadapost-postescanada.ca, canadapost.ca, postescanada.ca

hxxps://www[.]canadapost-postescanada[.]ca/track
  verdict: OFFICIAL SITE
  - canadapost-postescanada.ca is Canada Post's real website
```

`check` also takes defanged links, `--file links.txt` and `--json`. The processed data is committed
(`data/processed/`, 0.2 MB) so `check` and `build` work right after cloning.

```
python -m scamhunt build      # analysis + model -> reports/, ~15s
python -m scamhunt collect    # fresh feeds -> data/raw/, ~30 MB, ~1 min
python -m scamhunt prepare    # data/raw/ -> data/processed/, ~40s
python -m pytest              # 29 tests
```

`collect --daily-only` saves just the feeds that change daily (OpenPhish, phishunt, online list) to
`data/snapshots/YYYY-MM-DD/`. Scheduled on Windows:

```powershell
schtasks /create /tn "CourierScamHunter" /sc daily /st 09:00 /tr "cmd /c cd /d C:\path\to\courier-scam-hunter && .venv\Scripts\python.exe -m scamhunt collect --daily-only"
```

cron: `0 9 * * * cd /path/to/courier-scam-hunter && .venv/bin/python -m scamhunt collect --daily-only`

## Code

- `urls.py` - splits URLs with the [Public Suffix List](https://publicsuffix.org), parsed directly without a library.
  Also knows the free hosting suffixes (pages.dev, netlify.app, ...)
- `brands.py` - 28 couriers and their official domains. Matches whole words, brand glued to a scam word
  (uspsredelivery), one edit off (purolatr) and digit swaps (canadap0st). Short brands like ups need a word boundary
  or a scam word next to them, so startups doesn't match. Real words one edit from a brand (intercom, lacoste) are
  excluded
- `hunt.py` - labels the tactic
- `features.py`, `model.py` - features (spelling, length, digits, hyphens, scam words, character mix, TLD) and the
  model. Near-duplicate names like usps-track1/usps-track2 are kept in the same fold
- `check.py` - official domain allowlist, then rules, then the model

## Limitations

- URL only. A random domain showing a courier logo won't be caught.
- The feeds are crowd-sourced and noisy, and the Tranco top 1M may include a few scam domains.
- Negatives are popular sites, so the false positive rate on small legit sites is unknown. The score is only meant
  for ranking links.
- The brand list is hand-made and incomplete.
- Not a security product.

Data sources and terms are in [data/README.md](data/README.md). Raw feeds aren't committed.
