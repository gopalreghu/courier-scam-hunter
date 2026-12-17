# Data

Nothing here is fetched from a scam site. Only public lists are downloaded, and addresses inside them are read as text.

| Source | What | File | Terms |
|---|---|---|---|
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (phish.co.za) | every phishing link/host ever listed, plus the ones still online | `raw/phishing_database/` | see the project's licence on GitHub |
| [OpenPhish community feed](https://openphish.com/feed.txt) | today's phishing links | `raw/openphish/feed.txt` | free for non-commercial use |
| [phishunt.io](https://phishunt.io) | today's phishing sites, with the company each page copies | `raw/phishunt/feed.json` | public feed |
| [Tranco](https://tranco-list.eu) | top 1 million normal websites (list `648YX` for the committed results) | `raw/tranco/` | free for research, cite Le Pochat et al., NDSS 2019 |
| [Public Suffix List](https://publicsuffix.org) | which endings are public (`co.uk`) or free hosting (`pages.dev`) | `public_suffix_list.dat` (committed, version 2026-12-07) | MPL 2.0 |

`processed/` (committed, built by `python -m scamhunt prepare`):

* `courier_hosts.csv.gz` - every phishing host that mentions a courier, and every Tranco domain that does, with the
  brand found, how it was spelled, the trick, and which lists it came from. It contains live scam addresses, so don't open them.
* `phishunt_labels.csv` - the 800 phishunt records (host, link, company copied, date) used to check brand detection.
* `sources.json` - list sizes, Tranco list ID, and the word / ending frequencies of the 1M normal sites.

`raw/` and `snapshots/` are git-ignored. Fill them with `python -m scamhunt collect`.
