# Courier Scam Hunter: results

All numbers come from `python -m scamhunt build` on free public lists (downloaded 2026-12-07, 2026-12-08;
Tranco list `648YX`). Addresses were only handled as text and no scam site was opened. Addresses in
this file are defanged (`hxxp`, `[.]`) so they can't be clicked.

## 1. Courier scams in the lists

* 508,348 different phishing web addresses (hosts) across all the lists.
* 4,461 (0.88%) put a courier's name in the address, spread over
  4,138 different domains. This undercounts courier scams: many use a random address and only show the
  logo on the page (see section 6).
* USPS is in 46% of the courier scam domains.

| feed | addresses in feed | courier addresses | share |
|---|---|---|---|
| OpenPhish (today) | 286 | 2 | 0.7% |
| phishunt.io (today) | 799 | 21 | 2.6% |
| Phishing.Database, still online | 39286 | 2353 | 6.0% |
| Phishing.Database, all time | 507330 | 4440 | 0.9% |

![brands](brands.png)

| brand | domains | hosts | share | still_online |
|---|---|---|---|---|
| USPS | 1899 | 1936 | 45.9% | 1746 |
| DHL | 484 | 549 | 11.7% | 2 |
| DPD | 333 | 424 | 8.0% | 102 |
| Royal Mail | 320 | 324 | 7.7% | 0 |
| Evri | 285 | 285 | 6.9% | 277 |
| Purolator | 176 | 176 | 4.3% | 176 |
| Australia Post | 122 | 124 | 2.9% | 0 |
| Correos | 87 | 97 | 2.1% | 1 |
| UPS | 70 | 78 | 1.7% | 7 |
| FedEx | 64 | 73 | 1.5% | 9 |
| Swiss Post | 57 | 63 | 1.4% | 4 |
| La Poste / Colissimo | 48 | 55 | 1.2% | 0 |
| bpost | 39 | 41 | 0.9% | 0 |
| InPost | 31 | 31 | 0.7% | 1 |
| An Post | 28 | 28 | 0.7% | 8 |

`still_online` = addresses also on Phishing.Database's ACTIVE list (still answering at its last check).

## 2. Tactics

![tactics](tactics.png)

| description | hosts | domains | share |
|---|---|---|---|
| Real address used as a disguise (usps.com-redelivery.top) | 1728 | 1721 | 39% |
| Courier name in the front part of someone else's domain (dhl.random-site.com) | 1340 | 1175 | 30% |
| Look-alike domain (canadapost-redelivery.top) | 1173 | 1040 | 26% |
| Free website-builder or hosting site (canadapost-track.pages.dev) | 220 | 205 | 5% |

How the look-alike domains spell the courier's name:

| how | domains | share |
|---|---|---|
| word | 554 | 53% |
| glued | 440 | 42% |
| typo | 41 | 4% |
| leet | 5 | 0% |

`word` = the name as its own word (`canadapost-redelivery`), `glued` = stuck to other words (`uspsredelivery`),
`typo` = one letter off (`purolatr`), `leet` = digits for letters (`canadap0st`).

## 3. Common words and endings

![words](lure_words.png)

| word | scam_hosts | scam | normal | ratio |
|---|---|---|---|---|
| track | 1621 | 36.3% | 0.15% | 235x |
| pay | 291 | 6.5% | 0.32% | 20x |
| deliver | 256 | 5.7% | 0.03% | 218x |
| help | 198 | 4.4% | 0.07% | 63x |
| post | 166 | 3.7% | 0.17% | 22x |
| express | 144 | 3.2% | 0.13% | 26x |
| parcel | 118 | 2.6% | 0.01% | 281x |
| fee | 100 | 2.2% | 0.13% | 18x |
| info | 94 | 2.1% | 0.33% | 6x |
| service | 77 | 1.7% | 0.27% | 6x |
| redeliver | 69 | 1.5% | 0.00% | 5,156x |
| package | 69 | 1.5% | 0.01% | 271x |
| ship | 57 | 1.3% | 0.08% | 16x |
| secure | 30 | 0.7% | 0.06% | 11x |
| reschedule | 25 | 0.6% | 0.00% | n/a |

`normal` = share of the top 1 million normal domain names containing the same word.

![tlds](tlds.png)

| tld | scam | normal | ratio |
|---|---|---|---|
| top | 44.0% | 0.54% | 82.0x |
| com | 18.8% | 42.34% | 0.4x |
| cc | 6.9% | 0.64% | 10.8x |
| vip | 5.8% | 0.23% | 25.6x |
| cfd | 4.0% | 0.08% | 50.1x |
| xin | 2.3% | 0.00% | n/a |
| shop | 1.6% | 0.54% | 3.0x |
| xyz | 1.2% | 0.82% | 1.4x |
| net | 0.9% | 4.51% | 0.2x |
| info | 0.9% | 0.48% | 1.8x |
| icu | 0.8% | 0.05% | 15.5x |
| co | 0.7% | 0.72% | 1.0x |

## 4. Canada

202 addresses (201 domains) copy Canada Post, Purolator or Intelcom.

| brand | tactic | hosts | domains |
|---|---|---|---|
| Canada Post | free_hosting | 1 | 1 |
| Canada Post | lookalike | 21 | 21 |
| Canada Post | subdomain | 4 | 3 |
| Purolator | subdomain | 176 | 176 |

Examples (defanged):

| brand | tactic | how | host |
|---|---|---|---|
| Canada Post | free_hosting | word | canadapost-postescanada[.]netlify[.]app |
| Canada Post | lookalike | word | 39928-canadapost[.]com |
| Canada Post | lookalike | word | fwrd-canadapost[.]ca |
| Canada Post | lookalike | word | canadapost-postescanadabest[.]vip |
| Canada Post | lookalike | glued | canadapostdeliveries[.]com |
| Canada Post | lookalike | glued | canadapostpostescanadaca[.]buzz |
| Purolator | subdomain |  | puroletor[.]com-paygut[.]vip |
| Purolator | subdomain |  | puroletor[.]com-payvar[.]vip |
| Purolator | subdomain |  | puroletor[.]com-payphd[.]vip |
| Purolator | subdomain |  | puroletor[.]com-paytng[.]vip |
| Purolator | subdomain |  | puroletor[.]com-payzrs[.]vip |
| Purolator | subdomain |  | puroletor[.]com-payhda[.]vip |

## 5. Model

The simple rule (a courier's name in a domain the courier doesn't own) catches every look-alike, but it also flags
real sites such as country sites, partner companies and businesses whose names just contain the letters. The model
reads only the domain name (length, digits, hyphens, scam words, ending, how the brand is spelled) and learns which
look-alikes are scams.

* Scams: 1,039 look-alike domains from the phishing lists. Real: 186 domains from the top-1M
  Tranco list that mention a courier but the courier doesn't own (and that are on no phishing list).
* Test: 5-fold cross-validation, repeated 5 times, with
  near-identical names (same name apart from digits) always kept in the same fold. Cut-off 0.5.

![model](model.png)

| model | recall | false_alarms | roc_auc | avg_precision |
|---|---|---|---|---|
| logistic | 84.1% | 12.7% | 0.921 | 0.983 |
| gbm | 92.1% | 29.8% | 0.923 | 0.984 |
| naive rule (courier name in a domain it doesn't own) | 100.0% | 100.0% | n/a | n/a |
| simple rule (+ a scam word, a digit, a typo or an unusual ending) | 85.3% | 33.3% | 0.760 | 0.922 |

Shipped model (logistic): catches 83.5% of scam look-alikes (95% CI 81.1%-85.7%)
and wrongly flags 12.9% of real look-alike sites (95% CI 8.4%-18.6%).
It's used instead of gradient boosting because it had fewer false positives here (see the table) and is easier to
explain.

* Real sites it still flags (out-of-fold): correosexpress[.]com, inpost-group[.]com, gls-rtt[.]com, glstjxkj[.]com, correosexpress[.]es, uspsoperationsanta[.]com, lapostegroupe[.]com, uspsa[.]org, gls-parcelshop[.]eu, gls-group[.]net, gls-online-filiale[.]de, auspost-collect-app[.]com
* Scams it misses (out-of-fold): 1ups[.]us, account-ups[.]com, add-usps[.]us, aftermarket-ups[.]com, anpost[.]me, anpost[.]support, anposti[.]com, aramex[.]one, aupost-parcel-center[.]com, aupost[.]date, aupost[.]icu, auspost[.]uno

Leave-one-courier-out (trained without any domain of one courier, then tested on that courier):

| brand | n_scam | n_real | recall | false_alarms |
|---|---|---|---|---|
| DPD | 214 | 27 | 84.6% | 0.0% |
| DHL | 190 | 20 | 48.9% | 10.0% |
| USPS | 187 | 6 | 90.9% | 33.3% |
| Royal Mail | 125 | 2 | 86.4% | 0.0% |
| Australia Post | 61 | 2 | 88.5% | 50.0% |
| Correos | 46 | 13 | 73.9% | 7.7% |
| La Poste / Colissimo | 27 | 15 | 92.6% | 46.7% |
| FedEx | 26 | 1 | 73.1% | 0.0% |
| An Post | 23 | 0 | 82.6% | n/a |
| Canada Post | 21 | 1 | 81.0% | 0.0% |
| bpost | 20 | 1 | 95.0% | 0.0% |
| UPS | 19 | 18 | 68.4% | 5.6% |
| PostNord | 16 | 1 | 87.5% | 0.0% |
| PostNL | 15 | 1 | 100.0% | 0.0% |

New scams: trained on the historical lists only, then tested on the look-alike domains that first appeared in
today's OpenPhish / phishunt feeds: caught 8 of 11 (95% CI 39%-94%).
Small sample, running `collect` daily would grow it. Domains: correosncr[.]cc, dpd-ie-kmr[.]club, dpd-packages[.]club, dpdicz[.]top, dpdvipr[.]click, fedexsv[.]com, gls-protect[.]pro, mydhlapp[.]com, uspsaunitedworkforce[.]com, uspsstampcollectors[.]com, www-uspstracking[.]com.

Official sites: the checker has an allowlist of 88 official courier domains, so they always come
back as official. Without the allowlist the model alone would flag 2 of them
(canadapost-postescanada.ca, gls-pakete.de).

## 6. Comparison with phishunt.io

phishunt.io opens every page and records which company it copies, while this project only reads the address.

* phishunt lists 28 courier scams today. From the host name alone the courier is named for
  21 (75%), and adding the rest of the link (path) raises it to 25 (89%).
* Everything flagged here as a courier was also labelled a courier by phishunt: 21 of 21
  (21 the same courier).
* Missed ones use addresses without the brand, e.g. hxxp://trackingnumbers[.]org/go-fedex[.]html, hxxp://trackingnumbers[.]org/go-usps[.]html, hxxps://seurexpress[.]wpenginepowered[.]com, hxxp://viewpackagetracking[.]com/usps, hxxp://livepackagetracking[.]com/usps-tracking.

Reading the address is precise but misses 25% of courier scams (those that keep the brand
out of the host name).

## Limits

* The phishing lists are crowd-sourced and have some mistakes, and Tranco's top 1M can contain a few scam sites too.
* "Real" examples are popular sites. How the model does on small, unpopular but honest sites is unknown.
* The model's score is only good for ranking. In real life most links that mention a courier are not in
  any list, so the real-world share of scams among flagged links is unknown.
* The courier list and official domains are hand-made (in `scamhunt/brands.py`) and not complete.

Run time: 13.1 s.
