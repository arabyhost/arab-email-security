# Email spoofing protection in 18 Arab countries, December 2026

DMARC, SPF, MTA-STS, DNSSEC, IPv6 and CAA of 3,618 well known domains under the extensions of 18 Arab countries, 3,110 of which receive email. Measured on 23 December 2026 with ordinary DNS lookups.

The study, with tables by country, a chart and what the numbers mean:

- English: https://arabyhost.com/en/guides/arab-dmarc-adoption/
- Arabic: https://arabyhost.com/guides/arab-dmarc-adoption/

Collected by the team of ArabyHost, a web host and domain seller for Egypt and the Arab world: https://arabyhost.com/en/

## In short

| Group | Domains that receive email | Stop forged email (DMARC quarantine or reject) |
|---|---|---|
| 18 Arab countries | 3,110 | 45% |
| Same rank, rest of the world | 2,452 | 34% |
| Arab government domains | 518 | 65% |
| Saudi government domains | 109 | 95% |
| Egyptian domains | 295 | 38% |

## The file

`arab-web-email-security-2026-12.csv`, one row for each group: the total, the comparison group, all government domains, each country, and the government domains of the 14 countries that have at least 12 of them.

`group` is the country code, or `gov-` and the code. `domains` counts the working domains and `domains_with_mail` the ones with a mail server. Every measure then has three columns: `_pct`, `_count`, and `_answered`, the number of domains the percentage is taken from.

| Measure | Meaning | Taken from |
|---|---|---|
| spf_valid, spf_none, spf_broken | One readable SPF record, none, or more than one or unreadable | domains with mail |
| dmarc_missing | No DMARC record, or more than one, which counts as none | domains with mail |
| dmarc_none, dmarc_quarantine, dmarc_reject | The policy in `p=` | domains with mail |
| dmarc_enforced | Quarantine and reject together | domains with mail |
| mta_sts | Publishes an MTA-STS record | domains with mail |
| dnssec | Has a DS record under an extension that is itself signed | all working domains |
| ipv6 | The domain or its `www` has an IPv6 address | all working domains |
| caa | Has a CAA record | all working domains |

## Method

1. The names come from the Tranco ranking of 22 December 2026, list WNLP9: https://tranco-list.eu/list/WNLP9/1000000
2. The comparison group takes, for each Arab domain, one from another country within 60 places of it in the same ranking.
3. `survey.py` asks ten DNS questions for each domain through four public resolvers. No site is opened, no message is sent, no server is tested.
4. `count.py` turns the answers into shares. A question without an answer is left out of that share and never counted as "no". For DNSSEC the study also asks whether the extension itself is signed; a DS record under one that is not cannot be validated and was not counted.

Both scripts need Python 3.8 or later and nothing else:

```sh
printf 'example.com\narabyhost.com\n' > names.txt
python3 survey.py names.txt raw.json
python3 count.py raw.json
```

## Limits

- A country is its extension here, so an Egyptian company on `.com` is not counted.
- Somalia, Libya, Djibouti and Comoros are left out: many companies elsewhere register those names for how they look.
- DKIM cannot be measured this way, because its record sits under a name only the owner knows.
- The names are well known ones. Small businesses are likely to be behind these figures.
- Totals only. We do not publish a list of domains that are open to forgery.

## License

The data is under Creative Commons Attribution 4.0 International, the scripts under MIT (see `LICENSE`). Credit: ArabyHost, https://arabyhost.com/en/guides/arab-dmarc-adoption/

The Tranco list: Victor Le Pochat, Tom Van Goethem, Samaneh Tajalizadehkhoob, Maciej Korczyński and Wouter Joosen, "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation", NDSS 2019.
