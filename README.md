# Threatsieve

[![tests](https://github.com/LokeshAcharya/threatsieve/actions/workflows/tests.yml/badge.svg)](https://github.com/LokeshAcharya/threatsieve/actions/workflows/tests.yml)

A threat-intelligence workbench that runs on one Linux machine, with no Docker and no cloud account.
It collects 34 free feeds, scores every IP, domain, URL and hash in them, and tells you **why** it reached
each verdict. For a CVE it shows how severe it is, what it affects and whether attackers use it. You can look
things up, collect them into cases, and export blocklists for your firewall, Pi-hole or MISP.

```
./threatsieve.sh          # installs on first run, starts everything, opens the GUI at http://127.0.0.1:8800
./threatsieve.sh demo     # or try it first with made-up data, port 8801: installs Python packages once, then no network
```

![Overview](docs/screenshots/overview.png)

*Screenshots use the built-in demo data: documentation-only addresses (RFC 5737, RFC 3849, RFC 5398,
RFC 2606), fictional malware and reports, and real CISA KEV entries, CVE records, EPSS scores and ATT&CK names.*

## What it does

| | |
|---|---|
| **Collect** | 34 free feeds. 29 work without an account: 14 through [IntelMQ](https://github.com/certtools/intelmq) bots, the rest through built-in collectors, such as IPsum, Spamhaus ASN-DROP, Tor exits, CISA KEV, EPSS, NVD, the CIRCL OSINT MISP feed and 8 security-research blogs. The other five (three from abuse.ch, OTX, AbuseIPDB) turn on when you paste a free API key. |
| **Score** | Each source has a weight and a freshness half-life. Sources combine with noisy-OR, one vote per operator, so two lists from the same operator do not count twice. Popular sites (Tranco, Umbrella) and known research scanners are capped unless strong feeds disagree, and anything on your own allowlist scores 0. The indicator page shows how each source counted. |
| **Investigate** | Indicator page with a sighting timeline (when each feed listed it), a verdict-change history, a relations view (list or graph: ASN, networks, same /24, URLs on a domain, shared malware family, threat reports, cases), notes, and 12 lookup services, quota-aware and cached. Private and reserved IPs are never sent to them. |
| **CVEs** | Each CVE page shows the description, CVSS severity, affected products and versions ([CIRCL](https://vulnerability.circl.lu/)), whether CISA confirms attacks (KEV), and the estimated chance of exploitation in the next 30 days ([EPSS](https://www.first.org/epss/)). The list of exploited CVEs can be sorted by that chance. |
| **Cases** | Group the indicators of one investigation, paste whole reports to extract IOCs (defanged ones too), keep a timeline of notes, and close a case with a resolution. Export as CSV, STIX 2.1, a MISP event or a plain list. |
| **Threat reports** | New articles from Check Point, Microsoft, Securelist, Proofpoint, The DFIR Report, Unit 42, ESET and SANS ISC. It extracts IOCs and MITRE ATT&CK techniques, skips reference links and known benign hashes ([MISP warninglists](https://github.com/MISP/misp-warninglists)), and lists CVEs separately. |
| **Watch** | "What I run": list the products and versions you use, and the overview tells you when a CVE that affects them is newly exploited (CISA KEV) or likely to be (EPSS of 50% or more). Versions are compared with the affected ones published by ENISA and NVD. The list is never sent anywhere. Also a watchlist for your own IPs and domains, and an optional certificate-transparency watch for lookalike domains of your brand. It runs a local [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go) and ignores the brand's own subdomains, using the Public Suffix List. |
| **Daily brief** | One page for the last 1, 3 or 7 days: first what concerns you (new CVEs for what you run, listings of your own addresses, failing feeds), then the new malicious indicators by kind and malware name. It says so when the data is old or a source is missing. It prints cleanly, and as text (`./threatsieve.sh brief`) its addresses are defanged. |
| **Export** | nftables, ipset, hosts/Pi-hole, plain list, CSV, STIX 2.1, and a **MISP feed** that a MISP instance can subscribe to. Private, reserved, allowlisted and scanner addresses are left out of blocklists. |

![Indicator page, dark theme](docs/screenshots/indicator-dark.png)

![CVE page](docs/screenshots/cve.png)

## How it compares

| | Threatsieve | IntelOwl | OpenCTI | MISP |
|---|---|---|---|---|
| Install | one bash script, no Docker | Docker Compose | Docker, Elasticsearch | full web stack |
| RAM | ~0.7 GB in use (measured, 14 processes) | 4 GB basic, 16 GB heavy use | 8 GB platform + 8 GB Elasticsearch | 4 GB, 8 GB recommended |
| Collects feeds by itself | yes (34) | optional (Ingestors) | via connectors | yes |
| Explains each verdict | yes, per source | per analyzer report | one score per indicator, lowered with age | no |
| Built for | one analyst on one computer | IOC enrichment at scale | a knowledge graph | sharing between organisations |

Sources for the other tools: [IntelOwl installation](https://intelowlproject.github.io/docs/IntelOwl/installation)
and [usage](https://intelowlproject.github.io/docs/IntelOwl/usage/),
[OpenCTI sizing](https://filigran.io/docs/deploy/plan/sizing/)
and [decay rules](https://docs.opencti.io/latest/administration/decay-rules/),
[MISP performance tuning](https://misp-project.org/misp-performance-tuning/),
[misp-docker requirements](https://jisccti.github.io/misp-docker/requirements).

It is not a replacement for those platforms. It speaks their formats (STIX 2.1, MISP feed and event JSON),
so it can feed them.

## Verified, not assumed

- **MISP feed:** served files are checked with PyMISP 3.0. PyMISP's own `feed_meta_generator`
  reproduces the served `manifest.json` and `hashes.csv` exactly. Every event round-trips through
  `MISPEvent.to_feed()` unchanged, and all attribute types and categories are valid per `describeTypes.json`.
- **STIX 2.1** passes `stix2-validator --strict`.
- **nftables and ipset** exports are loaded for real (`nft -f`, `ipset restore`) in a network namespace.
- **Certificate watch:** tested against the live CT logs (about 115k certificates in 45 s).
- **Tests:** 342 offline tests (`./threatsieve.sh test`), including SQL-injection, XML-attack, cross-site-request and DNS-rebinding tests, plus `ruff` lint and format checks and CodeQL, run by GitHub Actions on every push.

## Commands

```
./threatsieve.sh               start everything and open the GUI (Ctrl+C stops it)
./threatsieve.sh --background  start without a terminal;  ./threatsieve.sh stop  to stop
./threatsieve.sh status        what is running;  ./threatsieve.sh logs  to follow the logs
./threatsieve.sh lookup X      look up an indicator from the terminal
./threatsieve.sh brief [N]     the daily brief as plain text, for the last 1, 3 or 7 days
./threatsieve.sh update        fetch all feeds now
./threatsieve.sh backup        copy the database and settings to var/backups/ (includes your API keys)
./threatsieve.sh restore D     put backup folder D back (stop the tool first)
./threatsieve.sh install       set up or update the packages (the first start does this by itself)
./threatsieve.sh certstream    install the local CertStream server (optional)
./threatsieve.sh desktop       add it to your applications menu
./threatsieve.sh test          run the unit tests
./threatsieve.sh demo          made-up data in var/demo on port 8801; feeds, lookups and network off
```

To update: `./threatsieve.sh stop`, `./threatsieve.sh backup`, `git pull`, `./threatsieve.sh install`, then start it
again. What changed is in the [changelog](CHANGELOG.md).

Keyboard: `/` search · `g o` overview · `g d` daily brief · `g i` indicators · `g c` cases · `g r` reports · `?` all shortcuts.

## Stack

Python 3.13 · FastAPI · Jinja2 · htmx · SQLite (WAL) · IntelMQ 3.5 · Valkey. Fonts: IBM Plex (OFL).
Colours: Radix Colors.
Everything listens on 127.0.0.1 only. API keys stay in `var/settings.json` (mode 600) and are never logged.
What the tool protects, and what it does not: [threat model](docs/threat-model.md). To report a vulnerability:
[SECURITY.md](SECURITY.md).

## Data and licences

Feed data is downloaded to `var/` on your machine and is not part of this repository. Several providers
forbid redistribution (for example Spamhaus), so the blocklist exports are meant for your own network.
IntelMQ (AGPL-3.0) runs as a separate program. Bundled reference data: MISP warninglists (CC0 1.0), the
Public Suffix List private section (MPL 2.0), and the IANA TLD list. The demo adds nine entries of CISA's KEV
catalogue (CC0 1.0), their EPSS scores from [FIRST.org](https://www.first.org/epss/), their CVE records
(© The MITRE Corporation, under the [CVE terms of use](https://www.cve.org/Legal/TermsOfUse)), and MITRE ATT&CK
technique names (© The MITRE Corporation). Products and affected versions of CVEs come from the
[EU Vulnerability Database](https://euvd.enisa.europa.eu/) (source: ENISA) and the
[National Vulnerability Database](https://nvd.nist.gov/) (NIST, public domain). This product uses data from the NVD API
but is not endorsed or certified by the NVD.

## Licence

MIT. See [LICENSE](LICENSE).
