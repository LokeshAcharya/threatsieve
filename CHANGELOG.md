# Changelog

Versions follow [semantic versioning](https://semver.org). Before 1.0, a minor version may change scores and exports.

## [Unreleased]

### Added

- Daily brief: one page for the last 1, 3 or 7 days. It starts with the bottom line: new CVEs for what you run, listings
  of your own addresses, feeds that fail. Then come the new malicious indicators, counted by kind and malware name, and
  new entries of CISA's list. If the data is old or a source is missing, it says so instead of "nothing new". Print it,
  copy it as text with defanged addresses, or get that text in the terminal with `./threatsieve.sh brief`.
- "What I run": list the vendors and products you use. The overview tells you when a CVE for one of them enters CISA's
  list of exploited vulnerabilities, or when its estimated chance of exploitation reaches 50%. The list stays on your
  computer.
- Add the version you run, and each CVE says "affected", "not affected" or "not clear". Only "not affected" ends an
  alert, and it needs the fix for your own release line: if nobody mentions that line, the answer is "not clear". Linux
  distributions often fix a program without changing its version, so trust their own notices there.
- If a CVE names a product that is only similar to yours, the page asks once whether you mean it, and remembers that.
- Two new feeds bring the products and affected versions of these CVEs, without a key: the EU Vulnerability Database
  (ENISA) and NIST's National Vulnerability Database (NVD). CISA often says only "Multiple Products", and ENISA named no
  product for 2,107 of 3,531 CVEs with a high EPSS score; with NVD 12 are left (measured on 2 January 2027). NVD allows
  few requests, so the first download takes a few hours in the background.
- EPSS, the estimated chance that a CVE is exploited in the next 30 days, from FIRST.org's daily file. It is on every
  CVE page, in the search results, the terminal lookup and `/api/lookup`, and the list of exploited CVEs can be sorted
  by it. It does not change verdicts.
- CVE pages show the CVE record: description, severity (CVSS), affected products and versions, CISA's assessment,
  weakness and links. It comes from CIRCL's public service, without a key, and is kept for a day. Opening a CVE page
  sends the CVE number there, unless automatic lookups are off in Settings.
- The terminal lookup and `/api/lookup` say whether a CVE is in CISA's list of exploited vulnerabilities.

### Fixed

- The page of an exploited CVE said "No data, 0/100". It now says "Exploited", or that CISA does not list it.
- The demo showed "None" where CISA's description, due date and required action belong.

## [0.2.0] - 2026-12-30

First tagged release. It covers everything since the first public version of 22 December.

### Before you update

- Verdicts change at the first start, because the scoring rules changed. On one real database, malicious IP
  addresses went from about 50,000 to about 20,000 on the same data.
- Run `./threatsieve.sh backup` first if you are on a version that has it. Older versions: stop the tool and copy `var/`.
- Run `./threatsieve.sh install` after updating. It replaces redis 8 with redis 7 (see Fixed).

### Added

- Demo mode: `./threatsieve.sh demo` runs with made-up data and no network. It also works on a fresh copy.
- `./threatsieve.sh backup` and `restore`. A backup is checked before it counts, and nothing is deleted from the
  database without one younger than 7 days.
- "Why this verdict" says how each source counted, and which ones did not.
- Research scanners (Shodan, Censys, Shadowserver and others) are recognised from the MISP warninglists and labelled.
- `python -m threatsieve.evaluate COPY.db` hides one operator at a time and measures how well the others agree.
- [SECURITY.md](SECURITY.md), a [threat model](docs/threat-model.md), CodeQL and a weekly dependency audit.

### Changed

- **Scoring:** one vote per operator, however many lists it publishes. IPsum, a list of lists, sets a minimum and is
  never added.
- **ThreatFox:** reports below confidence 75 are suspicious, not malicious.
- **Allowlist:** your own entries are final. A popular site is still capped, unless strong feeds disagree.
- **Exports** leave out private and reserved space, your allowlist, research scanners and addresses shared by very
  many sites, such as Cloudflare's.
- **Feeds** show "ok" only when the data arrived. Failed items are tried again, and junk never replaces good data.
- **IntelMQ collectors** run when their feed is due and then exit: about 0.7 GB of memory instead of 1.6 GB, and no
  second download after a restart.
- Old sightings are removed once they are worth less than one point.

### Removed

- FireHOL level 1 and the Emerging Threats block list. They repeat lists that are already collected directly, so the
  same report counted twice.

### Fixed

- Idle IntelMQ bots failed about once a minute with redis 8. redis is now kept below 8.
- The clean-up went by the date of the event and could have deleted archive data. It now goes by the date received.
- The daily clean-up and rescore never ran if the tool was only used for short sessions.
- Long text without spaces could freeze the search box.
- ThreatFox lookups found nothing for IP addresses and hashes.

### Security

- Other websites open in the same browser could change settings or stop the tool. Host, Origin and Sec-Fetch-Site are
  now checked on every request, and lookups start by POST only.
- A quote in a feed URL could run script through the Allowlist button. All scripts are now static files behind a
  Content-Security-Policy.
- Links from feeds must be http or https, and `back=` stays on this site.
- The installer checks the SHA-256 of the Valkey source before building it.
- Private and reserved addresses are never sent to a lookup service.

## 0.1.0 - 2026-12-22

First public version, not tagged.

[Unreleased]: https://github.com/LokeshAcharya/threatsieve/compare/v0.2.0...main
[0.2.0]: https://github.com/LokeshAcharya/threatsieve/releases/tag/v0.2.0
