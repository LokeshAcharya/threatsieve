# Security policy

## Supported versions

Fixes go to `main` and into the next [release](https://github.com/LokeshAcharya/threatsieve/releases). Older releases
get none.

## Reporting a vulnerability

Please report privately: **Security → Advisories → Report a vulnerability** on this repository's GitHub page.
Do not open a public issue for it.

Helpful to include: the version or commit you tested, the steps, and what an attacker gains. Use made-up data
(`192.0.2.0/24`, `example.com`) and leave out API keys and `var/settings.json`.

This is a one-person project, so there is no guaranteed response time and no bounty.

## In scope

- A website, feed, report or pasted text that makes Threatsieve run code, change data, spend lookup quota,
  or give away cases, notes or API keys
- API keys or private addresses sent to the wrong place
- The installer accepting a file it should refuse

Not in scope: attacks by a program or person already running as your user, wrong verdicts from a third-party
feed (open a normal issue), and exposing the port to a network, which is not supported.

What the tool protects and what it does not is written down in [docs/threat-model.md](docs/threat-model.md).
