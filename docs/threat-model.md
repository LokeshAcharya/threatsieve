# Threat model

Threatsieve runs on one computer for one person. The web page and API listen on `127.0.0.1` and have no login.

## What is worth protecting

- API keys (`var/settings.json`)
- cases, notes and the watchlist: they show what you are investigating
- the "What I run" list with your versions: it tells an attacker what to aim at. It is matched on your computer and not
  sent to any service. ENISA and NVD are asked about every exploited or likely CVE, whatever is on your list
- correct verdicts and blocklists, because other tools may act on them
- lookup quotas, and the fact that you looked something up

## Who is not trusted

| Source | What it could try | What stops it |
|---|---|---|
| A website open in your browser | Send requests to `127.0.0.1` to change settings, delete cases, spend quota or stop the tool | Requests that change something must come from Threatsieve's own pages (`Sec-Fetch-Site`, then `Origin`). Lookups are POST only |
| A website using DNS rebinding | Point its own name at `127.0.0.1` and read pages | Only the host names `127.0.0.1`, `localhost` and `[::1]` are answered |
| A website framing the tool | Trick you into clicking | `frame-ancestors 'none'` |
| Feeds, reports and lookup answers | Put scripts, SQL, `javascript:` links or XML entities in the data | Escaped templates, a Content-Security-Policy without inline scripts, http(s) links only, bound SQL parameters, no XML entities |
| Pasted text | Freeze the tool with very long input | Bounded patterns, 2 MB per request |
| Downloads | Swap a program or package | SHA-256 checks for Valkey and certstream-server-go, exact package versions, weekly audit |

## What is not protected

- **Programs running as your user.** They can read `var/` directly and call the API like `curl` does. API keys are
  stored unencrypted, readable by your user only.
- **Other users on the same computer.** They can reach `127.0.0.1:8800`. Do not run it on a shared machine.
- **Lookup providers.** They see each value you look up, and your IP address. Private IP addresses are not sent, but
  a URL or host name is sent as it is, internal names included.
- **A feed that lies.** One bad source can raise a score. Review a blocklist before you enforce it.
- **Network exposure.** There is no login and no TLS. Do not put it behind a public proxy or change the bind address.
