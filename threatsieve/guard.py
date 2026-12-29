"""Your own allowlist, and the last check on every value before it leaves the tool in a blocklist.

The check does not trust the stored verdict: it reads the allowlist and scanner lists as they are now, so an
old score, a new feed or a parser mistake cannot put your own network into your own firewall.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache

from . import config, warninglists

# IANA special-purpose registries (IPv4 2026-12-08, IPv6 2025-10-09): everything not globally reachable, plus
# multicast. ip_network().is_global is not enough: it looks at the first and last address only, so
# 8.0.0.0/5 passes although it contains 10.0.0.0/8, and it is True for multicast.
_NEVER = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        # IPv6: only 2000::/3 is handed out …
        "::/3",
        "4000::/2",
        "8000::/1",
        # … and these are special blocks inside it
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
    )
]
_WIDEST = {4: 8, 6: 16}  # a feed entry wider than this is a mistake, not a criminal network


class UserAllowlist:
    """A name covers itself and its subdomains (and URLs on them); a network covers everything inside it."""

    def __init__(self, entries: tuple[str, ...]):
        self.exact: set[str] = set()
        self.nets: list = []
        for entry in entries:
            e = entry.strip().lower().removeprefix("*.").rstrip(".")
            if not e:
                continue
            try:
                self.nets.append(ipaddress.ip_network(e, strict=False))
            except ValueError:
                self.exact.add(e)

    def covers(self, type_: str, value: str, host: str | None = None) -> bool:
        """True if the whole of this indicator is allowlisted."""
        v = value.lower()
        if v in self.exact:
            return True
        if type_ in ("ip", "cidr"):
            return self._covers_net(v)
        name = v if type_ == "domain" else (host or "").lower()
        labels = name.split(".")
        return any(".".join(labels[i:]) in self.exact for i in range(len(labels))) or self._covers_net(name)

    def touches(self, net) -> bool:
        """True if any allowlisted address is inside this network, or the other way round."""
        return any(net.version == a.version and net.overlaps(a) for a in self.nets)

    def _covers_net(self, value: str) -> bool:
        if not self.nets:
            return False
        try:
            net = ipaddress.ip_network(value.strip("[]"), strict=False)
        except ValueError:
            return False
        return any(net.version == a.version and net.subnet_of(a) for a in self.nets)


@lru_cache(maxsize=4)
def _compiled(entries: tuple[str, ...]) -> UserAllowlist:
    return UserAllowlist(entries)


def user_allowlist(entries) -> UserAllowlist:
    return _compiled(tuple(entries))


def refuse(type_: str, value: str, host: str | None, allow: UserAllowlist) -> str | None:
    """Why this value must not go into a blocklist, or None if it may."""
    if allow.covers(type_, value, host):
        return "on your allowlist"
    address = value if type_ in ("ip", "cidr") else (host or "").strip("[]") if type_ == "url" else ""
    try:
        net = ipaddress.ip_network(address, strict=False)
    except ValueError:
        return "not an address" if type_ in ("ip", "cidr") else None
    # The demo is made of documentation addresses only, and its exports never reach a real firewall.
    if not config.DEMO and any(net.version == n.version and net.overlaps(n) for n in _NEVER):
        return "private or reserved"
    if net.prefixlen < _WIDEST[net.version]:
        return "network too wide"
    if allow.touches(net):
        return "contains an address on your allowlist"
    if warninglists.scanner(str(net)):
        return "research scanner"
    if type_ != "url" and warninglists.shared(str(net)):
        return "shared infrastructure"
    return None
