"""Your own allowlist: names, addresses, networks or exact values that must never be flagged."""

from __future__ import annotations

import ipaddress
from functools import lru_cache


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
