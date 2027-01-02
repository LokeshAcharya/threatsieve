"""Is a version among the affected ones? Yes, no, or not clear (None).

The texts come from ENISA ("10.2.0 <10.2.9-h1", "8.5.0 to 8.5.66", "patch: 6.6.34") and NVD (written the same way by
nvd.py). Vendors count differently, so this only says what it can be sure of:

- yes: the version is in a stated range, or named
- no:  it is outside all of them and has the fix (see _has_the_fix), and every text could be read
- None: anything else, for example a version older than all stated ones, or a text that could not be read

"No" is the risky answer, so silence is not enough for it. If the texts speak of PAN-OS 10.2 and 11.1 only, 11.0 may be
safe, or so old that the vendor no longer looks at it. And "11" or "22H2" says nothing about Windows build 10.0.22621.
"""

from __future__ import annotations

import re
from functools import lru_cache
from itertools import takewhile, zip_longest
from typing import NamedTuple

Version = tuple[int | str, ...]

# Words in version numbers. Before the release: "2.0-rc1" is older than "2.0". After: "10.2.9-h1" is newer.
_BEFORE = ("dev", "snapshot", "nightly", "preview", "pre", "alpha", "beta", "m", "milestone", "cr", "rc")
_AFTER = {
    *("build", "cu", "fp", "h", "hf", "hotfix", "jumbo", "mr", "p", "patch", "pl", "post", "r", "s", "sp", "su", "u"),
    "update",
}
_NO_MEANING = {"final", "ga", "lts", "release", "version"}
# Cisco's trains are release lines of their own: the M of IOS 15.2(4)M1, the I of NX-OS 7.0(3)I7(5). parse() writes them
# as "<m>". The SU of 11.5(1)SU3 is only an update.
_TRAIN = re.compile(r"(?<=\))(?!(?:es|sr|su)\d)([a-z]+)")

_NUMBER = r"[vx]?(?:\d[\w.*+()-]*)(?:[ -](?:update|u|patch|p|sp|mr|hotfix|hf|cu|rc|beta|alpha|h) ?\d\w*)?"
_NONE = r"(?:unspecified|n/a|unknown|none|-)"
_LIST = re.compile(rf"{_NUMBER}(?:(?:,| and|, and| or)? {_NUMBER})*")
_ENDS = (  # a text with one number: is it the last affected version, or the first fixed one?
    (re.compile(rf"({_NUMBER})(?: and| or|,)? (?:earlier|prior|below|older|lower|previous)(?: versions?)?"), True),
    (re.compile(rf"(?:<=|≤|up to(?: and including)?|through) ?({_NUMBER})"), True),
    (re.compile(rf"(?:<|before|prior to) ?({_NUMBER})"), False),
)
_BOTH = (
    (re.compile(rf"({_NUMBER}|{_NONE}) ?(?:<=|≤) ?({_NUMBER})"), True),
    (re.compile(rf"({_NUMBER}|{_NONE}) ?< ?({_NUMBER})"), False),
    (re.compile(rf"(?:>=|≥)? ?({_NUMBER}), ?(?:<=|≤) ?({_NUMBER})"), True),
    (re.compile(rf"(?:>=|≥)? ?({_NUMBER}), ?< ?({_NUMBER})"), False),
    (re.compile(rf"(?:from )?({_NUMBER}) (?:to|through|thru|-|–) ({_NUMBER})"), True),
    (re.compile(rf"({_NUMBER}) (?:before|prior to) ({_NUMBER})"), False),
)
_MANY_ENDS = re.compile(rf"({_NUMBER}|{_NONE}) ?< ?({_NUMBER}(?:, {_NUMBER})+)")
_OPEN = re.compile(rf"(?:since |from )?({_NUMBER})(?: ?[<≤] ?(?:unspecified|publication)| and (?:later|above|newer))?")
_OPENSSL = re.compile(rf"fixed in {_NUMBER} \(affected (\d[\w.]*)-(\d[\w.]*)\)")
_FIXED = re.compile(rf"(?:patch: ?|fixed in )({_NUMBER}(?:, {_NUMBER})*)")
_GIT = re.compile(r"\b(?=[0-9]*[a-f])(?=[a-f]*[0-9])[0-9a-f]{12,40}\b")
# The end of a NetScaler range is a build of the version at its start: "13.1 <49.15" is 13.1 before build 49.15.
_BUILDS = re.compile(r"netscaler|citrix (?:adc|gateway)", re.IGNORECASE)


class Range(NamedTuple):
    start: Version | None  # None = from the first version
    end: Version | None
    last: bool  # the end itself is affected


class Read(NamedTuple):
    """What one text says."""

    ranges: tuple[Range, ...] = ()
    named: tuple[Version, ...] = ()
    fixed: tuple[Version, ...] = ()


@lru_cache(maxsize=100_000)
def parse(text: str) -> Version | None:
    t = _TRAIN.sub(r"<\1>", re.sub(r"^\s*[vx](?=\d)", "", text.casefold()))
    words = re.findall(r"\d+|<[a-z]+>|[^\W\d_]+|\*", t)
    if not any(w.isdigit() for w in words) or re.search(r"[:/,;]", text) or _GIT.search(text.casefold()):
        return None
    return tuple(int(w) if w.isdigit() else w for w in words if w not in _NO_MEANING)


def _letter(x: int | str | None, last: bool) -> bool:
    """OpenSSL 1.0.2a, 1.0.2b ... 1.0.2z, 1.0.2za. The h of 10.2.9-h1 is a word: a number follows."""
    return last and isinstance(x, str) and re.fullmatch(r"[a-z]|z[a-z]", x) is not None


def _after(x: int | str | None, last: bool) -> bool:
    return (x in _AFTER and not _letter(x, last)) or (isinstance(x, str) and x[0] == "<")


def _train(v: Version) -> str | None:
    return next((x for x in v if isinstance(x, str) and x[0] == "<"), None)


def _rank(x: int | str | None, last: bool) -> tuple[int, int | str] | None:
    """Order of the parts that can follow the same beginning. None = not known what it means."""
    if x is None or x == 0:
        return 0, 0
    if isinstance(x, int):
        return 2, x
    if _letter(x, last):
        return 1, x
    if x in _BEFORE:
        return -1, _BEFORE.index(x)
    return (9, 0) if x == "*" else None


def _numbers(v: Version) -> int:
    """How many numbers it starts with: 3 in 10.2.9-h1, 1 in 22H2."""
    return sum(1 for _ in takewhile(lambda x: isinstance(x, int), v))


def compare(a: Version, b: Version) -> int | None:
    """-1, 0 or 1. None when the two can't be compared, like "22.7R2" and "22.7.2", or "15.2(4)M1" and "15.2(4)S1"."""
    if isinstance(a[0], int) and isinstance(b[0], int) and a[0] > 1000 > b[0] > 0:
        return None  # a year and a number; the other way round, vendors change from numbers to years
    trains = _train(a), _train(b)
    for i, (x, y) in enumerate(zip_longest(a, b)):
        if x == y or (x in (None, 0) and y in (None, 0)):
            continue
        if isinstance(x, int) and isinstance(y, int):
            if i > 1 and trains[0] != trains[1]:
                return None  # 12.4(24)T1 and 12.4(25): two lines that grew side by side
            return -1 if x < y else 1
        last = len(a) == i + 1, len(b) == i + 1
        if "*" not in (x, y) and (_after(x, last[0]) or _after(y, last[1])):
            other, sign = (y, 1) if _after(x, last[0]) else (x, -1)
            return sign if other in (None, 0) or other in _BEFORE else None
        p, q = _rank(x, last[0]), _rank(y, last[1])
        if p is None or q is None or {p[0], q[0]} == {1, 2}:
            return None
        return (p > q) - (p < q)
    return 0


def _version(text: str) -> Version | None:
    """ "8.x" and "8.*" as the start of a range are 8; "unspecified" is the first version."""
    v = parse(re.sub(r"\.(?:x\b|\*)", "", text))
    return None if v is None or not any(v) else v


@lru_cache(maxsize=100_000)
def read(text: str, product: str = "") -> Read | None:
    """None = not understood."""
    t = " ".join(text.casefold().split())
    words = product.casefold().split()
    for i in range(len(words)):  # "FortiOS before 7.0.3" for the product "Fortinet FortiOS"
        t = t.removeprefix(" ".join(words[i:]) + " ")
    if product:
        t = re.sub(rf"(?<!\S){re.escape(product.casefold())} (?=\d)", "", t)
    t = re.sub(r"^versions? (?=\d)", "", t).rstrip(". ")
    t = re.sub(r"^(\d+(?:\.\d+)?) (?=\1\.)", "", t)  # "2.4 2.4.17 to 2.4.38": the first number is the branch
    if _GIT.match(t):
        return Read()  # a git commit says nothing about a version number
    if m := _OPENSSL.fullmatch(t):
        return Read(ranges=(Range(parse(m[1]), parse(m[2]), True),))
    if m := _FIXED.fullmatch(t):
        found = [_version(x) for x in m[1].split(", ")]
        return Read(fixed=tuple(v for v in found if v))
    for pattern, last in _BOTH:
        if m := pattern.fullmatch(t):
            start, end = _version(m[1]), parse(m[2])
            if end and _BUILDS.search(product):
                end = (start or ()) + end
            order = compare(start, end) if start and end else -1
            if not end or order not in (-1, 0):
                return None
            return Read(ranges=(Range(start if order else None, end, last),))  # "157.0 <157.0" means "before 157.0"
    if m := _MANY_ENDS.fullmatch(t):  # "10.2.0 <10.2.18-h6, 10.2.16-h7": one end for each branch
        ends = [parse(x) for x in m[2].split(", ")]
        return Read(ranges=tuple(Range(_version(m[1]), e, False) for e in ends)) if all(ends) else None
    for pattern, last in _ENDS:
        if m := pattern.fullmatch(t):
            end = _version(m[1])
            return Read(ranges=(Range(None, end, last),)) if end else None
    if _LIST.fullmatch(t):
        found = [parse(x) for x in re.findall(_NUMBER, t)]
        return Read(named=tuple(v for v in found if v)) if all(found) else None
    # "7.5.0 <unspecified" alone settles nothing. Atlassian states the ends in separate texts.
    return Read() if _OPEN.fullmatch(t) else None


def _same(a: Version, b: Version) -> int:
    return sum(1 for _ in takewhile(lambda p: p[0] == p[1], zip(a, b, strict=False)))


def _inside(v: Version, r: Range) -> bool | None:
    if r.start:
        at = compare(v, r.start)
        if at is None or at < 0:
            return None if at is None else False
    at = compare(v, r.end)
    if at == 1 and r.last and v[: len(r.end)] == r.end:
        return None  # "10.0.9 and earlier" may include 10.0.9.6172
    return None if at is None else at < 0 or (at == 0 and r.last)


def _in_group(v: Version, group: list[Range]) -> bool | None:
    """Ranges with the same start are branches, "before 15.7.9" and "before 16.6.1": the nearest end decides."""
    near = max(_same(v, r.end) for r in group)
    answers = {_inside(v, r) for r in group if _same(v, r.end) == near}
    return True if True in answers else None if None in answers else False


def _build(v: Version) -> bool:
    """Microsoft's builds, 10.0.22621.2428 or 16.0.10417.20037: the third number is a line of its own."""
    return _numbers(v) == 4 and v[2] > 999


def _branch(r: Range) -> int:
    """How many numbers name the branch that the end of this range belongs to: 2 for 7.4.3, in the branch 7.4."""
    n, start = _numbers(r.end), _same(r.start, r.end) if r.start else 0
    if start > 1 and not _build(r.end):
        return start  # "16.1.0 <16.1.3.3" is about 16.1
    # Junos 21.4R3 and OpenSSL 1.0.1h: the numbers are the branch, the rest counts its releases.
    return n if len(r.end) > n and (n < 3 or _letter(r.end[n], len(r.end) == n + 1)) else n - 1


def _has_the_fix(v: Version, ranges: list[Range], named: list[Version], others: list[Version]) -> bool:
    """For a version outside all ranges: is it past a fix that it must contain? That is the fix of its own branch, or
    the newest of all fixes if that went into the main line. others = the ends and names that another source states."""
    mine = [*(r.end for r in ranges), *named]
    for r in ranges:
        near, n = _same(v, r.end), _numbers(r.end)
        own = near >= _branch(r)
        # Of a branch, only what is as close to the version counts: 10.2.16-h7 has its fix, whatever is said of 10.2.18.
        said, theirs = ([s for s in x if not own or _same(v, s) >= near] for x in (mine, others))
        if any(compare(v, s) not in (0, 1) for s in (*said, *theirs)):
            continue
        if any(compare(s, r.end) not in (-1, 0) for s in said) or (r.end in named and not r.last):
            continue  # a later version is affected too, so this was not the last fix
        if own:
            # Each release of a branch may have a patch of its own: 10.2.7-h24 alone says nothing about 10.2.8. Then the
            # other source must know this branch.
            if near >= n or len(r.end) < n + 2 or theirs:
                return True
            continue
        main = not r.last and len(r.end) == n and (not r.start or _same(r.start, r.end) < _branch(r))
        only = all(_same(s, r.end) >= _branch(r) for s in (*mine, *others))  # "before 9.4.2"
        first = not any(r.end[2:])  # "before 6.10": later branches grew out of it
        alike = _numbers(v) >= min(2, n) and not (_build(r.end) and near > 1)
        if main and alike and (only or first):
            return True
    return False


def affected(version: str, texts: list[tuple[str, str]], others: list[tuple[str, str]] = ()) -> bool | None:
    """texts are (product, affected versions) of everything that matches the user's product in one CVE. others is the
    same from another source, which can only prevent a "no"."""
    v = parse(version)
    if not v or not texts:
        return None
    clear, ranges, named, fixed = True, [], [], []
    for product, text in texts:
        got = read(text, product)
        if got is None:
            clear = False
            continue
        ranges += got.ranges
        named += got.named
        fixed += got.fixed
    if fixed:  # "4.6" with "patch: 6.1.94" and "patch: 6.6.34": affected from 4.6 up to the fix of each branch
        first = named[0] if len(named) == 1 else None
        ranges += [Range(first, f, False) for f in fixed]
        named = [] if first else named
    groups: dict[Version | None, list[Range]] = {}
    for r in ranges:
        groups.setdefault(r.start, []).append(r)
    answers = [_in_group(v, group) for group in groups.values()]
    for n in named:
        # "7.0" may stand for all of 7.0, so 7.0.3 is not clear
        answers.append(True if compare(v, n) == 0 else None if v[: len(n)] == n else False)
    if True in answers:
        return True
    if not clear or not ranges or None in answers:
        return None
    theirs: list[Version] = []
    for product, text in others:
        if got := read(text, product):
            theirs += [*(r.end for r in got.ranges), *got.named]
    return False if _has_the_fix(v, ranges, named, theirs) else None


def show(text: str) -> str:
    """The text in plain words: "10.2.0 <10.2.9-h1" becomes "10.2.0 before 10.2.9-h1". "" = nothing worth showing."""
    t = " ".join(text.split())
    if _GIT.search(t.casefold()) or re.fullmatch(rf"patch: ?0|{_NONE}", t.casefold()):
        return ""
    t = re.sub(r"^patch: ?|^Fixed in ", "fixed in ", t)
    t = re.sub(r"^(\S+) ?[<≤] ?(?:unspecified|publication)$", r"from \1", t)
    t = re.sub(r"^(\S+) ?< ?\1$", r"before \1", t)
    t = re.sub(r"^(?:0|unspecified|n/a|-)? ?<(?!=) ?", "before ", t)
    t = re.sub(r"^(?:0|unspecified|n/a|-)? ?(?:<=|≤) ?", "up to ", t)
    return re.sub(r" ?(?:<=|≤) ?", " to ", re.sub(r",? ?<(?!=) ?", " before ", t))


def nearest_first(version: str, texts: list[str]) -> list[str]:
    """Those about the user's own branch first."""
    v = parse(version.split(",")[0])
    if not v:
        return texts
    close = {t: max((_same(v, n) for x in re.findall(r"\d[^\s,]*", t) if (n := parse(x))), default=0) for t in texts}
    return sorted(texts, key=lambda t: -close[t])
