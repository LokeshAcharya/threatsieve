"""EPSS: the estimated chance that a CVE is exploited in the next 30 days, from FIRST's free daily file.

It is a forecast for planning, not evidence. It never changes a verdict, and CISA KEV, which lists CVEs that
are already exploited, comes first where the two disagree (FIRST's own advice: https://www.first.org/epss/faq).
"""

from __future__ import annotations

import gzip
import io
import math
import re
from collections.abc import Iterator

from . import db

HEADER = b"cve,epss,percentile"
_FIRST_LINE = re.compile(rb"#model_version:(v[\w.]+),score_date:(\d{4}-\d\d-\d\d)T")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
LOW = 0.1  # below this, a page that also shows KEV says that KEV comes first
HIGH = 0.5  # more likely than not: from here on, a CVE in something the user runs is worth an alert


def unpack(body: bytes) -> tuple[bytes, str, str]:
    """The CSV text, the model version and the score date. Refuses a cut-off file or another format."""
    try:
        text = gzip.decompress(body)
    except (EOFError, OSError) as exc:  # EOFError: the end is missing
        raise ValueError(f"not a complete gzip file: {exc}") from None
    first, _, rest = text.partition(b"\n")
    m = _FIRST_LINE.match(first)
    if not m or rest.partition(b"\n")[0].strip() != HEADER:
        raise ValueError("this is not the EPSS format this tool knows")
    return text, m[1].decode(), m[2].decode()


def rows(text: bytes) -> Iterator[tuple[str, float, float]]:
    """(CVE, chance, percentile). Lines that make no sense are left out."""
    for line in io.BytesIO(text):
        p = line.decode("ascii", "replace").strip().split(",")
        if len(p) != 3 or not _CVE.fullmatch(p[0]):
            continue
        try:
            chance_, percentile = float(p[1]), float(p[2])
        except ValueError:
            continue
        if 0 <= chance_ <= 1 and 0 <= percentile <= 1:  # also false for "nan"
            yield p[0], chance_, percentile


def info(con) -> dict:
    """{"model": ..., "date": ...} of the stored scores, or {} before the first download."""
    return db.loads(db.get_meta(con, "epss"), {})


def of(con, cve: str) -> dict | None:
    r = con.execute("SELECT chance, percentile FROM epss WHERE cve=?", (cve,)).fetchone()
    return {"chance": r[0], "percentile": r[1], **info(con)} if r else None


def chance(p: float | None) -> str:
    """0.57 -> "57%". Never "0%" or "100%": both would claim a certainty the model does not have."""
    if p is None:
        return "–"
    if p >= 0.995:
        return "over 99%"
    if p < 0.0001:
        return "under 0.01%"
    return f"{p:.{0 if p >= 0.1 else 1 if p >= 0.01 else 2}%}"


def rank(percentile: float) -> str:
    """The percentile in words, rounded down."""
    if percentile < 0.01:
        return "in the lowest 1% of all scored CVEs"
    pct = math.floor(round(percentile * 1000, 4)) / 10
    return (
        f"higher than {min(pct, 99.9):.1f}% of all scored CVEs"
        if pct >= 99
        else f"higher than {int(pct)}% of all scored CVEs"
    )
