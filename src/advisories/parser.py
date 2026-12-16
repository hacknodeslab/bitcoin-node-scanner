"""Pure extraction of facts from bitcoincore.org security advisory pages.

No I/O. Input is the HTML of the index page or of one advisory page; output
is plain data. Wording on bitcoincore.org varies across years, so version
extraction tries the explicit forms first and degrades to "no ranges" (which
links no node) rather than guessing a catch-all.
"""
import html
import logging
import re
from dataclasses import dataclass, field
from datetime import date
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_INDEX_ANCHOR = "Past Security Advisories"
_ADVISORY_PATH_RE = re.compile(r'href="(/en/(\d{4})/(\d{2})/(\d{2})/[^"#?]+/)"')
_TITLE_RE = re.compile(r'<h1 class="p-name"><a [^>]*title="([^"]*)"')
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
_SEVERITY_RE = re.compile(r"considered\s+(Low|Medium|High|Critical)\s+severity", re.IGNORECASE)

_VER = r"v?\d+\.\d+(?:\.\d+)?(?:rc\d+)?"
_VER_LIST = rf"{_VER}(?:\s*(?:,\s*and|,|and)\s*{_VER})*"
_VER_TOKEN_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)?)(rc\d+)?")

_AFFECTED_RE = re.compile(
    rf"Affected versions are\s+((?:{_VER}\s+to\s+{_VER})(?:\s*(?:,\s*and|,|and)\s*{_VER}\s+to\s+{_VER})*)",
    re.IGNORECASE,
)
_AFFECTED_PAIR_RE = re.compile(rf"({_VER})\s+to\s+({_VER})", re.IGNORECASE)
_FIXED_PATTERNS = [
    # "A fix (for this issue|for which) was released (on <date>) in Bitcoin Core version(s) X, Y and Z"
    re.compile(rf"fix\b[^.]{{0,80}}?released\b[^.]{{0,60}}?\bin Bitcoin Core (?:versions?\s+)?({_VER_LIST})", re.IGNORECASE),
    # Timeline: "Bitcoin Core (version) X is released with a/the fix"
    # or "Version X is released with the fix" (no "Bitcoin Core" prefix,
    # e.g. the CVE-2025-54604/54605 timelines).
    re.compile(rf"(?:Bitcoin Core )?(?:[Vv]ersion\s+)?({_VER})\s+is released with (?:a|the) fix", re.IGNORECASE),
    # "Before Bitcoin Core vX," / "Bitcoin Core before versions X, Y and Z"
    re.compile(rf"before Bitcoin Core (?:versions?\s+)?({_VER_LIST})", re.IGNORECASE),
    re.compile(rf"Bitcoin Core before (?:versions?\s+)?({_VER_LIST})", re.IGNORECASE),
    # "This was fixed in Bitcoin Core 0.12"
    re.compile(rf"fixed in Bitcoin Core (?:version\s+)?({_VER})", re.IGNORECASE),
]
# Timeline entry dating a fixed release: "2025-10-10 - Bitcoin Core 30.0 is
# released with a fix", "2026-10-27 Bitcoin Core 31.2 and 32.1 are released
# with a fix", "2025-09-04 - Version 29.1 is released with the fix". The
# earliest such date is when a fix first shipped (openspec / issue #80).
_FIX_RELEASED_RE = re.compile(
    rf"(\d{{4}}-\d{{2}}-\d{{2}})\s*[-–]?\s*(?:Bitcoin Core\s+)?(?:[Vv]ersions?\s+)?"
    rf"{_VER_LIST}\s+(?:is|are)\s+released with (?:a|the) fix",
    re.IGNORECASE,
)
# Prose form: "A fix was released on October 10th 2025 in Bitcoin Core
# v30.0", "a fix for which was released on September 14th, 2021".
_MONTHS = {m: i for i, m in enumerate(
    ("january", "february", "march", "april", "may", "june", "july", "august",
     "september", "october", "november", "december"), start=1)}
_FIX_RELEASED_PROSE_RE = re.compile(
    r"fix\b[^.]{0,40}?\breleased on\s+([A-Za-z]+)\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})",
    re.IGNORECASE,
)
_LOWER_BOUND_RE = re.compile(
    rf"(After|Since) Bitcoin Core ({_VER}) and before", re.IGNORECASE
)
_LAST_VULNERABLE_RE = re.compile(
    r"last vulnerable (?:version of )?Bitcoin Core (?:version\s+)?\((\d+)\.(\d+|x)(?:\.(?:\d+|x))?\)",
    re.IGNORECASE,
)

Version = Tuple[int, int, int]


@dataclass
class Advisory:
    url: str  # site-relative path, e.g. /en/2025/10/24/disclose-cve-2025-46598/
    published: date
    title: str
    cve_id: Optional[str]
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    affected_versions: List[Dict[str, str]] = field(default_factory=list)
    description: str = ""
    fix_released: Optional[date] = None  # earliest "released with a fix" in the timeline


def advisory_paths(index_html: str) -> List[Tuple[str, date]]:
    """Advisory page paths listed on the index, de-duplicated, in page order."""
    start = index_html.find(_INDEX_ANCHOR)
    if start < 0:
        logger.warning("advisories: index anchor %r not found", _INDEX_ANCHOR)
        return []
    seen: Dict[str, date] = {}
    for m in _ADVISORY_PATH_RE.finditer(index_html, start):
        path = m.group(1)
        if path not in seen:
            seen[path] = date(int(m.group(2)), int(m.group(3)), int(m.group(4)))
    return list(seen.items())


def page_text(page_html: str) -> str:
    """Visible text of the advisory body (tags stripped, whitespace collapsed)."""
    i = page_html.find('<div class="e-content">')
    if i < 0:
        i = 0
    j = page_html.find("</article>", i)
    body = page_html[i:j if j > 0 else None]
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", body))).strip()


def _tuple(v: str) -> Version:
    parts = [int(p) for p in v.split(".")] + [0, 0]
    return parts[0], parts[1], parts[2]


def _versions(fragment: str) -> List[str]:
    """Release versions in a list fragment; release candidates are dropped."""
    out = []
    for m in _VER_TOKEN_RE.finditer(fragment):
        if not m.group(2):
            out.append(m.group(1))
    return out


def _series_start(v: str) -> str:
    """First release of v's series: 0.16.3 → 0.16.0, 30.4 → 30.0."""
    major, minor, _ = _tuple(v)
    return f"0.{minor}.0" if major == 0 else f"{major}.0"


def ranges_from_fixed(fixed: List[str], lower: Optional[Tuple[str, str]] = None) -> List[Dict[str, str]]:
    """Affected ranges implied by the versions that shipped the fix.

    Every series below the lowest fixed series is affected; within each fixed
    series, versions before the fix are affected. ``lower`` = ("start_inc" |
    "start_exc", version) bounds the oldest range when the advisory says
    since/after which version the bug exists.
    """
    uniq = sorted({_tuple(v): v for v in fixed}.items())
    if not uniq:
        return []
    ranges: List[Dict[str, str]] = [{"end_exc": _series_start(uniq[0][1])}]
    for _, v in uniq:
        start = _series_start(v)
        if _tuple(start) < _tuple(v):
            ranges.append({"start_inc": start, "end_exc": v})
    if lower is not None:
        ranges = [_clip_lower(r, *lower) for r in ranges]
        ranges = [r for r in ranges if r is not None]
    # Drop empty ranges such as [X, X).
    return [r for r in ranges if not ("start_inc" in r and _tuple(r["start_inc"]) >= _tuple(r["end_exc"]))]


def _clip_lower(r: Dict[str, str], kind: str, bound: str) -> Optional[Dict[str, str]]:
    """Raise a range's lower edge to the advisory's since/after bound.

    ``kind`` is "start_inc" (since X: X affected) or "start_exc" (after X: X
    not affected). A range entirely below the bound is dropped.
    """
    b = _tuple(bound)
    end = _tuple(r["end_exc"])
    if end <= b:
        return None
    start = r.get("start_inc")
    if start is not None and (_tuple(start) > b or (kind == "start_inc" and _tuple(start) == b)):
        return r  # already at or above the bound
    return {kind: bound, "end_exc": r["end_exc"]}


def affected_versions(text: str) -> List[Dict[str, str]]:
    """Affected version ranges stated or implied by an advisory's text."""
    m = _AFFECTED_RE.search(text)
    if m:
        out = []
        for a, b in _AFFECTED_PAIR_RE.findall(m.group(1)):
            va, vb = _versions(a), _versions(b)
            if va and vb:
                out.append({"start_inc": va[0], "end_inc": vb[0]})
        if out:
            return out

    fixed: List[str] = []
    for pattern in _FIXED_PATTERNS:
        for fm in pattern.finditer(text):
            fixed.extend(_versions(fm.group(1)))
    if fixed:
        lower = None
        lm = _LOWER_BOUND_RE.search(text)
        if lm and _versions(lm.group(2)):
            kind = "start_exc" if lm.group(1).lower() == "after" else "start_inc"
            lower = (kind, _versions(lm.group(2))[0])
        return ranges_from_fixed(fixed, lower)

    lv = _LAST_VULNERABLE_RE.search(text)
    if lv:
        major, minor = int(lv.group(1)), lv.group(2)
        if major == 0 and minor != "x":
            return [{"end_exc": f"0.{int(minor) + 1}.0"}]
        if major > 0:
            return [{"end_exc": f"{major + 1}.0"}]
    return []


def fix_released(text: str) -> Optional[date]:
    """Earliest timeline date on which a release shipped the fix, if stated."""
    dates = []
    for m in _FIX_RELEASED_RE.finditer(text):
        try:
            dates.append(date.fromisoformat(m.group(1)))
        except ValueError:
            continue
    for m in _FIX_RELEASED_PROSE_RE.finditer(text):
        month = _MONTHS.get(m.group(1).lower())
        try:
            if month:
                dates.append(date(int(m.group(3)), month, int(m.group(2))))
        except ValueError:
            continue
    return min(dates) if dates else None


def parse_advisory(page_html: str, path: str, published: date) -> Advisory:
    tm = _TITLE_RE.search(page_html)
    title = html.unescape(tm.group(1)).strip() if tm else path
    text = page_text(page_html)
    cve = _CVE_RE.search(title)
    sev = _SEVERITY_RE.search(text)
    ranges = affected_versions(text)
    if not ranges:
        logger.warning("advisories: no affected versions parsed for %s", path)
    first_paragraph = text.split(" Details ", 1)[0]
    return Advisory(
        url=path,
        published=published,
        title=title,
        cve_id=cve.group(0) if cve else None,
        severity=sev.group(1).upper() if sev else "UNKNOWN",
        affected_versions=ranges,
        description=f"{title}. {first_paragraph}"[:2000],
        fix_released=fix_released(text),
    )
