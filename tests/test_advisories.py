"""Bitcoin Core security advisories: parser, client cache, merge into cve_entries."""
import json
import os
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import requests
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.advisories import service as adv_service
from src.advisories.client import AdvisoryClient, AdvisoryFetchError, repair_mojibake
from src.advisories.parser import (
    Advisory,
    advisory_paths,
    affected_versions,
    fix_released,
    parse_advisory,
    ranges_from_fixed,
)
from src.db.models import Base, CVEEntry as CVEEntryModel
from src.nvd.matcher import CVEMatcher
from src.nvd.models import CVEEntry
from src.nvd.service import NVDService

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "advisories")


def fixture(name: str) -> str:
    with open(os.path.join(FIXTURES, f"{name}.html"), encoding="utf-8") as fh:
        return fh.read()


# --------------------------------------------------------------------------
# Parser on real pages
# --------------------------------------------------------------------------

def test_index_lists_unique_paths_with_dates():
    paths = dict(advisory_paths(fixture("index")))
    assert len(paths) == 32
    assert paths["/en/2026/11/20/disclose-orphan-inv-stall/"] == date(2026, 11, 20)
    assert paths["/en/2018/09/20/notice/"] == date(2018, 9, 20)


def test_index_without_anchor_yields_nothing():
    assert advisory_paths("<html>nothing here</html>") == []


def test_explicit_affected_ranges():
    adv = parse_advisory(fixture("explicit_ranges"), "/en/2026/11/20/disclose-orphan-inv-stall/",
                         date(2026, 11, 20))
    assert adv.cve_id == "CVE-2026-117348"
    assert adv.severity == "MEDIUM"
    assert adv.affected_versions == [
        {"start_inc": "29.0", "end_inc": "29.5"},
        {"start_inc": "30.0", "end_inc": "30.4"},
        {"start_inc": "31.0", "end_inc": "31.2"},
    ]


def test_fixed_in_single_version():
    adv = parse_advisory(fixture("fixed_in_single"), "/en/2025/10/24/disclose-cve-2025-46598/",
                         date(2025, 10, 24))
    assert adv.cve_id == "CVE-2025-46598"
    assert adv.severity == "LOW"
    assert adv.affected_versions == [{"end_exc": "30.0"}]


def test_fixed_with_backport_timeline():
    # Regression: the CVE-2025-54604/54605 timelines say "Version 29.1 is
    # released with the fix" (no "Bitcoin Core" prefix). Missing that line
    # yields <30.0, counting 29.1/29.2 nodes that are patched.
    adv = parse_advisory(fixture("fixed_with_backport_timeline"),
                         "/en/2025/10/24/disclose-cve-2025-54605/",
                         date(2025, 10, 24))
    assert adv.cve_id == "CVE-2025-54605"
    assert adv.affected_versions == [
        {"end_exc": "29.0"},
        {"start_inc": "29.0", "end_exc": "29.1"},
    ]


def test_fix_released_from_timeline_and_prose():
    """#80: the earliest date a release shipped the fix."""
    timeline = parse_advisory(fixture("fixed_with_backport_timeline"),
                              "/en/2025/10/24/disclose-cve-2025-54605/", date(2025, 10, 24))
    assert timeline.fix_released == date(2025, 9, 4)       # 29.1 before 30.0
    prose = parse_advisory(fixture("fixed_in_single"),
                           "/en/2025/10/24/disclose-cve-2025-46598/", date(2025, 10, 24))
    assert prose.fix_released == date(2025, 10, 10)       # "released on October 10th 2025"


@pytest.mark.parametrize("text, expected", [
    ("2026-10-27 Bitcoin Core 31.2 and 32.1 are released with a fix", date(2026, 10, 27)),
    ("2025-10-10 - Bitcoin Core 30.0 is released with a fix 2025-10-14 - "
     "Bitcoin Core 29.2 is released with a fix", date(2025, 10, 10)),
    ("a fix for which was released on September 14th, 2021 in Bitcoin Core", date(2021, 9, 14)),
    ("2023-05-25 - v25.0 is released", None),             # no "with a fix"
    ("a fix was released on Smarch 3rd 2021", None),        # not a month
    ("2025-13-40 - Bitcoin Core 30.0 is released with a fix", None),
])
def test_fix_released_patterns(text, expected):
    assert fix_released(text) == expected


def test_before_versions_list():
    adv = parse_advisory(fixture("before_versions_list"), "/en/2026/11/10/disclose-cve-2025-62860/",
                         date(2026, 11, 10))
    assert adv.affected_versions == [
        {"end_exc": "28.0"},
        {"start_inc": "28.0", "end_exc": "28.3"},
        {"start_inc": "29.0", "end_exc": "29.2"},
    ]


def test_advisory_without_cve():
    adv = parse_advisory(fixture("no_cve"), "/en/2024/10/08/disclose-large-inv-to-send/",
                         date(2024, 10, 8))
    assert adv.cve_id is None
    assert adv.severity == "MEDIUM"
    assert adv.affected_versions == [{"end_exc": "25.0"}]


def test_no_severity_and_release_candidate_dropped():
    adv = parse_advisory(fixture("no_severity_rc"), "/en/2018/09/20/notice/", date(2018, 9, 20))
    assert adv.cve_id == "CVE-2018-17144"
    assert adv.severity == "UNKNOWN"
    # 0.17.0rc4 is not a release: only 0.16.3 counts as fixed-in.
    assert adv.affected_versions == [
        {"end_exc": "0.16.0"},
        {"start_inc": "0.16.0", "end_exc": "0.16.3"},
    ]


def test_after_before_lower_bound():
    adv = parse_advisory(fixture("after_before_timeline"), "/en/2024/07/03/disclose-header-spam/",
                         date(2024, 7, 3))
    assert adv.affected_versions == [{"start_exc": "0.12.0", "end_exc": "0.15.0"}]


def test_last_vulnerable_fallback():
    adv = parse_advisory(fixture("last_vulnerable_fallback"), "/en/2024/07/03/disclose-bip70-crash/",
                         date(2024, 7, 3))
    assert adv.affected_versions == [{"end_exc": "0.20.0"}]


def test_unparseable_text_yields_no_ranges():
    assert affected_versions("Something happened. No versions are named here.") == []


def test_ranges_from_fixed_skips_series_start_fix():
    # "before versions 28.3, 29.2 and 30.0" — 30.0 adds no [30.0, 30.0) range
    assert ranges_from_fixed(["28.3", "29.2", "30.0"]) == [
        {"end_exc": "28.0"},
        {"start_inc": "28.0", "end_exc": "28.3"},
        {"start_inc": "29.0", "end_exc": "29.2"},
    ]


def test_parsed_ranges_drive_the_matcher():
    adv = parse_advisory(fixture("explicit_ranges"), "/x/", date(2026, 11, 20))
    entry = CVEEntryModel(cve_id="CVE-2026-117348", severity="MEDIUM",
                          affected_versions=json.dumps(adv.affected_versions))
    matcher = CVEMatcher([entry])
    assert matcher.matches_for_node("/Satoshi:30.2.0/") == {"CVE-2026-117348"}
    assert matcher.matches_for_node("/Satoshi:30.5.0/") == set()
    assert matcher.matches_for_node("/Satoshi:32.0.0/") == set()
    assert matcher.matches_for_node("SimpleHTTPServer") == set()


# --------------------------------------------------------------------------
# Client: retries, cache
# --------------------------------------------------------------------------

def _resp(status, text=""):
    r = MagicMock()
    r.status_code = status
    r.text = text
    r.content = text.encode("utf-8")
    return r


def test_page_fetched_once_then_served_from_cache(tmp_path):
    http = MagicMock()
    http.get.return_value = _resp(200, "<html>page</html>")
    client = AdvisoryClient(cache_dir=str(tmp_path), session=http, delay=0)

    assert client.fetch_page("/en/2025/10/24/x/") == "<html>page</html>"
    assert client.fetch_page("/en/2025/10/24/x/") == "<html>page</html>"
    assert http.get.call_count == 1
    _, kwargs = http.get.call_args
    assert "bitcoin-node-scanner" in kwargs["headers"]["User-Agent"]
    assert kwargs["timeout"]


def test_empty_cache_file_is_refetched(tmp_path):
    http = MagicMock()
    http.get.return_value = _resp(200, "<html>fresh</html>")
    client = AdvisoryClient(cache_dir=str(tmp_path), session=http, delay=0)
    open(client._cache_path("/en/2025/10/24/x/"), "w").close()
    assert client.fetch_page("/en/2025/10/24/x/") == "<html>fresh</html>"


def test_retries_on_server_error(tmp_path):
    http = MagicMock()
    http.get.side_effect = [_resp(503), _resp(200, "ok")]
    client = AdvisoryClient(cache_dir=str(tmp_path), session=http, delay=0)
    with patch("src.advisories.client.time.sleep"):
        assert client.fetch_index() == "ok"
    assert http.get.call_count == 2


def test_gives_up_with_fetch_error(tmp_path):
    http = MagicMock()
    http.get.side_effect = requests.ConnectionError("down")
    client = AdvisoryClient(cache_dir=str(tmp_path), session=http, delay=0)
    with patch("src.advisories.client.time.sleep"), pytest.raises(AdvisoryFetchError):
        client.fetch_index()


def test_failed_page_is_skipped(tmp_path):
    http = MagicMock()
    http.get.side_effect = [_resp(404), _resp(200, "ok")]
    client = AdvisoryClient(cache_dir=str(tmp_path), session=http, delay=0)
    assert client.fetch_pages(["/a/", "/b/"]) == [("/b/", "ok")]


# --------------------------------------------------------------------------
# Merge into the catalog
# --------------------------------------------------------------------------

@pytest.fixture
def session():
    engine = sa.create_engine("sqlite://", connect_args={"check_same_thread": False},
                              poolclass=StaticPool)
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()
    engine.dispose()


class FixtureClient:
    """Serves the saved fixtures instead of bitcoincore.org."""

    PAGES = {
        "/en/2026/11/20/disclose-orphan-inv-stall/": "explicit_ranges",
        "/en/2025/10/24/disclose-cve-2025-46598/": "fixed_in_single",
        "/en/2024/10/08/disclose-large-inv-to-send/": "no_cve",
        "/en/2018/09/20/notice/": "no_severity_rc",
    }

    def fetch_index(self):
        links = "".join(f'<a href="{p}">x</a>' for p in self.PAGES)
        return f"<h2>Past Security Advisories</h2>{links}"

    def fetch_pages(self, paths):
        return [(p, fixture(self.PAGES[p])) for p in paths]


def _adv(url, published, cve_id, severity="LOW", ranges=None):
    return Advisory(url=url, published=published, title="t", cve_id=cve_id,
                    severity=severity, affected_versions=ranges or [{"end_exc": "30.0"}])


def test_synthetic_ids_and_newest_duplicate_wins():
    by_id = adv_service.assign_ids([
        _adv("/en/2024/07/31/a/", date(2024, 7, 31), "CVE-2024-52919", ranges=[{"end_exc": "22.0"}]),
        _adv("/en/2025/04/28/b/", date(2025, 4, 28), "CVE-2024-52919", ranges=[{"end_exc": "29.0"}]),
        _adv("/en/2024/10/08/z/", date(2024, 10, 8), None),
        _adv("/en/2024/10/08/y/", date(2024, 10, 8), None),
    ])
    assert by_id["CVE-2024-52919"].affected_versions == [{"end_exc": "29.0"}]
    synthetic = {k: v.url for k, v in by_id.items() if k.startswith("BCADV-")}
    assert sorted(synthetic.values()) == ["/en/2024/10/08/y/", "/en/2024/10/08/z/"]
    assert all(k.startswith("BCADV-20241008-") for k in synthetic)
    assert all(len(k) <= 20 for k in by_id)


def test_synthetic_id_does_not_depend_on_other_pages():
    """A page skipped on one run must not renumber the others."""
    y = _adv("/en/2024/10/08/y/", date(2024, 10, 8), None)
    z = _adv("/en/2024/10/08/z/", date(2024, 10, 8), None)
    alone = {v.url: k for k, v in adv_service.assign_ids([z]).items()}
    both = {v.url: k for k, v in adv_service.assign_ids([y, z]).items()}
    assert alone["/en/2024/10/08/z/"] == both["/en/2024/10/08/z/"]


@pytest.mark.advisory_source
def test_refresh_merges_with_existing_nvd_row(session):
    session.add(CVEEntryModel(
        cve_id="CVE-2025-46598", severity="MEDIUM", cvss_score=5.3,
        description="NVD text", affected_versions=json.dumps([{"cpe": "c", "end_exc": "29.0"}]),
        fetched_at=datetime(2026, 6, 17), source="nvd",
    ))
    session.commit()

    changed = adv_service.refresh_advisories(session, client=FixtureClient())

    row = session.get(CVEEntryModel, "CVE-2025-46598")
    assert row.source == "both"
    assert row.severity == "LOW"
    assert row.cvss_score == 5.3
    assert row.description == "NVD text"
    assert json.loads(row.affected_versions) == [{"end_exc": "30.0"}]
    assert row.advisory_url == "https://bitcoincore.org/en/2025/10/24/disclose-cve-2025-46598/"
    # The advisory's disclosure date is set on update, not only on insert.
    assert row.published == datetime(2025, 10, 24)

    new = session.get(CVEEntryModel, "CVE-2026-117348")
    assert new.source == "bitcoincore"
    assert new.severity == "MEDIUM"
    synthetic = session.scalars(
        sa.select(CVEEntryModel).where(CVEEntryModel.cve_id.like("BCADV-20241008-%"))
    ).all()
    assert len(synthetic) == 1
    assert synthetic[0].source == "bitcoincore"
    assert changed == 4


@pytest.mark.advisory_source
def test_advisory_published_survives_later_nvd_refresh(session):
    """Refresh order NVD → advisories must keep the advisory disclosure date.

    The exposure series' "disclosure" marker reads cve_entries.published;
    NVD's publication date differs and must not overwrite it (review fix).
    """
    adv = Advisory(
        url="/en/2026/11/06/disclose-cve-2025-62861/",
        published=date(2026, 11, 6),
        title="TRUC sibling eviction",
        cve_id="CVE-2025-62861",
        severity="HIGH",
        affected_versions=[{"start_inc": "28.0", "end_inc": "28.2"}],
    )
    adv_service.merge_into_catalog(session, {"CVE-2025-62861": adv})
    row = session.get(CVEEntryModel, "CVE-2025-62861")
    assert row.published == datetime(2026, 11, 6)

    nvd_entry = CVEEntry(
        cve_id="CVE-2025-62861",
        published=datetime(2026, 11, 10),  # NVD's own date — must NOT win
        last_modified=datetime(2026, 11, 11),
        severity="HIGH",
        cvss_score=7.5,
        description="NVD text",
        affected_versions=[{"cpe": "cpe:2.3:a:bitcoin:bitcoin_core:*", "end_inc": "28.2"}],
    )
    with patch("src.nvd.service.NVDClient") as client, \
         patch("src.nvd.service.refresh_advisories", return_value=0):
        client.return_value.fetch_bitcoin_cves.return_value = [nvd_entry]
        NVDService(session)._refresh()

    row = session.get(CVEEntryModel, "CVE-2025-62861")
    assert row.source == "both"
    assert row.published == datetime(2026, 11, 6)  # advisory date preserved
    # The advisory's ranges are preserved too (pre-existing behaviour).
    assert json.loads(row.affected_versions) == [{"start_inc": "28.0", "end_inc": "28.2"}]


@pytest.mark.advisory_source
def test_fix_released_merged_into_catalog(session):
    adv_service.refresh_advisories(session, client=FixtureClient())
    assert session.get(CVEEntryModel, "CVE-2025-46598").fix_released == date(2025, 10, 10)


def test_fix_released_override():
    advs = adv_service.apply_overrides(
        [_adv("/en/x/", date(2026, 1, 1), "CVE-2026-0001"),
         _adv("/en/y/", date(2026, 1, 1), "CVE-2026-0002")],
        {"/en/x/": {"fix_released": "2025-12-01"}, "/en/y/": {"fix_released": "nope"}},
    )
    assert advs[0].fix_released == date(2025, 12, 1)
    assert advs[1].fix_released is None


def test_override_applied(session):
    adv_service.refresh_advisories(session, client=FixtureClient())
    row = session.get(CVEEntryModel, "CVE-2018-17144")
    assert row.severity == "CRITICAL"
    assert json.loads(row.affected_versions) == [{"start_inc": "0.14.0", "end_exc": "0.16.3"}]


@pytest.mark.advisory_source
def test_nvd_refresh_survives_advisory_outage(session):
    stale = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=25)
    session.add(CVEEntryModel(cve_id="CVE-OLD", severity="LOW", fetched_at=stale))
    session.commit()
    nvd_entry = CVEEntry(
        cve_id="CVE-2025-0001", published=datetime(2025, 1, 1), last_modified=datetime(2025, 1, 2),
        severity="HIGH", cvss_score=7.5, description="d",
        affected_versions=[{"cpe": "cpe:2.3:a:bitcoin:bitcoin_core:*", "end_exc": "29.0"}],
    )
    failing = MagicMock(side_effect=AdvisoryFetchError("bitcoincore.org down"))
    with patch("src.nvd.service.NVDClient") as client, \
         patch("src.nvd.service.refresh_advisories", failing):
        client.return_value.fetch_bitcoin_cves.return_value = [nvd_entry]
        result = NVDService(session).get_vulnerabilities()
    assert {r.cve_id for r in result} >= {"CVE-2025-0001"}
    failing.assert_called_once()


# --------------------------------------------------------------------------
# Encoding: bitcoincore.org sends UTF-8 with no charset in Content-Type
# --------------------------------------------------------------------------

_UTF8_PAGE = (
    '<div class="e-content"><p>Before Bitcoin Core v25.0, the node\u2019s sets '
    'could grow too large.</p><p>This issue is considered\u00a0Medium\u00a0severity.</p></div>'
)


def test_page_is_decoded_as_utf8_even_without_charset(tmp_path):
    http = MagicMock()
    resp = _resp(200)
    resp.content = _UTF8_PAGE.encode("utf-8")
    resp.text = resp.content.decode("latin-1")  # what requests would guess
    http.get.return_value = resp
    client = AdvisoryClient(cache_dir=str(tmp_path), session=http, delay=0)
    assert client.fetch_page("/en/2024/10/08/x/") == _UTF8_PAGE


def test_mojibake_cache_is_repaired_and_severity_parsed(tmp_path):
    client = AdvisoryClient(cache_dir=str(tmp_path), session=MagicMock(), delay=0)
    path = "/en/2024/10/08/x/"
    garbled = _UTF8_PAGE.encode("utf-8").decode("latin-1")
    with open(client._cache_path(path), "w", encoding="utf-8") as fh:
        fh.write(garbled)
    html = client.fetch_page(path)
    assert html == _UTF8_PAGE
    adv = parse_advisory(html, path, date(2024, 10, 8))
    assert adv.severity == "MEDIUM"
    assert "node\u2019s" in adv.description


def test_repair_leaves_clean_text_alone():
    assert repair_mojibake(_UTF8_PAGE) == _UTF8_PAGE
    assert repair_mojibake("plain ascii") == "plain ascii"
    assert repair_mojibake("S\u00e3o Paulo \u2014 ok") == "S\u00e3o Paulo \u2014 ok"


@pytest.mark.advisory_source
def test_advisory_only_description_is_rewritten_but_nvd_text_kept(session):
    """Text stored before the UTF-8 fix must be repaired on the next merge."""
    def adv(url, cve_id, description):
        return Advisory(url=url, published=date(2024, 10, 8), title="t", cve_id=cve_id,
                        severity="MEDIUM", affected_versions=[{"end_exc": "25.0"}],
                        description=description)

    only = adv("/en/2024/10/08/disclose-large-inv-to-send/", None, "the nodeâ\u0080\u0099s sets")
    both = adv("/en/2024/10/08/other/", "CVE-2024-0001", "advisory text")
    adv_service.merge_into_catalog(session, {"BCADV-20241008-f9553": only, "CVE-2024-0001": both})
    session.get(CVEEntryModel, "CVE-2024-0001").source = "both"
    session.get(CVEEntryModel, "CVE-2024-0001").description = "NVD text"
    session.commit()

    only.description = "the node’s sets"
    both.description = "advisory text, newer"
    adv_service.merge_into_catalog(session, {"BCADV-20241008-f9553": only, "CVE-2024-0001": both})
    assert session.get(CVEEntryModel, "BCADV-20241008-f9553").description == "the node’s sets"
    assert session.get(CVEEntryModel, "CVE-2024-0001").description == "NVD text"
