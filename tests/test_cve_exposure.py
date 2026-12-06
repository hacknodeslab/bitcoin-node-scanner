"""Tests for src/db/cve_exposure.py (openspec time-series-phase-2).

The parity test checks aggregation; the reference tests use hand-written
distributions and ranges because parity alone cannot catch a mis-parsed
range (both sides share CVEMatcher).
"""
import json
from datetime import datetime, timedelta

import pytest

from src.db.cve_exposure import exposure_series
from src.db.models import CVEEntry, DailySnapshot, Node, NodeVulnerability
from src.db.repositories import SnapshotRepository
from src.db.snapshot import compute_snapshot

NOW = datetime(2026, 12, 5, 12, 0, 0)  # naive UTC, like the schema
DAY = "2026-12-05"


def _entry(db_session, cve_id, ranges, source="both", raw=None):
    entry = CVEEntry(
        cve_id=cve_id,
        source=source,
        severity="HIGH",
        published=datetime(2026, 11, 10),
        fetched_at=datetime(2026, 12, 3, 6, 0),
        affected_versions=raw if raw is not None else json.dumps(ranges),
    )
    db_session.add(entry)
    return entry


def _snapshot(db_session, payload, date=DAY):
    SnapshotRepository(db_session).upsert({
        "date": date,
        "nodes_total": 1,
        "payload_json": json.dumps(payload),
        "created_at": NOW,
    })


def _expose(db_session, cve_id, **kwargs):
    result = exposure_series(db_session, cve_id, days=90, **kwargs)
    assert result is not None
    return result


class TestReferenceFixtures:
    """Hand-written version_dist × ranges with exact expected percentages."""

    def test_backport_per_series(self, db_session):
        # CVE fixed in 29.1 with the fix backported: <29.0 affected, 29.0-<29.1
        # affected, 29.1+ patched (the CVE-2025-54604/54605 shape).
        _entry(db_session, "CVE-2025-54604",
               [{"end_exc": "29.0"}, {"start_inc": "29.0", "end_exc": "29.1"}])
        _snapshot(db_session, {"version_dist":
                               {"28.2": 10, "29.0": 10, "29.1": 10, "29.2": 10}})
        db_session.commit()

        result = _expose(db_session, "CVE-2025-54604")
        assert result["points"] == [
            {"date": DAY, "affected_pct": 50.0, "reachable_core": 40}
        ]

    def test_lower_bound_truc(self, db_session):
        # CVE-2025-62861: affected 28.0-28.2 and 29.0-29.1; pre-28 NOT affected.
        _entry(db_session, "CVE-2025-62861",
               [{"start_inc": "28.0", "end_inc": "28.2"},
                {"start_inc": "29.0", "end_inc": "29.1"}])
        _snapshot(db_session, {"version_dist":
                               {"27.2": 10, "28.0": 10, "28.2": 10,
                                "29.1": 10, "30.0": 10}})
        db_session.commit()

        result = _expose(db_session, "CVE-2025-62861")
        assert result["points"] == [
            {"date": DAY, "affected_pct": 60.0, "reachable_core": 50}
        ]

    def test_exact_version_entry(self, db_session):
        _entry(db_session, "CVE-2099-0001", [{"version": "25.1"}])
        _snapshot(db_session, {"version_dist": {"25.1": 5, "25.2": 5}})
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0001")
        assert result["points"] == [
            {"date": DAY, "affected_pct": 50.0, "reachable_core": 10}
        ]

    def test_unparseable_version_bucket_never_matches(self, db_session):
        # A dist bucket that is not the literal "unknown" and does not parse
        # stays in the denominator but is never counted as affected.
        _entry(db_session, "CVE-2099-0002", [{"end_exc": "30.0"}])
        _snapshot(db_session, {"version_dist": {"29.1": 5, "notaversion": 5}})
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0002")
        assert result["points"] == [
            {"date": DAY, "affected_pct": 50.0, "reachable_core": 10}
        ]


class TestEdgeCases:
    def test_unknown_bucket_excluded_from_numerator_and_denominator(self, db_session):
        _entry(db_session, "CVE-2099-0003", [{"end_exc": "30.0"}])
        _snapshot(db_session, {"version_dist":
                               {"29.1": 5, "30.0": 5, "unknown": 90}})
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0003")
        assert result["points"] == [
            {"date": DAY, "affected_pct": 50.0, "reachable_core": 10}
        ]

    def test_zero_denominator_yields_null_pct(self, db_session):
        _entry(db_session, "CVE-2099-0004", [{"end_exc": "30.0"}])
        _snapshot(db_session, {"version_dist": {"unknown": 7}})
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0004")
        assert result["points"] == [
            {"date": DAY, "affected_pct": None, "reachable_core": 0}
        ]

    def test_empty_ranges_not_matchable(self, db_session):
        _entry(db_session, "CVE-2099-0005", [], raw="[]")
        _snapshot(db_session, {"version_dist": {"29.1": 5}})
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0005")
        assert result["matchable"] is False
        assert result["affected_ranges"] == []
        assert result["points"] == []

    def test_unparseable_ranges_not_matchable(self, db_session):
        _entry(db_session, "CVE-2099-0006", [], raw="{not json")
        _snapshot(db_session, {"version_dist": {"29.1": 5}})
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0006")
        assert result["matchable"] is False
        assert result["points"] == []

    def test_network_filter_omits_days_without_breakdown(self, db_session):
        _entry(db_session, "CVE-2099-0007", [{"end_exc": "30.0"}])
        _snapshot(db_session, {"version_dist": {"29.1": 5}}, date="2026-12-04")
        _snapshot(db_session, {
            "version_dist": {"29.1": 3, "30.0": 3},
            "version_dist_by_net": {"onion": {"29.1": 1, "30.0": 5}},
        })
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0007", network="onion")
        assert result["points"] == [
            {"date": DAY, "affected_pct": round(100 / 6, 1), "reachable_core": 6}
        ]

    def test_clearnet_alias_aggregates_ipv4_and_ipv6(self, db_session):
        _entry(db_session, "CVE-2099-0008", [{"end_exc": "30.0"}])
        _snapshot(db_session, {
            "version_dist": {"29.1": 4, "30.0": 6},
            "version_dist_by_net": {
                "ipv4": {"29.1": 2, "30.0": 2},
                "ipv6": {"30.0": 2},
                "onion": {"29.1": 2, "30.0": 2},
            },
        })
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0008", network="clearnet")
        # clearnet = ipv4 (29.1×2, 30.0×2) + ipv6 (30.0×2) → 2/6 affected
        assert result["points"] == [
            {"date": DAY, "affected_pct": round(100 * 2 / 6, 1), "reachable_core": 6}
        ]

    def test_present_breakdown_without_network_yields_null_point(self, db_session):
        # openspec review: an onion-only day queried with network=cjdns is a
        # zero-denominator point (affected_pct null), not an omitted day.
        _entry(db_session, "CVE-2099-0009", [{"end_exc": "30.0"}])
        _snapshot(db_session, {
            "version_dist": {"29.1": 2},
            "version_dist_by_net": {"onion": {"29.1": 2}},
        })
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0009", network="cjdns")
        assert result["points"] == [
            {"date": DAY, "affected_pct": None, "reachable_core": 0}
        ]


class TestCatalogRules:
    def test_unknown_cve_returns_none(self, db_session):
        assert exposure_series(db_session, "CVE-0000-00000", days=90) is None

    def test_nvd_only_requires_opt_in(self, db_session):
        _entry(db_session, "CVE-2099-0010", [{"end_exc": "30.0"}], source="nvd")
        db_session.commit()

        assert exposure_series(db_session, "CVE-2099-0010", days=90) is None
        result = _expose(db_session, "CVE-2099-0010", include_nvd_only=True)
        assert result["warning"]

    def test_catalog_version_is_max_fetched_at(self, db_session):
        _entry(db_session, "CVE-2099-0011", [{"end_exc": "30.0"}])
        _entry(db_session, "CVE-2099-0012", [{"end_exc": "31.0"}])
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0011")
        assert result["catalog_version"] == "2026-12-03T06:00:00"

    def test_metadata_from_entry(self, db_session):
        entry = _entry(db_session, "CVE-2025-62861",
                       [{"start_inc": "28.0", "end_inc": "28.2"}],
                       source="bitcoincore")
        entry.advisory_url = "https://bitcoincore.org/en/2026/11/06/disclose-cve-2025-62861/"
        db_session.commit()

        result = _expose(db_session, "CVE-2025-62861")
        assert result["published"] == "2026-11-10T00:00:00"
        assert result["source"] == "bitcoincore"
        assert result["advisory_url"].endswith("disclose-cve-2025-62861/")
        assert result["warning"] is None


class TestParityWithLinker:
    """Derived exposure must match the linker's active links (± rounding)."""

    def test_parity_on_last_snapshot(self, db_session):
        from src.db.repositories.vulnerability_repository import VulnerabilityRepository
        from src.nvd.matcher import CVEMatcher

        _entry(db_session, "CVE-2099-0020",
               [{"end_exc": "29.0"}, {"start_inc": "29.0", "end_exc": "29.1"}])
        uas = (["/Satoshi:28.2/"] * 3 + ["/Satoshi:29.0/"]
               + ["/Satoshi:29.1/"] * 4 + ["/Satoshi:30.0/"] * 2)
        for i, ua in enumerate(uas):
            db_session.add(Node(
                ip=f"10.0.0.{i + 1}", port=8333, network="ipv4",
                user_agent=ua, risk_level="LOW",
                first_seen=NOW - timedelta(days=30), last_seen=NOW,
                last_reachable_at=NOW,
            ))
        # One stale node that must not count (not reachable in the window).
        db_session.add(Node(
            ip="10.0.0.254", port=8333, network="ipv4",
            user_agent="/Satoshi:28.2/", risk_level="LOW",
            first_seen=NOW - timedelta(days=30), last_seen=NOW,
            last_reachable_at=NOW - timedelta(days=10),
        ))
        db_session.commit()

        entries = list(db_session.query(CVEEntry).all())
        matcher = CVEMatcher(entries)
        vuln_repo = VulnerabilityRepository(db_session)
        for node in db_session.query(Node).all():
            vuln_repo.sync_node_links(
                node, matcher.matches_for_node(node.user_agent, node.banner))
        db_session.commit()

        compute_snapshot(db_session, now=NOW)
        db_session.commit()

        result = _expose(db_session, "CVE-2099-0020")
        assert len(result["points"]) == 1
        point = result["points"][0]

        active = db_session.query(NodeVulnerability).join(Node).filter(
            NodeVulnerability.cve_id == "CVE-2099-0020",
            NodeVulnerability.resolved_at.is_(None),
            Node.last_reachable_at >= NOW - timedelta(hours=48),
        ).count()
        reachable_core = db_session.query(Node).filter(
            Node.last_reachable_at >= NOW - timedelta(hours=48),
            Node.user_agent.like("/Satoshi:%"),
        ).count()

        assert point["reachable_core"] == reachable_core == 10
        # 3× 28.2 + 1× 29.0 affected of 10 reachable Core nodes
        assert active == 4
        assert point["affected_pct"] == pytest.approx(100 * active / reachable_core,
                                                      abs=0.1)
