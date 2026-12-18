"""Knots-specific fixes for Core advisories (issue #134)."""
import json
from datetime import datetime

import pytest

from src.db.cve_exposure import exposure_series
from src.db.models import CVEEntry, Node
from src.db.repositories import SnapshotRepository
from src.db.snapshot import compute_snapshot
from src.knots_fixes import build_key, knots_fixed, load_fixes
from src.node_identity import knots_build
from src.nvd.matcher import CVEMatcher

NOW = datetime(2026, 12, 16, 12, 0, 0)


@pytest.mark.parametrize("ua, expected", [
    ("/Satoshi:29.2.0/Knots:20251110/", ("29.2.0", "20251110")),
    ("/Satoshi:29.5.1(comment)/Knots:20260508/", ("29.5.1", "20260508")),
    ("/Satoshi:29.4.1/Knots:20260508rc4/", ("29.4.1", "20260508")),
    ("/Satoshi:29.3.0/Knots:20260210+bip110-v0.3/UASF-BIP110:0.1/", ("29.3.0", "20260210")),
    ("/Satoshi:29.5.1/Knots:20260508/Plumb:18/", ("29.5.1", "20260508")),
    ("/Satoshi:29.1.knots20250903/", ("29.1", "20250903")),
    ("/Satoshi:30.0.0/", None),
    ("/btcd:0.24.2/", None),
    (None, None),
])
def test_knots_build(ua, expected):
    assert knots_build(ua) == expected


def test_knots_build_from_banner():
    banner = "Bitcoin:\n  User-Agent: /Satoshi:29.2.0/Knots:20251110/\n"
    assert knots_build(None, banner) == ("29.2.0", "20251110")


class TestRule:
    def test_shipped_config_lists_cve_2025_46598(self):
        assert load_fixes()["CVE-2025-46598"] == build_key("29.2.0", "20251110")

    @pytest.mark.parametrize("base, build, fixed", [
        ("29.2.0", "20251110", True),    # the fixing release
        ("29.2.0", "20251010", False),   # same base, earlier build
        ("29.3.0", "20260210", True),    # later base
        ("29.5.1", "20260508", True),
        ("29.1.0", "20250903", False),
        ("28.1.0", "20250305", False),
        ("29.1", "20250903", False),     # two-part base pads to 29.1.0
        ("29.2.0.0", "20251010", False),  # CodeRabbit #141: 4-part base equals 29.2.0
        ("29.2.0.0", "20251110", True),
        ("29.2.0.1", "20251010", True),   # a real fourth component is later
    ])
    def test_order_is_base_then_build(self, base, build, fixed):
        assert knots_fixed("CVE-2025-46598", base, build) is fixed

    def test_other_cves_are_untouched(self):
        assert knots_fixed("CVE-2025-54604", "29.5.1", "20260508") is False

    def test_malformed_entries_skipped(self, tmp_path):
        p = tmp_path / "f.json"
        p.write_text(json.dumps({"fixes": {
            "CVE-1": {"fixed_from": "29.2.0/2025", "source": "s"},       # short build
            "CVE-2": {"fixed_from": "29.2.0/20251110"},                   # no source
            "CVE-3": {"fixed_from": "29.2.0/20251110", "source": "s"},
        }}))
        assert list(load_fixes(str(p))) == ["CVE-3"]

    @pytest.mark.parametrize("payload", [
        [], {"fixes": []}, {"fixes": "x"}, {"nope": {}},
    ])
    def test_wrong_container_types_mean_no_fixes(self, tmp_path, payload):
        """CodeRabbit #141: valid JSON of the wrong shape must not raise."""
        p = tmp_path / "f.json"
        p.write_text(json.dumps(payload))
        assert load_fixes(str(p)) == {}

    def test_non_object_entry_skipped_neighbours_kept(self, tmp_path):
        p = tmp_path / "f.json"
        p.write_text(json.dumps({"fixes": {
            "CVE-BAD": "x",
            "CVE-OK": {"fixed_from": "29.2.0/20251110", "source": "s"},
        }}))
        assert list(load_fixes(str(p))) == ["CVE-OK"]

    def test_unreadable_file_means_no_fixes(self, tmp_path):
        assert load_fixes(str(tmp_path / "missing.json")) == {}


def _entry(cve_id="CVE-2025-46598", ranges=({"end_exc": "30.0"},)):
    return CVEEntry(cve_id=cve_id, source="both", severity="LOW",
                    published=datetime(2025, 10, 24), fetched_at=datetime(2026, 12, 3),
                    affected_versions=json.dumps(list(ranges)))


class TestMatcher:
    def test_fixed_knots_build_loses_the_link(self):
        m = CVEMatcher([_entry()])
        assert m.matches_for_node("/Satoshi:29.2.0/Knots:20251110/") == set()
        assert m.matches_for_node("/Satoshi:29.5.1/Knots:20260508/") == set()
        assert m.matches_for_node("/Satoshi:29.2.0/Knots:20251010/") == {"CVE-2025-46598"}
        assert m.matches_for_node("/Satoshi:29.2.0/") == {"CVE-2025-46598"}   # Core
        assert m.matches_for_node("/Satoshi:30.0.0/") == set()

    def test_other_cves_still_match_knots(self):
        m = CVEMatcher([_entry("CVE-2099-0001", ({"end_exc": "31.0"},))])
        assert m.matches_for_node("/Satoshi:29.5.1/Knots:20260508/") == {"CVE-2099-0001"}


def _node(db_session, ip, ua, network="ipv4"):
    db_session.add(Node(ip=ip, port=8333, network=network, user_agent=ua,
                        first_seen=NOW, last_seen=NOW, last_reachable_at=NOW))


class TestSnapshotAndSeries:
    def _seed(self, db_session):
        _node(db_session, "198.51.100.1", "/Satoshi:29.2.0/")                       # core, affected
        _node(db_session, "198.51.100.2", "/Satoshi:30.0.0/")                       # core, fixed
        _node(db_session, "198.51.100.3", "/Satoshi:29.2.0/Knots:20251010/")        # knots, affected
        _node(db_session, "198.51.100.4", "/Satoshi:29.3.0/Knots:20260210/")        # knots, fixed
        _node(db_session, "aaaa.onion", "/Satoshi:29.5.1/Knots:20260508/", "onion")  # knots, fixed
        db_session.add(_entry())
        db_session.commit()

    def test_snapshot_records_knots_builds_per_network(self, db_session):
        self._seed(db_session)
        payload = json.loads(compute_snapshot(db_session, now=NOW)["payload_json"])
        assert payload["knots_build_dist_by_net"] == {
            "ipv4": {"29.2.0/20251010": 1, "29.3.0/20260210": 1},
            "onion": {"29.5.1/20260508": 1},
        }

    def test_series_takes_fixed_knots_out(self, db_session):
        self._seed(db_session)
        compute_snapshot(db_session, now=NOW)
        total = exposure_series(db_session, "CVE-2025-46598", days=90)
        # Base versions alone: 29.2, 29.2, 29.3, 29.5.1 affected = 4/5.
        # With Knots builds: 29.2 core + 29.2 knots(20251010) = 2/5.
        assert total["points"][-1]["affected_pct"] == 40.0
        assert total["knots_fix"] == {"fixed_from": "29.2.0/20251110",
                                      "applied_from": "2026-12-16"}
        assert total["points"][-1]["knots_corrected"] is True
        ipv4 = exposure_series(db_session, "CVE-2025-46598", days=90, network="ipv4")
        assert ipv4["points"][-1]["affected_pct"] == 50.0        # 2 of 4 clearnet
        onion = exposure_series(db_session, "CVE-2025-46598", days=90, network="onion")
        assert onion["points"][-1]["affected_pct"] == 0.0
        # CodeRabbit #141: an empty population still says whether it was corrected
        ipv6 = exposure_series(db_session, "CVE-2025-46598", days=90, network="ipv6")
        assert ipv6["points"][-1] == {"date": "2026-12-16", "affected_pct": None,
                                      "reachable_core": 0, "knots_corrected": True}

    def test_series_by_client(self, db_session):
        self._seed(db_session)
        compute_snapshot(db_session, now=NOW)
        core = exposure_series(db_session, "CVE-2025-46598", days=90, client="core")
        knots = exposure_series(db_session, "CVE-2025-46598", days=90, client="knots")
        assert core["points"][-1] == {"date": "2026-12-16", "affected_pct": 50.0,
                                      "reachable_core": 2}
        assert core["knots_fix"] is None
        assert knots["points"][-1]["affected_pct"] == pytest.approx(33.3)
        assert knots["points"][-1]["reachable_core"] == 3

    def test_build_only_evidence_is_not_recorded(self, db_session):
        """CodeRabbit #141: a node whose version is not derivable must not put
        a Knots build in the snapshot (it would be subtracted from nothing)."""
        _node(db_session, "198.51.100.9", "Bitcoin Core")   # label, not a UA
        db_session.commit()
        n = db_session.query(Node).filter_by(ip="198.51.100.9").one()
        n.banner = "Bitcoin:\n  User-Agent: /Satoshi:29.3.0/Knots:20260210/\n"
        _node(db_session, "198.51.100.10", "/Satoshi:30.0.0/")
        db_session.add(_entry())
        db_session.commit()
        payload = json.loads(compute_snapshot(db_session, now=NOW)["payload_json"])
        version_total = sum(payload["version_dist"].values())
        builds_total = sum(sum(v.values()) for v in payload["knots_build_dist_by_net"].values())
        knots_versions = sum(payload["version_dist_by_client"].get("knots", {}).values())
        assert builds_total <= knots_versions <= version_total
        r = exposure_series(db_session, "CVE-2025-46598", days=90)
        assert r["points"][-1]["affected_pct"] >= 0

    def test_applied_from_is_independent_of_the_window(self, db_session):
        """CodeRabbit #141: the boundary is the first snapshot with builds, not
        the first day of the requested window."""
        db_session.add(_entry())
        repo = SnapshotRepository(db_session)
        for day in ("2026-12-10", "2026-12-11", "2026-12-12"):
            repo.upsert({"date": day, "nodes_total": 1, "created_at": NOW,
                         "payload_json": json.dumps({
                             "version_dist": {"29.3.0": 1},
                             "knots_build_dist_by_net": {"ipv4": {"29.3.0/20260210": 1}}})})
        db_session.commit()
        r = exposure_series(db_session, "CVE-2025-46598", days=1)
        assert [p["date"] for p in r["points"]] == ["2026-12-12"]
        assert r["knots_fix"]["applied_from"] == "2026-12-10"

    def test_days_without_builds_stay_uncorrected(self, db_session):
        """A snapshot from before #134 cannot tell Knots builds apart."""
        db_session.add(_entry())
        SnapshotRepository(db_session).upsert({
            "date": "2026-12-14", "nodes_total": 1, "created_at": NOW,
            "payload_json": json.dumps({"version_dist": {"29.3.0": 2, "30.0.0": 2}}),
        })
        db_session.commit()
        r = exposure_series(db_session, "CVE-2025-46598", days=90)
        assert r["points"][0]["affected_pct"] == 50.0
        assert r["points"][0]["knots_corrected"] is False
        assert r["knots_fix"]["applied_from"] is None

