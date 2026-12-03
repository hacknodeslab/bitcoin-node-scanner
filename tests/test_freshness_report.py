"""Tests for scripts/freshness_report.py — freshness ages per data source."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import freshness_report  # noqa: E402
from src.db.models import CVEEntry, IpReputation, Node, Scan  # noqa: E402

NOW = datetime.now(timezone.utc).replace(tzinfo=None)


def _seed(session):
    session.add(Scan(timestamp=NOW - timedelta(days=10), total_nodes=2, status="completed"))
    session.add(Node(ip="1.2.3.4", port=8333, last_seen=NOW - timedelta(days=2)))
    session.add(Node(ip="5.6.7.8", port=8333, last_seen=NOW - timedelta(days=30)))
    session.add(CVEEntry(cve_id="CVE-2099-0001", fetched_at=NOW - timedelta(hours=3)))
    session.add(IpReputation(ip="1.2.3.4", blocklists_checked_at=NOW - timedelta(hours=1)))
    session.commit()


class TestCollectFreshness:
    def test_db_sources(self, db_session, tmp_path, monkeypatch):
        monkeypatch.setenv("GEOIP_DB_DIR", str(tmp_path / "geoip"))
        monkeypatch.setenv("BLOCKLIST_CACHE_DIR", str(tmp_path / "blc"))
        _seed(db_session)
        data = freshness_report.collect_freshness(db_session, now=NOW)

        assert data["last_scan"]["status"] == "completed"
        assert data["last_scan"]["total_nodes"] == 2
        assert data["nodes"]["total"] == 2
        assert data["nodes"]["fresh_7d"] == 1  # only the 2-day-old node
        assert data["cve_catalog"] is not None
        assert data["ip_reputation"] is not None

    def test_empty_db_reports_none(self, db_session, tmp_path, monkeypatch):
        monkeypatch.setenv("GEOIP_DB_DIR", str(tmp_path / "geoip"))
        monkeypatch.setenv("BLOCKLIST_CACHE_DIR", str(tmp_path / "blc"))
        data = freshness_report.collect_freshness(db_session, now=NOW)
        assert data["last_scan"]["when"] is None
        assert data["nodes"]["total"] == 0
        assert data["cve_catalog"] is None
        assert data["ip_reputation"] is None

    def test_file_mtimes_and_ages(self, db_session, tmp_path, monkeypatch):
        geo = tmp_path / "geoip"
        geo.mkdir()
        f = geo / "GeoLite2-City.mmdb"
        f.write_bytes(b"x")
        blc = tmp_path / "blc"
        blc.mkdir()
        (blc / "feodo.0.txt").write_text("1.2.3.4\n")
        monkeypatch.setenv("GEOIP_DB_DIR", str(geo))
        monkeypatch.setenv("BLOCKLIST_CACHE_DIR", str(blc))
        _seed(db_session)
        data = freshness_report.collect_freshness(db_session, now=NOW)
        assert "GeoLite2-City.mmdb" in data["geoip_dbs"]
        assert "feodo.0.txt" in data["blocklist_cache"]
        report = freshness_report.format_report(data, now=NOW)
        assert "Último scan:" in report
        assert "Nodos vistos <7d: 1/2 (50%)" in report
        assert "GeoIP GeoLite2-City.mmdb: hoy" in report
        assert "Blocklist feodo.0.txt: hoy" in report
