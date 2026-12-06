"""openspec peer-observer-altbitnodes-merge: sightings model, adapters, merge,
import, Shodan bookkeeping, overlay exclusion, API filters. No network."""
import json
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from src.peers import alt_bitnodes, bitnodes_csv, combined, peer_observer
from src.peers.sightings import (Sighting, SightingCollector, SourceReport, merge,
                                 network_of, normalise, read_jsonl, write_jsonl)

NOW = datetime(2026, 12, 4, 12, 0, 0)
ONION = "a" * 56 + ".onion"
I2P = "b" * 52 + ".b32.i2p"


# ---------------------------------------------------------------------------
# 8.1 normalisation
# ---------------------------------------------------------------------------

class TestNormalise:
    def test_ipv6_forms_agree(self):
        # 2001:db8::/32 is documentation space (non-global), so use a global prefix
        a, _ = normalise("[2606:4700::1111]", 8333)
        b, _ = normalise("2606:4700:0:0::1111", "8333")
        assert a == b == ("2606:4700::1111", 8333, "ipv6")

    def test_overlay_networks(self):
        assert normalise(ONION.upper(), 8333)[0] == (ONION, 8333, "onion")
        assert normalise(I2P, 0)[0] == (I2P, 0, "i2p")
        assert normalise("fc32:17ea:e415:c3bf:9808:149d:b5a2:c9aa", 8333)[0][2] == "cjdns"

    @pytest.mark.parametrize("host,port,reason", [
        ("10.0.0.5", 8333, "non_global"),
        ("abcdefghijklmnop.onion", 8333, "onion_v2"),
        ("not-an-address", 8333, "invalid"),
        ("8.8.8.8", 0, "bad_port"),
        ("8.8.8.8", 70000, "bad_port"),
    ])
    def test_rejections(self, host, port, reason):
        assert normalise(host, port) == (None, reason)

    def test_ipv4_mapped_ipv6_becomes_ipv4(self):
        assert normalise("::ffff:8.8.8.8", 8333)[0] == ("8.8.8.8", 8333, "ipv4")

    def test_network_of(self):
        assert network_of("8.8.8.8") == "ipv4"
        assert network_of(ONION) == "onion"
        assert network_of("garbage") is None


# ---------------------------------------------------------------------------
# 8.2 freshness + merge
# ---------------------------------------------------------------------------

class TestFreshnessAndMerge:
    def test_stale_dropped_and_newest_kept(self):
        c = SightingCollector("s", NOW - timedelta(hours=48))
        c.add("8.8.8.8", 8333, NOW - timedelta(hours=49))
        c.add("8.8.8.8", 8333, NOW - timedelta(hours=5), user_agent="/Satoshi:27.0.0/")
        c.add("8.8.8.8", 8333, NOW - timedelta(hours=1), user_agent="/Satoshi:28.0.0/")
        out = c.sightings()
        assert c.report.stale == 1
        assert [(s.seen_at, s.user_agent) for s in out] == [(NOW - timedelta(hours=1), "/Satoshi:28.0.0/")]

    def test_env_window(self, monkeypatch):
        from src.peers.sightings import fresh_cutoff
        monkeypatch.setenv("PEER_FRESH_HOURS", "24")
        assert fresh_cutoff(NOW) == NOW - timedelta(hours=24)
        monkeypatch.setenv("PEER_FRESH_HOURS", "nonsense")
        assert fresh_cutoff(NOW) == NOW - timedelta(hours=48)

    def test_merge_keeps_one_per_source(self):
        a = Sighting("8.8.8.8", 8333, "ipv4", NOW - timedelta(hours=3), "x")
        b = Sighting("8.8.8.8", 8333, "ipv4", NOW - timedelta(hours=1), "x")
        c = Sighting("8.8.8.8", 8333, "ipv4", NOW - timedelta(hours=2), "y")
        out = merge([[a], [b, c]])
        assert {(s.source, s.seen_at) for s in out} == {("x", b.seen_at), ("y", c.seen_at)}

    def test_jsonl_round_trip(self, tmp_path):
        s = Sighting(ONION, 8333, "onion", NOW, "bitnodes", "/Satoshi:28.0.0/", 70016, "1033", 950000)
        path = tmp_path / "s.jsonl"
        write_jsonl(path, [s])
        assert list(read_jsonl(path)) == [s]


# ---------------------------------------------------------------------------
# alt-bitnodes adapter
# ---------------------------------------------------------------------------

class FakeAltClient:
    base_url = "https://example.invalid"

    def __init__(self, snapshots):
        self.snapshots = snapshots  # {ts: nodes}
        self.fetched = []

    def list_snapshots(self, since):
        return [(ts, f"/api/v1/snapshots/{ts}/") for ts in sorted(self.snapshots, reverse=True) if ts >= since]

    def fetch_snapshot(self, url):
        ts = int(url.strip("/").split("/")[-1])
        self.fetched.append(ts)
        return self.snapshots[ts]


def _ts(dt):
    return int((dt - datetime(1970, 1, 1)).total_seconds())


class TestAltBitnodesSightings:
    def test_newest_snapshot_and_overlay_kept(self):
        old, new = _ts(NOW - timedelta(hours=30)), _ts(NOW - timedelta(hours=2))
        client = FakeAltClient({
            old: {"8.8.8.8:8333": [70016, "/Satoshi:27.0.0/", 0, 1033]},
            new: {"8.8.8.8:8333": [70016, "/Satoshi:28.0.0/", 0, 1033],
                  f"{ONION}:8333": [70016, "/Satoshi:29.0.0/", 0, 1033],
                  "2a07:9a07:3::2:105:8333": [70016, "/Satoshi:29.0.0/", 0, 1033]},
        })
        report = SourceReport("alt-bitnodes")
        out = {(s.address, s.port): s for s in alt_bitnodes.collect_sightings(report, client=client, now=NOW)}
        assert out[("8.8.8.8", 8333)].seen_at == NOW - timedelta(hours=2)
        assert out[("8.8.8.8", 8333)].user_agent == "/Satoshi:28.0.0/"
        assert out[(ONION, 8333)].network == "onion"
        assert out[("2a07:9a07:3::2:105", 8333)].network == "ipv6"

    def test_cache_avoids_second_download(self):
        ts = _ts(NOW - timedelta(hours=1))
        client = FakeAltClient({ts: {"8.8.8.8:8333": [70016, "/Satoshi:28.0.0/", 0, 1033]}})
        alt_bitnodes.collect_sightings(SourceReport("a"), client=client, now=NOW)
        alt_bitnodes.collect_sightings(SourceReport("a"), client=client, now=NOW)
        assert client.fetched == [ts]


# ---------------------------------------------------------------------------
# 8.3 bitnod.es
# ---------------------------------------------------------------------------

HEADER = '"export_date","ip_address","port","country","isp","services","protocol_version","user_agent","block_height"\n'


def _csv_row(day, ip, port=8333, ua="/Satoshi:28.0.0/"):
    return f'"{day}","{ip}","{port}","X","Y","1033","70016","{ua}","950000"\n'


class FakeResp:
    def __init__(self, status, text=""):
        self.status_code = status
        self.text = text


class FakeHttp:
    def __init__(self, by_date):
        self.by_date = by_date  # {"YYYY-MM-DD": FakeResp}
        self.urls = []

    def get(self, url, timeout=None, headers=None):
        self.urls.append(url)
        for day, resp in self.by_date.items():
            if day in url:
                return resp
        return FakeResp(404)


class TestBitnodesCsv:
    def test_fallback_to_yesterday_and_freshness(self):
        body = (HEADER + _csv_row("2026-12-03", "8.8.8.8") + _csv_row("2026-10-01", "1.1.1.1")
                + _csv_row("2026-12-03", ONION) + _csv_row("2026-12-02", "9.9.9.9"))
        http = FakeHttp({"2026-12-03": FakeResp(200, body)})
        report = SourceReport("bitnodes")
        out = bitnodes_csv.collect_sightings(report, now=NOW, http=http, sleep=lambda s: None)
        addrs = {s.address for s in out}
        # 12-03 00:00 is 36 h old (fresh); 12-02 00:00 is 60 h old (stale)
        assert addrs == {"8.8.8.8", ONION}
        assert report.stale == 2
        assert "2026-12-03" in report.detail
        assert all(s.seen_at == datetime(2026, 12, 3) for s in out)

    def test_cached_date_not_downloaded_again(self):
        http = FakeHttp({"2026-12-04": FakeResp(200, HEADER + _csv_row("2026-12-04", "8.8.8.8"))})
        bitnodes_csv.collect_sightings(SourceReport("b"), now=NOW, http=http, sleep=lambda s: None)
        bitnodes_csv.collect_sightings(SourceReport("b"), now=NOW, http=http, sleep=lambda s: None)
        assert len(http.urls) == 1

    def test_old_cache_pruned(self):
        cdir = bitnodes_csv.cache_dir()
        cdir.mkdir(parents=True)
        (cdir / "2026-11-20.csv").write_text("x")
        assert bitnodes_csv.prune_cache(date(2026, 12, 4)) == 1

    def test_schema_mismatch(self):
        http = FakeHttp({"2026-12-04": FakeResp(200, '"ip","port"\n"8.8.8.8","8333"\n')})
        with pytest.raises(bitnodes_csv.SchemaMismatch):
            bitnodes_csv.collect_sightings(SourceReport("b"), now=NOW, http=http, sleep=lambda s: None)

    def test_disabled_flag(self, monkeypatch):
        monkeypatch.setenv("BITNODES_CSV_ENABLED", "false")
        assert bitnodes_csv.enabled() is False


# ---------------------------------------------------------------------------
# 8.4 peer-observer export
# ---------------------------------------------------------------------------

EXPORT_HEADER = "address,port,network,first_success,last_success,user_agent,protocol_version,services,start_height\n"


def _meta(generated, fmt=1):
    return json.dumps({"format": fmt, "site": "node01", "generated_at": _ts(generated), "rows": 1})


class FakeBody:
    def __init__(self, text):
        self._t = text.encode()

    def read(self):
        return self._t


class FakeS3:
    def __init__(self, objects):
        self.objects = objects  # {(bucket, key): text}

    def get_object(self, Bucket, Key):
        return {"Body": FakeBody(self.objects[(Bucket, Key)])}


class TestPeerObserver:
    def test_s3_two_sites(self, monkeypatch):
        monkeypatch.setenv("PEER_OBSERVER_S3_PREFIXES", "s3://bkt/node01/,s3://bkt/node02")
        row = f"8.8.8.8,8333,ipv4,{_ts(NOW - timedelta(hours=9))},{_ts(NOW - timedelta(hours=1))},/Satoshi:28.0.0/,70016,1033,950000\n"
        s3 = FakeS3({
            ("bkt", "node01/reachable.meta.json"): _meta(NOW - timedelta(minutes=20)),
            ("bkt", "node01/reachable.csv"): EXPORT_HEADER + row,
            ("bkt", "node02/reachable.meta.json"): _meta(NOW - timedelta(minutes=20), fmt=2),
            ("bkt", "node02/reachable.csv"): EXPORT_HEADER,
        })
        results = peer_observer.collect_sightings(now=NOW, s3=s3)
        by_source = {r.source: (r, s) for r, s in results}
        rep1, s1 = by_source["peer-observer:node01"]
        assert rep1.status == "ok"
        assert s1[0].seen_at == NOW - timedelta(hours=1)
        assert s1[0].user_agent == "/Satoshi:28.0.0/"
        rep2, s2 = by_source["peer-observer:node02"]
        assert rep2.status == "schema-mismatch"
        assert s2 == []

    def test_stale_export_yields_nothing(self, monkeypatch, tmp_path):
        peers = tmp_path / "po"
        peers.mkdir()
        (peers / "reachable.csv").write_text(EXPORT_HEADER)
        (peers / "reachable.meta.json").write_text(_meta(NOW - timedelta(days=3)))
        monkeypatch.setenv("PEER_OBSERVER_CONNECTIVITY_FILE", str(peers / "reachable.csv"))
        [(report, sightings)] = peer_observer.collect_sightings(now=NOW)
        assert report.status == "stale"
        assert sightings == []

    def test_unconfigured(self, monkeypatch):
        monkeypatch.delenv("PEER_OBSERVER_S3_PREFIXES", raising=False)
        monkeypatch.delenv("PEER_OBSERVER_CONNECTIVITY_FILE", raising=False)
        assert peer_observer.collect_sightings(now=NOW) == []


# ---------------------------------------------------------------------------
# 8.5 fetch + merge orchestration
# ---------------------------------------------------------------------------

def _stub_sources(monkeypatch, alt=None, bitnodes=None, alt_exc=None, bitnodes_exc=None):
    def alt_fn(report, now=None, hours=None):
        if alt_exc:
            raise alt_exc
        return alt or []

    def bn_fn(report, now=None, hours=None, **kw):
        if bitnodes_exc:
            raise bitnodes_exc
        return bitnodes or []

    monkeypatch.setattr(alt_bitnodes, "collect_sightings", alt_fn)
    monkeypatch.setattr(bitnodes_csv, "collect_sightings", bn_fn)
    monkeypatch.delenv("PEER_OBSERVER_S3_PREFIXES", raising=False)
    monkeypatch.delenv("PEER_OBSERVER_CONNECTIVITY_FILE", raising=False)
    monkeypatch.setattr(combined, "shodan_checks", lambda addrs: {})


class TestCombined:
    def test_one_source_down_still_writes(self, monkeypatch):
        s = Sighting("8.8.8.8", 8333, "ipv4", NOW, "alt-bitnodes")
        o = Sighting(ONION, 8333, "onion", NOW, "alt-bitnodes")
        _stub_sources(monkeypatch, alt=[s, o], bitnodes_exc=bitnodes_csv.FetchError("timeout"))
        code, summary = combined.run(now=NOW)
        assert code == 0
        statuses = {x["source"]: x["status"] for x in summary["sources"]}
        assert statuses == {"alt-bitnodes": "ok", "bitnodes": "failed", "peer-observer": "disabled"}
        cands = combined.candidates_path().read_text().splitlines()
        assert [c for c in cands if not c.startswith("#")] == ["8.8.8.8:8333"]  # overlay never sent
        assert len(list(read_jsonl(combined.sightings_path()))) == 2

    def test_all_down_exit_1_outputs_untouched(self, monkeypatch):
        path = combined.sightings_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("previous")
        _stub_sources(monkeypatch, alt_exc=RuntimeError("x"), bitnodes_exc=RuntimeError("y"))
        code, summary = combined.run(now=NOW)
        assert code == 1
        assert "error" in summary
        assert path.read_text() == "previous"

    def test_dedup_across_sources(self, monkeypatch):
        a = Sighting("8.8.8.8", 8333, "ipv4", NOW, "alt-bitnodes")
        b = Sighting("8.8.8.8", 8333, "ipv4", NOW - timedelta(hours=3), "bitnodes")
        _stub_sources(monkeypatch, alt=[a], bitnodes=[b])
        code, summary = combined.run(now=NOW)
        assert summary["addresses"] == 1
        assert summary["sightings"] == 2
        assert summary["shodan_candidates"] == 1

    def test_dry_run_writes_nothing(self, monkeypatch):
        _stub_sources(monkeypatch, alt=[Sighting("8.8.8.8", 8333, "ipv4", NOW, "alt-bitnodes")])
        combined.run(now=NOW, dry_run=True)
        assert not combined.sightings_path().exists()

    def test_candidate_order_and_recheck(self):
        s = [Sighting(ip, 8333, "ipv4", NOW, "x") for ip in ("8.8.8.8", "9.9.9.9", "1.1.1.1")]
        checks = {"9.9.9.9": NOW - timedelta(days=30),
                  "1.1.1.1": NOW - timedelta(days=2)}
        out = combined.select_candidates(s, NOW, checks=checks, recheck=7)
        assert out == ["8.8.8.8:8333", "9.9.9.9:8333"]  # never checked first; 1.1.1.1 too recent


# ---------------------------------------------------------------------------
# 8.6 sightings import
# ---------------------------------------------------------------------------

@pytest.fixture
def session(db_session):
    return db_session


def _imp(session, sightings, now=NOW):
    from src.db.sightings_import import import_sightings
    out = import_sightings(session, sightings, now=now)
    session.commit()
    session.expire_all()
    return out


def _node(session, ip):
    from src.db.models import Node
    return session.scalars(select(Node).where(Node.ip == ip)).one()


class TestSightingsImport:
    def test_onion_node_created_and_classified(self, session):
        s = Sighting(ONION, 8333, "onion", NOW - timedelta(hours=2), "bitnodes", "/Satoshi:0.20.1/")
        out = _imp(session, [s])
        n = _node(session, ONION)
        assert out["created"] == {"onion": 1}
        assert (n.network, n.user_agent, n.ip_numeric) == ("onion", "/Satoshi:0.20.1/", None)
        assert n.is_vulnerable is True
        assert n.risk_level in ("HIGH", "MEDIUM", "LOW")
        assert n.last_reachable_at == s.seen_at
        assert n.banner is None
        assert n.country_code is None
        assert "peer-sightings" in n.tags_json
        assert [x.source for x in n.sightings] == ["bitnodes"]

    def test_timestamps_never_move_back_and_last_seen_untouched(self, session):
        t = NOW - timedelta(hours=1)
        _imp(session, [Sighting("8.8.8.8", 8333, "ipv4", t, "alt-bitnodes", "/Satoshi:28.0.0/")])
        before = _node(session, "8.8.8.8").last_seen
        _imp(session, [Sighting("8.8.8.8", 8333, "ipv4", t - timedelta(hours=1), "alt-bitnodes")],
             now=NOW + timedelta(hours=5))
        n = _node(session, "8.8.8.8")
        assert n.last_reachable_at == t
        assert n.sightings[0].last_seen == t
        assert n.last_seen == before

    def test_fresh_handshake_beats_old_banner(self, session):
        from src.db.models import Node
        session.add(Node(ip="8.8.4.4", port=8333, network="ipv4", user_agent="/Satoshi:25.0.0/",
                         banner="Version: 70016\nUser-Agent: /Satoshi:25.0.0/",
                         shodan_checked_at=NOW - timedelta(days=20),
                         first_seen=NOW - timedelta(days=20), last_seen=NOW - timedelta(days=20)))
        session.commit()
        out = _imp(session, [Sighting("8.8.4.4", 8333, "ipv4", NOW - timedelta(hours=3),
                                      "alt-bitnodes", "/Satoshi:28.1.0/")])
        n = _node(session, "8.8.4.4")
        assert out["user_agent_changed"] == 1
        assert n.user_agent == "/Satoshi:28.1.0/"
        assert n.last_seen == NOW - timedelta(days=20)

    def test_old_sighting_does_not_override_newer_shodan(self, session):
        from src.db.models import Node
        session.add(Node(ip="8.8.4.4", port=8333, network="ipv4", user_agent="/Satoshi:29.0.0/",
                         banner="x", shodan_checked_at=NOW, first_seen=NOW, last_seen=NOW))
        session.commit()
        _imp(session, [Sighting("8.8.4.4", 8333, "ipv4", NOW - timedelta(hours=3),
                                "bitnodes", "/Satoshi:27.0.0/")])
        assert _node(session, "8.8.4.4").user_agent == "/Satoshi:29.0.0/"

    def test_idempotent(self, session):
        s = [Sighting("8.8.8.8", 8333, "ipv4", NOW, "alt-bitnodes", "/Satoshi:28.0.0/"),
             Sighting("8.8.8.8", 8333, "ipv4", NOW, "bitnodes", "/Satoshi:28.0.0/")]
        _imp(session, s)
        again = _imp(session, s)
        assert again["created"] == {}
        assert again["updated"] == {}
        assert again["sightings_new"] == 0
        assert again["sightings_updated"] == 0

    def test_dry_run_writes_nothing(self, session):
        from src.db.models import Node
        from src.db.sightings_import import import_sightings
        # now=NOW: without it the freshness cutoff uses the wall clock and the
        # sighting at NOW goes stale 48h later (time-bomb test).
        out = import_sightings(session, [Sighting("8.8.8.8", 8333, "ipv4", NOW, "x")],
                               now=NOW, dry_run=True)
        session.rollback()
        assert out["created"] == {"ipv4": 1}
        assert session.scalars(select(Node)).all() == []


# ---------------------------------------------------------------------------
# 8.7 Shodan bookkeeping
# ---------------------------------------------------------------------------

class TestShodanBookkeeping:
    def test_lookups_stamp_misses_without_moving_last_seen(self, session):
        from src.db.importer import import_dump
        from src.db.models import Node
        session.add(Node(ip="5.6.7.8", port=8333, network="ipv4",
                         first_seen=NOW - timedelta(days=9), last_seen=NOW - timedelta(days=9)))
        session.commit()
        import_dump({"nodes": [], "lookups": [{"ip": "5.6.7.8", "at": "2026-12-04T10:00:00"}]}, session)
        session.commit()
        session.expire_all()
        n = _node(session, "5.6.7.8")
        assert n.shodan_checked_at == datetime(2026, 12, 4, 10, 0, 0)
        assert n.last_seen == NOW - timedelta(days=9)

    def test_shodan_import_keeps_fresher_p2p_user_agent(self, session):
        from src.db.importer import import_dump
        from src.db.models import Node
        session.add(Node(ip="8.8.8.8", port=8333, network="ipv4", user_agent="/Satoshi:28.1.0/",
                         last_reachable_at=NOW - timedelta(hours=2),
                         first_seen=NOW, last_seen=NOW))
        session.commit()
        import_dump([{"ip": "8.8.8.8", "port": 8333, "product": "/Satoshi:25.0.0/",
                      "banner": "", "timestamp_shodan": "2026-11-10T08:00:00.000000"}], session)
        session.commit()
        session.expire_all()
        assert _node(session, "8.8.8.8").user_agent == "/Satoshi:28.1.0/"

    def test_import_sets_network(self, session):
        from src.db.importer import import_dump
        import_dump([{"ip": "2606:4700::1111", "port": 8333, "product": "/Satoshi:28.0.0/"}], session)
        session.commit()
        assert _node(session, "2606:4700::1111").network == "ipv6"


# ---------------------------------------------------------------------------
# 8.8 overlay networks never enriched
# ---------------------------------------------------------------------------

class TestOverlayNeverEnriched:
    def test_reputation_candidates_skip_overlay(self, session):
        from src.db.models import Node
        from src.db.repositories import ReputationRepository
        session.add_all([
            Node(ip=ONION, port=8333, network="onion", risk_level="HIGH", first_seen=NOW, last_seen=NOW),
            Node(ip="8.8.8.8", port=8333, network="ipv4", risk_level="LOW", first_seen=NOW, last_seen=NOW),
        ])
        session.commit()
        cands = ReputationRepository(session).candidates(None, 7, ["blocklists"])
        assert [ip for ip, _ in cands] == ["8.8.8.8"]

    def test_enrich_guard_drops_overlay(self, session):
        from src.enrichers.service import _enrich

        class Spy:
            name = "blocklists"
            seen = []

            def available(self):
                return True

            def enrich(self, ips):
                Spy.seen.extend(ips)
                return {ip: {"status": "ok"} for ip in ips}

        stats = {"sources": {"blocklists": {"ok": 0, "error": 0}}, "ips_processed": 0}
        _enrich(session, [ONION, "8.8.8.8"], [Spy()], None, stats)
        assert Spy.seen == ["8.8.8.8"]

    def test_geo_skips_overlay(self, session):
        from src.db.geo_enrichment import enrich_nodes_geo
        from src.db.models import Node
        session.add_all([
            Node(ip=ONION, port=8333, network="onion", first_seen=NOW, last_seen=NOW),
            Node(ip="8.8.8.8", port=8333, network="ipv4", first_seen=NOW, last_seen=NOW),
        ])
        session.commit()
        looked = []

        class Geo:
            def lookup(self, ip):
                looked.append(ip)
                return None

        enrich_nodes_geo(session, Geo())
        assert looked == ["8.8.8.8"]


# ---------------------------------------------------------------------------
# migration path for pre-011 SQLite DBs
# ---------------------------------------------------------------------------

def test_migrate_schema_adds_columns_and_backfills(tmp_path, monkeypatch):
    import sqlite3
    from src.db import connection
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.executescript(
        "CREATE TABLE nodes (id INTEGER PRIMARY KEY, ip VARCHAR(45) NOT NULL, port INTEGER NOT NULL,"
        " is_example BOOLEAN NOT NULL DEFAULT 0);"
        "INSERT INTO nodes (ip, port) VALUES ('8.8.8.8', 8333), ('2606:4700::1111', 8333);"
    )
    con.commit()
    con.close()
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db}")
    connection.close_db()
    try:
        from sqlalchemy import create_engine, inspect, text
        engine = create_engine(f"sqlite:///{db}")
        with engine.begin() as conn:
            connection._migrate_schema(conn)
            cols = {c["name"] for c in inspect(conn).get_columns("nodes")}
            nets = dict(conn.execute(text("SELECT ip, network FROM nodes")).fetchall())
        assert {"network", "last_reachable_at", "shodan_checked_at"} <= cols
        assert nets == {"8.8.8.8": "ipv4", "2606:4700::1111": "ipv6"}
        engine.dispose()
    finally:
        connection.close_db()


# ---------------------------------------------------------------------------
# /code-review fixes on PR 41
# ---------------------------------------------------------------------------

class TestReviewFixes:
    def test_long_user_agent_clipped(self):
        c = SightingCollector("s", NOW - timedelta(hours=48))
        c.add("8.8.8.8", 8333, NOW, user_agent="/" + "x" * 300 + "/")
        assert len(c.sightings()[0].user_agent) == 255

    def test_source_name_too_long_rejected(self):
        with pytest.raises(ValueError):
            SightingCollector("x" * 41, NOW)

    def test_site_name_length_and_duplicates(self, monkeypatch):
        monkeypatch.delenv("PEER_OBSERVER_CONNECTIVITY_FILE", raising=False)
        monkeypatch.setenv("PEER_OBSERVER_S3_PREFIXES", "s3://a/node01/,s3://b/node01/")
        with pytest.raises(ValueError, match="duplicate"):
            peer_observer.configured_sites()
        monkeypatch.setenv("PEER_OBSERVER_S3_PREFIXES", "s3://a/" + "n" * 30 + "/")
        with pytest.raises(ValueError, match="longer"):
            peer_observer.configured_sites()

    def test_recent_lookup_of_old_banner_does_not_block_fresh_handshake(self, session):
        from src.db.models import Node
        session.add(Node(ip="8.8.4.4", port=8333, network="ipv4", user_agent="/Satoshi:25.0.0/",
                         banner="x", banner_seen_at=NOW - timedelta(days=21),
                         shodan_checked_at=NOW - timedelta(hours=1),
                         first_seen=NOW, last_seen=NOW))
        session.commit()
        _imp(session, [Sighting("8.8.4.4", 8333, "ipv4", NOW - timedelta(hours=5),
                                "bitnodes", "/Satoshi:28.1.0/")])
        assert _node(session, "8.8.4.4").user_agent == "/Satoshi:28.1.0/"

    def test_sighting_created_node_takes_sighting_times(self, session):
        t1, t2 = NOW - timedelta(hours=20), NOW - timedelta(hours=2)
        _imp(session, [Sighting("8.8.8.8", 8333, "ipv4", t1, "bitnodes"),
                       Sighting("8.8.8.8", 8333, "ipv4", t2, "alt-bitnodes")],
             now=NOW + timedelta(hours=3))
        n = _node(session, "8.8.8.8")
        assert n.first_seen == t1
        assert n.last_seen == t2

    def test_import_records_banner_time_and_derives_p2p_version(self, session):
        from src.db.importer import import_dump
        from src.db.models import Node
        session.add(Node(ip="8.8.8.8", port=8333, network="ipv4", user_agent="/Satoshi:28.1.0/",
                         version="70016", last_reachable_at=NOW - timedelta(hours=2),
                         first_seen=NOW, last_seen=NOW))
        session.commit()
        import_dump([{"ip": "8.8.8.8", "port": 8333, "product": "/Satoshi:25.0.0/",
                      "version": "0.21.0", "banner": "Version: 70015",
                      "timestamp_shodan": "2026-11-10T08:00:00.000000"}], session)
        session.commit()
        session.expire_all()
        n = _node(session, "8.8.8.8")
        assert n.user_agent == "/Satoshi:28.1.0/"
        assert n.version == "28.1.0"  # from the winning user-agent, not Shodan's 0.21.0
        assert n.banner_seen_at == datetime(2026, 11, 10, 8, 0, 0)

    def test_negative_hours_rejected(self, monkeypatch):
        _stub_sources(monkeypatch, alt=[Sighting("8.8.8.8", 8333, "ipv4", NOW, "alt-bitnodes")])
        with pytest.raises(ValueError):
            combined.run(now=NOW, hours=-5)
        assert not combined.sightings_path().exists()


# ---------------------------------------------------------------------------
# CodeRabbit + Kimi review fixes on PR 41
# ---------------------------------------------------------------------------

class TestSecondReview:
    def test_duplicate_rows_collapse(self, session):
        s = Sighting("8.8.8.8", 8333, "ipv4", NOW - timedelta(hours=2), "bitnodes", "/Satoshi:27.0.0/")
        s2 = Sighting("8.8.8.8", 8333, "ipv4", NOW - timedelta(hours=1), "bitnodes", "/Satoshi:28.0.0/")
        out = _imp(session, [s, s2, s])
        n = _node(session, "8.8.8.8")
        assert out["sightings_new"] == 1
        assert n.sightings[0].last_seen == s2.seen_at

    def test_network_recomputed_and_stale_rows_dropped(self, session):
        bad = Sighting(ONION, 8333, "ipv4", NOW - timedelta(hours=1), "x")
        old = Sighting("9.9.9.9", 8333, "ipv4", NOW - timedelta(days=7), "x")
        out = _imp(session, [bad, old])
        assert _node(session, ONION).network == "onion"
        assert out["rejected"] == {"stale": 1}

    def test_older_user_agent_never_replaces_newer_handshake(self, session):
        _imp(session, [Sighting("8.8.8.8", 8333, "ipv4", NOW - timedelta(hours=1), "a", "/Satoshi:28.0.0/")])
        _imp(session, [Sighting("8.8.8.8", 8333, "ipv4", NOW - timedelta(hours=3), "b", "/Satoshi:25.0.0/")])
        n = _node(session, "8.8.8.8")
        assert n.user_agent == "/Satoshi:28.0.0/"
        assert n.version == "28.0.0"

    def test_created_node_gets_version_from_user_agent(self, session):
        _imp(session, [Sighting(ONION, 8333, "onion", NOW, "bitnodes", "/Satoshi:28.1.0/")])
        assert _node(session, ONION).version == "28.1.0"

    def test_shodan_checked_at_and_banner_time_never_move_back(self, session):
        from src.db.importer import import_dump
        from src.db.models import Node
        session.add(Node(ip="5.6.7.8", port=8333, network="ipv4", banner="x",
                         shodan_checked_at=datetime(2026, 12, 4), banner_seen_at=datetime(2026, 11, 30),
                         first_seen=NOW, last_seen=NOW))
        session.commit()
        import_dump({"nodes": [{"ip": "5.6.7.8", "port": 8333, "banner": "y",
                                "timestamp_shodan": "2026-10-01T00:00:00"}],
                     "lookups": [{"ip": "5.6.7.8", "at": "2026-12-01T00:00:00"}]}, session)
        session.commit()
        session.expire_all()
        n = _node(session, "5.6.7.8")
        assert n.shodan_checked_at == datetime(2026, 12, 4)
        assert n.banner_seen_at == datetime(2026, 11, 30)

    def test_lookups_only_dump_records_scan(self, session):
        from src.db.importer import import_dump
        from src.db.models import Scan
        import_dump({"nodes": [], "lookups": [{"ip": "5.6.7.8", "at": "2026-12-04T10:00:00"}]},
                    session, source_name="nodes_x.json")
        session.commit()
        assert session.scalars(select(Scan)).one().queries_executed == "json-import:nodes_x.json"

    def test_candidates_per_ip_and_db_failure(self, monkeypatch):
        s = [Sighting("8.8.8.8", 8333, "ipv4", NOW, "x"), Sighting("8.8.8.8", 18333, "ipv4", NOW, "x")]
        # a recent check of the IP covers its new port too
        assert combined.select_candidates(s, NOW, checks={"8.8.8.8": NOW - timedelta(days=1)}, recheck=7) == []
        monkeypatch.setattr(combined, "shodan_checks", lambda addrs: None)
        assert combined.select_candidates(s, NOW) is None

    def test_no_fresh_sightings_keeps_previous_outputs(self, monkeypatch):
        path = combined.sightings_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("previous")
        _stub_sources(monkeypatch, alt=[], bitnodes=[])
        code, summary = combined.run(now=NOW)
        assert code == 1
        assert path.read_text() == "previous"
        status = json.loads(combined.fetch_status_path().read_text())
        assert status["alt-bitnodes"]["last_success"] == "2026-12-04T12:00:00"

    def test_alt_bitnodes_empty_window_is_failure(self):
        client = FakeAltClient({})
        with pytest.raises(alt_bitnodes.FetchError):
            alt_bitnodes.collect_sightings(SourceReport("a"), client=client, now=NOW)

    def test_local_site_name_reserved_and_s3_failure_isolated(self, monkeypatch, tmp_path):
        monkeypatch.setenv("PEER_OBSERVER_S3_PREFIXES", "s3://a/local/")
        with pytest.raises(ValueError, match="reserved"):
            peer_observer.configured_sites()
        po = tmp_path / "po"
        po.mkdir()
        row = f"8.8.8.8,8333,ipv4,1,{_ts(NOW - timedelta(hours=1))},/Satoshi:28.0.0/,70016,1033,1\n"
        (po / "reachable.csv").write_text(EXPORT_HEADER + row)
        monkeypatch.setenv("PEER_OBSERVER_S3_PREFIXES", "s3://a/node01/")
        monkeypatch.setenv("PEER_OBSERVER_CONNECTIVITY_FILE", str(po / "reachable.csv"))

        def broken():
            raise RuntimeError("no boto3")

        monkeypatch.setattr(peer_observer, "_s3_client", broken)
        by_source = {r.source: (r, s) for r, s in peer_observer.collect_sightings(now=NOW)}
        assert by_source["peer-observer:node01"][0].status == "failed"
        assert by_source["peer-observer:local"][0].status == "ok"
        assert len(by_source["peer-observer:local"][1]) == 1

    def test_out_of_range_timestamp_is_a_bad_row(self, monkeypatch, tmp_path):
        po = tmp_path / "po"
        po.mkdir()
        good = f"8.8.8.8,8333,ipv4,1,{_ts(NOW - timedelta(hours=1))},,70016,1033,1\n"
        (po / "reachable.csv").write_text(EXPORT_HEADER + good + "9.9.9.9,8333,ipv4,1,99999999999999999,,1,1,1\n")
        monkeypatch.delenv("PEER_OBSERVER_S3_PREFIXES", raising=False)
        monkeypatch.setenv("PEER_OBSERVER_CONNECTIVITY_FILE", str(po / "reachable.csv"))
        [(report, sightings)] = peer_observer.collect_sightings(now=NOW)
        assert report.status == "ok"
        assert len(sightings) == 1
        assert report.rejected["bad_time"] == 1

    def test_tor_classifier_knows_onion_network(self):
        from src.risk.classifier import assess
        a = assess(geo_country_code=None, tags_json=None, hostname=None, network="onion")
        assert "tor" in [f.name for f in a.flags]


class TestThirdReview:
    def test_older_banner_capture_keeps_stored_banner_and_identity(self, session):
        from src.db.importer import import_dump
        from src.db.models import Node
        session.add(Node(ip="5.6.7.8", port=8333, network="ipv4", banner="new banner",
                         user_agent="/Satoshi:28.0.0/", version="28.0.0",
                         banner_seen_at=datetime(2026, 12, 4), first_seen=NOW, last_seen=NOW))
        session.commit()
        import_dump([{"ip": "5.6.7.8", "port": 8333, "banner": "old banner",
                      "product": "/Satoshi:25.0.0/", "version": "25.0.0",
                      "timestamp_shodan": "2026-12-01T00:00:00"}], session)
        session.commit()
        session.expire_all()
        n = _node(session, "5.6.7.8")
        assert (n.banner, n.user_agent, n.version) == ("new banner", "/Satoshi:28.0.0/", "28.0.0")
        assert n.banner_seen_at == datetime(2026, 12, 4)

    def test_hand_edited_file_with_oversized_fields(self, session):
        long_src = Sighting("8.8.8.8", 8333, "ipv4", NOW, "s" * 41, "/Satoshi:28.0.0/")
        long_ua = Sighting("9.9.9.9", 8333, "ipv4", NOW, "ok", "/" + "x" * 300 + "/")
        out = _imp(session, [long_src, long_ua])
        assert out["rejected"] == {"bad_source": 1}
        assert len(_node(session, "9.9.9.9").user_agent) == 255
