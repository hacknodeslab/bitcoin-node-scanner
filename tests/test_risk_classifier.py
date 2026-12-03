"""Unit tests for src/risk/classifier.py (openspec add-risk-classification)."""

from src.risk.classifier import DEFAULT_WEIGHTS, assess


def test_clean_node():
    a = assess(geo_country_code="US", tags_json=None, hostname=None)
    assert a.score == 0
    assert a.flags == []
    assert a.updated_at


def test_jurisdiction_flag_is_high_confidence_and_not_entity_designation():
    a = assess(geo_country_code="IR", tags_json=None, hostname=None)
    assert [f.name for f in a.flags] == ["high_risk_jurisdiction"]
    assert a.flags[0].confidence == "high"
    assert "geography" in a.flags[0].detail
    assert a.details["jurisdiction"] == "IR"
    assert a.score == DEFAULT_WEIGHTS["high_risk_jurisdiction"]


def test_blocklisted_flag():
    a = assess(
        geo_country_code="US", tags_json=None, hostname=None,
        blocklists=["spamhaus_drop"],
    )
    assert [f.name for f in a.flags] == ["blocklisted"]
    assert a.flags[0].confidence == "high"
    assert a.score == DEFAULT_WEIGHTS["blocklisted"]


def test_abuse_reported_is_medium_and_scales_with_score():
    a = assess(
        geo_country_code=None, tags_json=None, hostname=None,
        abuse_confidence_score=80,
    )
    assert [f.name for f in a.flags] == ["abuse_reported"]
    assert a.flags[0].confidence == "medium"
    assert a.score == round(DEFAULT_WEIGHTS["abuse_reported"] * 80 / 100)


def test_abuse_below_threshold_no_flag():
    a = assess(
        geo_country_code=None, tags_json=None, hostname=None,
        abuse_confidence_score=10,
    )
    assert a.score == 0


def test_tor_flag_from_tags_and_onion():
    a = assess(geo_country_code=None, tags_json='["tor"]', hostname=None)
    assert [f.name for f in a.flags] == ["tor"]
    assert a.score == DEFAULT_WEIGHTS["tor"]

    a2 = assess(geo_country_code=None, tags_json=None, hostname="abc.onion")
    assert [f.name for f in a2.flags] == ["tor"]


def test_tor_flag_matches_uppercase_onion_hostname():
    # The API filter matches case-insensitively (SQLite LIKE); the classifier
    # must agree.
    a = assess(geo_country_code=None, tags_json=None, hostname="ABC.ONION")
    assert [f.name for f in a.flags] == ["tor"]


def test_score_capped_at_100(monkeypatch):
    monkeypatch.setenv("RISK_WEIGHT_BLOCKLISTED", "90")
    a = assess(
        geo_country_code="IR", tags_json='["tor"]', hostname=None,
        abuse_confidence_score=100, blocklists=["x"],
    )
    assert a.score <= 100


def test_weight_env_override(monkeypatch):
    monkeypatch.setenv("RISK_WEIGHT_TOR", "50")
    a = assess(geo_country_code=None, tags_json='["tor"]', hostname=None)
    assert a.score == 50


def test_jurisdiction_env_override(monkeypatch):
    monkeypatch.setenv("RISK_JURISDICTION_LIST", "IR,KP")
    assert assess(geo_country_code="CU", tags_json=None, hostname=None).score == 0
    assert (
        assess(geo_country_code="KP", tags_json=None, hostname=None).score
        == DEFAULT_WEIGHTS["high_risk_jurisdiction"]
    )


def test_explicit_params_bypass_env(monkeypatch):
    monkeypatch.setenv("RISK_JURISDICTION_LIST", "IR")
    a = assess(
        geo_country_code="CU", tags_json=None, hostname=None,
        jurisdictions=["CU"], weights={"blocklisted": 0, "high_risk_jurisdiction": 25,
                                       "abuse_reported": 25, "tor": 0},
        abuse_threshold=50,
    )
    assert a.score == 25


def test_invalid_weight_env_falls_back_to_default(monkeypatch, caplog):
    monkeypatch.setenv("RISK_WEIGHT_TOR", "abc")
    a = assess(geo_country_code=None, tags_json='["tor"]', hostname=None)
    assert a.score == DEFAULT_WEIGHTS["tor"]


def test_negative_weight_clamped_to_zero(monkeypatch):
    monkeypatch.setenv("RISK_WEIGHT_TOR", "-10")
    a = assess(geo_country_code=None, tags_json='["tor"]', hostname=None)
    assert a.score == 0
