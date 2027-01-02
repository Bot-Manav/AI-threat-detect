"""End-to-end tests for preprocessing, ensemble inference, SQLite triage, and Flask security."""
from __future__ import annotations

import io
from pathlib import Path

import pandas as pd
import pytest

from src.deploy import create_app
from src.features import NSL_KDD_FEATURES, SCENARIO_PRESETS
from src.predict import get_engine
from src.preprocess import normalize_input_df


def test_normalize_handles_missing_and_unseen_values() -> None:
    df = normalize_input_df({
        "protocol_type": "sctp",
        "service": "custom_app_xyz",
        "flag": "UNKNOWN_FLAG",
        "src_bytes": -50,
        "duration": "not_a_number",
    })
    assert list(df.columns) == NSL_KDD_FEATURES
    assert df.loc[0, "src_bytes"] == 0
    assert df.loc[0, "duration"] == 0
    assert df.loc[0, "protocol_type"] == "sctp"


def test_engine_predictions_on_scenario_presets() -> None:
    engine = get_engine()

    normal_res = engine.predict_one(SCENARIO_PRESETS["normal_https"]["payload"])
    assert normal_res["prediction"] == 0
    assert normal_res["attack_category"] == "Normal"
    assert len(normal_res["top_factors"]) > 0

    for threat_key in ("dos_syn_flood", "probe_portsweep", "r2l_bruteforce", "u2r_privesc"):
        res = engine.predict_one(SCENARIO_PRESETS[threat_key]["payload"])
        assert res["prediction"] == 1, f"Expected threat for preset {threat_key}, got {res}"
        assert res["risk_score"] >= 40.0
        assert len(res["top_factors"]) > 0


def test_engine_batch_scoring_prioritizes_risk() -> None:
    engine = get_engine()
    rows = [
        SCENARIO_PRESETS["normal_https"]["payload"],
        SCENARIO_PRESETS["dos_syn_flood"]["payload"],
        SCENARIO_PRESETS["probe_portsweep"]["payload"],
    ]
    res = engine.predict_batch(pd.DataFrame(rows))
    assert res["total_flows"] == 3
    assert res["threats_detected"] >= 2
    scores = [f["risk_score"] for f in res["flows"]]
    assert scores == sorted(scores, reverse=True)


@pytest.fixture()
def client(tmp_path: Path):
    db_file = tmp_path / "test_soc.db"
    app = create_app(db_path=db_file, engine=get_engine(), rate_limit_per_min=5)
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_pages_render_with_security_headers(client) -> None:
    for route in ("/", "/flow", "/traffic", "/requests", "/help", "/history", "/analytics", "/explanation", "/health"):
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed with {resp.status_code}"
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in resp.headers


def test_predict_persist_triage_and_rate_limit(client) -> None:
    csrf = {"X-Requested-With": "soc-dashboard"}

    # Missing CSRF rejected cleanly (Bug #12 fix)
    assert client.post("/api/v1/predict", json=SCENARIO_PRESETS["dos_syn_flood"]["payload"]).status_code == 403

    # Invalid JSON rejected cleanly
    bad = client.post("/api/v1/predict", data="not-json", content_type="application/json", headers=csrf)
    assert bad.status_code == 400

    # Valid threat prediction persisted & triageable
    resp = client.post("/api/v1/predict", json=SCENARIO_PRESETS["dos_syn_flood"]["payload"], headers=csrf)
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["success"] is True
    assert body["prediction"] == [1]
    alert_id = body["alert_id"]

    # Explanation page for specific alert loads and issues a per-session CSRF token
    exp_resp = client.get(f"/explanation/{alert_id}")
    assert exp_resp.status_code == 200
    assert b"TreeSHAP" in exp_resp.data
    import re
    m = re.search(rb'<meta name="csrf-token" content="([^"]+)"', exp_resp.data)
    assert m, "csrf-token meta tag missing"
    sess_csrf = {"X-CSRF-Token": m.group(1).decode("ascii")}

    # Triage status update + delete require real session CSRF token once session is active (Bug #12 fix)
    assert client.patch(f"/api/v1/alerts/{alert_id}", json={"status": "investigating"}).status_code == 403
    assert client.patch(f"/api/v1/alerts/{alert_id}", json={"status": "investigating"}, headers=csrf).status_code == 403
    assert client.delete(f"/api/v1/alerts/{alert_id}").status_code == 403

    patch_resp = client.patch(f"/api/v1/alerts/{alert_id}", json={"status": "investigating"}, headers=sess_csrf)
    assert patch_resp.status_code == 200
    assert patch_resp.get_json()["status"] == "investigating"

    del_resp = client.delete(f"/api/v1/alerts/{alert_id}", headers=sess_csrf)
    assert del_resp.status_code == 200

    # Batch CSV upload
    df = pd.DataFrame([
        SCENARIO_PRESETS["normal_https"]["payload"],
        SCENARIO_PRESETS["probe_portsweep"]["payload"],
    ])
    csv_bytes = df.to_csv(index=False).encode("utf-8")
    assert client.post(
        "/api/v1/predict/batch",
        data={"file": (io.BytesIO(csv_bytes), "sample_flows.csv")},
        content_type="multipart/form-data",
    ).status_code == 403
    batch_resp = client.post(
        "/api/v1/predict/batch",
        data={"file": (io.BytesIO(csv_bytes), "sample_flows.csv")},
        content_type="multipart/form-data",
        headers=sess_csrf,
    )
    assert batch_resp.status_code == 200
    batch_json = batch_resp.get_json()
    assert batch_json["summary"]["total_flows"] == 2
    assert batch_json["summary"]["threats_detected"] >= 1

    # Exceed rate limit (limit=5, we made 2 single + 1 batch = 3; 2 more -> 200, 6th -> 429 + Retry-After)
    for _ in range(2):
        assert client.post("/api/v1/predict", json=SCENARIO_PRESETS["normal_https"]["payload"], headers=sess_csrf).status_code == 200
    over = client.post("/api/v1/predict", json=SCENARIO_PRESETS["normal_https"]["payload"], headers=sess_csrf)
    assert over.status_code == 429
    assert "Retry-After" in over.headers
