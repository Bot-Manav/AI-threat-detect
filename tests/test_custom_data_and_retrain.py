"""Tests for analyst custom training data ingestion, validation, scoring, and background retraining."""
from __future__ import annotations

import dataclasses
import io
import json
import time
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pytest

from src.config import settings
from src.deploy import create_app
from src.predict import get_engine
from src.web import custom_data as cd
from src.web import datasets, detector, train_web

CSRF = {"X-Requested-With": "soc-dashboard"}


@pytest.fixture()
def isolated_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "data"
    model_dir = tmp_path / "models"
    data_dir.mkdir()
    model_dir.mkdir()
    patched = dataclasses.replace(settings, data_dir=data_dir, model_dir=model_dir)
    for mod in (cd, datasets, train_web, detector):
        monkeypatch.setattr(mod, "settings", patched)
    # Reset singleton retrain manager so tests are independent
    monkeypatch.setattr(cd, "_RETRAIN_MANAGER", cd.RetrainManager())
    return data_dir, model_dir


@pytest.fixture()
def client(tmp_path: Path, isolated_data_dir):
    db_file = tmp_path / "test_custom.db"
    app = create_app(db_path=db_file, engine=get_engine(), rate_limit_per_min=100)
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_data_page_renders_with_security_headers(client) -> None:
    resp = client.get("/data")
    assert resp.status_code == 200
    assert b"Analyst data" in resp.data
    assert b"Re-train" in resp.data
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "Content-Security-Policy" in resp.headers


def test_custom_data_crud_dedup_and_persistence(client, isolated_data_dir) -> None:
    data_dir, _ = isolated_data_dir
    # Missing CSRF rejected
    assert client.post("/api/v1/web/custom-data", json={"label": 1, "url": "/test?a=1"}).status_code == 403

    # Add single malicious sample
    r1 = client.post(
        "/api/v1/web/custom-data",
        json={
            "mode": "single",
            "label": 1,
            "family": "sqli",
            "method": "GET",
            "url": "/items?id=1' OR '1'='1",
            "note": "collected in staging",
        },
        headers=CSRF,
    )
    assert r1.status_code == 200
    j1 = r1.get_json()
    assert j1["success"] is True and j1["added"] == 1 and j1["duplicates"] == 0
    entry_id = j1["entries"][0]["id"]

    # File lives under data/web/analyst_custom/analyst_data.jsonl
    p = data_dir / "web" / "analyst_custom" / "analyst_data.jsonl"
    assert p.exists()
    rows = [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(rows) == 1 and rows[0]["family"] == "sqli"

    # Duplicate ignored cleanly
    r_dup = client.post(
        "/api/v1/web/custom-data",
        json={"mode": "single", "label": 1, "family": "sqli", "method": "GET", "url": "/items?id=1' OR '1'='1"},
        headers=CSRF,
    )
    assert r_dup.status_code == 200
    assert r_dup.get_json()["added"] == 0 and r_dup.get_json()["duplicates"] == 1

    # Add benign sample (family forced to normal)
    r2 = client.post(
        "/api/v1/web/custom-data",
        json={"mode": "single", "label": 0, "family": "sqli", "method": "GET", "url": "/about?ref=home"},
        headers=CSRF,
    )
    assert r2.status_code == 200
    assert r2.get_json()["entries"][0]["family"] == "normal"

    # Filter & search
    g_mal = client.get("/api/v1/web/custom-data?label=1&q=staging").get_json()
    assert g_mal["total"] == 2 and g_mal["total_filtered"] == 1

    # Export downloads JSONL
    exp = client.get("/api/v1/web/custom-data/export")
    assert exp.status_code == 200
    assert "attachment" in exp.headers.get("Content-Disposition", "")
    assert len(exp.data.decode("utf-8").strip().splitlines()) == 2

    # Score runs active detector
    sc = client.post("/api/v1/web/custom-data/score", json={"limit": 50}, headers=CSRF)
    assert sc.status_code == 200
    sj = sc.get_json()
    assert sj["success"] is True and sj["total_scored"] == 2

    # Delete rejects bad IDs (no traversal)
    assert client.delete("/api/v1/web/custom-data/not-a-hex-id", headers=CSRF).status_code == 400
    d_ok = client.delete(f"/api/v1/web/custom-data/{entry_id}", headers=CSRF)
    assert d_ok.status_code == 200 and d_ok.get_json()["stats"]["total"] == 1


def test_custom_data_validation_rejects_bad_inputs(client) -> None:
    assert client.post("/api/v1/web/custom-data", json={"label": 5, "url": "/x"}, headers=CSRF).status_code == 400
    assert client.post("/api/v1/web/custom-data", json={"label": 1, "family": "bogus", "url": "/x"}, headers=CSRF).status_code == 400
    assert client.post("/api/v1/web/custom-data", json={"label": 1, "method": "HACK", "url": "/x"}, headers=CSRF).status_code == 400
    assert client.post("/api/v1/web/custom-data", json={"label": 1, "url": ""}, headers=CSRF).status_code == 400


def test_bulk_paste_and_file_upload(client) -> None:
    bulk = "\n".join([
        "# comment line",
        "",
        "/search?q=benign-alpha",
        '198.51.100.7 - - [12/May/2026:10:00:00 +0000] "GET /products?id=99 HTTP/1.1" 200 1234 "-" "curl/8.0"',
        json.dumps({"url": "/api/v1/health", "label": 0, "family": "normal", "note": "jsonl row"}),
    ])
    rb = client.post(
        "/api/v1/web/custom-data",
        json={"mode": "bulk", "label": 1, "family": "anomalous", "format": "auto", "text": bulk},
        headers=CSRF,
    )
    assert rb.status_code == 200
    assert rb.get_json()["added"] == 3

    # Upload rejects disallowed extension
    bad_up = client.post(
        "/api/v1/web/custom-data/upload",
        data={"file": (io.BytesIO(b"hello"), "evil.exe"), "label": "1"},
        content_type="multipart/form-data",
        headers=CSRF,
    )
    assert bad_up.status_code == 400

    # Upload accepts CSV with payload + label columns
    csv_bytes = b"payload,label,attack_type\nhello-world-123,norm,norm\n/admin/debug?x=1,anom,path-traversal\n"
    ok_up = client.post(
        "/api/v1/web/custom-data/upload",
        data={"file": (io.BytesIO(csv_bytes), "samples.csv"), "label": "1", "family": "anomalous"},
        content_type="multipart/form-data",
        headers=CSRF,
    )
    assert ok_up.status_code == 200
    assert ok_up.get_json()["added"] == 2


def test_datasets_load_labelled_includes_analyst_custom(isolated_data_dir) -> None:
    data_dir, _ = isolated_data_dir
    cd.add_entries(
        [
            {"label": 1, "family": "sqli", "method": "GET", "url": "/q?id=1 UNION SELECT 1"},
            {"label": 0, "family": "normal", "method": "GET", "url": "/home"},
        ],
        actor="tester",
        data_dir=data_dir,
    )
    loaded = datasets.load_labelled(data_dir=data_dir, include_extra=True)
    custom = [x for x in loaded if x.source == "analyst_custom"]
    assert len(custom) == 2
    assert {x.family for x in custom} == {"sqli", "normal"}


def test_train_web_safe_stratify_with_single_analyst_row(isolated_data_dir, monkeypatch: pytest.MonkeyPatch) -> None:
    """Adding just 1 malicious analyst sample must not crash train_test_split stratification."""
    data_dir, model_dir = isolated_data_dir
    fake_items = [
        datasets.Labelled(cd._record_to_event({"url": f"/ok/{i}"}), 0, "normal", "synthetic")
        for i in range(15)
    ] + [
        datasets.Labelled(cd._record_to_event({"url": f"/bad/{i}?x=union+select"}), 1, "sqli", "payload:demo")
        for i in range(15)
    ] + [
        datasets.Labelled(cd._record_to_event({"url": "/custom/new-attack?a=1"}), 1, "xss", "analyst_custom")
    ]

    def _fast_fit(texts, X_num, y, fam, w, groups=None):
        class _Dummy:
            def transform(self, t):
                return np.zeros((len(t), 2))
            def predict_proba(self, X):
                p = np.clip(np.linspace(0.1, 0.9, len(X)), 0.0, 1.0)
                return np.column_stack([1 - p, p])
            def predict(self, X):
                return np.array(["sqli"] * len(X))
        return {"vectorizer": _Dummy(), "text_clf": _Dummy(), "stacker": _Dummy(), "family_clf": _Dummy()}

    monkeypatch.setattr(train_web, "build_dataset", lambda seed=3, include_extra=True: (list(fake_items), []))
    monkeypatch.setattr(train_web, "fit_models", _fast_fit)
    monkeypatch.setattr(train_web, "predict", lambda m, texts, X_num: (
        np.full(len(texts), 0.5),
        np.linspace(0.1, 0.9, len(texts)),
    ))
    monkeypatch.setattr(train_web, "atomic_joblib_dump", lambda obj, path, compress=3: Path(path).write_bytes(b"fake"))
    monkeypatch.setattr(train_web, "update_model_checksum", lambda p, d: "0" * 64)

    meta = train_web.run(evaluate=False, use_feedback=False, include_extra=False)
    assert meta["analyst_custom_rows"] == 1
    assert meta["rows"] == 31
    assert (model_dir / detector.META_NAME).exists()


def test_retrain_endpoint_runs_background_and_prevents_overlap(client, monkeypatch: pytest.MonkeyPatch) -> None:
    started_evt = {"calls": 0}

    def _fake_run(evaluate=False, use_feedback=True, include_extra=True):
        started_evt["calls"] += 1
        time.sleep(0.15)
        return {
            "version": "3.3.0",
            "trained_at": "2026-12-28T00:00:00Z",
            "rows": 123,
            "sources": {"analyst_custom": 2, "feedback": 1},
            "validation_in_distribution": {"auc": 0.99, "recall": 0.95, "fpr": 0.01},
            "artifact_sha256": "abcdef1234567890",
        }

    reset_calls = []
    with patch("src.web.train_web.run", side_effect=_fake_run), \
         patch("src.web.detector.reset_detector", side_effect=lambda: reset_calls.append(1)):
        assert client.post("/api/v1/web/retrain", json={}).status_code == 403  # CSRF required

        r = client.post("/api/v1/web/retrain", json={"include_feedback": True, "include_extra": False}, headers=CSRF)
        assert r.status_code == 202
        assert r.get_json()["retrain"]["state"] == "running"

        # Overlapping request returns 409 Conflict
        r_dup = client.post("/api/v1/web/retrain", json={}, headers=CSRF)
        assert r_dup.status_code == 409

        # Wait for completion
        deadline = time.time() + 5.0
        st = None
        while time.time() < deadline:
            st = client.get("/api/v1/web/retrain/status").get_json()["retrain"]
            if st["state"] != "running":
                break
            time.sleep(0.05)
        assert st is not None and st["state"] == "succeeded"
        assert st["result"]["analyst_custom_rows"] == 2
        assert started_evt["calls"] == 1
        assert len(reset_calls) == 1
