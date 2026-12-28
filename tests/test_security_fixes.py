"""Regression tests for security fixes (SEC-19, SEC-20, SEC-21, SEC-37, CI hygiene).

These tests run without trained ML bundles so they always execute on a fresh checkout.
"""
from __future__ import annotations

import base64
import io
import json
import logging
import queue
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.request import Request, urlopen

import joblib
import pytest

from src import bootstrap, deploy
from src.model_integrity import (
    compute_sha256,
    safe_joblib_load,
    sidecar_path,
    verify_model_checksum,
    write_checksum,
)
from src.web import storage_web as sw
from tools import mirror_proxy

CSRF = {"X-Requested-With": "soc-dashboard"}


class _DummyEngine:
    version = "test"
    threshold = 0.5
    categorical_vocab = {}

    def get_metadata(self):
        return {"version": self.version, "optimal_threshold": self.threshold}


def _basic(user: str, pw: str) -> dict[str, str]:
    token = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def _make_app(tmp_path: Path, *, password: str = "", allow_no_auth: bool = False):
    app = deploy.create_app(db_path=tmp_path / "sec.db", engine=_DummyEngine(), rate_limit_per_min=100)
    app.config["TESTING"] = True
    app.config["DASHBOARD_PASSWORD"] = password
    app.config["DEV_ALLOW_NO_AUTH"] = allow_no_auth
    return app


# ------------------------------------------------------------ SEC-19: fail-closed auth ---
def test_dashboard_fails_closed_without_password_or_dev_flag(tmp_path: Path) -> None:
    app = _make_app(tmp_path, password="", allow_no_auth=False)
    with app.test_client() as c:
        for path in ("/", "/flow", "/health", "/api/v1/alerts", "/api/v1/web/overview"):
            r = c.get(path)
            assert r.status_code == 503, f"Expected 503 fail-closed on {path}, got {r.status_code}"
        # Machine endpoints stay exempt from dashboard Basic gate (still enforce API key -> 401)
        assert c.post("/api/v1/ingest", json={"url": "/"}).status_code == 401
        assert c.get("/mirror").status_code == 401
        assert c.get("/api/v1/blocklist.txt").status_code == 401


def test_dashboard_allows_explicit_dev_opt_in_and_enforces_password(tmp_path: Path) -> None:
    dev_app = _make_app(tmp_path, password="", allow_no_auth=True)
    with dev_app.test_client() as c:
        assert c.get("/health").status_code == 200

    pw_app = _make_app(tmp_path, password="test-secret-password-value", allow_no_auth=False)
    with pw_app.test_client() as c:
        assert c.get("/health").status_code == 401
        assert c.get("/health", headers=_basic("soc", "wrong")).status_code == 401
        assert c.get("/health", headers=_basic("soc", "test-secret-password-value")).status_code == 200


def test_deploy_main_refuses_start_without_auth_or_dev_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUTO_SETUP", "false")
    monkeypatch.setattr(
        deploy,
        "settings",
        SimpleNamespace(**{**deploy.settings.__dict__, "dashboard_password": "", "dev_allow_no_auth": False}),
    )
    with pytest.raises(SystemExit, match="DASHBOARD_PASSWORD"):
        deploy.main([])


# ------------------------------------------------------------ SEC-19: flow CSRF guards ---
def test_flow_mutating_routes_require_csrf_header(tmp_path: Path) -> None:
    app = _make_app(tmp_path, allow_no_auth=True)
    with app.test_client() as c:
        # Missing CSRF header -> 403 on every mutating flow route
        assert c.post("/api/v1/predict", json={}).status_code == 403
        assert c.post("/predict", json={}).status_code == 403
        assert c.post("/api/v1/predict/batch", data={"file": (io.BytesIO(b"a,b\n1,2"), "f.csv")}).status_code == 403
        assert c.patch("/api/v1/alerts/1", json={"status": "resolved"}).status_code == 403
        assert c.delete("/api/v1/alerts/1").status_code == 403

        # With CSRF header -> passes CSRF check (reaches handler logic)
        assert c.post("/api/v1/predict", data="not-json", content_type="application/json", headers=CSRF).status_code == 400
        assert c.patch("/api/v1/alerts/9999", json={"status": "resolved"}, headers=CSRF).status_code == 404
        assert c.delete("/api/v1/alerts/9999", headers=CSRF).status_code == 404


# ------------------------------------------------------------ SEC-20: model integrity ---
def test_model_checksum_sidecar_verify_and_tamper_rejection(tmp_path: Path) -> None:
    bundle = tmp_path / "dummy.joblib"
    joblib.dump({"ok": True}, bundle)
    digest = write_checksum(bundle)
    assert sidecar_path(bundle).exists()
    assert compute_sha256(bundle) == digest

    assert safe_joblib_load(bundle) == {"ok": True}
    assert bootstrap._loads(bundle) is True

    # Tamper with file -> MUST refuse to load even when strict mode is off
    joblib.dump({"ok": False, "tampered": True}, bundle)
    with pytest.raises(ValueError, match="checksum mismatch"):
        safe_joblib_load(bundle, require_checksum=False)
    assert bootstrap._loads(bundle) is False


def test_model_checksum_metadata_and_manifest_sources(tmp_path: Path) -> None:
    bundle = tmp_path / "model.joblib"
    joblib.dump({"v": 1}, bundle)
    digest = compute_sha256(bundle)

    # Metadata JSON source
    meta = tmp_path / "model_metadata.json"
    meta.write_text(json.dumps({"bundle_sha256": digest}), encoding="utf-8")
    assert verify_model_checksum(bundle, metadata_path=meta, require_checksum=True) is True

    # Manifest file source
    manifest = tmp_path / "checksums.sha256"
    manifest.write_text(f"{digest}  {bundle.name}\n", encoding="utf-8")
    assert verify_model_checksum(bundle, manifest_path=manifest, require_checksum=True) is True


def test_model_checksum_missing_warns_or_fails_strict(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    bundle = tmp_path / "unverified.joblib"
    joblib.dump({"v": 2}, bundle)

    with caplog.at_level(logging.WARNING, logger="soc.model_integrity"):
        assert safe_joblib_load(bundle, require_checksum=False) == {"v": 2}
    assert any("SECURITY WARNING" in rec.message for rec in caplog.records)

    with pytest.raises(ValueError, match="Missing SHA-256 checksum"):
        safe_joblib_load(bundle, require_checksum=True)


# ------------------------------------------------------------ SEC-21: query-param API key ---
def test_api_key_query_param_rejected_and_headers_accepted(tmp_path: Path) -> None:
    app = _make_app(tmp_path, allow_no_auth=True)
    with app.test_client() as c:
        _site, api_key = sw.create_site("demo", "demo.example")

        # Query-string ?key= MUST be rejected on every key-protected endpoint
        assert c.post(f"/api/v1/ingest?key={api_key}", json={"url": "/"}).status_code == 401
        assert c.get(f"/mirror?key={api_key}").status_code == 401
        assert c.get(f"/api/v1/blocklist.txt?key={api_key}").status_code == 401

        # Authorization: Basic must NOT be mistaken for a Bearer API key
        assert c.get("/api/v1/blocklist.txt", headers=_basic("soc", api_key)).status_code == 401

        # X-Api-Key and Authorization: Bearer MUST work
        assert c.post("/api/v1/ingest", headers={"X-Api-Key": api_key}, json={"url": "/ok"}).status_code == 202
        assert c.get("/mirror", headers={"Authorization": f"Bearer {api_key}"}).status_code == 204
        assert c.get("/api/v1/blocklist.txt", headers={"Authorization": f"Bearer {api_key}"}).status_code == 200


# ------------------------------------------------------------ SEC-37: mirror_proxy header stripping ---
def test_mirror_proxy_strips_sensitive_headers_from_soc_copy() -> None:
    for h in ("cookie", "authorization", "proxy-authorization", "x-api-key", "x-demo-ip"):
        assert h in mirror_proxy.SOC_STRIP_HEADERS

    seen_upstream: dict[str, str] = {}

    class _Upstream(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen_upstream.update({k.lower(): v for k, v in self.headers.items()})
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    upstream = HTTPServer(("127.0.0.1", 0), _Upstream)
    up_port = upstream.server_address[1]
    t_up = threading.Thread(target=upstream.handle_request, daemon=True)
    t_up.start()

    old_out = mirror_proxy.OUT
    test_q: queue.Queue[dict] = queue.Queue()
    mirror_proxy.OUT = test_q
    proxy = HTTPServer(("127.0.0.1", 0), mirror_proxy.make_handler(f"http://127.0.0.1:{up_port}", False))
    px_port = proxy.server_address[1]
    t_px = threading.Thread(target=proxy.handle_request, daemon=True)
    t_px.start()

    try:
        req = Request(
            f"http://127.0.0.1:{px_port}/hello",
            headers={
                "Cookie": "session=secret-cookie",
                "Authorization": "Bearer secret-token",
                "Proxy-Authorization": "Basic secret-proxy",
                "X-Api-Key": "secret-api-key",
                "User-Agent": "unit-test",
            },
        )
        assert urlopen(req, timeout=5).read() == b"ok"
        ev = test_q.get(timeout=5)
    finally:
        mirror_proxy.OUT = old_out
        proxy.server_close()
        upstream.server_close()

    # Upstream still receives session/auth headers unmodified
    assert seen_upstream.get("cookie") == "session=secret-cookie"
    assert seen_upstream.get("authorization") == "Bearer secret-token"

    # SOC copy strips all sensitive headers while keeping non-sensitive headers
    for sensitive in ("cookie", "authorization", "proxy-authorization", "x-api-key"):
        assert sensitive not in ev["headers"]
    assert ev["headers"].get("user-agent") == "unit-test"


# ------------------------------------------------------------ CI hygiene ---
def test_github_workflow_has_least_privilege_permissions() -> None:
    wf = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    assert "permissions:" in wf
    assert "contents: read" in wf
