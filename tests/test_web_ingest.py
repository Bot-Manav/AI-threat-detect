"""API-level tests for the passive web-traffic ingest, dashboard actions and blocklist feed."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from src.deploy import create_app
from src.predict import get_engine
from src.web.pipeline import get_pipeline

CSRF = {"X-Requested-With": "soc-dashboard"}
SQLI = "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"


@pytest.fixture()
def env(tmp_path: Path):
    app = create_app(db_path=tmp_path / "t.db", engine=get_engine(), rate_limit_per_min=1000)
    app.config["TESTING"] = True
    with app.test_client() as c:
        r = c.post("/api/v1/web/sites", json={"name": "xyz", "domain": "xyz.com"}, headers=CSRF)
        assert r.status_code == 200
        yield c, {"X-Api-Key": r.get_json()["api_key"]}, r.get_json()["api_key"]


def _wait(c, n=1, tries=60):
    for _ in range(tries):
        ev = c.get("/api/v1/web/events?limit=100").get_json()["events"]
        if len(ev) >= n:
            return ev
        time.sleep(0.1)
    return ev


def test_ingest_requires_valid_key(env) -> None:
    c, _, _ = env
    assert c.post("/api/v1/ingest", json={"url": "/"}).status_code == 401
    assert c.post("/api/v1/ingest", json={"url": "/"}, headers={"X-Api-Key": "sk_nope"}).status_code == 401
    assert c.post("/mirror", headers={"X-Api-Key": "sk_nope"}).status_code == 401


def test_site_creation_needs_csrf_header(env) -> None:
    c, _, _ = env
    assert c.post("/api/v1/web/sites", json={"name": "a", "domain": "a.com"}).status_code == 403


def test_json_ingest_flags_attack_and_redacts(env) -> None:
    c, h, _ = env
    r = c.post("/api/v1/ingest", headers=h, json={
        "method": "GET", "url": SQLI, "client_ip": "203.0.113.9",
        "headers": {"cookie": "session=SECRETVALUE", "authorization": "Bearer SECRETTOKEN"}})
    assert r.status_code == 202
    ev = _wait(c)
    assert ev and ev[0]["severity"] in ("CRITICAL", "HIGH")
    detail = c.get(f"/api/v1/web/events/{ev[0]['id']}").get_json()["event"]
    assert "SECRETVALUE" not in str(detail) and "SECRETTOKEN" not in str(detail)


def test_ndjson_and_batch(env) -> None:
    c, h, _ = env
    body = "\n".join('{"method":"GET","url":"/a?x=%d","client_ip":"198.51.100.1"}' % i for i in range(3))
    r = c.post("/api/v1/ingest", headers={**h, "Content-Type": "application/x-ndjson"}, data=body)
    assert r.status_code == 202 and r.get_json()["accepted"] == 3
    assert c.post("/api/v1/ingest", headers=h, json={"events": []}).status_code == 400


def test_log_ingest_parses_combined_format(env) -> None:
    c, h, _ = env
    line = '203.0.113.7 - - [10/Oct/2026:13:55:36 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 200 12 "-" "curl/8"'
    r = c.post("/api/v1/ingest/logs", headers=h, data=line + "\ngarbage line")
    assert r.get_json()["accepted"] == 1 and r.get_json()["unparsed"] == 1
    ev = _wait(c)
    assert ev and ev[0]["category"] == "Path Traversal"


def test_mirror_endpoint_returns_204_and_scores(env) -> None:
    c, h, _ = env
    r = c.get("/mirror", headers={**h, "X-Original-URI": SQLI, "X-Original-Host": "xyz.com", "X-Real-IP": "203.0.113.10"})
    assert r.status_code == 204
    ev = _wait(c)
    assert ev and ev[0]["client_ip"] == "203.0.113.10"


def test_patch_requires_csrf_and_feedback_works(env) -> None:
    c, h, _ = env
    c.post("/api/v1/ingest", headers=h, json={"url": SQLI, "client_ip": "203.0.113.11"})
    eid = _wait(c)[0]["id"]
    assert c.patch(f"/api/v1/web/events/{eid}", json={"status": "resolved"}).status_code == 403
    assert c.patch(f"/api/v1/web/events/{eid}", json={"status": "resolved", "feedback": "tp"}, headers=CSRF).status_code == 200
    assert c.get(f"/api/v1/web/events/{eid}").get_json()["event"]["status"] == "resolved"


def test_block_refuses_private_and_feeds_blocklist(env) -> None:
    c, h, key = env
    for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "not-an-ip"):
        assert c.post("/api/v1/web/block", json={"ip": ip}, headers=CSRF).status_code == 400
    assert c.post("/api/v1/web/block", json={"ip": "45.33.32.156"}).status_code == 403
    assert c.post("/api/v1/web/block", json={"ip": "45.33.32.156", "reason": "sqli"}, headers=CSRF).status_code == 200
    assert c.get("/api/v1/blocklist.txt").status_code in (401, 403)
    txt = c.get("/api/v1/blocklist.txt", headers=h).get_data(as_text=True)
    assert "45.33.32.156" in txt
    assert "deny 45.33.32.156" in c.get("/api/v1/blocklist.nginx", headers=h).get_data(as_text=True)
    assert c.delete("/api/v1/web/block/45.33.32.156", headers=CSRF).status_code == 200
    assert "45.33.32.156" not in c.get("/api/v1/blocklist.txt", headers=h).get_data(as_text=True)


def test_test_attack_populates_dashboard_and_pages_render(env) -> None:
    c, _, _ = env
    sid = c.get("/api/v1/web/sites").get_json()["sites"][0]["id"]
    assert c.post("/api/v1/web/test-attack", json={"site_id": sid}, headers=CSRF).status_code == 200
    ev = _wait(c, 5)
    assert len(ev) >= 5
    assert c.get("/api/v1/web/overview").get_json()["success"]
    for page in ("/traffic", "/attackers", "/sites"):
        r = c.get(page)
        assert r.status_code == 200 and "Content-Security-Policy" in r.headers


def test_stored_text_is_not_html_rendered(env) -> None:
    c, h, _ = env
    c.post("/api/v1/ingest", headers=h, json={"url": "/s?q=<script>alert(1)</script>", "client_ip": "203.0.113.12"})
    _wait(c)
    js = c.get("/static/js/web.js").get_data(as_text=True)
    assert ".innerHTML" not in js
