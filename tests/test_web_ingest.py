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
    app.config["DEV_ALLOW_NO_AUTH"] = True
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


def test_theme_assets_and_toggle_present(env) -> None:
    c, _, _ = env
    html = c.get("/traffic").get_data(as_text=True)
    assert "themeToggle" in html and "css/theme.css" in html and "js/theme.js" in html
    for p in ("/static/css/theme.css", "/static/js/theme.js"):
        assert c.get(p).status_code == 200


def test_ip_intel_endpoint_and_map_origins(env) -> None:
    c, h, _ = env
    r = c.get("/api/v1/web/ip/91.240.118.9").get_json()
    assert r["success"] and r["intel"]["country"] and r["intel"]["reputation"] in ("malicious", "suspicious", "no reports", "unknown")
    assert c.get("/api/v1/web/ip/not-an-ip").status_code == 400
    assert get_intel_private()["private"] is True
    sid = c.get("/api/v1/web/sites").get_json()["sites"][0]["id"]
    c.post("/api/v1/web/test-attack", json={"site_id": sid}, headers=CSRF)
    _wait(c, 5)
    o = c.get("/api/v1/web/overview").get_json()
    assert o["origins"] and o["country_names"]
    atk = c.get("/api/v1/web/attackers").get_json()["attackers"]
    assert atk and "reputation" in atk[0] and "country" in atk[0]


def get_intel_private():
    from src.web.intel import get_intel
    return get_intel().lookup("10.1.2.3")


def test_new_behaviour_rows_have_mitre(env) -> None:
    c, h, _ = env
    for i in range(10):
        c.post("/api/v1/ingest", headers=h, json={"method": "POST", "url": "/login", "client_ip": "198.51.100.77",
                                                   "body": f"username=user{i}%40mail.com&password=pw{i}",
                                                   "headers": {"content-type": "application/x-www-form-urlencoded"}})
    ev = _wait(c, 1)
    time.sleep(1.0)
    cats = {e["category"] for e in c.get("/api/v1/web/events?limit=100").get_json()["events"]}
    assert "Credential Stuffing" in cats


def test_notifier_filters_dedupes_and_formats(monkeypatch) -> None:
    from src.web import notify as nf
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example.invalid/x")
    monkeypatch.setenv("NOTIFY_MIN_SEVERITY", "HIGH")
    n = nf.Notifier()           # no thread started: we inspect the queue
    ev = {"severity": "CRITICAL", "category": "SQL Injection", "client_ip": "45.33.32.156", "site_id": 1, "risk": 95.0,
          "mitre": "T1190", "url": "/p?id=1' UNION SELECT *", "is_threat": 1, "kind": "request"}
    assert n.submit(ev, "xyz", "US") is True
    assert n.submit(ev, "xyz", "US") is False                           # de-duplicated
    assert n.submit({**ev, "severity": "MEDIUM", "client_ip": "1.2.3.4"}, "xyz") is False   # below threshold
    text, sev = n.q.get_nowait()
    assert "[CRITICAL] SQL Injection on xyz" in text and "45.33.32.156 (US)" in text and sev == "CRITICAL"


def test_notify_endpoints(env, monkeypatch) -> None:
    c, _, _ = env
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    assert c.get("/api/v1/web/notify").get_json()["success"]
    assert c.post("/api/v1/web/notify/test", json={}).status_code == 403          # CSRF header required
    assert c.post("/api/v1/web/notify/test", json={}, headers=CSRF).status_code == 400   # nothing configured


def test_incidents_group_and_close(env) -> None:
    c, h, _ = env
    ip = "45.33.32.156"
    c.post("/api/v1/ingest", headers=h, json={"events": [
        {"method": "GET", "url": SQLI, "client_ip": ip},
        {"method": "GET", "url": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "client_ip": ip},
        {"method": "GET", "url": "/download?file=../../../../etc/passwd", "client_ip": ip},
        {"method": "GET", "url": "/products?id=1&c=red", "client_ip": "8.8.4.4"}]})
    _wait(c, 3)
    time.sleep(0.5)
    incs = c.get("/api/v1/web/incidents").get_json()["incidents"]
    mine = [i for i in incs if i["client_ip"] == ip]
    assert len(mine) == 1 and mine[0]["event_count"] >= 3 and len(mine[0]["categories"]) >= 3
    assert not [i for i in incs if i["client_ip"] == "8.8.4.4"]                      # benign source opens nothing
    detail = c.get(f"/api/v1/web/incidents/{mine[0]['id']}").get_json()["incident"]
    assert detail["events"] and detail["playbook"] and detail["intel"]["country"]
    iid = mine[0]["id"]
    assert c.patch(f"/api/v1/web/incidents/{iid}", json={"status": "resolved"}).status_code == 403
    assert c.patch(f"/api/v1/web/incidents/{iid}", json={"status": "resolved", "note": "blocked upstream"}, headers=CSRF).status_code == 200
    after = c.get(f"/api/v1/web/incidents/{iid}").get_json()["incident"]
    assert after["status"] == "resolved" and all(e["status"] == "resolved" for e in after["events"])
    # new activity after resolution opens a fresh case
    c.post("/api/v1/ingest", headers=h, json={"method": "GET", "url": SQLI, "client_ip": ip})
    time.sleep(1.0)
    open_cases = c.get("/api/v1/web/incidents?status=open").get_json()["incidents"]
    assert any(i["client_ip"] == ip and i["id"] != iid for i in open_cases)
    assert c.get("/incidents").status_code == 200


def test_pdf_report(env) -> None:
    c, _, _ = env
    sid = c.get("/api/v1/web/sites").get_json()["sites"][0]["id"]
    c.post("/api/v1/web/test-attack", json={"site_id": sid}, headers=CSRF)
    _wait(c, 5)
    time.sleep(0.5)
    r = c.get("/api/v1/web/report.pdf?hours=24")
    assert r.status_code == 200 and r.mimetype == "application/pdf" and r.data.startswith(b"%PDF") and len(r.data) > 2000
    assert c.get("/api/v1/web/report.pdf?hours=abc").status_code == 400


# ------------------------------------------------ v4: all requests, clear/recall, analyst misses ---
def _send(c, hdr, urls):
    ids = []
    r = c.post("/api/v1/ingest", json={"events": [{"method": "GET", "url": u, "client_ip": "45.33.32.156",
                                                  "headers": {"user-agent": "Mozilla/5.0"}, "status": 200} for u in urls]}, headers=hdr)
    assert r.status_code in (200, 202)
    time.sleep(1.5)
    return r


def test_all_requests_are_listed_and_flagged_ones_marked(env) -> None:
    c, hdr, _ = env
    _send(c, hdr, ["/", "/shop?cat=lamps", SQLI])
    allr = c.get("/api/v1/web/events?kind=request&limit=50").get_json()["events"]
    assert len(allr) >= 3, "benign requests must be stored and listed"
    flagged = c.get("/api/v1/web/events?kind=request&verdict=flagged").get_json()["events"]
    clean = c.get("/api/v1/web/events?kind=request&verdict=clean").get_json()["events"]
    assert any("UNION" in e["url"].upper() for e in flagged)
    assert clean and all(not e["is_threat"] for e in clean)


def test_marking_a_clean_request_as_attack_counts_as_ai_miss(env) -> None:
    c, hdr, _ = env
    _send(c, hdr, ["/shop?cat=lamps"])
    clean = c.get("/api/v1/web/events?kind=request&verdict=clean").get_json()["events"][0]
    assert c.post(f"/api/v1/web/events/{clean['id']}/mark", json={"verdict": "attack"}).status_code == 403   # CSRF header required
    r = c.post(f"/api/v1/web/events/{clean['id']}/mark", json={"verdict": "attack"}, headers=CSRF).get_json()
    assert r["feedback"] == "fn" and r["was_flagged"] is False
    st = c.get("/api/v1/web/ai-stats").get_json()["stats"]
    assert st["missed"] == 1 and st["miss_rate"] == 1.0
    assert [e["id"] for e in c.get("/api/v1/web/events?verdict=missed").get_json()["events"]] == [clean["id"]]
    assert c.get("/api/v1/web/events?kind=request&verdict=flagged").get_json()["events"][0]["id"] == clean["id"]
    # the miss becomes a training label
    from src.web.retrain import feedback_items
    assert any(i.label == 1 for i in feedback_items())
    # undo
    assert c.post(f"/api/v1/web/events/{clean['id']}/mark", json={"verdict": "clear"}, headers=CSRF).get_json()["feedback"] is None
    assert c.get("/api/v1/web/ai-stats").get_json()["stats"]["missed"] == 0


def test_marking_flagged_requests_is_caught_or_false_alarm(env) -> None:
    c, hdr, _ = env
    _send(c, hdr, [SQLI])
    ev = c.get("/api/v1/web/events?kind=request&verdict=flagged").get_json()["events"][0]
    assert c.post(f"/api/v1/web/events/{ev['id']}/mark", json={"verdict": "attack"}, headers=CSRF).get_json()["feedback"] == "tp"
    assert c.post(f"/api/v1/web/events/{ev['id']}/mark", json={"verdict": "benign"}, headers=CSRF).get_json()["feedback"] == "fp"
    st = c.get("/api/v1/web/ai-stats").get_json()["stats"]
    assert st["false_alarms"] == 1 and st["missed"] == 0
    assert c.post(f"/api/v1/web/events/{ev['id']}/mark", json={"verdict": "nope"}, headers=CSRF).status_code == 400
    assert c.post("/api/v1/web/events/999999/mark", json={"verdict": "attack"}, headers=CSRF).status_code == 404


def test_clear_is_screen_only_since_filter_and_recall(env) -> None:
    c, hdr, _ = env
    _send(c, hdr, [SQLI, "/"])
    mark = time.time()
    time.sleep(0.05)
    _send(c, hdr, ["/about"])
    total = len(c.get("/api/v1/web/events?kind=request&limit=50").get_json()["events"])
    after = c.get(f"/api/v1/web/events?kind=request&since_ts={mark}").get_json()["events"]
    assert 0 < len(after) < total, "a cleared screen shows only newer rows"
    assert c.get(f"/api/v1/web/overview?since_ts={mark + 3600}").get_json()["kpi"]["threats_24h"] == 0
    assert c.get("/api/v1/web/overview").get_json()["kpi"]["threats_24h"] >= 1      # recall: nothing was deleted
    hidden = c.get(f"/api/v1/web/events/hidden?before_ts={mark}").get_json()
    assert hidden["requests"] >= 2 and hidden["flagged"] >= 1


def test_activity_feed_and_new_pages(env) -> None:
    c, hdr, _ = env
    _send(c, hdr, [SQLI])
    ev = c.get("/api/v1/web/events?verdict=flagged").get_json()["events"][0]
    c.post(f"/api/v1/web/events/{ev['id']}/mark", json={"verdict": "attack"}, headers=CSRF)
    acts = c.get("/api/v1/web/activity").get_json()["activity"]
    assert any(a["kind"] == "mark" for a in acts) and any(a["kind"] == "site" for a in acts)
    for page in ("/requests", "/help", "/traffic", "/"):
        assert c.get(page).status_code == 200
