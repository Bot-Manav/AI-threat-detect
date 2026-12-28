# Connecting a website (e.g. xyz.com) — passive, out-of-band

The SOC only ever receives **copies** of requests. It never sits in the request path, never changes a response,
and if it is down or slow your site is unaffected (nginx `mirror` ignores the mirror's response; the shipper buffers and drops).

## 1. Run the SOC
```
pip install -r requirements.txt
python -m src.deploy                      # first run fetches data + trains both models (~5 min), then serves http://127.0.0.1:5000
```
Open **Sites & Setup**, create a site (`xyz.com`) and copy the API key — it is shown **once**; only its SHA-256 is stored.
The "Send test attacks" button pushes known-bad requests through the real pipeline to prove the chain works.

**Authentication (fail-closed by default):** the dashboard binds to `127.0.0.1` and requires `DASHBOARD_PASSWORD`
(HTTP Basic) unless you explicitly set `DEV_ALLOW_NO_AUTH=true` for local development. Ingest endpoints always need the site key
via `X-Api-Key` or `Authorization: Bearer` header (query-string `?key=` is rejected).
State-changing dashboard calls (including flow prediction and alert routes) require the `X-Requested-With: soc-dashboard` header (CSRF defence).

## 2a. nginx (recommended, direct + fast)
Add to the site's `server {}` (Sites & Setup shows this pre-filled with your key):
```
mirror /_soc_mirror;
mirror_request_body on;
location = /_soc_mirror {
    internal;
    proxy_pass http://SOC_HOST:5000/mirror;
    proxy_pass_request_body on;
    proxy_set_header X-Api-Key        "sk_YOUR_KEY";
    proxy_set_header X-Original-URI   $request_uri;
    proxy_set_header X-Original-Host  $host;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Real-IP        $remote_addr;
    proxy_connect_timeout 200ms; proxy_read_timeout 300ms;
}
```
Behind a CDN/proxy use the real client IP (`realip` module) so `$remote_addr` is the visitor — otherwise you would score (and risk blocking) your proxy.

## 2b. Apache / any server: ship the access log
```
CustomLog "|/usr/bin/python3 /opt/soc/tools/log_shipper.py --stdin --url http://SOC_HOST:5000 --key sk_YOUR_KEY" combined
# or tail a file (nginx too):
python3 tools/log_shipper.py --file /var/log/nginx/access.log --url http://SOC_HOST:5000 --key sk_YOUR_KEY
```
`--url` is the SOC base URL. Logs carry no bodies/headers except UA/referer, so body-borne attacks are only seen via mirror/JSON.

## 2c. JSON API (apps, WAF webhooks)
`POST /api/v1/ingest` with `X-Api-Key`; body = one event, a list, `{"events":[...]}` or NDJSON (max 1000):
```
{"method":"GET","url":"/p?id=1' OR 1=1--","client_ip":"1.2.3.4","headers":{"user-agent":"..."},"body":"...","host":"xyz.com"}
```
Returns 202 (503 if the bounded queue is full — events are shed, never blocking). Cookies/Authorization/password-like params are redacted before storage.

## 3. Threat response
Open an event → evidence, OWASP/MITRE mapping, playbook, then: mark investigating/resolved/false-positive, add notes,
**Block IP** (refuses private/loopback/reserved addresses), or copy ready-made rules (nginx, Apache, iptables, ufw, Cloudflare).
Automatic enforcement: your server polls the key-protected feed, e.g. cron every minute:
```
curl -sf -H "X-Api-Key: sk_YOUR_KEY" http://SOC_HOST:5000/api/v1/blocklist.nginx -o /etc/nginx/soc_blocklist.conf && nginx -s reload
```
(`.txt` and `.apache` also available; include the file inside `server {}` with `include /etc/nginx/soc_blocklist.conf;`.)
Mark events TP/FP and run `python -m src.web.train_web --feedback` to retrain from analyst labels.

## Tuning
`DETECTION_PROFILE=balanced|sensitive|strict`. A new site runs **signatures-only** until `ML_LEARNING_REQUESTS` (default 1000)
clean requests are seen; then the ML threshold is calibrated from that site's own traffic. ML-only detections are capped at MEDIUM.
Other knobs are in `.env.example`.


## Detection coverage (v3.1)
Signatures + ML + behaviour cover: SQL injection, XSS, path traversal, command injection, LDAP/XPath/XXE/SSI/template injection,
**SSRF** (internal addresses, obfuscated IPs, cloud-metadata endpoints, out-of-band callback domains), **known CVE exploit patterns**
(Struts/OGNL, Exchange ProxyShell, Confluence, Drupalgeddon, VPN/gateway appliances, WebLogic/JBoss, PHP-CGI, Text4Shell, Next.js middleware bypass, React Server Components),
**open redirect**, **prototype pollution**, Log4Shell, Shellshock, web shells, scanners, **credential stuffing** (many accounts from one IP),
brute force, **API/object-ID enumeration (BOLA)**, **scraper bots**, floods, and **honeypot hits**.

### Honeypot URLs
Set `HONEYPOT_PATHS=/admin-backup,/.internal/debug` (comma list). Add the same paths to `robots.txt` as `Disallow:` so well-behaved crawlers stay away;
anything that requests them is a scanner and is raised as CRITICAL. The paths do not need to exist on your site.

## IP intelligence and the attack map
`python -m src.deploy` downloads (and refreshes weekly via `python scripts/fetch_datasets.py --only intel`) free feeds (DB-IP country, IPsum, FireHOL level1, Tor exit list) into `data/intel/`; re-run weekly.
Every stored alert gets a country and a reputation (`malicious` / `suspicious` / `no reports`). The Web Traffic page shows an attack-origin map, and IP details
show the reasons. For a second opinion set `ABUSEIPDB_KEY` (free key); it is only queried when an analyst clicks "Check AbuseIPDB".
Country-level only (no city). Addresses in the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) get *demo* countries so the test button fills the map.

## Notifications
Set any of Telegram / Slack / Discord / generic webhook (optionally HMAC-signed) / SMTP e-mail in `.env` (see `.env.example`), restart, then press **Send test alert** on Sites & Setup.
Defaults: HIGH+ only, one message per attacker+category per 10 minutes, at most 30 per hour (extras are summarised).

## Incidents and reports
Alerts from the same source IP are grouped into an **Incident** (new case after 30 minutes of silence) with ordered attack stages, a timeline, a combined playbook and respond actions.
Resolving an incident closes its open alerts. **Download PDF** on Web Traffic produces a 24 h / 7 d / 30 d report (summary, categories, incidents, top attackers, targeted paths).


## Try it on the demo shop (no nginx, no Docker)
`Demo_Sites/morrow_market` is a self-contained Flask shop with no SOC code in it.

```bash
python Demo_Sites/morrow_market/app.py                       # the shop, port 8080
python -m src.deploy                                         # the SOC, port 5000 (first run fetches data + trains)
# in the SOC: Sites & Setup -> create a site -> copy the key
python tools/mirror_proxy.py --target http://127.0.0.1:8080 --soc http://127.0.0.1:5000 --key sk_YOUR_KEY
```
Browse the shop through <http://127.0.0.1:8000>: every request reaches the shop unchanged and a copy goes to the SOC in the background.
Try `/shop?q=' OR 1=1--` or `/shop?q=<script>alert(1)</script>`. Add `--demo-ip-header` and send `X-Demo-IP: 198.51.100.77`
to pretend the visitor comes from another address (so the map and Top attackers have something to show).

## Reviewing requests and teaching the AI
* **All Requests** lists every request (clean and flagged). Storage is bounded: `STORE_BENIGN_RATE` (default `1.0`) and
  `MAX_BENIGN_ROWS` (default `200000`, oldest unreviewed clean rows are trimmed first).
* Mark a request **attack**: if the AI had called it clean this is a *miss* (`feedback = fn`); on a flagged request it is a confirmed catch (`tp`).
  Mark a flagged request **benign** for a false alarm (`fp`). `POST /api/v1/web/events/<id>/mark {"verdict": "attack|benign|clear"}`.
* `GET /api/v1/web/ai-stats` returns caught / false alarms / missed and the miss rate over analyst-reviewed requests.
* `python -m src.web.train_web --feedback` retrains with these labels; misses are weighted highest.
* **Clear screen** is client-side only: the browser remembers a timestamp and adds `since_ts` to its queries. Recall removes it.
