# Connecting a website (e.g. xyz.com) — passive, out-of-band

The SOC only ever receives **copies** of requests. It never sits in the request path, never changes a response,
and if it is down or slow your site is unaffected (nginx `mirror` ignores the mirror's response; the shipper buffers and drops).

## 1. Run the SOC
```
pip install -r requirements.txt
python scripts/fetch_datasets.py          # optional: only needed to retrain
python -m src.web.train_web               # builds models/web_threat_bundle.joblib (or use the shipped one)
python -m src.train                       # flow (NSL-KDD) model
python -m src.deploy                      # http://127.0.0.1:5000
```
Open **Sites & Setup**, create a site (`xyz.com`) and copy the API key — it is shown **once**; only its SHA-256 is stored.
The "Send test attacks" button pushes known-bad requests through the real pipeline to prove the chain works.

**No login (as requested):** the dashboard binds to `127.0.0.1`. If you expose it, put it behind a VPN / SSH tunnel / nginx
basic-auth, or set `DASHBOARD_PASSWORD` (HTTP Basic, off by default). Ingest endpoints always need the site key.
State-changing dashboard calls require the `X-Requested-With: soc-dashboard` header (CSRF defence).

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
