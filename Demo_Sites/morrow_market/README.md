# Morrow Market

A standalone, functional home and lifestyle goods storefront built with Flask and SQLite.

## Features
- Public storefront with category filtering and product search
- Product detail pages
- User registration, login and logout
- Session-based shopping bag with quantity updates/removal
- Checkout form and persistent demo orders
- Customer dashboard with order count and spending summary
- Order history
- SQLite database initialized and seeded automatically

## Run on Windows PowerShell
```powershell
cd C:\projects\morrow-market
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SECRET_KEY = "replace-with-a-long-random-secret"
python app.py
```
Open http://127.0.0.1:8080

Register an account, add products to your bag, and complete checkout. Orders are saved in `instance/morrow.db`. This is a demo checkout: it does not process real payments or arrange real shipping.

## SOC separation & nginx mirror config
This application (`app.py`) contains no SOC endpoint, API key, SDK, log mirror, or SOC logic. Monitoring is configured externally at the reverse proxy:

- `nginx/soc-mirror.conf` — nginx reverse-proxy config listening on `http://localhost:8000`, forwarding requests to Morrow Market (`http://127.0.0.1:8080`) and passively mirroring copies to AI-threat-detect (`http://127.0.0.1:5000/mirror`).
- `nginx/soc-mirror.secret.conf.example` — template for the gitignored `nginx/soc-mirror.secret.conf` holding the `X-Api-Key` header.

Deploy both files to `/etc/nginx/conf.d/` (`soc-mirror.conf` and `soc-mirror.secret.conf`), reload nginx, and browse through `http://localhost:8000`. Do not expose an unauthenticated ingestion endpoint publicly.

When running nginx inside Docker on Windows/macOS, replace `127.0.0.1` in `soc-mirror.conf` with `host.docker.internal`. If nginx is not installed locally, you can use the built-in proxy instead:
```powershell
python tools/mirror_proxy.py --target http://127.0.0.1:8080 --soc http://127.0.0.1:5000 --key sk_YOUR_KEY
```

## Before production
Add CSRF protection, HTTPS, secure cookie settings, rate limiting, input validation, a production WSGI server, and a real payment provider if real commerce is intended.
