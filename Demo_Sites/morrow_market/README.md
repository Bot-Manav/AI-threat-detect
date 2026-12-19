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

## SOC separation
This application contains no SOC endpoint, API key, SDK, log mirror, or SOC configuration. Any later monitoring must be configured externally at an authorized reverse proxy or log collector. Do not expose an unauthenticated ingestion endpoint publicly.

## Before production
Add CSRF protection, HTTPS, secure cookie settings, rate limiting, input validation, a production WSGI server, and a real payment provider if real commerce is intended.
