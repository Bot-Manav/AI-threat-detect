"""Threat-response helpers. The SOC cannot change live traffic, so response means giving the
site's operators ready-to-apply artefacts: validated block rules in the formats they actually run,
and a polled blocklist endpoint they can wire into nginx/Apache/Cloudflare with a cron job."""
from __future__ import annotations

import shlex
from typing import Iterable

from src.security import validate_base_url, validate_hostname, validate_ip_or_cidr


def sanitize_ips_for_rules(ips: Iterable[str]) -> tuple[list[str], list[str]]:
    """Validate IPs/CIDRs via `ipaddress` to prevent config and shell command injection."""
    v4: list[str] = []
    v6: list[str] = []
    seen: set[str] = set()
    for raw in ips:
        res = validate_ip_or_cidr(raw)
        if not res:
            continue
        canon, is_v6 = res
        if canon in seen:
            continue
        seen.add(canon)
        (v6 if is_v6 else v4).append(canon)
    v4.sort()
    v6.sort()
    return v4, v6


def render_block_rules(ips: Iterable[str]) -> dict[str, str]:
    v4, v6 = sanitize_ips_for_rules(ips)
    all_ips = v4 + v6
    return {
        "nginx": "# include this file inside http{} / server{} then: nginx -s reload\n"
                 + "\n".join(f"deny {i};" for i in all_ips) + ("\n" if all_ips else ""),
        "apache": "# Apache 2.4: place inside <Location /> or <Directory>\n<RequireAll>\n    Require all granted\n"
                  + "".join(f"    Require not ip {i}\n" for i in all_ips) + "</RequireAll>\n",
        "iptables": ("\n".join(f"iptables -I INPUT -s {i} -j DROP" for i in v4) + ("\n" if v4 else ""))
                    + ("\n".join(f"ip6tables -I INPUT -s {i} -j DROP" for i in v6) + ("\n" if v6 else "")),
        "ufw": "\n".join(f"ufw deny from {i} to any" for i in all_ips) + ("\n" if all_ips else ""),
        "cloudflare": (
            "(" + " or ".join(f"ip.src eq {i}" for i in all_ips)
            + ")  # Cloudflare WAF custom rule expression, action: Block\n"
        ) if all_ips else "",
        "plain": "\n".join(all_ips) + ("\n" if all_ips else ""),
    }


def nginx_mirror_config(base_url: str, domain: str) -> str:
    safe_domain = validate_hostname(domain) or "xyz.com"
    safe_url = validate_base_url(base_url) or "http://SOC_HOST:5000"
    return f"""# ---- /etc/nginx/conf.d/soc-mirror.conf  (adds ~0 latency: mirror requests are fire-and-forget) ----
# 1) Put your site key in an env file / secret store; replace sk_YOUR_KEY below.
server {{
    server_name {safe_domain};
    # ... your existing listen / ssl / locations ...

    location / {{
        mirror /_soc_mirror;
        mirror_request_body on;            # needed to inspect POST bodies
        # proxy_pass http://your_app;        # <- your existing handler, unchanged
    }}

    location = /_soc_mirror {{
        internal;
        proxy_pass {safe_url}/mirror;
        proxy_connect_timeout 1s;  proxy_read_timeout 1s;      # never let the SOC slow the site
        proxy_pass_request_body on;
        proxy_set_header Content-Length "";                    # let nginx recompute
        proxy_set_header X-Api-Key        sk_YOUR_KEY;
        proxy_set_header X-Original-URI   $request_uri;
        proxy_set_header X-Original-Host  $host;
        proxy_set_header X-Real-IP        $remote_addr;        # behind a CDN/LB use the real-ip module first
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header Cookie "";                            # SOC does not need session cookies
        proxy_set_header Authorization "";
    }}
}}
"""


def apache_config(base_url: str) -> str:
    safe_url = validate_base_url(base_url) or "http://SOC_HOST:5000"
    quoted_url = shlex.quote(safe_url)
    return f"""# Apache has no request mirror; use a piped access log (direct, no tailing, near-zero overhead):
# 1) copy tools/log_shipper.py to /opt/soc/log_shipper.py
# 2) add to your vhost:
LogFormat "%a %l %u %t \\"%r\\" %>s %b \\"%{{Referer}}i\\" \\"%{{User-Agent}}i\\"" soc
CustomLog "|/usr/bin/python3 /opt/soc/log_shipper.py --stdin --url {quoted_url} --key sk_YOUR_KEY" soc
# Behind a proxy/CDN use mod_remoteip so %a is the real client IP.
"""
