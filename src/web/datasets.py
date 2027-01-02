"""Loaders for the free web-attack datasets plus synthetic hard negatives.

Sources (see scripts/fetch_datasets.py and docs/DATASETS.md):
  * CSIC 2010 HTTP dataset  - e-commerce app, normal vs anomalous (attacks + malformed requests)
  * ECML/PKDD 2007          - masked real traffic with 7 labelled attack classes
  * SecLists / fuzzdb       - attack payload lists, used as an independent held-out test
"""
from __future__ import annotations

import random
import re
import string
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pandas as pd

from src.config import settings
from src.web.http_event import HttpEvent, split_url

_REQ_LINE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+(\S+)(?:\s+(HTTP/[\d.]+))?\s*$")


@dataclass
class Labelled:
    event: HttpEvent
    label: int            # 0 benign, 1 malicious
    family: str           # normal | sqli | xss | path | cmdi | ldap | xpath | ssi | anomalous | ...
    source: str           # csic | ecml | synthetic | payload:<file>


def _read(path: Path) -> list[str]:
    return path.read_bytes().decode("latin-1").splitlines()


def _parse_block(lines: list[str]) -> HttpEvent | None:
    """One raw HTTP request (request line, headers, blank line, optional body)."""
    idx = 0
    while idx < len(lines) and not lines[idx].strip():
        idx += 1
    if idx >= len(lines):
        return None
    m = _REQ_LINE.match(lines[idx])
    if not m:
        return None
    method, target = m.group(1), m.group(2)
    headers: dict[str, str] = {}
    idx += 1
    while idx < len(lines) and lines[idx].strip():
        k, _, v = lines[idx].partition(":")
        if _:
            headers[k.strip().lower()] = v.strip()
        idx += 1
    body = "\n".join(lines[idx + 1:]).strip("\r\n") if idx + 1 < len(lines) else ""
    path, query, host = split_url(target)
    return HttpEvent(method=method, path=path, query=query, headers=headers, body=body,
                     host=host or headers.get("host"), source="dataset")


def iter_csic(path: Path) -> Iterator[HttpEvent]:
    """CSIC files are plain concatenated requests; a request starts at a method line."""
    lines = _read(path)
    starts = [i for i, ln in enumerate(lines) if _REQ_LINE.match(ln)]
    starts.append(len(lines))
    for a, b in zip(starts, starts[1:]):
        ev = _parse_block(lines[a:b])
        if ev:
            yield ev


_ECML_CLASS = {
    "valid": "normal", "sqlinjection": "sqli", "xss": "xss", "pathtransversal": "path",
    "oscommanding": "cmdi", "ldapinjection": "ldap", "xpathinjection": "xpath", "ssi": "ssi",
}


def iter_ecml(path: Path) -> Iterator[tuple[HttpEvent, str]]:
    text = path.read_bytes().decode("latin-1")
    for rec in re.split(r"^Start - Id:.*$", text, flags=re.M)[1:]:
        lines = rec.splitlines()
        cls = "valid"
        body_lines = []
        for ln in lines:
            if ln.startswith("class:"):
                cls = ln.split(":", 1)[1].strip().lower()
            elif ln.startswith("End - Id:"):
                break
            else:
                body_lines.append(ln)
        ev = _parse_block(body_lines)
        if ev:
            # ECML headers are randomly generated (masking) and GET bodies are the literal "null":
            # both are dataset artefacts that would be learned as "signal". Keep content only.
            ev.headers = {k: v for k, v in ev.headers.items() if k == "content-type"}
            if ev.body.strip().lower() == "null" or ev.method in ("GET", "HEAD"):
                ev.body = ""
            yield ev, _ECML_CLASS.get(cls, cls)


def iter_httpparams(path: Path) -> Iterator[Labelled]:
    """Load Morzeux/HttpParamsDataset payload_full.csv (norm + sqli/xss/cmdi/path-traversal)."""
    import csv
    from urllib.parse import quote_plus
    _fam_map = {"norm": "normal", "sqli": "sqli", "xss": "xss", "cmdi": "cmdi", "path-traversal": "path"}
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            val = (row.get("payload") or "").strip()
            lbl = (row.get("label") or "").strip().lower()
            atype = (row.get("attack_type") or "norm").strip().lower()
            if not val or lbl not in ("norm", "anom"):
                continue
            fam = _fam_map.get(atype, "normal" if lbl == "norm" else atype)
            ev = HttpEvent(method="GET", path="/param", query=f"p={quote_plus(val[:600])}", source="httpparams")
            yield Labelled(ev, 0 if lbl == "norm" else 1, fam, "httpparams")


def iter_fwaf(path: Path, label: int, limit: int = 25000) -> Iterator[Labelled]:
    """Load FWAF goodqueries.txt / badqueries.txt URL lines (capped for balanced training)."""
    for i, raw_ln in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
        if limit and i >= limit:
            break
        ln = raw_ln.strip()
        if not ln or len(ln) > 1000:
            continue
        p, q, host = split_url(ln if ln.startswith("/") else "/" + ln)
        ev = HttpEvent(method="GET", path=p, query=q, host=host, source="fwaf")
        yield Labelled(ev, label, "normal" if label == 0 else "anomalous", "fwaf")


def load_labelled(data_dir: Path | None = None, limit_per_source: int | None = None,
                  include_extra: bool = False) -> list[Labelled]:
    d = (data_dir or settings.data_dir) / "web"
    out: list[Labelled] = []
    csic = d / "csic2010"
    if csic.exists():
        for fname, label in (("normalTrafficTraining.txt", 0), ("normalTrafficTest.txt", 0), ("anomalousTrafficTest.txt", 1)):
            p = csic / fname
            if not p.exists():
                continue
            for i, ev in enumerate(iter_csic(p)):
                if limit_per_source and i >= limit_per_source:
                    break
                out.append(Labelled(ev, label, "normal" if label == 0 else "anomalous", "csic"))
    ecml = d / "ecml_pkdd"
    if ecml.exists():
        for fname in ("xml_train.txt", "xml_test.txt"):
            p = ecml / fname
            if not p.exists():
                continue
            for i, (ev, fam) in enumerate(iter_ecml(p)):
                if limit_per_source and i >= limit_per_source:
                    break
                out.append(Labelled(ev, 0 if fam == "normal" else 1, fam, "ecml"))
    if include_extra:
        hp = d / "httpparams" / "payload_full.csv"
        if hp.exists():
            for i, item in enumerate(iter_httpparams(hp)):
                if limit_per_source and i >= limit_per_source:
                    break
                out.append(item)
        fwaf = d / "fwaf"
        if fwaf.exists():
            for fname, lbl in (("goodqueries.txt", 0), ("badqueries.txt", 1)):
                p = fwaf / fname
                if not p.exists():
                    continue
                lim = limit_per_source or 25000
                out.extend(iter_fwaf(p, lbl, limit=lim))
    # Analyst-collected samples live separately so they are never truncated by FWAF caps
    # or overwritten when third-party corpora are re-fetched.
    custom_path = d / "analyst_custom" / "analyst_data.jsonl"
    if custom_path.exists():
        from src.web.custom_data import load_labelled_custom
        out.extend(load_labelled_custom(data_dir=data_dir))
    return out


# --------------------------------------------------------------------------- #
# Independent attack payload corpora (never used for training the held-out test)
# --------------------------------------------------------------------------- #
_PAYLOAD_FAMILY = {"sqli": "sqli", "xss": "xss", "lfi": "path", "cmdi": "cmdi", "ldap": "ldap",
                   "xpath": "xpath", "crlf": "crlf", "xxe": "xxe", "ssti": "ssti"}


def load_payload_files(data_dir: Path | None = None) -> dict[str, list[tuple[str, str]]]:
    """Return {file_id: [(family, payload), ...]} from data/payloads/*/*.txt."""
    root = (data_dir or settings.data_dir) / "payloads"
    out: dict[str, list[tuple[str, str]]] = {}
    if not root.exists():
        return out
    for p in sorted(root.glob("*/*.txt")):
        group = p.parent.name
        if group == "recon":
            continue
        fam = _PAYLOAD_FAMILY.get(group, group)
        items = []
        for ln in p.read_bytes().decode("utf-8", errors="replace").splitlines():
            s = ln.strip()
            # <8 chars = probe fragments (%28, desc, global, admin*), not attacks on their own
            if not s or s.startswith("#") or len(s) < 8 or len(s) > 600:
                continue
            items.append((fam, s))
        if items:
            out[f"{group}/{p.stem}"] = items
    return out


def load_recon_paths(data_dir: Path | None = None, max_n: int = 3000) -> list[str]:
    root = (data_dir or settings.data_dir) / "payloads" / "recon"
    paths: list[str] = []
    for p in sorted(root.glob("*.txt")) if root.exists() else []:
        for ln in p.read_text(errors="replace").splitlines():
            s = ln.strip()
            if s and not s.startswith("#") and " " not in s and len(s) < 120:
                paths.append("/" + s.lstrip("/"))
    return paths[:max_n]


# --------------------------------------------------------------------------- #
# Synthetic modern traffic: realistic benign requests incl. HARD NEGATIVES, and
# payload-injected attacks, so the model is not only an "old e-commerce site" model.
# --------------------------------------------------------------------------- #
_WORDS = ("union station select your plan drop down menu insert coin update profile delete account "
          "order by price table of contents from the editor and or not like join create new script "
          "alert system admin user guide how to exec summary sleep timer shell commands cat food "
          "benchmark results where is the file load more declare variable").split()
_NAMES = ["O'Brien", "D'Angelo", "Anne-Marie", "Müller", "李雷", "Nguyen", "O'Neil", "McDonald's", "Jean-Luc",
          "María José", "Renée", "Zoë", "Smith & Sons", "Tom & Jerry", "AT&T", "5' 11\"", "R&D"]
_SEARCH = ["wireless headphones", "best pizza near me", "how to select a laptop", "union station schedule",
           "drop shipping guide", "insert coin arcade", "select all from list excel", "or else (movie)",
           "1=1 explained", "cats & dogs", "C++ tutorial", "what's new?", "price < 50", "size > 10",
           "<3 love", "rock-n-roll", "100% cotton", "a/b testing", "user@example.com", "x*y=z",
           "javascript tutorial", "script tag explained", "SQL injection prevention", "alert dialog design",
           "select * from tutorial", "etc passwd file explained", "how do I cd .. in terminal"]


def _rs(rng: random.Random, n: int, alphabet: str = string.ascii_lowercase + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _uuid(rng: random.Random) -> str:
    h = _rs(rng, 32, "0123456789abcdef")
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def _jwt(rng: random.Random) -> str:
    return ".".join(_rs(rng, n, string.ascii_letters + string.digits + "-_") for n in (36, 120, 43))


def _benign_path(rng: random.Random) -> tuple[str, str]:
    kind = rng.random()
    if kind < 0.18:
        return rng.choice(["/", "/index.html", "/about", "/contact", "/pricing", "/blog", "/login", "/signup",
                           "/products", "/cart", "/checkout", "/faq", "/terms", "/privacy", "/dashboard"]), ""
    if kind < 0.34:
        return f"/static/{rng.choice(['js','css','img','fonts'])}/{_rs(rng, 8)}.{rng.choice(['js','css','png','jpg','woff2','svg','ico'])}", \
               rng.choice(["", f"v={rng.randint(1, 999)}", f"{_rs(rng, 8)}"])
    if kind < 0.52:
        return f"/api/v{rng.randint(1, 3)}/{rng.choice(['users','orders','items','products','posts','comments'])}/{rng.randint(1, 99999)}", \
               rng.choice(["", "expand=details", f"fields={rng.choice(['id,name', 'name,email'])}"])
    if kind < 0.62:
        return f"/api/v1/{rng.choice(['users','items'])}/{_uuid(rng)}", ""
    if kind < 0.74:
        return f"/blog/{_rs(rng, 6, string.ascii_lowercase)}-{_rs(rng, 5, string.ascii_lowercase)}-{rng.randint(2015, 2026)}", \
               rng.choice(["", "utm_source=newsletter&utm_medium=email", "ref=twitter"])
    if kind < 0.86:
        q = rng.choice(_SEARCH + [" ".join(rng.sample(_WORDS, rng.randint(1, 4)))])
        from urllib.parse import quote_plus
        return rng.choice(["/search", "/s", "/api/search"]), f"q={quote_plus(q)}&page={rng.randint(1, 20)}"
    return f"/products/{rng.randint(1, 9999)}", f"color={rng.choice(['red','blue','black'])}&size={rng.choice(['S','M','L','XL'])}&sort={rng.choice(['price','rating','newest'])}"


def synth_benign(n: int, seed: int = 7) -> list[HttpEvent]:
    from urllib.parse import quote, quote_plus
    import json as _json
    rng = random.Random(seed)
    uas = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
           "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
           "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) Gecko/20100101 Firefox/125.0",
           "Googlebot/2.1 (+http://www.google.com/bot.html)", "curl/8.4.0", "python-requests/2.31.0"]
    out: list[HttpEvent] = []
    for _ in range(n):
        r = rng.random()
        path, query = _benign_path(rng)
        method, body, ctype = "GET", "", ""
        if r < 0.13:  # form post with names containing apostrophes / ampersands
            method, ctype = "POST", "application/x-www-form-urlencoded"
            path = rng.choice(["/login", "/register", "/contact", "/profile/update", "/checkout"])
            fields = {"name": rng.choice(_NAMES), "email": f"{_rs(rng, 7)}@{rng.choice(['gmail.com','corp.io','mail.org'])}",
                      "message": " ".join(rng.sample(_WORDS, rng.randint(3, 9))) + rng.choice(["", "!", "?", "..."]),
                      "password": _rs(rng, rng.randint(8, 16), string.ascii_letters + string.digits + "!@#$%^&*-_=+")}
            keys = rng.sample(list(fields), rng.randint(2, 4))
            body = "&".join(f"{k}={quote_plus(fields[k])}" for k in keys)
            query = ""
        elif r < 0.22:  # JSON API
            method, ctype = rng.choice(["POST", "PUT", "PATCH"]), "application/json"
            path = f"/api/v{rng.randint(1, 3)}/{rng.choice(['orders','users','comments','items'])}"
            obj = {"id": rng.randint(1, 9999), "title": " ".join(rng.sample(_WORDS, 3)),
                   "note": rng.choice(_NAMES) + " said: " + " ".join(rng.sample(_WORDS, 4)),
                   "tags": rng.sample(_WORDS, 2), "price": round(rng.uniform(1, 500), 2), "active": rng.random() < .5}
            body, query = _json.dumps(obj), ""
        headers = {"user-agent": rng.choice(uas), "accept": "text/html,application/json;q=0.9,*/*;q=0.8",
                   "accept-language": "en-US,en;q=0.9", "host": "example.test"}
        if ctype:
            headers["content-type"] = ctype
        if rng.random() < .3:
            headers["authorization"] = "Bearer " + _jwt(rng)
        if rng.random() < .3:
            headers["cookie"] = f"sid={_rs(rng, 32)}; theme=dark; _ga=GA1.2.{rng.randint(10**8, 10**9)}.{rng.randint(10**9, 2*10**9)}"
        out.append(HttpEvent(method=method, path=path, query=query, headers=headers, body=body, host="example.test", source="synthetic"))
    return out


def inject_payloads(payloads: list[tuple[str, str]], per_payload: int = 2, seed: int = 11) -> list[Labelled]:
    """Embed raw attack payloads into realistic benign requests (GET param, form field, JSON value, path)."""
    from urllib.parse import quote, quote_plus
    import json as _json
    rng = random.Random(seed)
    base = synth_benign(len(payloads) * per_payload + 10, seed=seed + 1)
    out: list[Labelled] = []
    i = 0
    for fam, pl in payloads:
        for _ in range(per_payload):
            ev = base[i % len(base)]
            i += 1
            mode = rng.random()
            enc = rng.choice([lambda s: quote_plus(s), lambda s: quote(s, safe=""), lambda s: s.replace(" ", "+"), lambda s: quote(quote(s, safe=""), safe="")])
            if mode < 0.45:
                name = rng.choice(["q", "id", "search", "name", "user", "file", "page", "cat", "url", "cmd", "redirect", "item"])
                ev = HttpEvent(method="GET", path=ev.path if "/api/" in ev.path or ev.path in ("/search", "/s") else rng.choice(["/search", "/item", "/view", "/products", "/api/v1/items"]),
                               query=f"{name}={enc(pl)}" + ("&page=1" if rng.random() < .4 else ""), headers=ev.headers, host=ev.host, source="synthetic")
            elif mode < 0.75:
                name = rng.choice(["username", "comment", "message", "email", "name", "q", "title", "password"])
                ev = HttpEvent(method="POST", path=rng.choice(["/login", "/comment", "/contact", "/register"]),
                               headers={**ev.headers, "content-type": "application/x-www-form-urlencoded"},
                               body=f"{name}={enc(pl)}&submit=1", host=ev.host, source="synthetic")
            elif mode < 0.9:
                ev = HttpEvent(method="POST", path="/api/v1/items", headers={**ev.headers, "content-type": "application/json"},
                               body=_json.dumps({"title": pl, "id": rng.randint(1, 999)}), host=ev.host, source="synthetic")
            else:
                ev = HttpEvent(method="GET", path="/" + enc(pl).lstrip("/"), query="", headers=ev.headers, host=ev.host, source="synthetic")
            out.append(Labelled(ev, 1, fam, "payload"))
    return out


def to_frame(items: list[Labelled]) -> pd.DataFrame:
    return pd.DataFrame({"label": [i.label for i in items], "family": [i.family for i in items], "source": [i.source for i in items]})
