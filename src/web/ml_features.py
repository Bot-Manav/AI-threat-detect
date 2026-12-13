"""Feature extraction for the web-request ML model.

Two complementary views of each request:

* ``payload_text``   - decoded attacker-controlled content (path + parameter values),
                       fed to a character n-gram TF-IDF model. Host, User-Agent, cookies and
                       parameter *names* are deliberately excluded so the model learns what an
                       attack looks like, not which lab/site a dataset came from.
* ``numeric_features`` - structural statistics and signature-derived scores, fed to a
                       gradient-boosted stacker together with the text model's score.
"""
from __future__ import annotations

import math
import re
from typing import Any

import numpy as np

from src.web.http_event import HttpEvent
from src.web.normalize import Normalized, normalize, shannon_entropy
from src.web.signatures import Hit, combine_weights, scan_event

_SEG_WORDY = re.compile(r"^[a-z]{3,}$")
_HEXISH = re.compile(r"^[0-9a-f]{8,}$")
_DIGITS = re.compile(r"^\d+$")

SPECIALS = "'\"<>();|&$`{}[]\\/%=*-#!@^~?:,+"
SQL_WORDS = ("select", "union", "insert", "update", "delete", "drop", "from", "where", "having", "order", "group",
             "and", "or", "null", "sleep", "benchmark", "exec", "table", "concat", "like", "case", "when", "declare")
JS_WORDS = ("script", "alert", "onerror", "onload", "javascript", "document", "cookie", "eval", "iframe", "img", "svg", "src", "window")
SH_WORDS = ("cat", "passwd", "bash", "wget", "curl", "whoami", "chmod", "cmd.exe", "powershell", "nc", "echo", "etc", "id", "sh")

CATEGORY_KEYS = ["SQL Injection", "Cross-Site Scripting", "Path Traversal", "Command Injection", "LDAP Injection",
                 "XPath Injection", "SSI Injection", "XXE", "Template Injection", "SSRF", "Recon / Scanner"]

NUMERIC_NAMES: list[str] = [
    "n_params", "n_query", "n_body", "path_len", "path_depth", "path_has_ext", "path_pct", "url_len", "body_len",
    "val_len_sum", "val_len_max", "val_len_mean", "special_ratio", "special_ratio_max", "alpha_ratio", "digit_ratio",
    "upper_ratio", "space_ratio", "pct_ratio_raw", "entropy_mean", "entropy_max", "decode_rounds_max", "multi_encoded",
    "null_byte", "comment_obf", "unicode_obf", "n_sql_words", "n_js_words", "n_sh_words", "quote_count", "lt_gt_count",
    "paren_count", "semicolon_count", "has_dotdot", "is_post", "is_get", "method_other", "n_unique_chars_max",
    "sig_score", "sig_n_hits", "sig_max_weight", "sig_n_categories",
] + [f"sig_{c.split()[0].lower()}_{i}" for i, c in enumerate(CATEGORY_KEYS)]


def _special_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for ch in s if ch in SPECIALS) / len(s)


def _count_words(text: str, words: tuple[str, ...]) -> int:
    return sum(len(re.findall(rf"\b{re.escape(w)}\b" if w.isalpha() else re.escape(w), text)) for w in words)


def path_shape(path: str) -> str:
    """Abstract a URL path so site-specific words don't leak into the model."""
    n = normalize(path)
    segs = [s for s in n.raw_decoded.split("/") if s != ""]
    out = []
    for s in segs[:12]:
        low = s.lower()
        if s in ("..", ".", "..."):
            out.append(s)
        elif _DIGITS.match(s):
            out.append("<n>")
        elif _HEXISH.match(low):
            out.append("<hex>")
        elif "." in s and len(s.rsplit(".", 1)[-1]) <= 5 and s.rsplit(".", 1)[-1].isalnum():
            out.append("<f>." + s.rsplit(".", 1)[-1].lower())
        elif _SEG_WORDY.match(low) and len(low) <= 20:
            out.append("<w>")
        else:
            out.append(s)          # unusual segments keep their literal content (attacks live here)
    return "/" + "/".join(out)


def payload_text(ev: HttpEvent, normalized_cache: dict[str, Normalized] | None = None) -> str:
    """Decoded attacker-controlled content as a single string for n-gram modelling."""
    parts: list[str] = []
    for loc, name, value in ev.content_params():
        if loc == "path":
            ps = path_shape(value)
            # keep the literal decoded path only when it contains non-trivial characters
            n = normalize(value)
            if any(ch in n.raw_decoded for ch in "'\"<>()|;&$`{}\\%\x00") or ".." in n.raw_decoded:
                parts.append("P " + n.text[:300])
            else:
                parts.append("P " + ps)
        else:
            n = normalize(value)
            if n.text:
                parts.append("V " + n.text[:600])
        # names matter only when they themselves look malicious (checked via signatures); skip otherwise
        if name and loc != "path" and any(ch in name for ch in "'\"<>()|;&$`{}[]\\%"):
            parts.append("N " + normalize(name).text[:120])
    return " \x1f ".join(parts)[:4000]


def numeric_features(ev: HttpEvent, hits: list[Hit] | None = None) -> dict[str, float]:
    hits = scan_event(ev) if hits is None else hits
    params = ev.content_params()
    vals_raw = [v for loc, _, v in params if loc != "path"]
    norms = [normalize(v) for v in vals_raw]
    texts = [n.text for n in norms]
    all_text = " ".join(texts)
    lens = [len(t) for t in texts] or [0]
    sr = [_special_ratio(t) for t in texts] or [0.0]
    ent = [shannon_entropy(t) for t in texts if t] or [0.0]
    path_n = normalize(ev.path)
    joined = all_text + " " + path_n.text
    n_chars = max(len(all_text), 1)
    cats = {c: 0.0 for c in CATEGORY_KEYS}
    for h in hits:
        if h.category in cats:
            cats[h.category] = max(cats[h.category], h.weight / 10.0)
    flags = set().union(*[n.flags for n in norms], path_n.flags) if norms else set(path_n.flags)
    feats: dict[str, float] = {
        "n_params": len(vals_raw), "n_query": len(ev.query_params()), "n_body": len(ev.body_params()) if ev.body else 0,
        "path_len": len(ev.path), "path_depth": ev.path.count("/"), "path_has_ext": float("." in ev.path.rsplit("/", 1)[-1]),
        "path_pct": ev.path.count("%"), "url_len": len(ev.url), "body_len": len(ev.body),
        "val_len_sum": sum(lens), "val_len_max": max(lens), "val_len_mean": float(np.mean(lens)),
        "special_ratio": _special_ratio(all_text), "special_ratio_max": max(sr),
        "alpha_ratio": sum(ch.isalpha() for ch in all_text) / n_chars,
        "digit_ratio": sum(ch.isdigit() for ch in all_text) / n_chars,
        "upper_ratio": sum(ch.isupper() for v in vals_raw for ch in v) / max(sum(len(v) for v in vals_raw), 1),
        "space_ratio": all_text.count(" ") / n_chars,
        "pct_ratio_raw": sum(v.count("%") for v in vals_raw) / max(sum(len(v) for v in vals_raw), 1),
        "entropy_mean": float(np.mean(ent)), "entropy_max": max(ent),
        "decode_rounds_max": max([n.rounds for n in norms] + [path_n.rounds]),
        "multi_encoded": float("multi_encoded" in flags), "null_byte": float("null_byte" in flags),
        "comment_obf": float("comment_obfuscation" in flags), "unicode_obf": float("unicode_obfuscation" in flags),
        "n_sql_words": _count_words(joined, SQL_WORDS), "n_js_words": _count_words(joined, JS_WORDS),
        "n_sh_words": _count_words(joined, SH_WORDS), "quote_count": joined.count("'") + joined.count('"'),
        "lt_gt_count": joined.count("<") + joined.count(">"), "paren_count": joined.count("(") + joined.count(")"),
        "semicolon_count": joined.count(";"), "has_dotdot": float(".." in joined),
        "is_post": float(ev.method == "POST"), "is_get": float(ev.method == "GET"),
        "method_other": float(ev.method not in ("GET", "POST")),
        "n_unique_chars_max": max([len(set(t)) for t in texts] or [0]),
        "sig_score": combine_weights(hits), "sig_n_hits": len({h.rule_id for h in hits}),
        "sig_max_weight": max([h.weight for h in hits], default=0.0) / 10.0,
        "sig_n_categories": len({h.category for h in hits if h.category != "Evasion"}),
    }
    for i, c in enumerate(CATEGORY_KEYS):
        feats[f"sig_{c.split()[0].lower()}_{i}"] = cats[c]
    return feats


def numeric_matrix(rows: list[dict[str, float]]) -> np.ndarray:
    return np.array([[r[n] for n in NUMERIC_NAMES] for r in rows], dtype=np.float32)


def featurize(events: list[HttpEvent]) -> tuple[list[str], np.ndarray, list[list[Hit]]]:
    texts, rows, all_hits = [], [], []
    for ev in events:
        hits = scan_event(ev)
        all_hits.append(hits)
        texts.append(payload_text(ev))
        rows.append(numeric_features(ev, hits))
    return texts, numeric_matrix(rows), all_hits
