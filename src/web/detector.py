"""WebThreatDetector: fuses signatures + ML + per-site calibration into one explainable verdict."""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from src.config import settings
from src.security import verify_model_integrity
from src.web.http_event import HttpEvent
from src.web.ml_features import NUMERIC_NAMES, numeric_features, numeric_matrix, payload_text
from src.web.signatures import Hit, combine_weights, dominant_category, scan_event

BUNDLE_NAME = "web_threat_bundle.joblib"
META_NAME = "web_model_metadata.json"

# Detection profiles: the "which mistake is worse" knob. Default = balanced.
PROFILES: dict[str, dict[str, float]] = {
    "balanced":  {"ml_cap": 0.62, "crit": 0.88, "high": 0.72, "med": 0.50, "low": 0.30, "thr_q": 0.995},
    # ml_cap stays strictly below high (0.68) so ML-only alerts are capped at MEDIUM
    "sensitive": {"ml_cap": 0.65, "crit": 0.85, "high": 0.68, "med": 0.45, "low": 0.25, "thr_q": 0.99},
    "strict":    {"ml_cap": 0.52, "crit": 0.90, "high": 0.78, "med": 0.55, "low": 0.35, "thr_q": 0.999},
}

# Category -> analyst playbook (web specific)
PLAYBOOKS: dict[str, list[str]] = {
    "SQL Injection": [
        "Confirm whether the parameter reaches a database query; review the app log for SQL errors at this timestamp.",
        "Make sure the endpoint uses parameterised queries / ORM binding (not string concatenation).",
        "Block the source IP at the edge/WAF and check whether the same IP sent other payloads (Attackers view).",
        "If any response was unusually large or slow, treat as potential data exposure and escalate.",
    ],
    "Cross-Site Scripting": [
        "Check whether the value is reflected or stored in any page; test the endpoint with the same payload in a safe browser.",
        "Verify output encoding and a strict Content-Security-Policy on the affected page.",
        "Search stored content (comments, profiles) for the same payload and sanitise/remove it.",
    ],
    "Path Traversal": [
        "Verify the endpoint canonicalises paths and restricts file access to an allow-listed directory.",
        "Review access logs for 200 responses with unusually large bodies from this IP (possible file disclosure).",
        "Block the source IP and rotate any secrets that live in files the attacker targeted.",
    ],
    "Command Injection": [
        "Treat as HIGH PRIORITY: check the host for unexpected processes, outbound connections or new files.",
        "Audit the code path for shell calls built from user input; replace with argument arrays / library calls.",
        "Block the source IP immediately; preserve logs for forensics.",
    ],
    "Log4Shell / JNDI": [
        "Verify every Java service is patched (Log4j >= 2.17.1) and outbound LDAP/RMI/DNS from app servers is blocked.",
        "Search egress logs for callbacks to the attacker domain in the payload.",
    ],
    "Shellshock": ["Confirm no CGI/bash handlers are exposed; patch bash; block the source IP."],
    "LDAP Injection": ["Escape LDAP filter metacharacters and use parameterised filters; review auth logs for bypass."],
    "XPath Injection": ["Use parameterised XPath; review responses for leaked XML nodes."],
    "SSI Injection": ["Disable SSI exec/include on user-controlled content; check for stored payloads."],
    "XXE": ["Disable external entities / DTDs in the XML parser; check for outbound requests from the app."],
    "Template Injection": ["Never render user input as a template; check app logs for evaluated expressions."],
    "SSRF": ["Enforce an allow-list for outbound fetches; block link-local/metadata addresses; review egress logs."],
    "Remote Code Execution": ["Treat as HIGH PRIORITY: patch the framework, review the host for compromise, block the IP."],
    "Deserialization": ["Reject untrusted serialized objects; patch gadget libraries; inspect for post-exploitation."],
    "Header Injection": ["Strip CR/LF from values placed in headers; verify response-splitting is not possible."],
    "Web Shell": ["Search the web root for the named file; compare against a clean deployment; hunt for uploaded scripts."],
    "Recon / Scanner": [
        "Usually low impact on its own: confirm nothing sensitive (.git, .env, backups, admin panels) is actually reachable.",
        "Rate-limit or block the IP; watch for a follow-up exploitation attempt from the same address.",
    ],
    "Brute Force": [
        "Enforce account lockout / progressive delays and MFA; check whether any attempt succeeded (200/302 after many 401s).",
        "Block or CAPTCHA the source IP and reset passwords for targeted accounts.",
    ],
    "Known CVE Exploit": [
        "Identify the product/CVE from the evidence, and check that it is installed and patched on this site's stack.",
        "If the product is present and unpatched, treat as an emergency: patch or isolate, and review logs for earlier successful requests.",
        "Block the source IP and look for follow-up requests (web shells, new admin users, outbound connections).",
    ],
    "Open Redirect": [
        "Check the redirect handler validates the target against an allow-list of your own paths/domains.",
        "Search for the same link in emails/ads: open redirects are commonly used to make phishing links look legitimate.",
    ],
    "Prototype Pollution": [
        "Review code that merges user-supplied JSON/query objects into existing objects (lodash merge, Object.assign loops).",
        "Reject or strip __proto__ / constructor / prototype keys at the input layer and update affected libraries.",
    ],
    "Credential Stuffing": [
        "Many different accounts were tried from one source: likely a leaked-credential list. Block the IP and add rate limiting per IP and per account.",
        "Force a password reset for any accounts that logged in successfully from this IP, and enable MFA / CAPTCHA on login.",
    ],
    "API Abuse": [
        "Sequential object IDs were requested: verify the endpoint enforces per-user ownership checks (BOLA/IDOR).",
        "Check access logs for 200 responses to IDs the caller should not own; use unpredictable IDs and rate limits.",
    ],
    "Scraper / Bot": [
        "Decide whether this is a legitimate crawler (search engine, partner) or content scraping; verify via reverse DNS for known bots.",
        "Apply rate limiting or a challenge for unverified automation, and consider robots.txt + bot-management rules.",
    ],
    "Honeypot Trigger": [
        "A URL that no real user should visit was requested: the source is almost certainly a scanner or attacker. Block the IP.",
        "Review what else this IP requested (Attackers view) and keep the honeypot paths listed under Disallow in robots.txt.",
    ],
    "Request Flood": ["Apply rate limiting / connection limits at the edge; consider a CDN/WAF challenge for this IP."],
    "Protocol Anomaly": ["Malformed or unusual HTTP structure: confirm the front-end proxy normalises requests; block repeat offenders."],
    "Anomalous Request": [
        "No named signature matched; the ML model finds this request unlike normal traffic for this site.",
        "Review the request. Mark True Positive / False Positive so the model learns this site's normal.",
    ],
    "NoSQL Injection": [
        "Validate JSON/query input types strictly: reject objects/operators ($ne, $gt, $where, $regex) where strings/scalars are expected.",
        "Disable server-side JavaScript execution ($where / $function) in MongoDB and use parameterized driver queries.",
    ],
    "JWT Attack": [
        "Strictly allowlist the expected JWT signing algorithm server-side (never accept 'alg: none' or header-driven algorithm selection).",
        "Reject embedded jwk/jku/x5u headers and sanitize 'kid' against an explicit key-ID allowlist.",
    ],
    "GraphQL Abuse": [
        "Disable introspection (__schema / __type) in production environments.",
        "Enforce query depth limits, alias limits, batch-size caps, and per-operation cost analysis.",
    ],
    "XSLT Injection": [
        "Disable external entity resolution, document() URI loads, and script/extension namespaces in the XSLT processor.",
        "Avoid compiling user-supplied XSLT stylesheets.",
    ],
    "CSV Injection": [
        "Prefix untrusted exported spreadsheet cells beginning with =, +, -, @, tab, or CR with a single quote (').",
        "Review export pipelines that stream raw request data to CSV/Excel.",
    ],
    "LaTeX Injection": [
        "Run TeX engines in restricted/sandboxed mode with --no-shell-escape and disable \\input/\\write18 primitives.",
        "Validate user-supplied text before compiling PDF/LaTeX documents.",
    ],
    "Prompt Injection": [
        "Separate untrusted user input from system instructions and enforce least-privilege tool access with human confirmation.",
        "Inspect model outputs and egress links before displaying or executing downstream actions.",
    ],
    "File Upload Abuse": [
        "Enforce a strict server-side extension and MIME/magic-byte allowlist; reject double extensions and path separators.",
        "Store uploads outside the web root using server-generated random filenames.",
    ],
    "Evasion": ["Heavily encoded payloads are rarely legitimate; review the decoded request."],
}

FAMILY_TO_CATEGORY = {
    "sqli": "SQL Injection", "xss": "Cross-Site Scripting", "path": "Path Traversal", "cmdi": "Command Injection",
    "ldap": "LDAP Injection", "xpath": "XPath Injection", "ssi": "SSI Injection", "crlf": "Header Injection",
    "xxe": "XXE", "ssti": "Template Injection", "anomalous": "Anomalous Request", "other": "Anomalous Request",
}


@dataclass
class Verdict:
    risk: float                       # 0-100
    severity: str                     # CRITICAL | HIGH | MEDIUM | LOW | INFO
    is_threat: bool                   # risk >= medium
    category: str
    ml_prob: float
    sig_score: float
    hits: list[dict[str, Any]] = field(default_factory=list)
    ngrams: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    owasp: str = ""
    mitre: str = ""
    latency_ms: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


class WebThreatDetector:
    """Thread-safe inference wrapper. Loads the trained bundle once."""

    def __init__(self, bundle_path: Path | None = None, profile: str | None = None,
                 verify_integrity: bool = True) -> None:
        self.bundle_path = bundle_path or (settings.model_dir / BUNDLE_NAME)
        self.profile_name = profile or settings.detection_profile
        self.profile = PROFILES.get(self.profile_name, PROFILES["balanced"])
        self.ready = False
        self.integrity_error: str | None = None
        self._lock = threading.Lock()
        self.vec = self.text_clf = self.family_clf = self.stacker = None
        self.thresholds: dict[str, float] = {"balanced": 0.8}
        self.version = "rules-only"
        self._ngram_names = None
        if not self.bundle_path.exists():
            return
        if verify_integrity:
            ok, reason = verify_model_integrity(
                self.bundle_path,
                model_dir=self.bundle_path.parent,
                allow_unverified=settings.allow_unverified_models,
            )
            if not ok:
                import logging
                logging.getLogger("soc.detector").error(
                    "Refusing to load web model bundle (%s); falling back to rules-only.", reason
                )
                self.integrity_error = reason
                return
        try:
            b = joblib.load(self.bundle_path)
            self.vec = b["vectorizer"]
            self.text_clf = b["text_clf"]
            self.family_clf = b.get("family_clf")
            self.stacker = b["stacker"]
            self.thresholds = b["thresholds"]
            self.version = b.get("version", "3.0.0")
            if hasattr(self.stacker, "n_jobs"):
                self.stacker.set_params(n_jobs=1)
            self.ready = True
        except Exception as exc:
            import logging
            logging.getLogger("soc.detector").error(
                "Failed loading web model bundle (%s); falling back to rules-only.", type(exc).__name__
            )
            self.integrity_error = f"Corrupt model bundle: {type(exc).__name__}"

    # ------------------------------------------------------------------ ML ---
    def ml_threshold(self, site_override: float | None = None) -> float:
        base = float(self.thresholds.get(self.profile_name, self.thresholds.get("balanced", 0.8)))
        if site_override is not None:
            return max(base, float(site_override))
        return base

    def _ml_scores(self, events: list[HttpEvent], hits_list: list[list[Hit]]):
        texts = [payload_text(e) for e in events]
        X_num = numeric_matrix([numeric_features(e, h) for e, h in zip(events, hits_list)])
        Xt = self.vec.transform(texts)
        p_text = self.text_clf.predict_proba(Xt)[:, 1]
        p = self.stacker.predict_proba(np.column_stack([X_num, p_text]))[:, 1]
        return p, Xt

    def _top_ngrams(self, Xt_row, k: int = 6) -> list[dict[str, Any]]:
        if self._ngram_names is None:
            self._ngram_names = self.vec.get_feature_names_out()
        coef = self.text_clf.coef_[0]
        row = Xt_row.tocoo()
        contrib = row.data * coef[row.col]
        order = np.argsort(contrib)[::-1][:k]
        out = []
        for i in order:
            if contrib[i] <= 0.02:
                break
            gram = str(self._ngram_names[row.col[i]]).replace("\x1f", "|")
            if gram.strip():
                out.append({"ngram": gram, "weight": round(float(contrib[i]), 3)})
        return out

    # -------------------------------------------------------------- fusion ---
    def _fuse(self, sig: float, p: float | None, thr: float) -> float:
        prof = self.profile
        if p is None:
            risk = sig
        else:
            hi = p >= thr
            strength = 0.5 + 0.5 * (p - thr) / max(1e-6, 1.0 - thr) if hi else 0.0
            ml_contrib = 0.8 * strength
            risk = 1.0 - (1.0 - sig) * (1.0 - ml_contrib)
            if sig < 0.3:
                risk = min(risk, prof["ml_cap"])      # ML alone can never exceed MEDIUM (balanced)
            if not hi and sig == 0.0:
                risk = 0.2 * min(p / max(thr, 1e-6), 1.0)
        return float(min(risk, 0.999))

    def _severity(self, risk: float) -> str:
        pr = self.profile
        if risk >= pr["crit"]:
            return "CRITICAL"
        if risk >= pr["high"]:
            return "HIGH"
        if risk >= pr["med"]:
            return "MEDIUM"
        if risk >= pr["low"]:
            return "LOW"
        return "INFO"

    # ---------------------------------------------------------------- API ---
    def analyze(self, events: list[HttpEvent], site_thresholds: list[float | None] | None = None,
                explain: bool = True) -> list[Verdict]:
        t0 = time.perf_counter()
        if not events:
            return []
        hits_list = [scan_event(e) for e in events]
        probs: np.ndarray | None = None
        Xt = None
        fam_pred: list[str] = []
        ngrams_by_i: dict[int, list[dict[str, Any]]] = {}
        if self.ready:
            with self._lock:
                probs, Xt = self._ml_scores(events, hits_list)
                if self.family_clf is not None:
                    fam_pred = [str(x) for x in self.family_clf.predict(Xt)]
                if explain:
                    for i, hits in enumerate(hits_list):
                        sig = combine_weights(hits)
                        p = float(probs[i])
                        thr = self.ml_threshold((site_thresholds or [None] * len(events))[i])
                        if self._fuse(sig, p, thr) >= self.profile["low"]:
                            ngrams_by_i[i] = self._top_ngrams(Xt[i])
        out: list[Verdict] = []
        for i, (ev, hits) in enumerate(zip(events, hits_list)):
            sig = combine_weights(hits)
            p = float(probs[i]) if probs is not None else None
            thr = self.ml_threshold((site_thresholds or [None] * len(events))[i])
            risk = self._fuse(sig, p, thr)
            sev = self._severity(risk)
            cat = dominant_category(hits)
            if not cat and p is not None and p >= thr:
                cat = FAMILY_TO_CATEGORY.get(fam_pred[i], "Anomalous Request") if fam_pred else "Anomalous Request"
            cat = cat or "Normal"
            ngr = ngrams_by_i.get(i, [])
            top = sorted(hits, key=lambda h: -h.weight)
            owasp = next((h.owasp for h in top if h.owasp), "")
            mitre = next((h.mitre for h in top if h.mitre), "")
            is_threat = risk >= self.profile["med"]
            out.append(Verdict(
                risk=round(risk * 100, 2), severity=sev, is_threat=is_threat, category=cat,
                ml_prob=round(p, 4) if p is not None else 0.0, sig_score=round(sig, 4),
                hits=[h.as_dict() for h in top[:8]], ngrams=ngr,
                summary=self._summary(cat, sev, risk, top, p, thr, self.profile["low"]), owasp=owasp, mitre=mitre,
            ))
        lat = (time.perf_counter() - t0) * 1000 / len(events)
        for v in out:
            v.latency_ms = round(lat, 3)
        return out

    def analyze_one(self, ev: HttpEvent, site_threshold: float | None = None) -> Verdict:
        return self.analyze([ev], [site_threshold])[0]

    @staticmethod
    def _summary(cat: str, sev: str, risk: float, hits: list[Hit], p: float | None, thr: float,
                 low_thr: float = 0.30) -> str:
        if risk < low_thr:
            return "No attack indicators; request looks like normal site traffic."
        if hits:
            h = hits[0]
            extra = f" ML model {'agrees' if (p or 0) >= thr else 'does not flag it'} ({(p or 0):.0%})." if p is not None else ""
            more = f" (+{len(hits) - 1} more indicators)" if len(hits) > 1 else ""
            return f"{cat}: {h.name} in {h.location}{'/' + h.param if h.param else ''}{more}.{extra}"
        return (f"No named signature matched, but the ML model scores this request {(p or 0):.0%} "
                f"(alert threshold {thr:.0%}); it differs from normal traffic. Needs analyst review.")


_DETECTOR: WebThreatDetector | None = None
_DLOCK = threading.Lock()


def get_detector() -> WebThreatDetector:
    global _DETECTOR
    if _DETECTOR is None:
        with _DLOCK:
            if _DETECTOR is None:
                _DETECTOR = WebThreatDetector()
    return _DETECTOR


def reset_detector() -> None:
    global _DETECTOR
    with _DLOCK:
        _DETECTOR = None


def load_metadata() -> dict[str, Any]:
    p = settings.model_dir / META_NAME
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
