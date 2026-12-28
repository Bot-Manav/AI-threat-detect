"""Hardened Flask + Waitress SOC API & Web Console."""
from __future__ import annotations

import io
import json
import logging
import os
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import pandas as pd
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from src.config import settings
from src.data_loader import NSL_KDD_TXT_COLUMNS
from src.features import FEATURE_GROUPS, NSL_KDD_FEATURES, SCENARIO_PRESETS
from src.predict import ThreatInferenceEngine, get_engine
from src.storage import (
    VALID_STATUSES,
    delete_alert,
    get_alert,
    get_analytics_summary,
    get_latest_alert,
    init_db,
    list_alerts,
    save_alert,
    save_batch_alerts,
    update_alert_status,
)

logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s - %(message)s",
)
logger = logging.getLogger("soc.api")


class SlidingWindowRateLimiter:
    """Thread-safe per-client sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[client_key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0


def _parse_uploaded_flows(file_storage) -> pd.DataFrame:
    filename = (file_storage.filename or "").lower()
    raw_bytes = file_storage.read()
    if not raw_bytes:
        raise ValueError("Uploaded file is empty.")

    if filename.endswith(".csv"):
        df = pd.read_csv(io.BytesIO(raw_bytes))
        if df.shape[1] in (42, 43) and "protocol_type" not in df.columns:
            df = pd.read_csv(io.BytesIO(raw_bytes), header=None)
            cols = NSL_KDD_TXT_COLUMNS if df.shape[1] == 43 else (NSL_KDD_FEATURES + ["class"])
            df.columns = cols
        return df
    if filename.endswith(".txt"):
        df = pd.read_csv(io.BytesIO(raw_bytes), header=None)
        if df.shape[1] == 43:
            df.columns = NSL_KDD_TXT_COLUMNS
        elif df.shape[1] == 42:
            df.columns = NSL_KDD_FEATURES + ["class"]
        elif df.shape[1] == 41:
            df.columns = NSL_KDD_FEATURES
        else:
            raise ValueError(f"Unsupported column count ({df.shape[1]}) in .txt upload.")
        return df
    if filename.endswith(".arff"):
        from scipy.io import arff

        text_stream = io.StringIO(raw_bytes.decode("utf-8", errors="replace"))
        data, _ = arff.loadarff(text_stream)
        df = pd.DataFrame(data)
        for col in df.select_dtypes(include=["object"]).columns:
            df[col] = df[col].apply(lambda x: x.decode("utf-8") if isinstance(x, bytes) else x)
        return df
    raise ValueError("Unsupported file type. Upload a .csv, .txt, or .arff network flow file.")


def create_app(
    db_path: Path | None = None,
    engine: ThreatInferenceEngine | None = None,
    rate_limit_per_min: int | None = None,
) -> Flask:
    template_dir = str(settings.base_dir / "templates")
    static_dir = str(settings.base_dir / "static")

    app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)
    app.secret_key = settings.secret_key
    app.config["MAX_CONTENT_LENGTH"] = settings.max_upload_bytes
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["DASHBOARD_PASSWORD"] = settings.dashboard_password
    app.config["DEV_ALLOW_NO_AUTH"] = settings.dev_allow_no_auth

    target_db = db_path or settings.db_path
    init_db(target_db)
    from src.storage import set_default_db
    from src.web import api as web_api
    set_default_db(target_db)
    web_api.register(app)
    _csrf_guard = web_api._csrf_guard
    limiter = SlidingWindowRateLimiter(rate_limit_per_min or settings.rate_limit_per_min)

    def _get_engine() -> ThreatInferenceEngine:
        return engine or get_engine()

    @app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_err):
        return jsonify({"success": False, "error": "Payload exceeds maximum allowed upload size."}), 413

    def _enforce_rate_limit():
        client_ip = request.remote_addr or "local"
        allowed, retry_after = limiter.allow(client_ip)
        if not allowed:
            return jsonify({
                "success": False,
                "error": f"Rate limit exceeded. Retry in {retry_after}s.",
            }), 429
        return None

    # --- UI Routes ---
    @app.route("/flow")
    def index():
        eng = _get_engine()
        meta = eng.get_metadata()
        analytics = get_analytics_summary(target_db)
        return render_template(
            "index.html",
            active_page="console",
            feature_groups=FEATURE_GROUPS,
            categorical_vocab=eng.categorical_vocab,
            presets=SCENARIO_PRESETS,
            meta=meta,
            analytics=analytics,
        )

    @app.route("/history")
    def history():
        severity = request.args.get("severity", "ALL")
        status = request.args.get("status", "ALL")
        category = request.args.get("category", "ALL")
        query = request.args.get("q", "").strip()

        alerts, total = list_alerts(
            severity=None if severity == "ALL" else severity,
            status=None if status == "ALL" else status,
            category=None if category == "ALL" else category,
            query=query or None,
            limit=100,
            db_path=target_db,
        )
        return render_template(
            "history.html",
            active_page="history",
            alerts=alerts,
            total_alerts=total,
            filters={"severity": severity, "status": status, "category": category, "q": query},
            valid_statuses=VALID_STATUSES,
        )

    @app.route("/analytics")
    def analytics():
        eng = _get_engine()
        meta = eng.get_metadata()
        summary = get_analytics_summary(target_db)
        return render_template(
            "analytics.html",
            active_page="analytics",
            summary=summary,
            meta=meta,
        )

    @app.route("/explanation")
    @app.route("/explanation/<int:alert_id>")
    def explanation(alert_id: int | None = None):
        alert = get_alert(alert_id, target_db) if alert_id is not None else get_latest_alert(target_db)
        return render_template(
            "explanation.html",
            active_page="explanation",
            alert=alert,
        )

    # --- API Routes ---
    @app.route("/health")
    def health():
        eng = _get_engine()
        return jsonify({
            "status": "ok",
            "model_version": eng.version,
            "threshold": eng.threshold,
        })

    @app.route("/api/v1/predict", methods=["POST"])
    @app.route("/predict", methods=["POST"])
    def api_predict():
        if (g := _csrf_guard()) is not None:
            return g
        limited = _enforce_rate_limit()
        if limited is not None:
            return limited

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "Request body must be a JSON object."}), 400

        try:
            eng = _get_engine()
            result = eng.predict_one(payload)
            alert_id = save_alert(result, source="console", db_path=target_db)

            # Include backward-compatible fields (`prediction`, `confidence`, `issues`, `warning`)
            warning = (
                f"High-risk {result['attack_category']} threat detected ({result['risk_score']}% risk)."
                if result["prediction"] == 1
                else ""
            )
            return jsonify({
                "success": True,
                "alert_id": alert_id,
                # Legacy keys (array form) preserved for compatibility + clean v1 fields
                "prediction": [result["prediction"]],
                "confidence": [result["confidence"]],
                "issues": result["ioc_findings"],
                "warning": warning,
                "result": result,
            })
        except Exception as exc:
            logger.exception("Prediction failed")
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/v1/predict/batch", methods=["POST"])
    def api_predict_batch():
        if (g := _csrf_guard()) is not None:
            return g
        limited = _enforce_rate_limit()
        if limited is not None:
            return limited

        if "file" not in request.files:
            return jsonify({"success": False, "error": "Missing 'file' multipart upload."}), 400

        try:
            df = _parse_uploaded_flows(request.files["file"])
            eng = _get_engine()
            batch_res = eng.predict_batch(df, max_rows=5000)

            # Persist high-priority flows (all threats up to 100, or top 25 flows)
            threats_first = [f for f in batch_res["flows"] if f["prediction"] == 1]
            to_persist = threats_first[:100] if threats_first else batch_res["flows"][:25]
            persisted = save_batch_alerts(to_persist, max_persist=100, db_path=target_db)

            # Strip heavy full input dicts from JSON response (keep preview metadata)
            preview_flows = [
                {k: v for k, v in flow.items() if k != "input"}
                for flow in batch_res["flows"][:150]
            ]
            return jsonify({
                "success": True,
                "persisted_alerts": persisted,
                "summary": {
                    "total_flows": batch_res["total_flows"],
                    "truncated": batch_res["truncated"],
                    "threats_detected": batch_res["threats_detected"],
                    "normal_flows": batch_res["normal_flows"],
                    "severity_counts": batch_res["severity_counts"],
                    "category_counts": batch_res["category_counts"],
                    "latency_ms": batch_res["latency_ms"],
                },
                "flows": preview_flows,
            })
        except Exception as exc:
            logger.exception("Batch prediction failed")
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.route("/api/v1/alerts", methods=["GET"])
    def api_list_alerts():
        severity = request.args.get("severity")
        status = request.args.get("status")
        category = request.args.get("category")
        query = request.args.get("q")
        limit = min(max(int(request.args.get("limit", 50)), 1), 200)
        offset = max(int(request.args.get("offset", 0)), 0)
        rows, total = list_alerts(severity, status, category, query, limit, offset, target_db)
        return jsonify({"success": True, "total": total, "alerts": rows})

    @app.route("/api/v1/alerts/<int:alert_id>", methods=["PATCH"])
    def api_update_alert(alert_id: int):
        if (g := _csrf_guard()) is not None:
            return g
        body = request.get_json(silent=True) or {}
        new_status = str(body.get("status", "")).strip().lower()
        try:
            updated = update_alert_status(alert_id, new_status, target_db)
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        if not updated:
            return jsonify({"success": False, "error": "Alert not found."}), 404
        return jsonify({"success": True, "alert_id": alert_id, "status": new_status})

    @app.route("/api/v1/alerts/<int:alert_id>", methods=["DELETE"])
    def api_delete_alert(alert_id: int):
        if (g := _csrf_guard()) is not None:
            return g
        deleted = delete_alert(alert_id, target_db)
        if not deleted:
            return jsonify({"success": False, "error": "Alert not found."}), 404
        return jsonify({"success": True, "alert_id": alert_id})

    @app.route("/api/v1/metrics", methods=["GET"])
    def api_metrics():
        eng = _get_engine()
        return jsonify({
            "success": True,
            "analytics": get_analytics_summary(target_db),
            "model": eng.get_metadata(),
        })

    return app


def main(argv: list[str] | None = None) -> None:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m src.deploy", description="Start AI threat detect (first run also fetches data and trains the models).")
    ap.add_argument("--setup-only", action="store_true", help="fetch data and train models, then exit without starting the server")
    ap.add_argument("--retrain", action="store_true", help="rebuild both models from the data on disk")
    ap.add_argument("--refresh-data", action="store_true", help="re-download all datasets, then retrain")
    args = ap.parse_args(argv)

    if os.environ.get("AUTO_SETUP", "true").lower() not in {"0", "false", "no"}:
        from src.bootstrap import ensure_ready
        ensure_ready(retrain=args.retrain, refresh_data=args.refresh_data)
    if args.setup_only:
        return
    if not settings.dashboard_password and not settings.dev_allow_no_auth:
        raise SystemExit(
            "Refusing to start without authentication: set DASHBOARD_PASSWORD in your environment/.env, "
            "or explicitly set DEV_ALLOW_NO_AUTH=true for local development only."
        )
    application = create_app()
    get_engine()   # warm up once so the first request is instant
    if settings.debug:
        application.run(host=settings.host, port=settings.port, debug=True)
    else:
        from waitress import serve

        logger.info("AI threat detect running on http://%s:%s", settings.host, settings.port)
        serve(application, host=settings.host, port=settings.port, threads=6)


if __name__ == "__main__":
    main()
