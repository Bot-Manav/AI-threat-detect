"""Exact TreeSHAP feature attribution and SOC analyst explanation generator."""
from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
import xgboost as xgb

from src.features import FEATURE_HINTS

MITIGATION_PLAYBOOKS: dict[str, list[str]] = {
    "DoS": [
        "Apply rate-limiting or SYN cookies on the targeted edge service.",
        "Block or sinkhole offending source prefixes at perimeter ACL/WAF.",
        "Inspect half-open TCP backlog saturation on destination host.",
    ],
    "Probe": [
        "Correlate source IP across firewall deny logs for horizontal/vertical scanning.",
        "Tighten port exposure and enable scan-detection auto-quarantine.",
        "Verify no vulnerable services responded during sweep window.",
    ],
    "R2L": [
        "Lock or throttle targeted user account and audit authentication logs.",
        "Enforce MFA and verify IP reputation on remote access gateway.",
        "Check for successful post-brute-force session establishment.",
    ],
    "U2R": [
        "Isolate host immediately and terminate unauthorized elevated shell sessions.",
        "Capture volatile memory/process tree and inspect recent file creations.",
        "Rotate privileged credentials and audit su/sudo binary integrity.",
    ],
    "Anomaly": [
        "Escalate flow to Tier-2 analyst for packet-capture correlation.",
        "Verify endpoint telemetry on both source and destination hosts.",
    ],
    "Normal": [
        "No immediate containment required; keep standard baseline logging active.",
    ],
}

FRIENDLY_FEATURE_LABELS: dict[str, str] = {
    "log_duration": "Flow Duration (log)",
    "log_src_bytes": "Source Bytes (log)",
    "log_dst_bytes": "Destination Bytes (log)",
    "log_total_bytes": "Total Bytes (log)",
    "byte_ratio": "Src/Dst Byte Ratio",
    "error_rate_composite": "Composite SYN Error Rate",
    "rerror_rate_composite": "Composite REJ Error Rate",
    "priv_risk_score": "Privilege Escalation Risk",
    "login_anomaly_score": "Login Anomaly Score",
    "srv_mismatch_score": "Service Mismatch Score",
}


def compute_severity(risk_score: float, prediction: int) -> str:
    if prediction == 0 and risk_score < 35:
        return "LOW"
    if risk_score >= 85:
        return "CRITICAL"
    if risk_score >= 65:
        return "HIGH"
    if risk_score >= 40 or prediction == 1:
        return "MEDIUM"
    return "LOW"


def _pretty_feature_name(raw_col: str, raw_row: dict[str, Any]) -> tuple[str, str]:
    if raw_col.startswith("protocol_type_"):
        val = raw_col.split("protocol_type_", 1)[1]
        return "protocol_type", f"Protocol = {val}"
    if raw_col.startswith("service_"):
        val = raw_col.split("service_", 1)[1]
        return "service", f"Service = {val}"
    if raw_col.startswith("flag_"):
        val = raw_col.split("flag_", 1)[1]
        return "flag", f"TCP Flag = {val}"
    label = FRIENDLY_FEATURE_LABELS.get(raw_col, raw_col.replace("_", " ").title())
    if raw_col in raw_row:
        v = raw_row[raw_col]
        if isinstance(v, float):
            return raw_col, f"{label} ({v:.3g})"
        return raw_col, f"{label} ({v})"
    return raw_col, label


def extract_ioc_findings(raw_row: dict[str, Any]) -> list[str]:
    """Generate deterministic security IOC observations to complement TreeSHAP."""
    findings: list[str] = []
    if float(raw_row.get("root_shell", 0)) >= 1:
        findings.append("Root shell obtained inside session (root_shell=1).")
    if float(raw_row.get("su_attempted", 0)) > 0:
        findings.append(f"Privilege switch attempted (su_attempted={int(raw_row['su_attempted'])}).")
    if float(raw_row.get("num_failed_logins", 0)) >= 1:
        n_fail = int(raw_row["num_failed_logins"])
        label = "Failed authentication attempt" if n_fail == 1 else "Repeated authentication failures"
        findings.append(f"{label} ({n_fail} failed login{'s' if n_fail != 1 else ''}).")
    if str(raw_row.get("flag", "")).upper() == "S0" and float(raw_row.get("serror_rate", 0)) >= 0.5:
        findings.append("Half-open SYN flood pattern detected (flag=S0, high serror_rate).")
    if str(raw_row.get("flag", "")).upper() in {"REJ", "RSTR", "SH"} and float(raw_row.get("diff_srv_rate", 0)) >= 0.4:
        findings.append("Multi-service probe/rejection sweep detected across ports.")
    if float(raw_row.get("num_file_creations", 0)) >= 2 or float(raw_row.get("num_shells", 0)) >= 2:
        findings.append("Elevated post-exploitation file/shell activity observed.")
    if float(raw_row.get("land", 0)) == 1:
        findings.append("LAND anomaly: identical source and destination endpoint.")
    if float(raw_row.get("wrong_fragment", 0)) > 0:
        findings.append(f"Malformed IP fragments detected (wrong_fragment={int(raw_row['wrong_fragment'])}).")
    return findings


def explain_single_prediction(
    xgb_model: Any,
    X_transformed: np.ndarray,
    feature_names: list[str],
    raw_row: dict[str, Any],
    prediction: int,
    probability: float,
    attack_category: str,
    top_k: int = 8,
) -> dict[str, Any]:
    """Compute exact XGBoost TreeSHAP contributions for one flow."""
    dmat = xgb.DMatrix(X_transformed[:1], feature_names=feature_names)
    contribs = xgb_model.get_booster().predict(dmat, pred_contribs=True)[0]
    shap_values = contribs[:-1]  # last element is expected base value

    # Aggregate active one-hot features cleanly (skip inactive zero-valued one-hot cols)
    ranked: list[dict[str, Any]] = []
    for idx, fname in enumerate(feature_names):
        val = float(X_transformed[0, idx])
        shap_val = float(shap_values[idx])
        is_onehot = fname.startswith(("protocol_type_", "service_", "flag_"))
        if is_onehot and val == 0.0 and abs(shap_val) < 0.03:
            continue
        base_key, display = _pretty_feature_name(fname, raw_row)
        ranked.append({
            "feature": fname,
            "base_feature": base_key,
            "display": display,
            "value": round(val, 4),
            "shap": round(shap_val, 4),
            "direction": "threat" if shap_val >= 0 else "normal",
            "hint": FEATURE_HINTS.get(base_key, "Engineered behavioral signal"),
        })

    ranked.sort(key=lambda item: abs(item["shap"]), reverse=True)
    top_factors = ranked[:top_k]

    risk_score = round(float(probability) * 100.0, 2)
    severity = compute_severity(risk_score, prediction)
    ioc_findings = extract_ioc_findings(raw_row)

    if prediction == 1:
        top_drivers = ", ".join(f["display"] for f in top_factors[:3] if f["shap"] > 0) or "anomalous traffic pattern"
        summary = (
            f"Ensemble classified flow as {attack_category} threat ({risk_score:.1f}% risk, {severity} severity). "
            f"Primary XGBoost TreeSHAP drivers: {top_drivers}."
        )
    else:
        top_safe = ", ".join(f["display"] for f in top_factors[:3] if f["shap"] < 0) or "baseline flow profile"
        summary = (
            f"Ensemble classified flow as Normal ({risk_score:.1f}% threat probability, {severity} risk). "
            f"Consistent with benign XGBoost TreeSHAP signals: {top_safe}."
        )

    playbook = MITIGATION_PLAYBOOKS.get(attack_category if prediction == 1 else "Normal", MITIGATION_PLAYBOOKS["Anomaly"])

    return {
        "summary": summary,
        "risk_score": risk_score,
        "severity": severity,
        "attack_category": attack_category if prediction == 1 else "Normal",
        "top_factors": top_factors,
        "ioc_findings": ioc_findings if ioc_findings else ["No explicit static IOC rules triggered; verdict driven by ML behavioral signature."],
        "mitigation": playbook,
    }
