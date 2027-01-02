"""One-command setup: fetch ALL datasets -> train NSL-KDD -> train UNSW-NB15 -> train web model.

`python -m src.deploy` calls `ensure_ready()` before starting the server. Nothing extra is needed:
core datasets, PayloadsAllTheThings Intruder wordlists, HttpParamsDataset, FWAF, and UNSW-NB15 are
all fetched and trained automatically on the first run (or when newly added datasets are missing).
Later runs verify SHA-256 checksums and start in seconds.

    python -m src.deploy                  # fetch everything + train all models + start dashboard
    python -m src.deploy --setup-only     # fetch + train all models, do not start the server
    python -m src.deploy --retrain        # rebuild all models from the data on disk
    python -m src.deploy --refresh-data   # re-download all datasets, then retrain all models

Set FETCH_EXTRA_DATASETS=false to skip optional extra datasets (patt, web_extra, flow_extra).
Set AUTO_SETUP=false to skip automatic setup completely.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from src.config import settings
from src.security import verify_model_integrity
from src.web.detector import BUNDLE_NAME as WEB_BUNDLE
from src.web.detector import META_NAME as WEB_META

FLOW_BUNDLE = settings.model_bundle_path
WEB_BUNDLE_PATH = settings.model_dir / WEB_BUNDLE
WEB_META_PATH = settings.model_dir / WEB_META
UNSW_BUNDLE_PATH = settings.model_dir / "unsw_flow_bundle.joblib"
UNSW_TRAIN_REL = "flow/unsw_nb15/UNSW_NB15_training-set.csv"

REQUIRED_FLOW = ["KDDTrain+.txt", "KDDTest+.txt"]
REQUIRED_WEB = [
    "web/csic2010/normalTrafficTraining.txt",
    "web/csic2010/normalTrafficTest.txt",
    "web/csic2010/anomalousTrafficTest.txt",
    "web/ecml_pkdd/xml_train.txt",
    "web/ecml_pkdd/xml_test.txt",
]
EXTRA_WEB_FILES = [
    "web/httpparams/payload_full.csv",
    "web/fwaf/badqueries.txt",
    "web/fwaf/goodqueries.txt",
]
MIN_PAYLOAD_FILES = 20


def _include_extra() -> bool:
    return os.environ.get("FETCH_EXTRA_DATASETS", "true").strip().lower() not in {"0", "false", "no"}


def _say(msg: str = "") -> None:
    print(msg, flush=True)


def _step(n: int, total: int, title: str) -> None:
    _say(f"\n[{n}/{total}] {title}")


def _load_fetcher():
    spec = importlib.util.spec_from_file_location("fetch_datasets", settings.base_dir / "scripts" / "fetch_datasets.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load scripts/fetch_datasets.py module spec.")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _loads(path: Path) -> bool:
    """True if the bundle exists and passes SHA-256 integrity verification (no unverified pickle load)."""
    if not path.exists():
        return False
    ok, reason = verify_model_integrity(
        path,
        model_dir=path.parent,
        allow_unverified=settings.allow_unverified_models,
    )
    if not ok:
        _say(f"  ! {path.name} failed integrity verification: {reason}")
        return False
    return True


def _web_model_trained_with_extra() -> bool:
    """True if the existing web model metadata reflects training on the newly added extra datasets."""
    if not WEB_META_PATH.exists():
        return False
    try:
        meta = json.loads(WEB_META_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    sources = meta.get("sources") or {}
    payload_files = meta.get("payload_files") or []
    has_httpparams = (settings.data_dir / "web/httpparams/payload_full.csv").exists()
    has_fwaf = (settings.data_dir / "web/fwaf/goodqueries.txt").exists() and (settings.data_dir / "web/fwaf/badqueries.txt").exists()
    has_patt = any((settings.data_dir / "payloads").rglob("patt_*.txt")) if (settings.data_dir / "payloads").exists() else False
    if has_httpparams and "httpparams" not in sources:
        return False
    if has_fwaf and "fwaf" not in sources:
        return False
    if has_patt and not any("patt_" in str(p) for p in payload_files):
        return False
    return bool(meta.get("extra_datasets_included", False)) or not (has_httpparams or has_fwaf or has_patt)


def _missing_datasets(include_extra: bool) -> list[str]:
    missing: list[str] = []
    for rel in REQUIRED_FLOW + REQUIRED_WEB:
        if not (settings.data_dir / rel).exists():
            missing.append(rel)
    if not (settings.data_dir / "intel" / "geo_v4.npz").exists() or not (settings.data_dir / "map" / "world.json").exists():
        missing.append("intel/geo_v4.npz")
    if include_extra:
        fetcher = _load_fetcher()
        for group, rel, _urls, _note in fetcher.SOURCES:
            if group in ("patt", "web_extra", "flow_extra") and not (settings.data_dir / rel).exists():
                missing.append(rel)
    return missing


def _run(module: str, *args: str) -> None:
    t0 = time.time()
    rc = subprocess.call([sys.executable, "-m", module, *args], cwd=str(settings.base_dir))
    if rc != 0:
        raise SystemExit(
            f"\nSetup stopped: `python -m {module}` failed (exit code {rc}). Fix the error above and run again; "
            "finished steps are kept, so it resumes where it stopped."
        )
    _say(f"  done in {time.time() - t0:.0f}s")


def fetch_data(refresh: bool = False, include_extra: bool = True) -> list[str]:
    fetcher = _load_fetcher()
    if include_extra:
        failed = fetcher.fetch(force=refresh, quiet=True)
    else:
        failed = []
        for grp in ("intel", "flow", "web", "payloads"):
            failed.extend(fetcher.fetch(only=grp, force=refresh, quiet=True))
    missing_req = [f for f in REQUIRED_FLOW + REQUIRED_WEB if not (settings.data_dir / f).exists()]
    if missing_req:
        raise SystemExit(
            "\nSetup stopped: required training data could not be downloaded:\n  - " + "\n  - ".join(missing_req)
            + "\nThe downloads come from raw.githubusercontent.com. Check your internet/proxy and run the same command again "
            "(files already downloaded are kept)."
        )
    payloads = list((settings.data_dir / "payloads").rglob("*.txt")) if (settings.data_dir / "payloads").exists() else []
    if len(payloads) < MIN_PAYLOAD_FILES:
        raise SystemExit(
            f"\nSetup stopped: only {len(payloads)} attack-payload lists downloaded (need {MIN_PAYLOAD_FILES}+). "
            "Check your internet connection and run the same command again."
        )
    optional = [f for f in failed if f not in REQUIRED_FLOW + REQUIRED_WEB]
    if optional:
        _say(
            f"  note: {len(optional)} optional file(s) failed ({', '.join(optional[:3])}"
            f"{'...' if len(optional) > 3 else ''}); the system still works, rerun later to fill them in."
        )
    return failed


def _verify_existing_bundle(path: Path, skip_check: bool) -> None:
    if skip_check or not path.exists():
        return
    if not _loads(path):
        if settings.offline_mode:
            raise SystemExit(f"Setup stopped: {path.name} failed integrity verification while OFFLINE_MODE=true.")
        raise SystemExit(
            f"Setup stopped: {path.name} failed SHA-256 verification. "
            "Refusing to load or silently overwrite a potentially tampered model artifact. "
            "Inspect models/checksums.json or explicitly run `python -m src.deploy --retrain`."
        )


def ensure_ready(retrain: bool = False, refresh_data: bool = False) -> None:
    t0 = time.time()
    include_extra = _include_extra()

    # Fail closed if any existing bundle fails SHA-256 integrity (unless explicitly retraining)
    _verify_existing_bundle(FLOW_BUNDLE, skip_check=retrain or refresh_data)
    _verify_existing_bundle(WEB_BUNDLE_PATH, skip_check=retrain or refresh_data)
    _verify_existing_bundle(UNSW_BUNDLE_PATH, skip_check=retrain or refresh_data)

    missing_data = _missing_datasets(include_extra=include_extra)
    need_fetch = refresh_data or bool(missing_data)
    need_flow = retrain or refresh_data or not FLOW_BUNDLE.exists()
    need_unsw = include_extra and (retrain or refresh_data or not UNSW_BUNDLE_PATH.exists())
    need_web = retrain or refresh_data or not WEB_BUNDLE_PATH.exists()

    # If the existing verified web model was trained before extra datasets were added,
    # upgrade it once after fetching the new datasets.
    if not need_web and include_extra and not _web_model_trained_with_extra():
        need_web = True

    if not (need_fetch or need_flow or need_unsw or need_web):
        return  # everything fetched, trained on all datasets, and SHA-256 verified

    if settings.offline_mode:
        problems = []
        if missing_data:
            problems.append(f"missing datasets ({', '.join(missing_data[:4])})")
        if need_flow:
            problems.append(FLOW_BUNDLE.name)
        if need_unsw:
            problems.append(UNSW_BUNDLE_PATH.name)
        if need_web:
            problems.append(WEB_BUNDLE_PATH.name)
        raise SystemExit("Setup stopped: OFFLINE_MODE=true and required artifacts are missing: " + ", ".join(problems))

    total = 4 if include_extra else 3
    _say("AI threat detect: automatic setup (fetches all datasets and trains all models).")

    if need_fetch:
        _step(1, total, "Fetching all datasets (core + PayloadsAllTheThings + HttpParamsDataset + FWAF + UNSW-NB15), IP intel & map")
        fetch_data(refresh=refresh_data, include_extra=include_extra)
    else:
        _step(1, total, "All datasets already present on disk")

    _step(2, total, "Training network-flow model (NSL-KDD)" if need_flow else "Network-flow model (NSL-KDD): ready")
    if need_flow:
        _run("src.train")

    step_idx = 3
    if include_extra:
        unsw_ready_on_disk = (settings.data_dir / UNSW_TRAIN_REL).exists()
        if need_unsw and unsw_ready_on_disk:
            _step(step_idx, total, "Training modern network-flow model (UNSW-NB15)")
            _run("src.train_unsw")
        elif need_unsw:
            _step(step_idx, total, "UNSW-NB15 dataset unavailable; skipping UNSW-NB15 model")
        else:
            _step(step_idx, total, "Modern network-flow model (UNSW-NB15): ready")
        step_idx += 1

    # Re-evaluate web retraining need now that extra datasets have been fetched
    if not need_web and include_extra and not _web_model_trained_with_extra():
        need_web = True

    web_label = (
        "Training web-request model (CSIC + ECML + HttpParamsDataset + FWAF + SecLists/fuzzdb/PayloadsAllTheThings)"
        if include_extra
        else "Training web-request model (CSIC + ECML + SecLists/fuzzdb)"
    )
    _step(step_idx, total, web_label if need_web else "Web-request model: ready")
    if need_web:
        args = [] if include_extra else ["--no-extra"]
        _run("src.web.train_web", *args)

    _say(f"\nSetup finished in {time.time() - t0:.0f}s.")
