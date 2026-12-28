"""One-command setup: fetch data -> train flow model -> train web model.

`python -m src.deploy` calls `ensure_ready()` before starting the server. Nothing here is
bundled in the repository, so every step is skipped only when its output already exists *and* loads.

    python -m src.deploy                  # first run: fetch + train + start; later runs: start in seconds
    python -m src.deploy --setup-only     # fetch + train, do not start the server
    python -m src.deploy --retrain        # rebuild both models from the data on disk
    python -m src.deploy --refresh-data   # re-download datasets, then retrain
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import time
from pathlib import Path

from src.config import settings
from src.web.detector import BUNDLE_NAME as WEB_BUNDLE

FLOW_BUNDLE = settings.model_bundle_path
WEB_BUNDLE_PATH = settings.model_dir / WEB_BUNDLE

# Files that training cannot work without. Payload corpora / intel feeds only improve quality, so
# a few missing files there are tolerated (with a warning) rather than blocking the whole setup.
REQUIRED_FLOW = ["KDDTrain+.txt", "KDDTest+.txt"]
REQUIRED_WEB = [
    "web/csic2010/normalTrafficTraining.txt", "web/csic2010/normalTrafficTest.txt",
    "web/csic2010/anomalousTrafficTest.txt", "web/ecml_pkdd/xml_train.txt", "web/ecml_pkdd/xml_test.txt",
]
MIN_PAYLOAD_FILES = 20      # of 31; below this the web model would lose most of its attack-payload recall


def _say(msg: str = "") -> None:
    print(msg, flush=True)


def _step(n: int, total: int, title: str) -> None:
    _say(f"\n[{n}/{total}] {title}")


def _load_fetcher():
    spec = importlib.util.spec_from_file_location("fetch_datasets", settings.base_dir / "scripts" / "fetch_datasets.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _loads(path: Path, metadata_path: Path | None = None) -> bool:
    """True if the bundle exists, passes integrity check (if checksum present/required), and deserialises."""
    if not path.exists():
        return False
    try:
        from src.model_integrity import safe_joblib_load
        safe_joblib_load(path, metadata_path=metadata_path)
        return True
    except Exception as exc:  # noqa: BLE001
        _say(f"  ! {path.name} exists but cannot be loaded ({type(exc).__name__}); it will be rebuilt.")
        return False


def _run(module: str, *args: str) -> None:
    t0 = time.time()
    rc = subprocess.call([sys.executable, "-m", module, *args], cwd=str(settings.base_dir))
    if rc != 0:
        raise SystemExit(f"\nSetup stopped: `python -m {module}` failed (exit code {rc}). Fix the error above and run again; "
                         "finished steps are kept, so it resumes where it stopped.")
    _say(f"  done in {time.time() - t0:.0f}s")


def fetch_data(refresh: bool = False) -> None:
    fetcher = _load_fetcher()
    failed = fetcher.fetch(force=refresh, quiet=True)
    missing_req = [f for f in REQUIRED_FLOW + REQUIRED_WEB if not (settings.data_dir / f).exists()]
    if missing_req:
        raise SystemExit(
            "\nSetup stopped: required training data could not be downloaded:\n  - " + "\n  - ".join(missing_req) +
            "\nThe downloads come from raw.githubusercontent.com. Check your internet/proxy and run the same command again "
            "(files already downloaded are kept).")
    payloads = list((settings.data_dir / "payloads").rglob("*.txt")) if (settings.data_dir / "payloads").exists() else []
    if len(payloads) < MIN_PAYLOAD_FILES:
        raise SystemExit(f"\nSetup stopped: only {len(payloads)} attack-payload lists downloaded (need {MIN_PAYLOAD_FILES}+). "
                         "Check your internet connection and run the same command again.")
    optional = [f for f in failed if f not in REQUIRED_FLOW + REQUIRED_WEB]
    if optional:
        _say(f"  note: {len(optional)} optional file(s) failed ({', '.join(optional[:3])}{'...' if len(optional) > 3 else ''}); "
             "the system still works, rerun later to fill them in.")


def ensure_ready(retrain: bool = False, refresh_data: bool = False) -> None:
    t0 = time.time()
    from src.web.detector import META_NAME as WEB_META
    need_flow = retrain or refresh_data or not _loads(FLOW_BUNDLE, settings.metadata_path)
    need_web = retrain or refresh_data or not _loads(WEB_BUNDLE_PATH, settings.model_dir / WEB_META)
    intel_ok = (settings.data_dir / "intel" / "geo_v4.npz").exists() and (settings.data_dir / "map" / "world.json").exists()
    if not (need_flow or need_web) and intel_ok and not refresh_data:
        return                                      # everything present: start immediately

    total = 3
    _say("AI threat detect: first-time setup (downloads public datasets, then trains both models).")
    _step(1, total, "Fetching datasets, IP intelligence and map data")
    fetch_data(refresh=refresh_data)
    _step(2, total, "Training network-flow model (NSL-KDD)" if need_flow else "Network-flow model: ready")
    if need_flow:
        _run("src.train")
    _step(3, total, "Training web-request model (CSIC + ECML + SecLists/fuzzdb)" if need_web else "Web-request model: ready")
    if need_web:
        _run("src.web.train_web")
    _say(f"\nSetup finished in {(time.time() - t0) / 60:.1f} min.")
