"""Tests that need trained models are skipped (not failed) on a fresh checkout.

Nothing is bundled in the repository: run `python -m src.deploy --setup-only` once (fetches data, trains
both models), then `pytest`. CI does exactly that.
"""
import pytest

from src.config import settings


def _have_models() -> bool:
    return (settings.model_bundle_path.exists()
            and (settings.model_dir / "web_threat_bundle.joblib").exists())


def pytest_collection_modifyitems(config, items):
    if _have_models():
        return
    skip = pytest.mark.skip(reason="models not trained yet: run `python -m src.deploy --setup-only` first")
    for item in items:
        if item.fspath.basename in {"test_pipeline_and_api.py", "test_web_ingest.py"} or "detector" in item.name.lower():
            item.add_marker(skip)
