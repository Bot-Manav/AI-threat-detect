"""Tests for one-command bootstrap, extra web dataset loaders, and UNSW-NB15 trainer."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
import pytest

from src import bootstrap, security, train_unsw
from src.web import datasets


def test_iter_httpparams_and_fwaf(tmp_path: Path) -> None:
    hp = tmp_path / "payload_full.csv"
    hp.write_text(
        "payload,length,attack_type,label\n"
        "hello world,11,norm,norm\n"
        "' UNION SELECT password FROM users--,36,sqli,anom\n"
        "<script>alert(1)</script>,25,xss,anom\n",
        encoding="utf-8",
    )
    rows = list(datasets.iter_httpparams(hp))
    assert len(rows) == 3
    assert rows[0].label == 0 and rows[0].source == "httpparams" and rows[0].family == "normal"
    assert rows[1].label == 1 and rows[1].family == "sqli"
    assert rows[2].label == 1 and rows[2].family == "xss"

    fw = tmp_path / "goodqueries.txt"
    fw.write_text("/products?id=10\n/about/team\n", encoding="utf-8")
    fw_rows = list(datasets.iter_fwaf(fw, label=0, limit=10))
    assert len(fw_rows) == 2
    assert all(r.label == 0 and r.source == "fwaf" for r in fw_rows)


def test_load_labelled_include_extra_tags_sources(tmp_path: Path) -> None:
    hp_dir = tmp_path / "web" / "httpparams"
    hp_dir.mkdir(parents=True)
    (hp_dir / "payload_full.csv").write_text(
        "payload,length,attack_type,label\nnormal,6,norm,norm\n' OR 1=1--,10,sqli,anom\n",
        encoding="utf-8",
    )
    fw_dir = tmp_path / "web" / "fwaf"
    fw_dir.mkdir(parents=True)
    (fw_dir / "goodqueries.txt").write_text("/home\n/shop\n", encoding="utf-8")
    (fw_dir / "badqueries.txt").write_text("/p?id=1' UNION SELECT 1--\n", encoding="utf-8")

    assert datasets.load_labelled(data_dir=tmp_path, include_extra=False) == []
    extra = datasets.load_labelled(data_dir=tmp_path, include_extra=True)
    sources = {i.source for i in extra}
    assert sources == {"httpparams", "fwaf"}


def test_train_unsw_builds_verified_bundle(tmp_path: Path) -> None:
    rng = np.random.default_rng(42)
    n = 120
    data_dir = tmp_path / "unsw"
    model_dir = tmp_path / "models"
    data_dir.mkdir()
    for fname in (train_unsw.UNSW_TRAIN_FILE, train_unsw.UNSW_TEST_FILE):
        label = np.array([0] * (n // 2) + [1] * (n // 2))
        attack_cat = np.where(label == 0, "Normal", rng.choice(["DoS", "Exploits", "Reconnaissance"], size=n))
        df = pd.DataFrame({
            "id": np.arange(1, n + 1),
            "dur": np.abs(rng.normal(0.5 + label * 2.0, 0.4, size=n)),
            "proto": rng.choice(["tcp", "udp", "icmp"], size=n),
            "service": np.where(label == 0, "http", rng.choice(["-", "dns", "ssh"], size=n)),
            "state": np.where(label == 0, "FIN", rng.choice(["INT", "REQ", "RST"], size=n)),
            "spkts": rng.integers(1, 50, size=n) + label * 20,
            "dpkts": rng.integers(1, 50, size=n),
            "sbytes": rng.integers(40, 2000, size=n) + label * 500,
            "dbytes": rng.integers(40, 2000, size=n),
            "attack_cat": attack_cat,
            "label": label,
        })
        df.to_csv(data_dir / fname, index=False)

    meta = train_unsw.train_unsw(data_dir=data_dir, model_dir=model_dir, n_jobs=1)
    bundle_path = model_dir / train_unsw.UNSW_BUNDLE_NAME
    meta_path = model_dir / train_unsw.UNSW_META_NAME
    assert bundle_path.exists() and meta_path.exists()
    assert meta["dataset"] == "UNSW-NB15"
    assert "ensemble" in meta["test_benchmarks"]
    assert "brier" in meta["test_benchmarks"]["ensemble"]
    ok, _ = security.verify_model_integrity(bundle_path, model_dir=model_dir)
    assert ok is True


def test_bootstrap_detects_missing_extra_and_upgrades_web_model(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    model_dir = tmp_path / "models"
    (data_dir / "intel").mkdir(parents=True)
    (data_dir / "map").mkdir(parents=True)
    (data_dir / "payloads" / "nosql").mkdir(parents=True)
    (data_dir / "web" / "httpparams").mkdir(parents=True)
    (data_dir / "web" / "fwaf").mkdir(parents=True)
    (data_dir / "flow" / "unsw_nb15").mkdir(parents=True)
    model_dir.mkdir(parents=True)

    # Create required core data + intel + map + core bundles (valid checksums)
    for rel in bootstrap.REQUIRED_FLOW + bootstrap.REQUIRED_WEB:
        p = data_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("ok", encoding="utf-8")
    (data_dir / "intel" / "geo_v4.npz").write_bytes(b"geo")
    (data_dir / "map" / "world.json").write_text("{}", encoding="utf-8")
    for rel in ("web/httpparams/payload_full.csv", "web/fwaf/badqueries.txt", "web/fwaf/goodqueries.txt", "payloads/nosql/patt_nosql.txt"):
        (data_dir / rel).write_text("ok", encoding="utf-8")

    flow_b = model_dir / "threat_detector_bundle.joblib"
    web_b = model_dir / bootstrap.WEB_BUNDLE
    flow_b.write_bytes(b"flow")
    web_b.write_bytes(b"web")
    security.update_model_checksum(flow_b, model_dir)
    security.update_model_checksum(web_b, model_dir)
    # Outdated web metadata: lacks httpparams / fwaf / patt
    (model_dir / bootstrap.WEB_META).write_text(json.dumps({"sources": {"csic": 100}, "payload_files": []}), encoding="utf-8")

    monkeypatch.setattr(bootstrap, "settings", replace(bootstrap.settings, data_dir=data_dir, model_dir=model_dir, offline_mode=False))
    monkeypatch.setattr(bootstrap, "FLOW_BUNDLE", flow_b)
    monkeypatch.setattr(bootstrap, "WEB_BUNDLE_PATH", web_b)
    monkeypatch.setattr(bootstrap, "WEB_META_PATH", model_dir / bootstrap.WEB_META)
    monkeypatch.setattr(bootstrap, "UNSW_BUNDLE_PATH", model_dir / "unsw_flow_bundle.joblib")

    called: list[str] = []
    with (
        patch.object(bootstrap, "fetch_data", side_effect=lambda **kw: called.append("fetch") or []),
        patch.object(bootstrap, "_run", side_effect=lambda mod, *a: called.append(mod)),
    ):
        bootstrap.ensure_ready()

    # Must fetch missing extra datasets and retrain web model (without re-training NSL-KDD)
    assert "fetch" in called
    assert "src.train" not in called
    assert "src.web.train_web" in called


def test_bootstrap_fails_closed_on_tampered_bundle(tmp_path: Path, monkeypatch) -> None:
    model_dir = tmp_path / "models"
    model_dir.mkdir()
    flow_b = model_dir / "threat_detector_bundle.joblib"
    flow_b.write_bytes(b"legit")
    security.update_model_checksum(flow_b, model_dir)
    flow_b.write_bytes(b"TAMPERED")

    monkeypatch.setattr(bootstrap, "FLOW_BUNDLE", flow_b)
    monkeypatch.setattr(bootstrap, "WEB_BUNDLE_PATH", model_dir / "missing_web.joblib")
    monkeypatch.setattr(bootstrap, "UNSW_BUNDLE_PATH", model_dir / "missing_unsw.joblib")
    monkeypatch.setattr(bootstrap, "settings", replace(bootstrap.settings, data_dir=tmp_path / "d", model_dir=model_dir, offline_mode=False))

    with pytest.raises(SystemExit) as exc:
        bootstrap.ensure_ready()
    assert "SHA-256" in str(exc.value)
