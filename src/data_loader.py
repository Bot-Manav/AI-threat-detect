"""NSL-KDD dataset downloader, parser (.txt / .arff / .csv), and offline synthetic fallback."""
from __future__ import annotations

import logging
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.io import arff

from src.config import settings
from src.features import NSL_KDD_FEATURES, map_attack_category

logger = logging.getLogger(__name__)

# Public raw GitHub mirrors of the standard NSL-KDD benchmark
NSL_KDD_MIRRORS: dict[str, list[str]] = {
    "KDDTrain+.txt": [
        "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt",
        "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTrain%2B.txt",
    ],
    "KDDTest+.txt": [
        "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt",
        "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTest%2B.txt",
    ],
}

NSL_KDD_TXT_COLUMNS = NSL_KDD_FEATURES + ["class", "difficulty"]


def _download_file(urls: list[str], dest: Path, timeout: int = 25) -> bool:
    dest.parent.mkdir(parents=True, exist_ok=True)
    for url in urls:
        try:
            logger.info("Downloading %s -> %s", url, dest)
            req = urllib.request.Request(url, headers={"User-Agent": "AI-Threat-Detect/2.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
            if len(data) < 10_000:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_suffix(dest.suffix + ".part")
            tmp.write_bytes(data)
            tmp.replace(dest)
            logger.info("Downloaded %s (%.2f MB)", dest.name, len(data) / (1024 * 1024))
            return True
        except Exception as exc:
            logger.warning("Failed downloading %s: %s", url, exc)
    return False


def load_nsl_kdd_file(filepath: Path) -> pd.DataFrame:
    """Load a .txt (headerless NSL-KDD), .arff, or .csv network traffic file."""
    suffix = filepath.suffix.lower()
    if suffix == ".arff":
        raw_data, _ = arff.loadarff(filepath)
        df = pd.DataFrame(raw_data)
        for col in df.select_dtypes(include=["object"]).columns:
            df[col] = df[col].apply(lambda x: x.decode("utf-8", errors="replace") if isinstance(x, bytes) else x)
    elif suffix == ".txt":
        df = pd.read_csv(filepath, header=None)
        if df.shape[1] == 43:
            df.columns = NSL_KDD_TXT_COLUMNS
            df = df.drop(columns=["difficulty"])
        elif df.shape[1] == 42:
            df.columns = NSL_KDD_FEATURES + ["class"]
        else:
            raise ValueError(f"Unexpected column count {df.shape[1]} in {filepath}")
    elif suffix == ".csv":
        df = pd.read_csv(filepath)
        if "class" not in df.columns and df.shape[1] in (42, 43):
            df = pd.read_csv(filepath, header=None)
            cols = NSL_KDD_TXT_COLUMNS if df.shape[1] == 43 else (NSL_KDD_FEATURES + ["class"])
            df.columns = cols
            if "difficulty" in df.columns:
                df = df.drop(columns=["difficulty"])
    else:
        raise ValueError(f"Unsupported dataset format: {suffix}")

    if "class" not in df.columns:
        raise ValueError(f"Mandatory 'class' column not found in {filepath}")

    df["class"] = df["class"].astype(str).str.strip().str.rstrip(".")
    return df


def generate_synthetic_nsl_kdd(n_samples: int = 25000, seed: int = 42) -> pd.DataFrame:
    """Generate a high-fidelity NSL-KDD-compatible synthetic dataset if offline."""
    rng = np.random.default_rng(seed)
    rows: list[dict] = []

    class_weights = [
        ("normal", 0.52),
        ("neptune", 0.24),
        ("smurf", 0.06),
        ("ipsweep", 0.05),
        ("portsweep", 0.04),
        ("satan", 0.04),
        ("guess_passwd", 0.03),
        ("buffer_overflow", 0.02),
    ]
    labels, probs = zip(*class_weights)
    chosen_labels = rng.choice(labels, size=n_samples, p=probs)

    for label in chosen_labels:
        if label == "normal":
            svc = rng.choice(["http", "smtp", "ftp_data", "domain_u", "other"], p=[0.55, 0.15, 0.10, 0.12, 0.08])
            proto = "udp" if svc == "domain_u" else "tcp"
            row = {
                "duration": int(rng.exponential(2.5)) if rng.random() < 0.2 else 0,
                "protocol_type": proto,
                "service": svc,
                "flag": "SF",
                "src_bytes": int(rng.lognormal(5.6, 1.1)),
                "dst_bytes": int(rng.lognormal(7.2, 1.4)) if proto == "tcp" else int(rng.integers(40, 220)),
                "land": 0, "wrong_fragment": 0, "urgent": 0,
                "hot": int(rng.random() < 0.03),
                "num_failed_logins": 0,
                "logged_in": 1 if svc in ("http", "smtp", "ftp_data") else 0,
                "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
                "num_file_creations": 0, "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
                "is_host_login": 0, "is_guest_login": 0,
                "count": int(rng.integers(1, 25)), "srv_count": int(rng.integers(1, 25)),
                "serror_rate": float(rng.uniform(0.0, 0.03)), "srv_serror_rate": float(rng.uniform(0.0, 0.03)),
                "rerror_rate": float(rng.uniform(0.0, 0.04)), "srv_rerror_rate": float(rng.uniform(0.0, 0.04)),
                "same_srv_rate": float(rng.uniform(0.85, 1.0)), "diff_srv_rate": float(rng.uniform(0.0, 0.1)),
                "srv_diff_host_rate": float(rng.uniform(0.0, 0.25)),
                "dst_host_count": int(rng.integers(5, 255)), "dst_host_srv_count": int(rng.integers(20, 255)),
                "dst_host_same_srv_rate": float(rng.uniform(0.75, 1.0)), "dst_host_diff_srv_rate": float(rng.uniform(0.0, 0.08)),
                "dst_host_same_src_port_rate": float(rng.uniform(0.0, 0.2)), "dst_host_srv_diff_host_rate": float(rng.uniform(0.0, 0.06)),
                "dst_host_serror_rate": float(rng.uniform(0.0, 0.03)), "dst_host_srv_serror_rate": float(rng.uniform(0.0, 0.02)),
                "dst_host_rerror_rate": float(rng.uniform(0.0, 0.04)), "dst_host_srv_rerror_rate": float(rng.uniform(0.0, 0.04)),
                "class": label,
            }
        elif label in ("neptune", "smurf"):
            is_smurf = label == "smurf"
            row = {
                "duration": 0,
                "protocol_type": "icmp" if is_smurf else "tcp",
                "service": "ecr_i" if is_smurf else rng.choice(["private", "http", "other"], p=[0.75, 0.1, 0.15]),
                "flag": "SF" if is_smurf else rng.choice(["S0", "REJ"], p=[0.88, 0.12]),
                "src_bytes": int(rng.integers(520, 1032)) if is_smurf else 0,
                "dst_bytes": 0,
                "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0, "num_failed_logins": 0, "logged_in": 0,
                "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
                "num_file_creations": 0, "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
                "is_host_login": 0, "is_guest_login": 0,
                "count": int(rng.integers(110, 511)), "srv_count": int(rng.integers(1, 30)) if not is_smurf else int(rng.integers(200, 511)),
                "serror_rate": 0.0 if is_smurf else float(rng.uniform(0.85, 1.0)),
                "srv_serror_rate": 0.0 if is_smurf else float(rng.uniform(0.85, 1.0)),
                "rerror_rate": float(rng.uniform(0.0, 0.1)), "srv_rerror_rate": float(rng.uniform(0.0, 0.1)),
                "same_srv_rate": 1.0 if is_smurf else float(rng.uniform(0.02, 0.18)),
                "diff_srv_rate": 0.0 if is_smurf else float(rng.uniform(0.04, 0.15)),
                "srv_diff_host_rate": 0.0,
                "dst_host_count": 255, "dst_host_srv_count": int(rng.integers(1, 35)) if not is_smurf else 255,
                "dst_host_same_srv_rate": 1.0 if is_smurf else float(rng.uniform(0.01, 0.15)),
                "dst_host_diff_srv_rate": 0.0 if is_smurf else float(rng.uniform(0.04, 0.12)),
                "dst_host_same_src_port_rate": 1.0 if is_smurf else float(rng.uniform(0.0, 0.05)),
                "dst_host_srv_diff_host_rate": 0.0,
                "dst_host_serror_rate": 0.0 if is_smurf else float(rng.uniform(0.85, 1.0)),
                "dst_host_srv_serror_rate": 0.0 if is_smurf else float(rng.uniform(0.85, 1.0)),
                "dst_host_rerror_rate": float(rng.uniform(0.0, 0.1)),
                "dst_host_srv_rerror_rate": float(rng.uniform(0.0, 0.1)),
                "class": label,
            }
        elif label in ("ipsweep", "portsweep", "satan"):
            is_ip = label == "ipsweep"
            row = {
                "duration": int(rng.integers(0, 5)),
                "protocol_type": "icmp" if is_ip else "tcp",
                "service": "eco_i" if is_ip else rng.choice(["private", "other", "http"]),
                "flag": "SF" if is_ip else rng.choice(["REJ", "RSTR", "SH", "S0"], p=[0.55, 0.25, 0.1, 0.1]),
                "src_bytes": 8 if is_ip else 0, "dst_bytes": 0,
                "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0, "num_failed_logins": 0, "logged_in": 0,
                "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
                "num_file_creations": 0, "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
                "is_host_login": 0, "is_guest_login": 0,
                "count": int(rng.integers(1, 200)), "srv_count": int(rng.integers(1, 15)),
                "serror_rate": float(rng.uniform(0.0, 0.2)), "srv_serror_rate": float(rng.uniform(0.0, 0.2)),
                "rerror_rate": 0.0 if is_ip else float(rng.uniform(0.65, 1.0)),
                "srv_rerror_rate": 0.0 if is_ip else float(rng.uniform(0.65, 1.0)),
                "same_srv_rate": 1.0 if is_ip else float(rng.uniform(0.01, 0.2)),
                "diff_srv_rate": 0.0 if is_ip else float(rng.uniform(0.5, 1.0)),
                "srv_diff_host_rate": float(rng.uniform(0.5, 1.0)) if is_ip else 0.0,
                "dst_host_count": int(rng.integers(10, 255)), "dst_host_srv_count": int(rng.integers(1, 30)),
                "dst_host_same_srv_rate": float(rng.uniform(0.0, 0.25)),
                "dst_host_diff_srv_rate": float(rng.uniform(0.45, 1.0)) if not is_ip else float(rng.uniform(0.0, 0.1)),
                "dst_host_same_src_port_rate": float(rng.uniform(0.5, 1.0)),
                "dst_host_srv_diff_host_rate": float(rng.uniform(0.2, 0.6)) if is_ip else 0.0,
                "dst_host_serror_rate": float(rng.uniform(0.0, 0.15)),
                "dst_host_srv_serror_rate": float(rng.uniform(0.0, 0.15)),
                "dst_host_rerror_rate": 0.0 if is_ip else float(rng.uniform(0.65, 1.0)),
                "dst_host_srv_rerror_rate": 0.0 if is_ip else float(rng.uniform(0.65, 1.0)),
                "class": label,
            }
        elif label == "guess_passwd":
            row = {
                "duration": int(rng.integers(1, 45)),
                "protocol_type": "tcp",
                "service": rng.choice(["telnet", "ftp", "ssh"]),
                "flag": rng.choice(["SF", "RSTO", "REJ"], p=[0.6, 0.25, 0.15]),
                "src_bytes": int(rng.integers(80, 450)), "dst_bytes": int(rng.integers(120, 700)),
                "land": 0, "wrong_fragment": 0, "urgent": 0,
                "hot": int(rng.integers(0, 4)), "num_failed_logins": int(rng.integers(1, 6)),
                "logged_in": int(rng.random() < 0.25),
                "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
                "num_file_creations": 0, "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
                "is_host_login": 0, "is_guest_login": int(rng.random() < 0.4),
                "count": int(rng.integers(1, 8)), "srv_count": int(rng.integers(1, 8)),
                "serror_rate": 0.0, "srv_serror_rate": 0.0,
                "rerror_rate": float(rng.uniform(0.0, 0.3)), "srv_rerror_rate": float(rng.uniform(0.0, 0.3)),
                "same_srv_rate": 1.0, "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0,
                "dst_host_count": int(rng.integers(1, 40)), "dst_host_srv_count": int(rng.integers(1, 15)),
                "dst_host_same_srv_rate": float(rng.uniform(0.2, 0.9)), "dst_host_diff_srv_rate": float(rng.uniform(0.0, 0.2)),
                "dst_host_same_src_port_rate": float(rng.uniform(0.0, 0.3)), "dst_host_srv_diff_host_rate": 0.0,
                "dst_host_serror_rate": 0.0, "dst_host_srv_serror_rate": 0.0,
                "dst_host_rerror_rate": float(rng.uniform(0.0, 0.25)), "dst_host_srv_rerror_rate": float(rng.uniform(0.0, 0.25)),
                "class": label,
            }
        else:  # buffer_overflow (U2R)
            row = {
                "duration": int(rng.integers(15, 250)),
                "protocol_type": "tcp",
                "service": rng.choice(["telnet", "ftp", "shell"]),
                "flag": "SF",
                "src_bytes": int(rng.integers(900, 6500)), "dst_bytes": int(rng.integers(1400, 12000)),
                "land": 0, "wrong_fragment": 0, "urgent": 0,
                "hot": int(rng.integers(1, 6)), "num_failed_logins": 0, "logged_in": 1,
                "num_compromised": int(rng.integers(0, 4)), "root_shell": 1,
                "su_attempted": int(rng.random() < 0.5), "num_root": int(rng.integers(1, 8)),
                "num_file_creations": int(rng.integers(1, 5)), "num_shells": int(rng.integers(1, 3)),
                "num_access_files": int(rng.random() < 0.4), "num_outbound_cmds": 0,
                "is_host_login": 0, "is_guest_login": 0,
                "count": int(rng.integers(1, 4)), "srv_count": int(rng.integers(1, 4)),
                "serror_rate": 0.0, "srv_serror_rate": 0.0, "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
                "same_srv_rate": 1.0, "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0,
                "dst_host_count": int(rng.integers(1, 10)), "dst_host_srv_count": int(rng.integers(1, 6)),
                "dst_host_same_srv_rate": float(rng.uniform(0.4, 1.0)), "dst_host_diff_srv_rate": 0.0,
                "dst_host_same_src_port_rate": float(rng.uniform(0.1, 0.6)), "dst_host_srv_diff_host_rate": 0.0,
                "dst_host_serror_rate": 0.0, "dst_host_srv_serror_rate": 0.0,
                "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.0,
                "class": label,
            }
        rows.append(row)

    return pd.DataFrame(rows, columns=NSL_KDD_FEATURES + ["class"])


def ensure_datasets(data_dir: Path | None = None) -> tuple[pd.DataFrame, pd.DataFrame | None, str]:
    """Ensure train (and optional official test) dataframes are available.

    Checks local data/ directory first (.arff/.csv/.txt), downloads standard NSL-KDD
    if missing, and falls back to synthetic NSL-KDD generation if offline.
    """
    target_dir = data_dir or settings.data_dir
    target_dir.mkdir(parents=True, exist_ok=True)

    # 1. Check for existing user-provided files
    for candidate in ("KDDTrain+.txt", "KDDTrain+.arff", "KDDTrain+.csv", "KDDTrain+Multi.csv"):
        p = target_dir / candidate
        if p.exists():
            train_df = load_nsl_kdd_file(p)
            test_df = None
            for test_cand in ("KDDTest+.txt", "KDDTest+.arff", "KDDTest+.csv"):
                tp = target_dir / test_cand
                if tp.exists():
                    test_df = load_nsl_kdd_file(tp)
                    break
            return train_df, test_df, f"local:{p.name}"

    # 2. Attempt download of canonical NSL-KDD
    train_txt = target_dir / "KDDTrain+.txt"
    test_txt = target_dir / "KDDTest+.txt"
    got_train = _download_file(NSL_KDD_MIRRORS["KDDTrain+.txt"], train_txt)
    got_test = _download_file(NSL_KDD_MIRRORS["KDDTest+.txt"], test_txt)

    if got_train:
        train_df = load_nsl_kdd_file(train_txt)
        test_df = load_nsl_kdd_file(test_txt) if got_test else None
        return train_df, test_df, "nsl-kdd-downloaded"

    # 3. Offline fallback: synthetic NSL-KDD (written with distinct filename so real download can retry)
    synth_marker = target_dir / ".synthetic_nsl_kdd"
    if settings.offline_mode:
        raise FileNotFoundError(
            f"NSL-KDD files missing in {target_dir} while OFFLINE_MODE=true. "
            "Pre-stage KDDTrain+.txt and KDDTest+.txt before starting."
        )
    logger.warning(
        "Could not download NSL-KDD; generating synthetic benchmark dataset. "
        "DO NOT use synthetic metrics as production performance."
    )
    synth_train = generate_synthetic_nsl_kdd(n_samples=25000, seed=42)
    synth_test = generate_synthetic_nsl_kdd(n_samples=6000, seed=99)
    synth_train.to_csv(target_dir / "KDDTrain+.synth.csv", index=False)
    synth_test.to_csv(target_dir / "KDDTest+.synth.csv", index=False)
    synth_marker.write_text("synthetic\n", encoding="utf-8")
    return synth_train, synth_test, "synthetic-nsl-kdd"


def add_target_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Derive standardized binary 'target' (0=Normal, 1=Threat) and 'attack_category'."""
    out = df.copy()
    raw = out["class"].astype(str).str.strip().str.lower().str.rstrip(".")
    is_normal = raw.isin({"normal", "0", "safe", "benign"})
    out["target"] = (~is_normal).astype(int)
    out["attack_category"] = out["class"].apply(map_attack_category)
    return out
