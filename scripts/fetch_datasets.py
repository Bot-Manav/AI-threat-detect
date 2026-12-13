#!/usr/bin/env python3
"""Download every free dataset this project trains and tests on.

    python scripts/fetch_datasets.py            # everything
    python scripts/fetch_datasets.py --only web # web-request sets only
    python scripts/fetch_datasets.py --list     # show what would be fetched

All sources are public GitHub raw URLs, so this works behind most corporate
proxies. Files already on disk are skipped (use --force to re-download).
A manifest with SHA-256 sums is written to data/MANIFEST.json so you can verify
you trained on exactly the same bytes.

Licences / terms (read before redistributing anything):
  * NSL-KDD ............ free for research (Univ. of New Brunswick, CIC).
  * CSIC 2010 HTTP ..... free for research; cite Gimenez, Villegas, Alvarez (CSIC, 2010).
  * ECML/PKDD 2007 ..... challenge data, free for research; cite Raissi et al. (2007).
  * SecLists ........... MIT licence  (github.com/danielmiessler/SecLists).
  * fuzzdb ............. BSD-style    (github.com/fuzzdb-project/fuzzdb).
The raw datasets are NOT bundled in this repository; this script fetches them
from their public mirrors so you stay on the original terms.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

GH = "https://raw.githubusercontent.com"
CSIC = f"{GH}/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010"
ECML = f"{GH}/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test"
SECLISTS = f"{GH}/danielmiessler/SecLists/master"
FUZZDB = f"{GH}/fuzzdb-project/fuzzdb/master"

# (group, relative destination under data/, [candidate urls], note)
SOURCES: list[tuple[str, str, list[str], str]] = [
    # --- network flow (NSL-KDD) ---
    ("flow", "KDDTrain+.txt", [
        f"{GH}/defcom17/NSL_KDD/master/KDDTrain%2B.txt",
        f"{GH}/jmnwong/NSL-KDD-Dataset/master/KDDTrain%2B.txt"], "NSL-KDD train"),
    ("flow", "KDDTest+.txt", [
        f"{GH}/defcom17/NSL_KDD/master/KDDTest%2B.txt",
        f"{GH}/jmnwong/NSL-KDD-Dataset/master/KDDTest%2B.txt"], "NSL-KDD official test"),
    # --- HTTP requests (labelled) ---
    ("web", "web/csic2010/normalTrafficTraining.txt", [f"{CSIC}/normalTrafficTraining.txt"], "CSIC 2010 normal (train)"),
    ("web", "web/csic2010/normalTrafficTest.txt", [f"{CSIC}/normalTrafficTest.txt"], "CSIC 2010 normal (test)"),
    ("web", "web/csic2010/anomalousTrafficTest.txt", [f"{CSIC}/anomalousTrafficTest.txt"], "CSIC 2010 anomalous"),
    ("web", "web/ecml_pkdd/xml_train.txt", [f"{ECML}/xml_train.txt"], "ECML/PKDD 2007 train"),
    ("web", "web/ecml_pkdd/xml_test.txt", [f"{ECML}/xml_test.txt"], "ECML/PKDD 2007 test"),
    # --- independent attack-payload corpora (held-out recall test) ---
    ("payloads", "payloads/sqli/seclists_generic_sqli.txt", [f"{SECLISTS}/Fuzzing/Databases/SQLi/Generic-SQLi.txt"], "SecLists SQLi"),
    ("payloads", "payloads/sqli/seclists_quick_sqli.txt", [f"{SECLISTS}/Fuzzing/Databases/SQLi/quick-SQLi.txt"], "SecLists SQLi quick"),
    ("payloads", "payloads/sqli/seclists_blind_sqli.txt", [f"{SECLISTS}/Fuzzing/Databases/SQLi/Generic-BlindSQLi.fuzzdb.txt"], "SecLists blind SQLi"),
    ("payloads", "payloads/sqli/seclists_oracle.txt", [f"{SECLISTS}/Fuzzing/Databases/SQLi/Oracle.fuzzdb.txt"], "SecLists Oracle SQLi"),
    ("payloads", "payloads/sqli/seclists_mssql.txt", [f"{SECLISTS}/Fuzzing/Databases/SQLi/MSSQL.fuzzdb.txt"], "SecLists MSSQL SQLi"),
    ("payloads", "payloads/sqli/fuzzdb_xplatform.txt", [f"{FUZZDB}/attack/sql-injection/detect/xplatform.txt"], "fuzzdb SQLi detect"),
    ("payloads", "payloads/xss/seclists_jhaddix.txt", [f"{SECLISTS}/Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt"], "SecLists XSS"),
    ("payloads", "payloads/xss/seclists_brutelogic.txt", [f"{SECLISTS}/Fuzzing/XSS/robot-friendly/XSS-BruteLogic.txt"], "SecLists XSS BruteLogic"),
    ("payloads", "payloads/xss/seclists_rsnake.txt", [f"{SECLISTS}/Fuzzing/XSS/robot-friendly/XSS-RSNAKE.txt"], "SecLists XSS RSnake"),
    ("payloads", "payloads/xss/seclists_polyglots.txt", [f"{SECLISTS}/Fuzzing/XSS/Polyglots/XSS-Polyglots.txt"], "SecLists XSS polyglots"),
    ("payloads", "payloads/xss/fuzzdb_rsnake.txt", [f"{FUZZDB}/attack/xss/xss-rsnake.txt"], "fuzzdb XSS"),
    ("payloads", "payloads/lfi/seclists_lfi_jhaddix.txt", [f"{SECLISTS}/Fuzzing/LFI/LFI-Jhaddix.txt"], "SecLists LFI"),
    ("payloads", "payloads/lfi/seclists_lfisuite.txt", [f"{SECLISTS}/Fuzzing/LFI/LFI-LFISuite-pathtotest.txt"], "SecLists LFI suite"),
    ("payloads", "payloads/lfi/fuzzdb_jhaddix_lfi.txt", [f"{FUZZDB}/attack/lfi/JHADDIX_LFI.txt"], "fuzzdb LFI"),
    ("payloads", "payloads/cmdi/seclists_commix.txt", [f"{SECLISTS}/Fuzzing/command-injection-commix.txt"], "SecLists command injection"),
    ("payloads", "payloads/cmdi/fuzzdb_unix.txt", [f"{FUZZDB}/attack/os-cmd-execution/command-execution-unix.txt"], "fuzzdb cmd exec (unix)"),
    ("payloads", "payloads/ldap/seclists_ldap.txt", [f"{SECLISTS}/Fuzzing/LDAP.Fuzzing.txt"], "SecLists LDAP"),
    ("payloads", "payloads/ldap/fuzzdb_ldap.txt", [f"{FUZZDB}/attack/ldap/ldap-injection.txt"], "fuzzdb LDAP"),
    ("payloads", "payloads/xpath/fuzzdb_xpath.txt", [f"{FUZZDB}/attack/xpath/xpath-injection.txt"], "fuzzdb XPath"),
    ("payloads", "payloads/crlf/fuzzdb_crlf.txt", [f"{FUZZDB}/attack/http-protocol/crlf-injection.txt"], "fuzzdb CRLF"),
    ("payloads", "payloads/xxe/seclists_xxe.txt", [f"{SECLISTS}/Fuzzing/XXE-Fuzzing.txt"], "SecLists XXE"),
    ("payloads", "payloads/ssti/seclists_template_vars.txt", [f"{SECLISTS}/Fuzzing/template-engines-special-vars.txt"], "SecLists template engines"),
    # --- scanner-style path probing (recon / forced browsing) ---
    ("payloads", "payloads/recon/seclists_quickhits.txt", [f"{SECLISTS}/Discovery/Web-Content/quickhits.txt"], "SecLists quickhits (sensitive paths)"),
    ("payloads", "payloads/recon/seclists_common.txt", [f"{SECLISTS}/Discovery/Web-Content/common.txt"], "SecLists common paths"),
]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(urls: list[str], dest: Path, timeout: int = 120) -> str | None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "AI-Threat-Detect/3.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
            if len(data) < 50:
                continue
            tmp = dest.with_suffix(dest.suffix + ".part")
            tmp.write_bytes(data)
            tmp.replace(dest)
            return url
        except Exception as exc:  # noqa: BLE001 - report and try next mirror
            print(f"    ! {url} -> {exc}", file=sys.stderr)
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", choices=["flow", "web", "payloads"], help="fetch one group only")
    ap.add_argument("--force", action="store_true", help="re-download existing files")
    ap.add_argument("--list", action="store_true", help="list sources and exit")
    args = ap.parse_args()

    todo = [s for s in SOURCES if not args.only or s[0] == args.only]
    if args.list:
        for group, rel, urls, note in todo:
            print(f"[{group:8}] {rel:<52} {note}\n           {urls[0]}")
        return 0

    manifest_path = DATA / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    failed = 0
    for group, rel, urls, note in todo:
        dest = DATA / rel
        if dest.exists() and not args.force:
            print(f"  = {rel} (exists)")
        else:
            t0 = time.time()
            src = _download(urls, dest)
            if not src:
                print(f"  x {rel}  FAILED ({note})")
                failed += 1
                continue
            print(f"  + {rel}  {dest.stat().st_size / 1e6:.2f} MB  {time.time() - t0:.1f}s")
        manifest[rel] = {"group": group, "note": note, "source": urls[0],
                         "bytes": dest.stat().st_size, "sha256": _sha256(dest)}

    DATA.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
    print(f"\nManifest: {manifest_path}  ({len(manifest)} files, {failed} failed)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
