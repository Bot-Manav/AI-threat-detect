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
  * IP intelligence (group "intel"; refreshed weekly, compiled to data/intel/):
      - DB-IP Lite country (via sapics/ip-location-db) ... CC BY 4.0, "IP geolocation by DB-IP" (db-ip.com).
      - IPsum (stamparm/ipsum) ........................... Unlicense; aggregated malicious-IP list.
      - FireHOL level1 netset ............................ GPL-2.0 data; known attackers / bogons.
      - Tor exit nodes (SecOps-Institute) ................ community list.
Nothing here is bundled in the repository. `python -m src.deploy` calls this automatically;
run it by hand only to refresh or to fetch one group. Data stays on the original terms.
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

PATT = f"{GH}/swisskyrepo/PayloadsAllTheThings/master"
FWAF = f"{GH}/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall/master"
HTTP_PARAMS = f"{GH}/Morzeux/HttpParamsDataset/master"
UNSW_NB15 = f"{GH}/Nir-J/ML-Projects/master/UNSW-Network_Packet_Classification"

# (group, relative destination under data/, [candidate urls], note)
SOURCES: list[tuple[str, str, list[str], str]] = [
    # --- IP intelligence (geo + reputation) ---
    ("intel", "intel/raw/dbip-country-ipv4.csv", [f"{GH}/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv"], "DB-IP Lite country, IPv4 (CC BY 4.0)"),
    ("intel", "intel/raw/ipsum.txt", [f"{GH}/stamparm/ipsum/master/ipsum.txt"], "IPsum aggregated bad-IP feed"),
    ("intel", "intel/raw/firehol_level1.netset", [f"{GH}/firehol/blocklist-ipsets/master/firehol_level1.netset"], "FireHOL level1"),
    ("intel", "intel/raw/tor-exit-nodes.lst", [f"{GH}/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst"], "Tor exit nodes"),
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
    # --- PayloadsAllTheThings curated Intruder wordlists (optional: --only patt) ---
    ("patt", "payloads/nosql/patt_nosql.txt", [f"{PATT}/NoSQL%20Injection/Intruder/NoSQL.txt"], "PayloadsAllTheThings NoSQL"),
    ("patt", "payloads/sqli/patt_auth_bypass.txt", [f"{PATT}/SQL%20Injection/Intruder/Auth_Bypass.txt"], "PayloadsAllTheThings SQLi auth bypass"),
    ("patt", "payloads/sqli/patt_polyglots.txt", [f"{PATT}/SQL%20Injection/Intruder/SQLi_Polyglots.txt"], "PayloadsAllTheThings SQLi polyglots"),
    ("patt", "payloads/sqli/patt_error_based.txt", [f"{PATT}/SQL%20Injection/Intruder/Generic_ErrorBased.txt"], "PayloadsAllTheThings SQLi error-based"),
    ("patt", "payloads/sqli/patt_time_based.txt", [f"{PATT}/SQL%20Injection/Intruder/Generic_TimeBased.txt"], "PayloadsAllTheThings SQLi time-based"),
    ("patt", "payloads/xss/patt_polyglots.txt", [f"{PATT}/XSS%20Injection/Intruders/XSS_Polyglots.txt"], "PayloadsAllTheThings XSS polyglots"),
    ("patt", "payloads/xss/patt_brutelogic.txt", [f"{PATT}/XSS%20Injection/Intruders/BRUTELOGIC-XSS-STRINGS.txt"], "PayloadsAllTheThings XSS BruteLogic"),
    ("patt", "payloads/cmdi/patt_command_exec.txt", [f"{PATT}/Command%20Injection/Intruder/command_exec.txt"], "PayloadsAllTheThings CMDi"),
    ("patt", "payloads/lfi/patt_directory_traversal.txt", [f"{PATT}/Directory%20Traversal/Intruder/directory_traversal.txt"], "PayloadsAllTheThings traversal"),
    ("patt", "payloads/lfi/patt_php_filter_iconv.txt", [f"{PATT}/File%20Inclusion/Intruders/php-filter-iconv.txt"], "PayloadsAllTheThings PHP filter chains"),
    ("patt", "payloads/ssti/patt_ssti.txt", [f"{PATT}/Server%20Side%20Template%20Injection/Intruder/ssti.fuzz"], "PayloadsAllTheThings SSTI"),
    ("patt", "payloads/xxe/patt_xxe_fuzzing.txt", [f"{PATT}/XXE%20Injection/Intruders/XXE_Fuzzing.txt"], "PayloadsAllTheThings XXE"),
    ("patt", "payloads/ldap/patt_ldap_fuzz.txt", [f"{PATT}/LDAP%20Injection/Intruder/LDAP_FUZZ.txt"], "PayloadsAllTheThings LDAP"),
    ("patt", "payloads/recon/patt_springboot_actuator.txt", [f"{PATT}/Insecure%20Management%20Interface/Intruder/springboot_actuator.txt"], "PayloadsAllTheThings Spring Boot Actuator"),
    # --- Additional free web-request/WAF training & evaluation datasets (--only web_extra) ---
    ("web_extra", "web/httpparams/payload_full.csv", [f"{HTTP_PARAMS}/payload_full.csv"], "Morzeux HttpParamsDataset (norm + SQLi/XSS/CMDi/path)"),
    ("web_extra", "web/fwaf/badqueries.txt", [f"{FWAF}/badqueries.txt"], "FWAF malicious URL queries"),
    ("web_extra", "web/fwaf/goodqueries.txt", [f"{FWAF}/goodqueries.txt"], "FWAF benign URL queries (FP reduction)"),
    # --- Modern network-flow intrusion dataset (--only flow_extra) ---
    ("flow_extra", "flow/unsw_nb15/UNSW_NB15_training-set.csv", [f"{UNSW_NB15}/UNSW_NB15_training-set.csv"], "UNSW-NB15 training set (49 features, 9 attack classes)"),
    ("flow_extra", "flow/unsw_nb15/UNSW_NB15_testing-set.csv", [f"{UNSW_NB15}/UNSW_NB15_testing-set.csv"], "UNSW-NB15 testing set"),
]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024


def _download(urls: list[str], dest: Path, timeout: int = 120) -> str | None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "AI-Threat-Detect/3.2"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(MAX_DOWNLOAD_BYTES + 1)
            if len(data) > MAX_DOWNLOAD_BYTES:
                print(f"    ! {url} -> response exceeded {MAX_DOWNLOAD_BYTES} bytes cap", file=sys.stderr)
                continue
            if len(data) < 50:
                continue
            tmp.write_bytes(data)
            tmp.replace(dest)
            return url
        except Exception as exc:  # noqa: BLE001 - report and try next mirror
            tmp.unlink(missing_ok=True)
            print(f"    ! {url} -> {exc}", file=sys.stderr)
    return None


def compile_intel() -> None:
    """Turn the raw feeds into compact, fast-loading files the app reads (data/intel/*)."""
    import ipaddress
    import numpy as np
    raw, out = DATA / "intel" / "raw", DATA / "intel"
    out.mkdir(parents=True, exist_ok=True)
    starts, ends, codes = [], [], []
    for line in (raw / "dbip-country-ipv4.csv").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split(",")
        if len(parts) < 3:
            continue
        try:
            a, b, cc = parts[0].strip(), parts[1].strip(), parts[2].strip().upper()
            starts.append(int(ipaddress.IPv4Address(a)))
            ends.append(int(ipaddress.IPv4Address(b)))
            codes.append(cc)
        except ValueError:
            continue
    order = np.argsort(starts)
    geo_tmp = out / "geo_v4.tmp.npz"
    np.savez_compressed(geo_tmp, starts=np.array(starts, dtype=np.uint32)[order],
                        ends=np.array(ends, dtype=np.uint32)[order], codes=np.array(codes)[order])
    geo_tmp.replace(out / "geo_v4.npz")
    # IPsum: "ip<TAB>count" where count = number of independent blocklists naming the IP. Keep count >= 2.
    kept = []
    for line in (raw / "ipsum.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        if line and not line.startswith("#"):
            ip, _, n = line.partition("\t")
            if n.strip().isdigit() and int(n) >= 2:
                kept.append(f"{ip.strip()}\t{n.strip()}")
    (out / "ipsum_min2.tsv").write_text("\n".join(kept) + "\n", encoding="utf-8")
    (out / "firehol_level1.netset").write_text(
        "\n".join(
            l.strip() for l in (raw / "firehol_level1.netset").read_text(encoding="utf-8", errors="replace").splitlines()
            if l.strip() and not l.strip().startswith("#")
        ) + "\n",
        encoding="utf-8",
    )
    (out / "tor_exit.txt").write_text(
        "\n".join(
            l.strip() for l in (raw / "tor-exit-nodes.lst").read_text(encoding="utf-8", errors="replace").splitlines()
            if l.strip() and not l.strip().startswith("#")
        ) + "\n",
        encoding="utf-8",
    )
    print(f"  compiled intel: {len(starts):,} geo ranges, {len(kept):,} listed IPs -> {out}")


def _build_map() -> bool:
    """World-map outline + country centroids for the attack map (Natural Earth, public domain)."""
    if (DATA / "map" / "world.json").exists() and (DATA / "intel" / "countries.json").exists():
        print("  = map assets (exist)")
        return True
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import build_worldmap
        build_worldmap.main()
        return True
    except Exception as exc:  # noqa: BLE001 - the map is cosmetic; never block setup on it
        print(f"  x map assets FAILED: {exc}", file=sys.stderr)
        return False


def fetch(only: str | None = None, force: bool = False, quiet: bool = False, offline: bool = False) -> list[str]:
    """Download/refresh datasets. Returns the list of files that could not be fetched."""
    todo = [s for s in SOURCES if not only or s[0] == only]
    manifest_path = DATA / "MANIFEST.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
        if not isinstance(manifest, dict):
            manifest = {}
    except (OSError, ValueError):
        manifest = {}
    failed: list[str] = []
    for group, rel, urls, note in todo:
        dest = DATA / rel
        stale = (not offline) and group == "intel" and dest.exists() and time.time() - dest.stat().st_mtime > 7 * 86400
        used_url = urls[0]
        if dest.exists() and (offline or (not force and not stale)):
            if not quiet:
                print(f"  = {rel} (exists)")
        elif offline:
            print(f"  x {rel}  MISSING (offline mode)")
            failed.append(rel)
            continue
        else:
            t0 = time.time()
            src = None
            for attempt in range(2):
                src = _download(urls, dest)
                if src:
                    break
                time.sleep(2)
            if not src:
                print(f"  x {rel}  FAILED ({note})")
                failed.append(rel)
                continue
            used_url = src
            print(f"  + {rel}  {dest.stat().st_size / 1e6:.2f} MB  {time.time() - t0:.1f}s")
        manifest[rel] = {
            "group": group, "note": note, "source": used_url,
            "bytes": dest.stat().st_size, "sha256": _sha256(dest),
        }

    if any(g == "intel" for g, *_ in todo) and not any(f.startswith("intel/raw/") for f in failed):
        try:
            compile_intel()
        except Exception as exc:
            print(f"  x compile_intel FAILED: {exc}", file=sys.stderr)
            failed.append("intel/compiled")
    if (not offline) and (not only or only == "intel"):
        _build_map()
    DATA.mkdir(parents=True, exist_ok=True)
    tmp_manifest = manifest_path.with_suffix(".json.tmp")
    tmp_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_manifest.replace(manifest_path)
    if not quiet:
        print(f"\nManifest: {manifest_path}  ({len(manifest)} files, {len(failed)} failed)")
    return failed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", choices=["flow", "web", "payloads", "intel", "patt", "web_extra", "flow_extra"], help="fetch one group only")
    ap.add_argument("--force", action="store_true", help="re-download existing files")
    ap.add_argument("--offline", action="store_true", help="do not contact the network; verify/compile local files only")
    ap.add_argument("--list", action="store_true", help="list sources and exit")
    args = ap.parse_args()
    if args.list:
        for group, rel, urls, note in [s for s in SOURCES if not args.only or s[0] == args.only]:
            print(f"[{group:8}] {rel:<52} {note}\n           {urls[0]}")
        return 0
    return 1 if fetch(args.only, args.force, offline=args.offline) else 0


if __name__ == "__main__":
    raise SystemExit(main())
