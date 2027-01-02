#!/usr/bin/env python3
"""Build the offline world-map assets used by the dashboard (fetched automatically by deploy; outputs are not committed).

  data/map/world.json               single SVG path of country outlines (equirectangular, lat 85..-58)
  data/intel/countries.json         ISO-2 -> {name, lat, lon} centroids for plotting attack origins

Sources: Natural Earth 110m countries (public domain), gavinr/world-countries-centroids (MIT).
"""
from __future__ import annotations

import csv
import io
import json
import os
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GH = "https://raw.githubusercontent.com"
W, H, TOP, BOT = 1000, 410, 85.0, -58.0
MAX_BYTES = 50 * 1024 * 1024


def get(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "AI-Threat-Detect/3.2"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"Response from {url} exceeded {MAX_BYTES} bytes")
    return data.decode("utf-8", errors="replace")


def project(lon: float, lat: float) -> tuple[float, float]:
    return round((lon + 180) / 360 * W, 1), round((TOP - max(BOT, min(TOP, lat))) / (TOP - BOT) * H, 1)


def ring(coords) -> str:
    if not coords:
        return ""
    pts = [project(float(x), float(y)) for x, y in coords if len((x, y)) == 2]
    if not pts:
        return ""
    out = [pts[0]]
    for p in pts[1:]:
        if p != out[-1]:
            out.append(p)
    if len(out) < 3:
        return ""
    return "M" + "L".join(f"{x} {y}" for x, y in out) + "Z"


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def main() -> None:
    gj = json.loads(get(f"{GH}/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson"))
    d: list[str] = []
    for f in gj.get("features") or []:
        g = f.get("geometry")
        if not g:
            continue
        gtype = g.get("type")
        if gtype == "MultiPolygon":
            polys = g.get("coordinates") or []
        elif gtype == "Polygon":
            polys = [g.get("coordinates") or []]
        else:
            continue
        for poly in polys:
            for r in poly[:1]:  # outer ring only
                seg = ring(r)
                if seg:
                    d.append(seg)
    _atomic_write(
        ROOT / "data" / "map" / "world.json",
        json.dumps({"w": W, "h": H, "top": TOP, "bot": BOT, "d": "".join(d)}, separators=(",", ":")),
    )
    cc: dict[str, dict] = {}
    for row in csv.DictReader(io.StringIO(get(f"{GH}/gavinr/world-countries-centroids/master/dist/countries.csv"))):
        iso = (row.get("ISO") or "").strip().upper()
        if not iso:
            continue
        try:
            lat = round(float(row["latitude"]), 2)
            lon = round(float(row["longitude"]), 2)
        except (KeyError, TypeError, ValueError):
            continue
        cc[iso] = {"name": (row.get("COUNTRY") or iso).strip(), "lat": lat, "lon": lon}
    _atomic_write(ROOT / "data" / "intel" / "countries.json", json.dumps(cc, separators=(",", ":"), sort_keys=True))
    print("world.json + countries.json written;", len(cc), "countries")


if __name__ == "__main__":
    main()
