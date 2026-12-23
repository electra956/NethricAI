"""Runtime Python license inventory from installed package metadata (Phase 9).

Usage (inside the backend environment):
    uv run python ../deploy/license_inventory.py ../docs/supply-chain/requirements-runtime.txt \
        > ../docs/supply-chain/licenses-python.csv

Reads PEP 639 ``License-Expression`` first, then the legacy ``License`` field, then
``License ::`` classifiers. Output is the CSV that deploy/license_policy.py checks.
"""

from __future__ import annotations

import csv
import re
import sys
from importlib import metadata


def license_of(dist: metadata.Distribution) -> tuple[str, str]:
    md = dist.metadata
    expr = md.get("License-Expression")
    if expr:
        return expr.strip(), "License-Expression"
    legacy = (md.get("License") or "").strip()
    if legacy and len(legacy) < 120 and legacy.upper() != "UNKNOWN":
        return legacy, "License"
    classifiers = [c.split("::")[-1].strip() for c in md.get_all("Classifier") or []
                   if c.startswith("License ::")]
    if classifiers:
        return "; ".join(classifiers), "Classifier"
    return "UNKNOWN", "none"


def main(requirements: str) -> int:
    names = [m.group(1) for line in open(requirements, encoding="utf-8")
             if (m := re.match(r"^([A-Za-z0-9_.-]+)==", line))]
    w = csv.writer(sys.stdout, lineterminator="\n")
    w.writerow(["Name", "Version", "License", "Source", "URL"])
    for n in sorted(names, key=str.lower):
        try:
            d = metadata.distribution(n)
        except metadata.PackageNotFoundError:
            w.writerow([n, "", "NOT INSTALLED", "none", ""])
            continue
        lic, src = license_of(d)
        url = d.metadata.get("Home-page") or next(
            (u.split(",", 1)[-1].strip() for u in d.metadata.get_all("Project-URL") or []), "")
        w.writerow([n, d.version, lic, src, url])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
