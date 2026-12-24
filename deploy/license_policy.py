"""License policy gate for the Python dependency inventory (Phase 9).

Usage: python deploy/license_policy.py licenses-python.csv
Reads a pip-licenses CSV and fails when a runtime dependency uses a strong-copyleft or
unknown license. A failure needs a reviewed exception recorded in docs/supply-chain.md,
never a silent edit of this list.
"""

from __future__ import annotations

import csv
import sys

DENY = ("AGPL", "SSPL", "GPL-3", "GPLv3", "GPL v3", "Commons Clause", "BUSL")
ALLOW_EXACT_GPL = ("LGPL",)  # LGPL is acceptable for dynamically linked Python packages
# Reviewed exceptions: package -> reason (keep in sync with docs/supply-chain.md).
EXCEPTIONS: dict[str, str] = {
    "httpx2-jsfetch": "platform-conditional (sys_platform == 'emscripten'); never installed "
                      "on deployment targets",
    "uvloop": "platform-conditional (not installed on Windows hosts); the Linux CI job "
              "installs it and checks its license metadata",
    "tzdata": "platform-conditional (sys_platform == 'win32'); not installed on Linux CI or "
              "images; Apache-2.0 per its installed metadata on Windows",
}


def main(path: str) -> int:
    bad: list[str] = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            name, lic = row.get("Name", ""), row.get("License", "") or "UNKNOWN"
            if name in EXCEPTIONS and lic.strip().upper() == "NOT INSTALLED":
                continue  # exception covers absence only; an installed copy is still checked
            if lic.strip().upper() in {"UNKNOWN", "", "NOT INSTALLED"}:
                bad.append(f"{name}: license unknown or package not installed")
            elif any(d.lower() in lic.lower() for d in DENY) and not any(
                    a.lower() in lic.lower() for a in ALLOW_EXACT_GPL):
                bad.append(f"{name}: {lic}")
    for b in bad:
        print("LICENSE POLICY:", b)
    print(f"license policy: {'FAIL' if bad else 'OK'} ({path})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
