"""Download the NSL-KDD train and test files.

Usage:
    python scripts/fetch_data.py [--force]
"""

from __future__ import annotations

import argparse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "raw"
URLS = {
    "KDDTrain+.txt": "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt",
    "KDDTest+.txt": "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt",
}


def fetch(force: bool = False) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, url in URLS.items():
        target = OUT / name
        if target.exists() and not force:
            print(f"already present: {target} ({target.stat().st_size:,} bytes)")
            continue
        print(f"downloading {url}")
        urllib.request.urlretrieve(url, target)
        print(f"wrote {target} ({target.stat().st_size:,} bytes)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true", help="overwrite existing files")
    arguments = parser.parse_args()
    fetch(arguments.force)
