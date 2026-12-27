"""Compare the documented registry packages with Cargo's locked metadata."""

import json
import subprocess
from collections import Counter
from pathlib import Path

root = Path(__file__).resolve().parents[1]
metadata = subprocess.check_output(
    ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"], cwd=root
)
expected = Counter()
for package in json.loads(metadata)["packages"]:
    if package["source"] is None:
        continue
    name, version, license_id = (package[key] for key in ("name", "version", "license"))
    if not license_id or not package["source"].startswith("registry+"):
        raise SystemExit(f"Review source and license manually for {name} {version}")
    expected[f"| [{name}](https://crates.io/crates/{name}/{version}) | {version} | {license_id} |"] += 1

actual = Counter(
    line for line in (root / "THIRD_PARTY.md").read_text(encoding="utf-8").splitlines()
    if line.startswith("| [")
)
if actual != expected:
    raise SystemExit(f"Update THIRD_PARTY.md\nMissing: {expected - actual}\nUnexpected: {actual - expected}")
