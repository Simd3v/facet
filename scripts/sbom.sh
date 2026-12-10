#!/usr/bin/env bash
# Generate a CycloneDX-ish SBOM from the locked Python dependency graph.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/dist/sbom.cdx.json}"
mkdir -p "$(dirname "$OUT")"
REQ="$(mktemp)"
trap 'rm -f "$REQ"' EXIT
uv export --all-packages --no-dev --format requirements-txt >"$REQ"
python3 - "$REQ" "$OUT" <<'PY'
import json, sys, time
req_path, out_path = sys.argv[1], sys.argv[2]
pkgs = []
with open(req_path, encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        name = line.split("==")[0].split("@")[0]
        ver = line.split("==")[1] if "==" in line else ""
        if ";" in ver:
            ver = ver.split(";", 1)[0].strip()
        pkgs.append({"type": "library", "name": name, "version": ver})
doc = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "component": {"name": "facet-ai", "version": "0.1.0", "type": "application"},
    },
    "components": pkgs,
}
with open(out_path, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
print(f"Wrote {out_path} ({len(pkgs)} components)")
PY
