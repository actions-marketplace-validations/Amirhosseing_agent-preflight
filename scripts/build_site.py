#!/usr/bin/env python3
"""Generate site/rules.json and site/schemas/*.json for GitHub Pages."""
import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCHEMAS = ["graph", "inventory", "trust", "egress", "policy"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="agent-preflight")
    args = ap.parse_args()
    out = subprocess.check_output([args.binary, "rules", "-format", "json"], text=True, encoding="utf-8")
    rules = json.loads(out)
    path = ROOT / "site" / "rules.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rules, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {path} ({len(rules)} rules)")

    schema_dir = ROOT / "site" / "schemas"
    schema_dir.mkdir(parents=True, exist_ok=True)
    for name in SCHEMAS:
        raw = subprocess.check_output([args.binary, "schema", name], text=True, encoding="utf-8")
        json.loads(raw)  # validate before publishing
        target = schema_dir / f"{name}.schema.json"
        target.write_text(raw if raw.endswith("\n") else raw + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {target}")

    index = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Agent Preflight published schemas",
        "schemas": {name: f"schemas/{name}.schema.json" for name in SCHEMAS},
    }
    (schema_dir / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {schema_dir / 'index.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
