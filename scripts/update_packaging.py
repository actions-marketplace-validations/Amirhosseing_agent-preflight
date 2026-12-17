#!/usr/bin/env python3
"""Update Agent Preflight Homebrew and Scoop manifests from SHA256SUMS."""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORMULA = ROOT / "Formula" / "agent-preflight.rb"
BUCKET = ROOT / "bucket" / "agent-preflight.json"
WINGET = ROOT / "packaging" / "winget" / "Amirhosseing.AgentPreflight.yaml"
REPO = "Amirhosseing/agent-preflight"
ASSETS = [
    "agent-preflight_{v}_darwin_amd64",
    "agent-preflight_{v}_darwin_arm64",
    "agent-preflight_{v}_linux_amd64",
    "agent-preflight_{v}_linux_arm64",
    "agent-preflight_{v}_windows_amd64.exe",
    "agent-preflight_{v}_windows_arm64.exe",
]


def parse_sums(path: Path) -> dict[str, str]:
    sums = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0].lower()):
            sums[parts[-1]] = parts[0].lower()
    return sums


def render_formula(text: str, version: str, sums: dict[str, str]) -> str:
    text = re.sub(r'(?m)^(\s*version\s+)"[^"]+"', rf'\g<1>"{version}"', text)
    text = re.sub(r'(releases/download/)v[^/]+/', rf'\g<1>v{version}/', text)
    text = re.sub(r'agent-preflight_[0-9A-Za-z.+-]+_([a-z0-9_]+)', rf'agent-preflight_{version}_\1', text)
    text = re.sub(r'agent-preflight_[0-9A-Za-z.+-]+_\*', 'agent-preflight_*', text)
    text = re.sub(r'"agent-preflight [0-9A-Za-z.+-]+"', f'"agent-preflight {version}"', text)
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r'releases/download/v[^/]+/(agent-preflight_[^"]+)"', line)
        if m and i + 1 < len(lines) and "sha256" in lines[i + 1]:
            asset = m.group(1)
            if asset not in sums:
                raise SystemExit(f"missing checksum for {asset}")
            lines[i + 1] = re.sub(r'sha256 "[0-9a-f]{64}"', f'sha256 "{sums[asset]}"', lines[i + 1])
    return "\n".join(lines) + "\n"


def render_bucket(text: str, version: str, sums: dict[str, str]) -> str:
    data = json.loads(text)
    data["version"] = version
    for key, asset in (("64bit", f"agent-preflight_{version}_windows_amd64.exe"), ("arm64", f"agent-preflight_{version}_windows_arm64.exe")):
        entry = data["architecture"][key]
        if asset not in sums:
            raise SystemExit(f"missing checksum for {asset}")
        entry["url"] = f"https://github.com/{REPO}/releases/download/v{version}/{asset}#/agent-preflight.exe"
        entry["hash"] = sums[asset]
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_winget(text: str, version: str, sums: dict[str, str]) -> str:
    lines = text.splitlines()
    out = []
    pending = ""
    for line in lines:
        if line.startswith("PackageVersion:"):
            line = f"PackageVersion: {version}"
        elif "releases/download/v" in line and "windows_" in line:
            line = re.sub(r"releases/download/v[^/]+/", f"releases/download/v{version}/", line)
            line = re.sub(r"agent-preflight_[0-9A-Za-z.+-]+_windows_", f"agent-preflight_{version}_windows_", line)
            if ".exe" in line:
                pending = line.strip().split("/")[-1]
        elif line.strip().startswith("InstallerSha256:") and pending:
            asset = pending
            if asset not in sums:
                raise SystemExit(f"missing checksum for {asset}")
            indent = line[: len(line) - len(line.lstrip())]
            line = f"{indent}InstallerSha256: {sums[asset]}"
            pending = ""
        out.append(line)
    return "\n".join(out) + "\n"


def update_manifest(path: Path, renderer, version: str, sums: dict[str, str], check: bool) -> bool:
    if not path.exists():
        return True
    current = path.read_text(encoding="utf-8")
    updated = renderer(current, version, sums)
    if check:
        if current != updated:
            print(f"{path} is out of date for v{version}", file=sys.stderr)
            return False
        return True
    path.write_text(updated, encoding="utf-8", newline="\n")
    print(f"updated {path.relative_to(ROOT)} for v{version}")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--sums", required=True, type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    version = args.version.lstrip("v")
    sums = parse_sums(args.sums)
    missing = [a.format(v=version) for a in ASSETS if a.format(v=version) not in sums]
    if missing:
        print("SHA256SUMS is missing: " + ", ".join(missing), file=sys.stderr)
        return 2
    for path, renderer in (
        (FORMULA, render_formula),
        (BUCKET, render_bucket),
        (WINGET, render_winget),
    ):
        if not update_manifest(path, renderer, version, sums, args.check):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
