# Packaging

The repository doubles as a Homebrew tap and a Scoop bucket for the latest
release binaries, and ships install scripts, a winget manifest, a Nix flake and a
man page.

## Homebrew (macOS and Linux)

```sh
brew tap Amirhosseing/agent-preflight https://github.com/Amirhosseing/agent-preflight
brew install agent-preflight
```

The formula lives at [`Formula/agent-preflight.rb`](../Formula/agent-preflight.rb).
It uses `livecheck` with the GitHub latest-release strategy.

## Scoop (Windows)

```powershell
scoop bucket add agent-preflight https://github.com/Amirhosseing/agent-preflight
scoop install agent-preflight
```

The manifest lives at [`bucket/agent-preflight.json`](../bucket/agent-preflight.json)
and supports both 64-bit and arm64 Windows releases. `autoupdate` reads hashes
from the release `SHA256SUMS`.

## winget (Windows)

A singleton manifest ships at
[`packaging/winget/Amirhosseing.AgentPreflight.yaml`](winget/Amirhosseing.AgentPreflight.yaml).
Refresh the version and installer hashes from `SHA256SUMS` after each release,
then submit with `wingetcreate submit`.

## Nix

```sh
nix build github:Amirhosseing/agent-preflight
nix run github:Amirhosseing/agent-preflight -- check -path .
```

The flake is at [`flake.nix`](../flake.nix) and provides `packages.default`,
`devShells.default` and a `checks.default` build.

## Docker

Build the image locally (it is also the engine for the GitHub Docker action):

```sh
docker build -t agent-preflight .
docker run --rm -v "$PWD:/github/workspace" agent-preflight check -path .
docker run --rm -v "$PWD:/github/workspace" agent-preflight graph -format html -output /github/workspace/graph.html
```

The image is built from [`Dockerfile`](../Dockerfile) and every subcommand works.

## Man page

[`man/agent-preflight.1`](../man/agent-preflight.1) documents commands, flags,
exit codes, config files and examples. Install it with:

```sh
install -Dm644 man/agent-preflight.1 /usr/local/share/man/man1/agent-preflight.1
```

## Install scripts

```sh
# Linux/macOS (latest release)
curl -fsSL https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.sh | sh

# or from a specific release asset, pinned to that version
curl -fsSL https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.0/install.sh \
  | AGENT_PREFLIGHT_VERSION=v1.0.0 sh
```

```powershell
# Windows PowerShell (latest release)
irm https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.ps1 | iex

# or from a specific release asset, pinned to that version
Invoke-WebRequest https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.0/install.ps1 -OutFile install.ps1
./install.ps1 -Version v1.0.0
```

Both scripts verify the downloaded binary against the release `SHA256SUMS`.
`latest` is resolved by following the GitHub `releases/latest` redirect, so
shared CI/NAT addresses do not hit unauthenticated API rate limits; both scripts
also accept `GITHUB_TOKEN`/`GH_TOKEN` as an API fallback. The release workflow
stages `install.sh` and `install.ps1` as release assets, refreshes the Homebrew
formula and Scoop bucket from `SHA256SUMS` after publishing a tag, and CI
smoke-tests the installers on Linux, macOS and Windows.

## CI integration templates

Ready-to-copy templates live in [`ci/`](../ci):

- [`ci/gitlab-ci.yml`](../ci/gitlab-ci.yml) — GitLab CI with SARIF artifact.
- [`ci/azure-pipelines.yml`](../ci/azure-pipelines.yml) — Azure Pipelines.
- [`ci/Jenkinsfile`](../ci/Jenkinsfile) — Jenkins declarative pipeline.

All three install the pinned release, run the scan offline and archive SARIF,
the capability graph and the AI-BOM.

## Pre-commit

```yaml
repos:
  - repo: https://github.com/Amirhosseing/agent-preflight
    rev: v1.0.0
    hooks:
      - id: agent-preflight
```

Additional hooks `agent-preflight-trust` and `agent-preflight-artifacts` are
available for trust review and local artifact scanning.

## Release verification

Every release publishes `SHA256SUMS`, `SHA256SUMS.sigstore.json`, a CycloneDX
SBOM and build provenance. Verify with cosign keyless verification and
`sha256sum -c SHA256SUMS --ignore-missing`; see the README section
"Release verification".
