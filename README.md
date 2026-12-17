# Agent Preflight

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Agent%20Preflight%20Security-blue?logo=github)](https://github.com/marketplace/actions/agent-preflight-security)
[![CI](https://github.com/Amirhosseing/agent-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agent-preflight/actions/workflows/ci.yml)
[![Docs site](https://img.shields.io/badge/docs-site-38bdf8)](https://amirhosseing.github.io/agent-preflight/)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agent-preflight)](https://github.com/Amirhosseing/agent-preflight/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/Amirhosseing/agent-preflight.svg)](https://pkg.go.dev/github.com/Amirhosseing/agent-preflight)

**Offline config preflight for AI coding agents and MCP servers.**

Agent Preflight checks Claude Code, Claude Desktop, Cursor, VS Code, Codex, Gemini CLI, Cline/Windsurf, Zed, Continue, Kiro, Amazon Q, Roo Code and OpenCode configuration before AI agents or MCP servers run. It finds dangerous launch and permission settings, unsafe MCP transports, literal credentials, overbroad filesystem access and supply-chain risks — without starting a server, executing a hook, or making a network request.

```sh
agent-preflight check -path .
```

Unlike MCP/skill scanners that execute or contact untrusted servers, Agent Preflight is a **zero-execution CI gate**. It is safe to run on pull requests, untrusted repositories and air-gapped machines.

![Agent Preflight check output showing unsafe agent and MCP settings](docs/assets/terminal-check.png)

## What it covers

| Client / format | Files detected |
| --- | --- |
| Claude Code MCP | `.mcp.json` |
| Claude Code settings | `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude.json` |
| Claude Desktop | `claude_desktop_config.json` in `~/.config/Claude/` (Linux), `~/Library/Application Support/Claude/` (macOS), `%APPDATA%\Claude\` (Windows) |
| Cursor | `.cursor/mcp.json`, `~/.cursor/mcp.json` |
| VS Code | `.vscode/mcp.json`, user-level `mcp.json` in `~/.config/Code/User/` (Linux), `~/Library/Application Support/Code/User/` (macOS), `%APPDATA%\Code\User\` (Windows) |
| Codex CLI | `.codex/config.toml`, `~/.codex/config.toml`, `$CODEX_HOME/config.toml` |
| Gemini CLI | `.gemini/settings.json`, `~/.gemini/settings.json` |
| Cline | `cline_mcp_settings.json` in VS Code `globalStorage/saoudrizwan.claude-dev/settings/` (Linux, macOS and Windows user data dirs) |
| Roo Code | `cline_mcp_settings.json` in `globalStorage/rooveterinaryinc.roo-cline/settings/` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` (user), `mcp_config.json` (workspace) |
| Zed | `~/.config/zed/settings.json`, `~/Library/Application Support/Zed/settings.json`, `%APPDATA%\Zed\settings.json` |
| Continue | `~/.continue/config.json` |
| Kiro | `~/.kiro/settings/mcp.json` |
| Amazon Q | `~/.aws/amazonq/mcp.json` |
| OpenCode | `~/.config/opencode/opencode.json`, project `opencode.json` |

JSONC (comments and trailing commas) is supported. Codex TOML (`[mcp_servers.<name>]`) is supported.
Agent settings checks also cover Gemini `general.defaultApprovalMode`, `security.disableYoloMode`, `security.toolSandboxing` and `mcp.allowed` wildcards, plus Codex `approval_policy`, `sandbox_mode` and `sandbox_workspace_write.network_access`.

## Checks

The default catalog has **20 rules** across MCP and agent settings:

- `mcp/invalid-server-definition`
- `mcp/remote-plain-http`
- `mcp/remote-unauthenticated`
- `mcp/url-credentials`
- `mcp/metadata-endpoint`
- `mcp/unpinned-launch`
- `mcp/plaintext-secret`
- `mcp/broad-filesystem-root`
- `mcp/sensitive-host-path`
- `mcp/shell-wrapper`
- `mcp/remote-code-exec`
- `mcp/tls-verification-disabled`
- `mcp/dangerous-flags`
- `mcp/auto-approve-tools`
- `agent/unsafe-mode`
- `agent/overbroad-permissions`
- `agent/auto-approve-all-mcp`
- `agent/plaintext-secret`
- `agent/risky-hook-command`
- `agent/broad-additional-directories`

Run `agent-preflight rules` for the full catalog (20 check rules plus the graph,
trust, assertion, egress and policy rule families), or
`agent-preflight explain <rule-id>` for one rule with its upstream reference. See
[docs/rules.md](docs/rules.md) or the searchable [docs site](https://amirhosseing.github.io/agent-preflight/).

## Commands

| Command | Purpose |
| --- | --- |
| `check` | Configuration and agent-settings findings (the CI gate) |
| `graph` | Capability graph, blast-radius risks, `-diff` and `-assert` |
| `inventory` | AI-BOM in CycloneDX 1.6 or SPDX 2.3, with `-merge` and `-diff` |
| `trust` | MCP trust, tool poisoning, schema drift, opt-in `-online` provenance |
| `egress` | Allowlist plus Cilium, Envoy, Squid, NGINX, k8s, AWS, Rego and smoke output |
| `artifacts` | Local secret and PII scan of AI tool data, masked previews |
| `fix` | Conservative fixes, dry run by default, `-write` opt-in |
| `policy` | Org policy evaluation, SARIF and mapped-evidence packs |
| `baseline` | Expiring baselines for accepted findings |
| `doctor` | Show what would be discovered and parsed |
| `rules` / `explain` | Rule catalog and per-rule documentation |
| `schema` / `completions` | Published JSON Schemas and shell completion |

## Quick start

Requires Go 1.27.5+ or Docker.

```sh
# Go install
go install github.com/Amirhosseing/agent-preflight/cmd/agent-preflight@latest

# Homebrew (macOS/Linux; the repo is also a tap)
brew tap Amirhosseing/agent-preflight https://github.com/Amirhosseing/agent-preflight
brew install agent-preflight

# Scoop (Windows; the repo is also a bucket)
scoop bucket add agent-preflight https://github.com/Amirhosseing/agent-preflight
scoop install agent-preflight

# install scripts
curl -fsSL https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.sh | sh
irm https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.ps1 | iex

agent-preflight check -path .
```

Scan known user-level configs in addition to the current repository:

```sh
agent-preflight check -path . -home
```

Outputs are available in text, JSON, SARIF, Markdown, Code Climate, CSV and HTML:

```sh
agent-preflight check -path . -format sarif -output agent-preflight.sarif
agent-preflight check -path . -format codeclimate -output gl-code-quality-report.json
agent-preflight check -path . -format json
```

Exit codes: `0` clean, `1` findings at or above `-fail-on` (default `error`), `2` usage or parse/discovery error.

## Workflow controls

Commit policy defaults instead of repeating flags:

```yaml
# .agent-preflight.yaml
fail-on: warning
profile: hardened            # baseline=error, hardened=warning, strict=note
exclude:
  - vendor/**
  - testdata/**
baseline: .agent-preflight-baseline.json
changed-only: true
since: origin/main
allow-empty: true
```

```sh
agent-preflight check -path . -changed-only -since origin/main
agent-preflight check -path . -exclude 'vendor/**,testdata/**'
agent-preflight doctor -path .            # show discovered files, kinds and servers
agent-preflight doctor -path . -format json
```

Inline waivers avoid regenerating a baseline for one accepted finding:

```jsonc
// agent-preflight:ignore mcp/remote-plain-http owner=@platform reason="internal" expires=2027-01-01
{"url": "http://mcp.internal.example"}
```

`agent-preflight:ignore-file RULE-ID` accepts a rule for the whole file. Use `*` as
the rule ID to accept every rule. Expired directives stop suppressing and are
reported on stderr.

## Beyond config checks

Agent Preflight also turns the same discovered configs into planning artifacts.

![Agent Preflight planning commands](docs/assets/terminal-planning.png)

**Capability graph and blast radius** — see what each server can actually reach,
then render it as text, Markdown, JSON, SARIF or a standalone interactive HTML
report with client-side filtering:

```sh
agent-preflight graph -path . -format html -output agent-graph.html
agent-preflight graph -path . -format markdown
agent-preflight graph -path . -diff .agent-graph.json -format markdown   # PR diff
agent-preflight graph -path . -assert no-agent-reads-ssh,no-broad-roots
```

Store a baseline once, then diff it in pull requests:

```sh
agent-preflight graph -path . -format json -output .agent-graph.json
```

![Agent capability graph with blast-radius risks and capability badges](docs/assets/capability-graph.png)

**AI-BOM / asset inventory** — emit a deterministic CycloneDX 1.6 BOM with
stable `bom-ref`s, suppliers, models, datasets, tools and licenses, or an SPDX
2.3 document:

```sh
agent-preflight inventory -path . -format cyclonedx -output ai-bom.cdx.json
agent-preflight inventory -path . -format spdx -output ai-bom.spdx.json
agent-preflight inventory -path . -format cyclonedx -merge preflight-report.json
agent-preflight inventory -path . -format markdown -diff ai-bom.cdx.json
```

**MCP trust review** — unpinned or untrusted launch sources, shell-wrapped
code, hidden Unicode, instruction-like tool text and schema drift:

```sh
agent-preflight trust -path . -write-baseline .agent-trust.json
agent-preflight trust -path . -baseline .agent-trust.json
agent-preflight trust -path . -baseline .agent-trust.json -diff      # drift comment
```

Registry provenance and publisher checks need an explicit opt-in:

```sh
agent-preflight trust -path . -online -baseline .agent-trust.json -write-baseline .agent-trust.json
```

**Egress policy generation** — derive an allowlist and policies for Cilium,
Envoy, Squid, NGINX, Kubernetes NetworkPolicy, AWS Network Firewall, AWS
security groups, plus OPA/conftest tests and a smoke script:

```sh
agent-preflight egress -path . -format cilium -namespace agents -output egress.yaml
agent-preflight egress -path . -format envoy -output envoy-clusters.yaml
agent-preflight egress -path . -format rego -output policy_test.rego
agent-preflight egress -path . -format allowlist
```

CIDR-only formats (`k8s`, `aws-sg`) need DNS resolution, which is opt-in:

```sh
agent-preflight egress -path . -format k8s -resolve -namespace agents
```

**Local artifact scan** — find secrets and PII left in AI tool transcripts, logs
and caches. Everything stays local, previews are masked, and full values are
never printed:

```sh
agent-preflight artifacts
agent-preflight artifacts -path ~/.claude,~/.codex -format markdown
agent-preflight artifacts -include '**/*.jsonl' -exclude '**/logs/**'
agent-preflight artifacts -no-pii
```

**Conservative fixes** — plan or apply deterministic changes such as pinning a
version, switching a remote server to HTTPS and narrowing wildcard permissions.
Dry run is the default; `-write` is opt-in:

```sh
agent-preflight fix -path .                 # unified diff, nothing written
agent-preflight fix -path . -format json    # machine-readable plan with fingerprints
agent-preflight fix -path . -write          # apply after review
```

## Organization policy and evidence

Evaluate one policy file against check, graph and trust output:

```yaml
# .agent-policy.yaml
version: 1
owner: "@platform-security"
failOn: warning
allowedRegistries:
  - registry.npmjs.org
  - registry-1.docker.io
bannedCapabilities:
  - ssh
  - cloud-credentials
assertions:
  - no-agent-reads-ssh
  - no-broad-roots
rules:
  "graph/*":
    severity: warning
  "graph/plaintext-egress":
    severity: ignore
```
```sh
agent-preflight policy -path .
agent-preflight policy -path . -format sarif -output agent-preflight.sarif
agent-preflight policy -path . -format evidence -output evidence.json
agent-preflight policy -path . -format markdown -output evidence.md
```

Policy findings carry owners, expiry and **mapped evidence** to control
objectives (CIS v8, SOC 2, PCI DSS 4.0, EU AI Act). Output states explicitly that
this is not a certification or audit opinion; see
[docs/adopting.md](docs/adopting.md).

## JSON Schemas and shell completion

Published schemas let you validate output in your own tooling:

```sh
agent-preflight schema                       # all schemas
agent-preflight schema graph inventory       # selected schemas
agent-preflight version -format json
agent-preflight completions bash             # bash, zsh, fish or powershell
```

Schemas are served at
`https://amirhosseing.github.io/agent-preflight/schemas/<name>.schema.json`
and are also embedded in the binary.

## Baseline for existing findings

Generate a baseline with expiry, owner and a reason, then use it in CI and get warned before it expires:

```sh
agent-preflight baseline -path . -days 30 -owner @platform -reason "SEC-123 accepted" -output .agent-preflight-baseline.json
agent-preflight check -path . -baseline .agent-preflight-baseline.json -warn-days 14
agent-preflight baseline -prune .agent-preflight-baseline.json -output .agent-preflight-baseline.json
```

## GitHub Action

Available on the [GitHub Marketplace](https://github.com/marketplace/actions/agent-preflight-security).
Use `@v0` for the latest stable release, or pin an exact tag such as `@v1.0.0`.

Docker action (Linux runners), any command via the `command` input:

```yaml
name: Agent security preflight
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  agent-preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: preflight
        uses: Amirhosseing/agent-preflight@v0
        with:
          command: check
          path: .
          fail-on: error
          sarif-output: agent-preflight.sarif
          github-summary: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.preflight.outputs.sarif-file }}
```

Capability-graph diff with policy assertions:

```yaml
steps:
  - uses: actions/checkout@v4
  - id: graph
    uses: Amirhosseing/agent-preflight@v0
    with:
      command: graph
      diff: .agent-graph.json
      assert: no-agent-reads-ssh,no-broad-roots
      format: markdown
```

Composite action (Linux, macOS and Windows runners; no Docker) with a sticky
pull request comment that works for every command:

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v4
  - uses: Amirhosseing/agent-preflight/composite@v0
    with:
      command: trust
      baseline: .agent-trust.json
      diff: "true"
      comment: "true"
      fail-on: error
```

Suite action — check, graph, inventory, trust and egress in one step with a
combined comment (`Amirhosseing/agent-preflight/suite@v0`):

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: Amirhosseing/agent-preflight/suite@v0
    with:
      egress-format: cilium
      comment: "true"
```

Inputs: `command`, `path`, `home`, `baseline`, `fail-on`, `format`, `output`,
`sarif-output`, `diff`, `assert`, `policy`, `online`, `resolve`, `namespace`,
`selector`, `fix-write`, `artifact-path`, `include`, `exclude`, `no-pii`,
`changed-only`, `since`, `github-summary`, `github-output`, `annotations`,
`allow-empty`; composite adds `comment`.
Outputs: `findings`, `errors`, `warnings`, `notes`, `files`, `sarif-file`,
`exit-code`, `command`.

The action emits inline GitHub annotations for findings by default.

## Release verification

Releases include `SHA256SUMS`, `SHA256SUMS.sigstore.json` and a CycloneDX SBOM.
Verify a download with cosign keyless verification:

```sh
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp 'https://github.com/Amirhosseing/agent-preflight/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

## Pre-commit

```yaml
repos:
  - repo: https://github.com/Amirhosseing/agent-preflight
    rev: v1.0.0
    hooks:
      - id: agent-preflight           # check
      - id: agent-preflight-trust     # trust review against .agent-trust.json
      - id: agent-preflight-artifacts # local artifact scan (opt in per machine)
```

## Example

Run against the intentionally risky example:

```sh
agent-preflight check -path examples/risky
```

It reports the metadata-service URL, plaintext token, unpinned package, unrestricted filesystem root, shell wrapper, Docker socket/SSH path exposure, dangerous flags and bypassed agent approvals.

## Design and scope

- **Offline and read-only by default.** No network, no MCP server launch, no
  hook execution. Only `trust -online` (registry lookups) and
  `egress -resolve` (DNS) may use the network, and only when you pass the flag.
- **Config, not content.** Agent Preflight validates deployment/settings structure. It does not scan skill prose or package code for malware; use it alongside SkillSpector, Snyk Agent Scan, Cisco MCP Scanner or a runtime firewall. See [docs/comparison.md](docs/comparison.md) and [docs/threat-model.md](docs/threat-model.md).
- **Deterministic rules with provenance.** Every finding points to the offending setting and suggests a concrete fix.
- **Baselines, diffs and CI-native output.** SARIF, Code Climate, PR diffs, GitHub annotations and expiring baselines.
- **No remote secrets needed.** Values using `${ENV}`, `env:`, `file://` or `/run/secrets/` are treated as dynamic references, and resolved values never appear in reports.
- **Pinned, signed releases.** Every release ships checksums, a cosign signature bundle, build provenance and a CycloneDX SBOM.

## Development

```sh
go test ./...
go vet ./...
staticcheck ./...
go build ./cmd/agent-preflight
python3 scripts/build_docs.py --binary ./agent-preflight
```

## License

MIT
