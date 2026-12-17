# Adopting Agent Preflight

This guide is for platform, security and AI-tooling teams rolling Agent Preflight
out across repositories and developer machines. It stays local-first: the tool
reads configuration, never starts an MCP server, never executes a hook, and makes
no network request unless you pass `trust -online` or `egress -resolve`.

## 1. Decide your gate

| Stage | Command | Purpose |
| --- | --- | --- |
| Pull request | `check -fail-on error` | Block dangerous launch/permission settings |
| Pull request | `graph -diff .agent-graph.json -assert no-agent-reads-ssh` | Block new blast radius, not existing state |
| Pull request | `trust -baseline .agent-trust.json -diff` | Block definition drift and new servers |
| Pull request | `policy` | Enforce one org policy across check, graph and trust |
| Nightly | `inventory -format cyclonedx` | Track AI assets and packages over time |
| Nightly | `trust -online` | Detect registry publisher and provenance changes |
| Desktop | `artifacts` | Find secrets and PII in local transcripts |
| Migration | `fix` | Apply conservative, reviewable corrections |

Start with `check` and add diff-based gates once you have a committed baseline.
Diff gates avoid a big-bang cleanup because they only fail on new risk.

## 2. Commit baselines

```sh
agent-preflight graph -path . -format json -output .agent-graph.json
agent-preflight inventory -path . -format cyclonedx -output ai-bom.cdx.json
agent-preflight trust -path . -write-baseline .agent-trust.json
agent-preflight baseline -path . -days 30 -owner @platform -output .agent-preflight-baseline.json
```

Treat these as reviewed artifacts. Refresh them in a dedicated pull request so
reviewers see exactly which capability, asset or trust change is being accepted.
Use `baseline -prune` to drop expired acceptances.

## 3. Add one policy file

`.agent-policy.yaml` is the single place to encode org expectations. Rules accept
exact IDs (`graph/plaintext-egress`) and family prefixes (`graph/*`), with
per-rule severity, owner and expiry:

```yaml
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
  - no-auto-approve
rules:
  "mcp/*":
    severity: error
  "graph/plaintext-egress":
    severity: note
    owner: "@network-security"
    expires: 2027-03-01
```

`policy` merges check, graph and trust findings, applies the overrides and exits
non-zero when anything reaches `failOn`.

## 4. Wire CI

Minimal GitHub Actions gate:

```yaml
permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  agent-preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Amirhosseing/agent-preflight/composite@v0
        with:
          command: check
          fail-on: error
          sarif-output: agent-preflight.sarif
          comment: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agent-preflight.sarif
```

Diff gate for existing repositories:

```yaml
      - uses: Amirhosseing/agent-preflight/composite@v0
        with:
          command: graph
          diff: .agent-graph.json
          assert: no-agent-reads-ssh
          comment: "true"
```

Policy gate: `command: policy` with `policy: .agent-policy.yaml`.

Non-GitHub CI can call the binary directly; the exit contract is the same
(`0` clean, `1` findings at or above the threshold, `2` usage or I/O error) and
every command emits `-format sarif` for code-scanning upload.

GitLab, Azure Pipelines and Jenkins snippets are in
[`ci/`](../ci) in the repository.

## 5. Roll out to developer machines

- `artifacts` is local-only and prints masked previews. Run it on demand or as an
  opt-in pre-commit hook; nothing is uploaded.
- `fix` defaults to a dry run. Review `-format diff` output in a pull request
  before anyone runs `-write`.
- `doctor` lists what was discovered per machine, which is the fastest way to
  answer "why did this finding appear?".

## 6. Evidence for audit

`policy -format evidence` produces a pack of **mapped evidence**: each finding
lists its owner, expiry and the control objectives it supports (CIS v8, SOC 2,
PCI DSS 4.0, EU AI Act). The output states explicitly that it is not a
certification, attestation or audit opinion. It is input to a control review, not
a substitute for one.

Recommended flow:

1. Run `policy` in CI and keep the SARIF for code scanning.
2. Run `policy -format evidence` on a schedule and archive the JSON.
3. Keep `ai-bom.cdx.json` next to the evidence pack so asset inventory and
   findings can be reconciled.

## 7. Handling exceptions

- Inline waivers for one line: `# agent-preflight:ignore RULE-ID owner=@team expires=2027-01-01`.
- Baselines for grouped acceptances, with expiry and owner.
- Policy `rules` entries to downgrade a rule family for a period, with owner and
  expiry recorded in the evidence pack.

Prefer the shortest-lived mechanism that fits: inline, then policy override, then
baseline.

## 8. Operating notes

- Everything is deterministic and path-based; no telemetry, accounts or tokens.
- Reports never include resolved environment values, only the variable names.
- Artifact previews are masked; full secret values are never printed.
- Release binaries ship checksums, a cosign bundle, build provenance and an SBOM
  (see the release verification section in the README).
