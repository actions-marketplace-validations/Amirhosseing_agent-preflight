# Compare Agent Preflight with other agent/MCP scanners

The AI agent tooling ecosystem has several security tools with different jobs.
Most are complementary; the main distinction is whether a tool **executes or
contacts** the server it inspects, or stays purely static.

| Capability | Agent Preflight | Runtime MCP scanners | Skill/prose scanners | Host firewalls and EDR |
| --- | --- | --- | --- | --- |
| Reads agent and MCP configuration | Yes | Partially | Partially | No |
| Starts MCP servers or runs tools | No | Usually yes | Sometimes | n/a |
| Network access during a scan | No by default (`trust -online`, `egress -resolve` opt in) | Usually yes | Sometimes | n/a |
| CI gate with SARIF | Yes (check, graph, trust, egress, policy) | Varies | Varies | Varies |
| Capability graph and blast radius | Yes | Runtime telemetry | No | No |
| AI-BOM (CycloneDX and SPDX) | Yes | Varies | No | No |
| Egress policy generation | Yes (Cilium, Envoy, Squid, NGINX, k8s, AWS, Rego) | No | No | Partially |
| Registry provenance on demand | Yes (`trust -online`) | Yes | No | No |
| Local transcript secret/PII scan | Yes (`artifacts`) | No | No | Partially |
| Conservative auto-fix | Yes (`fix`, dry run first) | No | No | No |
| Org policy and mapped evidence | Yes (`policy`) | Varies | No | No |
| Air-gapped and PR-from-fork safe | Yes | Rarely | Usually | n/a |

## When to use which

- **Use Agent Preflight** before merge and on developer machines: it is safe to
  run on untrusted repositories because it never executes or contacts anything
  by default.
- **Use a runtime scanner** when you need to observe live tool calls, schemas or
  responses from a server you have already decided to trust.
- **Use a skill/prose scanner** to review instructions and prompt content; Agent
  Preflight intentionally focuses on configuration, not prose.
- **Use a firewall or EDR** to enforce the egress policy Agent Preflight
  generates at runtime.

## How Agent Preflight differs in practice

1. **Static-first, with explicit opt-ins.** Only `trust -online` (public registry
   metadata) and `egress -resolve` (DNS for CIDR-only formats) can use the
   network, and both announce it on stderr.
2. **Diff gates instead of big-bang cleanup.** `graph -diff`, `inventory -diff`
   and `trust -diff` fail only on new risk, so adoption does not require fixing
   everything at once.
3. **Outputs built for existing pipelines.** SARIF for code scanning, Code
   Climate for GitLab, CSV for spreadsheets, CycloneDX/SPDX for SBOM tooling and
   standalone HTML for review meetings.
4. **Deterministic artifacts.** Stable `bom-ref`s, sorted findings and no
   timestamps in BOMs, so regenerated reports diff cleanly.
5. **No secrets in output.** Environment references are reported by name, and
   artifact findings are masked previews.

## Known limitations

- It does not detect malware in package code or skill prose.
- `trust -online` covers npm and PyPI provenance; OCI images are reported as
  skipped rather than verified.
- `fix` is intentionally conservative: pinning, HTTPS upgrades, wildcard
  permission removal and file-mode tightening only.
- `k8s` and `aws-sg` output is CIDR-based and needs `-resolve`; IP addresses can
  change, so prefer FQDN-capable formats where available.
