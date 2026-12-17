# Threat model

Agent Preflight is a static, offline preflight for AI agent and MCP
configuration. This document states the assets, the attacker stories it can
reason about, and the boundaries it deliberately does not cross.

## Components and trust boundaries

```
developer repo ──► agent-preflight (local, read-only) ──► reports
                         │
                         ├─ reads: agent/MCP config, settings, local tool data (artifacts)
                         ├─ opt-in DNS: egress -resolve
                         └─ opt-in HTTPS: trust -online (npm/PyPI metadata)
```

Trust boundaries:

1. **Discovered configuration is untrusted input.** A pull request can contain
   hostile config, including comments, Unicode and nested structures.
2. **The local filesystem is trusted for reading, not for execution.** Nothing
   discovered is launched.
3. **Public package registries are untrusted metadata sources.** They are only
   contacted with `trust -online`.
4. **Reports leave the machine** (CI artifacts, code scanning, SBOM stores), so
   they must never contain secret values or resolved environment values.

## Assets

- Developer and CI credentials referenced by configuration.
- Source code and filesystem data an agent server can read or write.
- Supply chain integrity of MCP servers, packages and images.
- The integrity of security decisions (baselines, policies, evidence packs).

## Threats addressed

| Threat | Detection |
| --- | --- |
| Secret literals in agent config | `mcp/plaintext-secret`, `agent/plaintext-secret` |
| Credentials in remote URLs or query parameters | `mcp/url-credentials` |
| Plaintext remote transport to non-loopback hosts | `mcp/remote-plain-http`, `graph/plaintext-egress`, `assert/no-plain-http` |
| Metadata-service / IMDS reachability | `mcp/metadata-endpoint` |
| Unpinned package or image launch | `mcp/unpinned-launch`, `trust/unpinned-source`, `assert/no-unpinned` |
| Untrusted install sources (git, tarball, file, alt registry) | `trust/untrusted-source`, `assert/only-approved-registries` |
| Shell-wrapped or dynamically interpreted launches | `trust/dynamic-execution` |
| Tool poisoning via descriptions/instructions | `trust/tool-poisoning` |
| Hidden or bidi Unicode in config | `trust/hidden-unicode` |
| Overbroad filesystem access | `mcp/broad-filesystem-root`, `graph/broad-root-with-egress`, `assert/no-broad-roots` |
| Credential paths reachable alongside egress | `graph/credential-exfiltration`, `assert/no-agent-reads-ssh` |
| Hooks that reach the network or read credentials | `graph/hook-network`, `graph/hook-sensitive-path` |
| Unreviewed capabilities from auto-approval | `mcp/auto-approve-tools`, `graph/auto-approved-egress`, `assert/no-auto-approve` |
| Silent server definition changes | `trust/schema-drift`, `trust/schema-new` |
| Publisher or provenance change in a registry | `trust/online-publisher-changed`, `trust/online-no-provenance` |
| Secrets/PII left in local AI transcripts | `artifacts` findings, masked |
| Drift in blast radius between commits | `graph -diff`, `inventory -diff` |
| Unreviewed org-policy exceptions | `policy` overrides, owners and expiry |

## Security properties of the tool itself

- **No execution.** MCP servers, hooks and package managers are never invoked.
- **No implicit network.** Only `trust -online` and `egress -resolve` perform I/O,
  announced on stderr.
- **Read-only.** `fix` is the only command that can write, it requires `-write`,
  and it only touches discovered config files.
- **No secret echo.** Resolved environment values are used locally to infer
  paths/endpoints; reports record variable names only. Artifact previews are
  masked (`***@domain`, truncated prefixes).
- **Bounded scanning.** File size, file count, DNS timeouts and HTTP timeouts are
  capped; the artifact scanner limits matches per file and per chunk.
- **Deterministic output.** No timestamps in BOMs, stable `bom-ref`s, sorted
  findings, so tampering or noise is visible in review.
- **No telemetry.** No accounts, tokens or upload endpoints.

## Out of scope

- Malware analysis of package code, OCI layers or skill prose.
- Runtime enforcement; use the generated egress policy in a firewall.
- Claims of certification. `policy -format evidence` produces *mapped evidence*
  for review and says so explicitly.
- Full OCI registry provenance verification (reported as skipped).
- Proving a host's DNS answers are trustworthy when `egress -resolve` runs.

## Residual risks and mitigations

| Residual risk | Mitigation |
| --- | --- |
| Static analysis can miss runtime-only capability | Pair with a runtime scanner and egress firewall |
| Resolved CIDRs drift after `-resolve` | Prefer FQDN-capable formats (Cilium, AWS Network Firewall) |
| Registry metadata can be incomplete | Treat `trust -online` as a signal, not proof; pin digests |
| Baselines can age into permanent acceptance | Expiry dates, `baseline -prune`, owner fields |
| Config can hide capability behind env indirection | Env references are resolved locally for inference; review `.agent-graph.json` diffs |

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md). Please do not open a public issue for a
vulnerability that could be exploited in a scan path.
