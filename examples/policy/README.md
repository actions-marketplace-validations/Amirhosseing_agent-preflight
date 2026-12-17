# Policy example

A minimal, already-clean configuration plus an organization policy so you can try
the policy and evidence commands without tripping unrelated rules:

```sh
agent-preflight policy -path examples/policy
agent-preflight policy -path examples/policy -format evidence -output evidence.json
agent-preflight policy -path examples/policy -format markdown
agent-preflight policy -path examples/policy -format sarif -output agent-preflight.sarif
```

`policy` merges check, graph and trust findings, applies the rule overrides from
`.agent-policy.yaml` and exits `1` when anything reaches `failOn`.

The evidence output is **mapped evidence** aligned to control objectives (CIS v8,
SOC 2, PCI DSS 4.0, EU AI Act) and states explicitly that it is not a
certification, attestation or audit opinion.
