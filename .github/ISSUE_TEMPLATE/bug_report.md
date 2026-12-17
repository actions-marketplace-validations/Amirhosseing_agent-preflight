---
name: Bug report
about: Something in Agent Preflight produced a wrong or confusing result
title: ""
labels: bug
assignees: ""
---

<!--
Do not paste real secrets, tokens or full transcript contents. Redact values and
replace credentials with placeholders. Agent Preflight never needs them to
reproduce a finding.
-->

## What happened

## Expected behavior

## Reproduction

```sh
# commands you ran, with paths redacted if needed
agent-preflight ...
```

## Environment

- Agent Preflight version (`agent-preflight version -format json`):
- OS and architecture:
- Install method (release binary, Homebrew, Scoop, Docker, `go install`):

## Output

```text
# redacted output; use -format json where possible
```

## Additional context

<!--
For discovery problems, `agent-preflight doctor -path . -format json` is the most
useful attachment. It lists discovered files and parse errors without secrets.
-->
