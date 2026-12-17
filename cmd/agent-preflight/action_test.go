package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildActionArgsCheck(t *testing.T) {
	t.Parallel()
	args, err := buildActionArgs(actionInputs{
		Command: "check", Path: ".", FailOn: "error", Format: "sarif",
		SarifOutput: "out.sarif", GitHubSummary: true, GitHubOutput: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"check", "-path=.", "-fail-on=error", "-format=sarif", "-sarif-output=out.sarif", "-github-summary", "-github-output"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args missing %q: %s", want, joined)
		}
	}
}

func TestBuildActionArgsPerCommand(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   actionInputs
		want []string
		deny []string
	}{
		{actionInputs{Command: "graph", Path: ".", Diff: "base.json", Assert: "no-broad-roots"},
			[]string{"graph", "-diff=base.json", "-assert=no-broad-roots", "-format=markdown"},
			[]string{"-sarif-output"}},
		{actionInputs{Command: "trust", Path: ".", Online: true, Diff: "true"},
			[]string{"trust", "-online", "-diff", "-format=markdown"},
			[]string{}},
		{actionInputs{Command: "egress", Path: ".", Format: "cilium", Namespace: "agents", Resolve: true},
			[]string{"egress", "-format=cilium", "-namespace=agents", "-resolve"},
			[]string{"-fail-on"}},
		{actionInputs{Command: "fix", Path: ".", FixWrite: false},
			[]string{"fix", "-format=diff"},
			[]string{"-write"}},
		{actionInputs{Command: "fix", Path: ".", FixWrite: true},
			[]string{"fix", "-write"},
			[]string{}},
		{actionInputs{Command: "artifacts", Path: ".", ArtifactPath: "~/.claude", NoPII: true, Include: "**/*.jsonl"},
			[]string{"artifacts", "-path=~/.claude", "-include=**/*.jsonl", "-no-pii", "-format=markdown"},
			[]string{"-fail-on=error"}},
		{actionInputs{Command: "policy", Path: ".", Policy: ".agent-policy.yaml"},
			[]string{"policy", "-config=.agent-policy.yaml"},
			[]string{"-sarif-output"}},
	}
	for _, tc := range cases {
		args, err := buildActionArgs(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in.Command, err)
		}
		joined := strings.Join(args, " ")
		for _, want := range tc.want {
			if !strings.Contains(joined, want) {
				t.Fatalf("%s missing %q: %s", tc.in.Command, want, joined)
			}
		}
		for _, deny := range tc.deny {
			if strings.Contains(joined, deny) {
				t.Fatalf("%s unexpectedly has %q: %s", tc.in.Command, deny, joined)
			}
		}
	}
	if _, err := buildActionArgs(actionInputs{Command: "bogus", Path: "."}); err == nil {
		t.Fatal("expected unsupported command error")
	}
}

func TestActionCommandRun(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"mcpServers":{"files":{"command":"npx","args":["pkg@^1.2.3","/"]}}}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "report.md")
	summary := filepath.Join(t.TempDir(), "summary.md")
	output := filepath.Join(t.TempDir(), "output.txt")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	t.Setenv("GITHUB_OUTPUT", output)
	var out, errOut bytes.Buffer
	code := run([]string{"action", "-command=graph", "-path=" + dir, "-format=markdown", "-report=" + report, "-github-summary=true", "-github-output=true"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("action graph exit=%d stderr=%s", code, errOut.String())
	}
	body, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(body), "<!-- agent-preflight-report -->") {
		t.Fatalf("report missing sticky marker: %s", body)
	}
	if !strings.Contains(string(body), "capability graph") && !strings.Contains(string(body), "Agent capability graph") {
		t.Fatalf("report missing graph content: %s", body)
	}
	if summaryBody, err := os.ReadFile(summary); err != nil || !strings.Contains(string(summaryBody), "capability graph") {
		t.Fatalf("summary not written: %v %s", err, summaryBody)
	}
	if outputBody, err := os.ReadFile(output); err != nil || !strings.Contains(string(outputBody), "exit-code=0") || !strings.Contains(string(outputBody), "command=graph") {
		t.Fatalf("outputs not written: %v %s", err, outputBody)
	}
	// A failing check propagates its exit code and still writes the report.
	out.Reset()
	errOut.Reset()
	code = run([]string{"action", "-command=check", "-path=" + dir, "-fail-on=warning", "-format=markdown", "-report=" + report}, &out, &errOut)
	if code != 1 {
		t.Fatalf("action check exit=%d, want 1; stderr=%s", code, errOut.String())
	}
	if _, err := os.Stat(report); err != nil {
		t.Fatalf("report not rewritten for failing check: %v", err)
	}
	// Unknown commands are rejected.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"action", "-command=nope", "-path=" + dir}, &out, &errOut); code != 2 {
		t.Fatalf("unknown action command exit=%d, want 2", code)
	}
}
