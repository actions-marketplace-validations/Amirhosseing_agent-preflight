package agentpreflight

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGraphDiffAndAssertions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(content string) CapabilityGraph {
		if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgs, files, err := Analyze(dir, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return BuildGraph("test", cfgs, files)
	}
	base := write(`{
  "mcpServers": {
    "files": {"command": "npx", "args": ["@scope/server@1.2.3", "/home/user/project"]}
  }
}`)
	cur := write(`{
  "mcpServers": {
    "files": {"command": "npx", "args": ["@scope/server@1.2.3", "/home/user/project"]},
    "extra": {"command": "uvx", "args": ["tool", "--root", "/"]},
    "remote": {"url": "http://mcp.example.com/mcp"}
  }
}`)
	diff := DiffGraph(base, cur)
	if diff.Empty() {
		t.Fatal("expected diff changes")
	}
	if len(diff.AddedServers) != 2 {
		t.Fatalf("added servers=%v", diff.AddedServers)
	}
	if !strings.Contains(diff.Sentence(), "adds 2 server") {
		t.Fatalf("sentence=%q", diff.Sentence())
	}
	markdown := diff.Markdown()
	if !strings.Contains(markdown, "New servers") || !strings.Contains(markdown, "mcp.example.com") {
		t.Fatalf("markdown missing detail: %s", markdown)
	}
	results := EvaluateAssertions(cur, []string{"no-broad-roots", "no-plain-http", "no-unpinned"})
	for _, r := range results {
		if r.Passed {
			t.Fatalf("expected %s to fail: %+v", r.Assertion, r)
		}
	}
	if AllAssertionsPassed(results) {
		t.Fatal("expected failures")
	}
	clean := EvaluateAssertions(base, []string{"no-broad-roots"})
	if !AllAssertionsPassed(clean) {
		t.Fatalf("baseline should pass no-broad-roots: %+v", clean)
	}
	if _, err := ParseAssertions("bogus-assertion"); err == nil {
		t.Fatal("expected unknown assertion error")
	}
}

func TestPolicyEvaluationAndEvidence(t *testing.T) {
	t.Parallel()
	cfgs, files, configPath := loadTestConfigs(t, `{
  "mcpServers": {
    "ssh": {"command": "docker", "args": ["run", "-v", "/home/u/.ssh:/keys", "registry.example.com/tool:1.0.0"]}
  }
}`)
	dir := filepath.Dir(configPath)
	policyPath := filepath.Join(dir, ".agent-policy.yaml")
	policy := "version: 1\nowner: \"@sec\"\nfailOn: error\nallowedRegistries:\n  - registry.npmjs.org\nbannedCapabilities:\n  - ssh\nrules:\n  \"graph/*\":\n    severity: warning\n"
	if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadOrgPolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if FindPolicy(filepath.Join(dir, ".mcp.json")) != policyPath {
		t.Fatalf("FindPolicy did not locate %s", policyPath)
	}
	graph := BuildGraph("test", cfgs, files)
	report := EvaluatePolicy(PolicyInput{
		Target: "test", PolicyPath: policyPath, Policy: loaded,
		Check: Report{Target: "test"}, Graph: graph, Trust: ReviewTrust("test", cfgs, nil),
	})
	if report.Passed {
		t.Fatal("expected policy failure for banned ssh capability")
	}
	var found bool
	for _, f := range report.Findings {
		if f.Rule == "policy/banned-capability" || f.Rule == "policy/disallowed-registry" {
			found = true
			if f.Owner != "@sec" {
				t.Fatalf("owner not applied: %+v", f)
			}
			if len(f.Controls) == 0 {
				t.Fatalf("controls not mapped: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("policy findings missing: %+v", report.Findings)
	}
	pack := BuildEvidencePack(report)
	if !strings.Contains(pack.Disclaimer, "not a certification") {
		t.Fatalf("disclaimer missing: %q", pack.Disclaimer)
	}
	md := EvidenceMarkdown(pack)
	if !strings.Contains(md, "mapped evidence") && !strings.Contains(md, "Control mappings referenced") {
		t.Fatalf("evidence markdown missing control mapping: %s", md)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("version: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrgPolicy(filepath.Join(dir, "bad.yaml")); err == nil {
		t.Fatal("expected unsupported version error")
	}
}

func TestSARIFFeatureOutputs(t *testing.T) {
	t.Parallel()
	cfgs, files, _ := loadTestConfigs(t, `{
  "mcpServers": {
    "remote": {"url": "http://mcp.example.com/mcp"},
    "files": {"command": "npx", "args": ["pkg"]}
  }
}`)
	graph := BuildGraph("test", cfgs, files)
	trust := ReviewTrust("test", cfgs, nil)
	egress := BuildEgress(graph)
	cases := map[string]any{
		"graph":  SARIFGraph(graph),
		"trust":  SARIFTrust(trust),
		"egress": SARIFEgress(egress),
		"policy": SARIFPolicy([]PolicyFinding{{Rule: "policy/banned-capability", Severity: SeverityError, Message: "x", File: "f"}}),
	}
	for name, log := range cases {
		raw, err := json.Marshal(log)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"version":"2.1.0"`) {
			t.Fatalf("%s SARIF missing version: %s", name, raw)
		}
	}
	sarif := string(mustJSON(t, SARIFGraph(graph)))
	if !strings.Contains(sarif, "graph/plaintext-egress") || !strings.Contains(sarif, "helpUri") {
		t.Fatalf("graph SARIF missing rule metadata: %s", sarif)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSchemaValidation(t *testing.T) {
	t.Parallel()
	names := SchemaNames()
	if len(names) != 5 {
		t.Fatalf("schemas=%v", names)
	}
	cfgs, files, _ := loadTestConfigs(t, `{"mcpServers":{"s":{"command":"npx","args":["pkg@1.0.0"]}}}`)
	graph := BuildGraph("test", cfgs, files)
	inv := BuildInventory("test", cfgs, files)
	checks := map[string]any{"graph": graph, "inventory": inv, "trust": ReviewTrust("test", cfgs, nil), "egress": BuildEgress(graph)}
	for name, doc := range checks {
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateAgainstSchema(name, raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := ValidateAgainstSchema("graph", []byte(`{"servers": [{"name": 1}]}`)); err == nil {
		t.Fatal("expected type validation error")
	}
	if _, ok := Schema("nope"); ok {
		t.Fatal("unexpected schema")
	}
}

func TestOnlineTrustReview(t *testing.T) {
	t.Parallel()
	npm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "unsigned") {
			_, _ = w.Write([]byte(`{"dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{"_npmUser":{"name":"alice"},"dist":{}}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"_npmUser":{"name":"alice"},"dist":{"attestations":{"url":"https://registry.example/att"}}}}}`))
	}))
	defer npm.Close()
	pypi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"info":{"version":"2.0.0","maintainer":"bob"},"releases":{"2.0.0":[{"provenance":{"bundle":{"url":"https://x"}}}]}}`))
	}))
	defer pypi.Close()
	dir := t.TempDir()
	cfg := `{"mcpServers":{
	  "ok": {"command":"npx","args":["signed@1.0.0"]},
	  "unsigned": {"command":"npx","args":["unsigned@1.0.0"]},
	  "py": {"command":"uvx","args":["tool@2.0.0"]},
	  "missing": {"command":"npx","args":["unsigned@3.0.0"]}
	}}`
	path := filepath.Join(dir, ".mcp.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgs, _, err := Analyze(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	servers := Servers(cfgs)
	var signed ServerInfo
	for _, s := range servers {
		if s.Name == "ok" {
			signed = s
		}
	}
	if signed.Name == "" {
		t.Fatalf("expected an 'ok' server in %+v", servers)
	}
	baseline := SnapshotTrustWithPublishers(servers, map[string]string{TrustServerKey(signed): "npm:someone-else"})
	result := ReviewTrustOnline(context.Background(), servers, &baseline, OnlineOptions{NPMBase: npm.URL, PyPIBase: pypi.URL, Timeout: 5 * time.Second})
	if result.Checked != 4 {
		t.Fatalf("checked=%d skipped=%d", result.Checked, result.Skipped)
	}
	rules := map[string]bool{}
	for _, f := range result.Findings {
		rules[f.Rule] = true
	}
	for _, want := range []string{"trust/online-no-provenance", "trust/online-version-missing", "trust/online-publisher-changed"} {
		if !rules[want] {
			t.Fatalf("missing %s in %+v", want, result.Findings)
		}
	}
	var py ServerInfo
	for _, s := range servers {
		if s.Name == "py" {
			py = s
		}
	}
	if result.Publishers[TrustServerKey(py)] != "pypi:bob" {
		t.Fatalf("pypi publisher=%q", result.Publishers[TrustServerKey(py)])
	}
}

func TestEgressExtraFormats(t *testing.T) {
	t.Parallel()
	cfgs, files, _ := loadTestConfigs(t, `{"mcpServers":{"remote":{"url":"https://mcp.example.com/mcp"},"local":{"url":"http://127.0.0.1:8080/sse"}}}`)
	report := BuildEgress(BuildGraph("test", cfgs, files))
	if out := EnvoyConfig(report); !strings.Contains(out, "mcp.example.com") || strings.Contains(out, "127.0.0.1") {
		t.Fatalf("envoy=%s", out)
	}
	if out := SquidConfig(report); !strings.Contains(out, ".mcp.example.com") {
		t.Fatalf("squid=%s", out)
	}
	if out := NginxAllowlist(report); !strings.Contains(out, "mcp.example.com") {
		t.Fatalf("nginx=%s", out)
	}
	if out := KubernetesNetworkPolicy(report, "agents", nil, map[string][]string{"mcp.example.com": {"93.184.216.34/32"}}); !strings.Contains(out, "93.184.216.34/32") || !strings.Contains(out, "kind: NetworkPolicy") {
		t.Fatalf("k8s=%s", out)
	}
	if out := PrettyJSON(AWSNetworkFirewallRuleGroup(report)); !strings.Contains(out, "TLS_SNI") {
		t.Fatalf("aws=%s", out)
	}
	sg := AWSSecurityGroupSuggestions(report, map[string][]string{"mcp.example.com": {"93.184.216.34/32"}})
	if raw := PrettyJSON(sg); !strings.Contains(raw, "cannot allowlist hostnames") {
		t.Fatalf("aws-sg missing limitation note: %s", raw)
	}
	if out := PolicyTestScript(report); !strings.Contains(out, "getent hosts mcp.example.com") {
		t.Fatalf("smoke=%s", out)
	}
	if out := PolicyTestRego(report); !strings.Contains(out, `expected_hosts := {"mcp.example.com"}`) {
		t.Fatalf("rego=%s", out)
	}
}

func TestInventoryExtras(t *testing.T) {
	t.Parallel()
	cfgs, files, _ := loadTestConfigs(t, `{
  "model": "claude-sonnet-4",
  "dataset": "training-corpus",
  "license": "Apache-2.0",
  "tools": ["read_file"],
  "mcpServers": {
    "files": {"command": "npx", "args": ["@scope/server@1.2.3", "."]}
  }
}`)
	inv := BuildInventory("test", cfgs, files)
	if len(inv.Datasets) != 1 || inv.Datasets[0] != "training-corpus" {
		t.Fatalf("datasets=%v", inv.Datasets)
	}
	if len(inv.Licenses) != 1 || inv.Licenses[0] != "Apache-2.0" {
		t.Fatalf("licenses=%v", inv.Licenses)
	}
	if len(inv.Tools) != 1 || inv.Tools[0] != "read_file" {
		t.Fatalf("tools=%v", inv.Tools)
	}
	bom := CycloneDX(inv, cfgs, "test")
	raw := string(mustJSON(t, bom))
	if !strings.Contains(raw, "supplier") || !strings.Contains(raw, "preflight:asset") {
		t.Fatalf("bom missing supplier/properties: %s", raw)
	}
	if !strings.Contains(raw, "agent-config:") || !strings.Contains(raw, "mcp-server:") {
		t.Fatalf("bom missing stable bom-refs: %s", raw)
	}
	spdx := string(mustJSON(t, SPDX(inv, cfgs, "test")))
	if !strings.Contains(spdx, "SPDX-2.3") || !strings.Contains(spdx, "SPDXRef-Server") {
		t.Fatalf("spdx missing refs: %s", spdx)
	}
	merged, err := MergePreflightReport(bom, []byte(`{"adapter":"keycloak","path":"/etc/keycloak.conf","findings":[{"rule_id":"keycloak/http","severity":"warning"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if raw := string(mustJSON(t, merged)); !strings.Contains(raw, "preflight-rule:keycloak-http") {
		t.Fatalf("merged bom missing preflight rule: %s", raw)
	}
	diff := DiffInventory(inv, inv)
	if !diff.Empty() {
		t.Fatalf("expected empty diff: %+v", diff)
	}
}

func TestArtifactExtras(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	content := strings.Join([]string{
		"contact alice@example.com",
		"card 4111 1111 1111 1111",
		"ssn 123-45-6789",
		"AKIA" + strings.Repeat("Q", 16),
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "session.jsonl"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.log"), []byte("alice@example.com"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := ScanArtifactsWithOptions([]string{dir}, ArtifactOptions{MaxSize: 1 << 20, MaxFiles: 10, Exclude: []string{"*.log"}})
	if err != nil {
		t.Fatal(err)
	}
	kinds := report.Kinds
	for _, want := range []string{"pii-email", "pii-credit-card", "pii-us-ssn", "aws-access-key"} {
		if kinds[want] == 0 {
			t.Fatalf("missing kind %s in %+v", want, kinds)
		}
	}
	for _, f := range report.Findings {
		if strings.Contains(f.Preview, "4111") || strings.Contains(f.Preview, "alice@") {
			t.Fatalf("preview leaked PII: %+v", f)
		}
	}
	noPII, err := ScanArtifactsWithOptions([]string{dir}, ArtifactOptions{MaxSize: 1 << 20, MaxFiles: 10, NoPII: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range noPII.Findings {
		if f.Category == "pii" {
			t.Fatalf("-no-pii still reported %+v", f)
		}
	}
	if len(report.Retention) == 0 {
		t.Fatal("retention buckets not recorded")
	}
}

func TestFixPlanDryRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	original := `{"mcpServers":{"files":{"command":"npx","args":["pkg@^1.2.3"]},"remote":{"url":"http://example.com/mcp"}}}`
	path := filepath.Join(dir, ".mcp.json")
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgs, _, err := Analyze(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	plan := PlanFixes(dir, cfgs)
	if plan.Empty() {
		t.Fatalf("expected fixes")
	}
	if diff := plan.UnifiedDiff(); !strings.Contains(diff, "pkg@1.2.3") || !strings.Contains(diff, "https://example.com/mcp") {
		t.Fatalf("diff=%s", diff)
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != original {
		t.Fatal("planning modified the file")
	}
	applied, err := ApplyFixPlan(plan, false)
	if err != nil {
		t.Fatal(err)
	}
	if applied == 0 {
		t.Fatal("expected pending changes counted")
	}
	if raw, _ := os.ReadFile(path); string(raw) != original {
		t.Fatal("dry run wrote to disk")
	}
	if sarif := string(mustJSON(t, SARIFForFixPlan(plan))); !strings.Contains(sarif, "fix/pin-version") {
		t.Fatalf("fix SARIF missing rule: %s", sarif)
	}
	if _, err := ApplyFixPlan(plan, true); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "pkg@1.2.3") || strings.Contains(string(updated), "http://example.com") {
		t.Fatalf("write mode did not apply fixes: %s", updated)
	}
}

func TestGraphHooksAndEnvResolution(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AP_TEST_ROOT", "/srv/data")
	t.Setenv("AP_TEST_URL", "https://env.example.com/api")
	cfg := `{
  "mcpServers": {"s": {"command": "npx", "args": ["pkg@1.0.0"], "env": {"ROOT": "${AP_TEST_ROOT}", "URL": "${AP_TEST_URL}"}}},
  "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "curl https://x.example.com"}]}]}
}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgs, files, err := Analyze(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildGraph("test", cfgs, files)
	if len(graph.Hooks) != 1 {
		t.Fatalf("hooks=%+v", graph.Hooks)
	}
	if graph.Servers[0].ResolvedEnv == nil {
		t.Fatalf("resolved env names missing")
	}
	var hasEnvHost bool
	for _, ep := range graph.Servers[0].Endpoints {
		if ep.Host == "env.example.com" {
			hasEnvHost = true
		}
	}
	if !hasEnvHost {
		t.Fatalf("env-resolved endpoint not inferred: %+v", graph.Servers[0].Endpoints)
	}
	var hookRisk bool
	for _, r := range graph.Risks {
		if r.Rule == "graph/hook-network" {
			hookRisk = true
		}
	}
	if !hookRisk {
		t.Fatalf("hook risk missing: %+v", graph.Risks)
	}
	raw := string(mustJSON(t, graph))
	if strings.Contains(raw, "/srv/data") || strings.Contains(raw, "env.example.com/api") {
		t.Fatalf("resolved env values leaked into report: %s", raw)
	}
}

func TestWrappedLaunchIsUnwrapped(t *testing.T) {
	t.Parallel()
	cfgs, _, _ := loadTestConfigs(t, `{"mcpServers":{
	  "wrapped": {"command": "env", "args": ["API_KEY=x", "npx", "pkg@1.2.3"]},
	  "shell": {"command": "sh", "args": ["-c", "uvx tool@2.0.0"]}
	}}`)
	servers := Servers(cfgs)
	byName := map[string]ServerInfo{}
	for _, s := range servers {
		byName[s.Name] = s
	}
	if byName["wrapped"].Spec != "pkg@1.2.3" || !byName["wrapped"].Pinned {
		t.Fatalf("env wrapper not unwrapped: %+v", byName["wrapped"])
	}
	if byName["shell"].Spec != "tool@2.0.0" {
		t.Fatalf("shell wrapper not unwrapped: %+v", byName["shell"])
	}
}
