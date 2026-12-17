package agentpreflight

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// PolicyOverride adjusts severity and ownership for rules matching an exact ID
// or a family prefix such as "mcp/*".
type PolicyOverride struct {
	Severity string `yaml:"severity" json:"severity,omitempty"`
	Owner    string `yaml:"owner" json:"owner,omitempty"`
	Expires  string `yaml:"expires" json:"expires,omitempty"`
}

// OrgPolicy is the repository policy file (.agent-policy.yaml).
type OrgPolicy struct {
	Version            int                       `yaml:"version" json:"version"`
	Owner              string                    `yaml:"owner" json:"owner,omitempty"`
	Expires            string                    `yaml:"expires" json:"expires,omitempty"`
	FailOn             string                    `yaml:"failOn" json:"fail_on,omitempty"`
	Rules              map[string]PolicyOverride `yaml:"rules" json:"rules,omitempty"`
	BannedCapabilities []string                  `yaml:"bannedCapabilities" json:"banned_capabilities,omitempty"`
	AllowedRegistries  []string                  `yaml:"allowedRegistries" json:"allowed_registries,omitempty"`
	AllowedHosts       []string                  `yaml:"allowedHosts" json:"allowed_hosts,omitempty"`
	Assertions         []string                  `yaml:"assertions" json:"assertions,omitempty"`
}

// LoadOrgPolicy parses an organization policy file.
func LoadOrgPolicy(path string) (OrgPolicy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return OrgPolicy{}, fmt.Errorf("read policy %s: %w", path, err)
	}
	var p OrgPolicy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return OrgPolicy{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if p.Version == 0 {
		p.Version = 1
	}
	if p.Version != 1 {
		return OrgPolicy{}, fmt.Errorf("policy %s: unsupported version %d (use 1)", path, p.Version)
	}
	validSeverity := func(raw string) bool {
		s := strings.ToLower(strings.TrimSpace(raw))
		switch s {
		case "", "error", "warning", "note", "ignore", "none":
			return true
		}
		return false
	}
	for id, o := range p.Rules {
		if !validSeverity(o.Severity) {
			return OrgPolicy{}, fmt.Errorf("policy %s: rule %q has invalid severity %q", path, id, o.Severity)
		}
	}
	if p.FailOn != "" && !validSeverity(p.FailOn) {
		return OrgPolicy{}, fmt.Errorf("policy %s: invalid failOn %q", path, p.FailOn)
	}
	for _, assertion := range p.Assertions {
		if _, err := ParseAssertions(assertion); err != nil {
			return OrgPolicy{}, fmt.Errorf("policy %s: %w", path, err)
		}
	}
	return p, nil
}

// PolicyFinding is one active finding in a policy evaluation or evidence pack.
type PolicyFinding struct {
	Rule       string   `json:"rule"`
	Severity   Severity `json:"severity"`
	File       string   `json:"file,omitempty"`
	Server     string   `json:"server,omitempty"`
	Message    string   `json:"message"`
	Suggestion string   `json:"suggestion,omitempty"`
	Source     string   `json:"source,omitempty"`
	Owner      string   `json:"owner,omitempty"`
	Expires    string   `json:"expires,omitempty"`
	Controls   []string `json:"controls,omitempty"`
}

// PolicyReport is the outcome of evaluating an organization policy.
type PolicyReport struct {
	Target    string          `json:"target"`
	Policy    string          `json:"policy"`
	Passed    bool            `json:"passed"`
	FailOn    string          `json:"fail_on,omitempty"`
	Findings  []PolicyFinding `json:"findings"`
	Overrides []string        `json:"overrides,omitempty"`
}

// PolicyInput bundles the analyzer outputs evaluated against a policy.
type PolicyInput struct {
	Target     string
	PolicyPath string
	Policy     OrgPolicy
	Check      Report
	Graph      CapabilityGraph
	Trust      TrustReport
}

// PolicyFileNames are the policy filenames searched upwards from the target.
var PolicyFileNames = []string{".agent-policy.yaml", ".agent-policy.yml", "agent-policy.yaml"}

// FindPolicy searches the target and its parents for an organization policy.
func FindPolicy(target string) string {
	start := target
	if info, err := os.Stat(start); err == nil && !info.IsDir() {
		start = filepath.Dir(start)
	}
	abs, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for {
		for _, name := range PolicyFileNames {
			candidate := filepath.Join(abs, name)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return ""
		}
		abs = parent
	}
}

func matchPolicyOverride(p OrgPolicy, rule string) (PolicyOverride, bool) {
	if o, ok := p.Rules[rule]; ok {
		return o, true
	}
	family, _, _ := strings.Cut(rule, "/")
	if o, ok := p.Rules[family+"/*"]; ok {
		return o, true
	}
	if o, ok := p.Rules["*"]; ok {
		return o, true
	}
	return PolicyOverride{}, false
}

// ControlsForRule maps a rule to control objectives across common frameworks.
// These are evidence mappings, not a certification or audit opinion.
func ControlsForRule(rule string) []string {
	family, _, _ := strings.Cut(rule, "/")
	switch family {
	case "agent", "mcp":
		return []string{"CIS v8 4.1", "SOC 2 CC6.1", "PCI DSS 4.0 2.2", "EU AI Act Art. 15"}
	case "trust":
		return []string{"CIS v8 16.1", "SOC 2 CC9.2", "PCI DSS 4.0 6.3", "EU AI Act Art. 15"}
	case "graph", "egress":
		return []string{"CIS v8 4.4", "SOC 2 CC6.6", "PCI DSS 4.0 1.3", "EU AI Act Art. 15"}
	case "assert":
		return []string{"CIS v8 4.1", "SOC 2 CC6.1", "PCI DSS 4.0 2.2", "EU AI Act Art. 9"}
	case "policy":
		return []string{"CIS v8 4.1", "SOC 2 CC6.1", "PCI DSS 4.0 2.2", "EU AI Act Art. 9"}
	case "artifact":
		return []string{"CIS v8 3.3", "SOC 2 CC6.1", "PCI DSS 4.0 3.5", "EU AI Act Art. 15"}
	default:
		return []string{"CIS v8 4.1", "SOC 2 CC6.1"}
	}
}

// EvaluatePolicy merges check, graph and trust findings, applies rule
// overrides, evaluates banned capabilities/registries/assertions and attaches
// owners, expiries and control mappings.
func EvaluatePolicy(in PolicyInput) PolicyReport {
	p := in.Policy
	out := PolicyReport{Target: in.Target, Policy: in.PolicyPath, FailOn: p.FailOn}
	add := func(f PolicyFinding, applyOverride bool) {
		if applyOverride {
			if o, ok := matchPolicyOverride(p, f.Rule); ok {
				if o.Severity != "" {
					sev := strings.ToLower(strings.TrimSpace(o.Severity))
					switch sev {
					case "ignore", "none":
						out.Overrides = append(out.Overrides, f.Rule+" suppressed")
						return
					case "error", "warning", "note":
						if string(f.Severity) != sev {
							out.Overrides = append(out.Overrides, f.Rule+" severity "+string(f.Severity)+" -> "+sev)
						}
						f.Severity = Severity(sev)
					default:
						f.Severity = Severity(sev)
					}
				}
				if o.Owner != "" {
					f.Owner = o.Owner
				}
				if o.Expires != "" {
					f.Expires = o.Expires
				}
			}
		}
		if f.Owner == "" {
			f.Owner = p.Owner
		}
		if f.Expires == "" {
			f.Expires = p.Expires
		}
		if len(f.Controls) == 0 {
			f.Controls = ControlsForRule(f.Rule)
		}
		sort.Strings(f.Controls)
		out.Findings = append(out.Findings, f)
	}
	for _, f := range in.Check.Findings {
		add(PolicyFinding{Rule: f.RuleID, Severity: f.Severity, File: f.File, Server: f.Server, Message: f.Message, Suggestion: f.Suggestion, Source: "check"}, true)
	}
	for _, r := range in.Graph.Risks {
		file := ""
		for _, s := range in.Graph.Servers {
			if s.Name == r.Server {
				file = s.File
				break
			}
		}
		add(PolicyFinding{Rule: r.Rule, Severity: r.Severity, File: file, Server: r.Server, Message: r.Message, Source: "graph"}, true)
	}
	for _, f := range in.Trust.Findings {
		add(PolicyFinding{Rule: f.Rule, Severity: f.Severity, File: f.File, Server: f.Server, Message: f.Message, Suggestion: f.Suggestion, Source: "trust"}, true)
	}
	// Policy-native checks: banned capabilities, allowed registries, assertions.
	if len(p.BannedCapabilities) > 0 {
		banned := map[string]bool{}
		for _, c := range p.BannedCapabilities {
			banned[strings.ToLower(strings.TrimSpace(c))] = true
		}
		for _, s := range in.Graph.Servers {
			for capability, reason := range serverCapabilityMap(s) {
				if banned[capability] {
					add(PolicyFinding{Rule: "policy/banned-capability", Severity: SeverityError, File: s.File, Server: s.Name,
						Message: fmt.Sprintf("server %q has banned capability %q (%s)", s.Name, capability, reason), Source: "policy"}, false)
				}
			}
		}
	}
	if len(p.AllowedRegistries) > 0 || len(p.AllowedHosts) > 0 {
		registries := map[string]bool{}
		for _, r := range p.AllowedRegistries {
			registries[strings.ToLower(strings.TrimSpace(r))] = true
		}
		hostsAllowed := map[string]bool{}
		for _, h := range p.AllowedHosts {
			hostsAllowed[strings.ToLower(strings.TrimSpace(h))] = true
		}
		for _, s := range in.Graph.Servers {
			// Package and image sources are checked against allowedRegistries.
			if host := packageRegistryHost(s.Spec); host != "" && len(registries) > 0 && !registries[host] {
				add(PolicyFinding{Rule: "policy/disallowed-registry", Severity: SeverityError, File: s.File, Server: s.Name,
					Message: fmt.Sprintf("server %q launches %s from %s, which is not in allowedRegistries", s.Name, s.Spec, host), Source: "policy"}, false)
			}
			// Remote MCP endpoints are checked against allowedHosts when set.
			if s.Transport == "remote" && len(hostsAllowed) > 0 {
				for _, ep := range s.Endpoints {
					if !hostsAllowed[strings.ToLower(ep.Host)] {
						add(PolicyFinding{Rule: "policy/disallowed-host", Severity: SeverityError, File: s.File, Server: s.Name,
							Message: fmt.Sprintf("server %q connects to %s, which is not in allowedHosts", s.Name, ep.Host), Source: "policy"}, false)
					}
				}
			}
		}
	}
	if len(p.Assertions) > 0 {
		parsed, err := ParseAssertions(strings.Join(p.Assertions, ","))
		if err == nil {
			for _, result := range EvaluateAssertions(in.Graph, parsed) {
				for _, v := range result.Violations {
					add(PolicyFinding{Rule: v.Rule, Severity: SeverityError, File: v.File, Server: v.Server, Message: v.Message, Source: "assertion"}, false)
				}
			}
		}
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.Severity != b.Severity {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.File+a.Server+a.Message < b.File+b.Server+b.Message
	})
	threshold, _ := ParseSeverity(p.FailOn)
	if p.FailOn == "" {
		threshold = SeverityError
	}
	out.Passed = true
	if threshold != "" {
		for _, f := range out.Findings {
			if severityRank(f.Severity) >= severityRank(threshold) {
				out.Passed = false
				break
			}
		}
	}
	return out
}

func serverCapabilityMap(s ServerCapabilities) map[string]string {
	out := map[string]string{}
	for _, p := range s.Paths {
		lower := strings.ToLower(p.Path)
		switch {
		case strings.Contains(lower, ".ssh") || strings.Contains(lower, "id_rsa") || strings.Contains(lower, "id_ed25519"):
			out["ssh"] = p.Path
		case strings.Contains(lower, ".aws") || strings.Contains(lower, ".config/gcloud") || strings.Contains(lower, ".azure") || strings.Contains(lower, ".kube"):
			out["cloud-credentials"] = p.Path
		case strings.Contains(lower, ".gnupg") || strings.Contains(lower, ".docker/config.json") || strings.Contains(lower, ".netrc"):
			out["secrets"] = p.Path
		}
		if p.Writable {
			out["filesystem-write"] = p.Path
		}
	}
	if len(s.BroadRoots) > 0 {
		out["broad-root"] = strings.Join(s.BroadRoots, ", ")
	}
	if len(s.SecretKeys) > 0 {
		out["secrets"] = strings.Join(s.SecretKeys, ", ")
	}
	if len(s.Endpoints) > 0 {
		out["network"] = joinHosts(s.Endpoints)
	}
	for _, ep := range s.Endpoints {
		if ep.Scheme == "http" && !isLoopbackHost(ep.Host) {
			out["plain-http"] = ep.Host
		}
	}
	if s.Exec {
		out["exec"] = s.Command
	}
	if autoApproveWildcard(s.AutoApprove) {
		out["auto-approve"] = s.AutoApprove
	}
	return out
}

// EvidencePack is a mapped-evidence document suitable for audit preparation.
// It is explicitly not a certification or audit opinion.
type EvidencePack struct {
	Target     string          `json:"target"`
	Policy     string          `json:"policy"`
	Disclaimer string          `json:"disclaimer"`
	Passed     bool            `json:"passed"`
	Summary    map[string]int  `json:"summary"`
	Entries    []PolicyFinding `json:"entries"`
	Frameworks map[string]int  `json:"framework_counts"`
}

// BuildEvidencePack turns a policy report into an evidence pack. No external
// state is changed and no certification is claimed.
func BuildEvidencePack(report PolicyReport) EvidencePack {
	pack := EvidencePack{
		Target: report.Target, Policy: report.Policy, Passed: report.Passed,
		Disclaimer: "Mapped evidence aligned to control objectives for review preparation. This is not a certification, attestation or audit opinion.",
		Summary:    map[string]int{}, Frameworks: map[string]int{},
		Entries: report.Findings,
	}
	for _, f := range report.Findings {
		pack.Summary[string(f.Severity)]++
		seen := map[string]bool{}
		for _, c := range f.Controls {
			framework := strings.SplitN(c, " ", 2)[0]
			if !seen[framework] {
				seen[framework] = true
				pack.Frameworks[framework]++
			}
		}
	}
	if pack.Entries == nil {
		pack.Entries = []PolicyFinding{}
	}
	return pack
}

// EvidenceMarkdown renders the evidence pack as Markdown.
func EvidenceMarkdown(pack EvidencePack) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Preflight evidence pack: `%s`\n\n", pack.Target)
	fmt.Fprintf(&b, "Policy: `%s` — **%s**\n\n", pack.Policy, map[bool]string{true: "passed", false: "failed"}[pack.Passed])
	fmt.Fprintf(&b, "> %s\n\n", pack.Disclaimer)
	if len(pack.Entries) == 0 {
		b.WriteString("No findings; no evidence entries recorded.\n")
		return b.String()
	}
	b.WriteString("| Rule | Severity | Source | Location | Owner | Expires | Controls | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, f := range pack.Entries {
		location := f.File
		if f.Server != "" {
			if location != "" {
				location += " (" + f.Server + ")"
			} else {
				location = f.Server
			}
		}
		owner := f.Owner
		if owner == "" {
			owner = "unassigned"
		}
		expires := f.Expires
		if expires == "" {
			expires = "—"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s | %s |\n",
			f.Rule, f.Severity, f.Source, diffMDCell(location), diffMDCell(owner), expires,
			diffMDCell(strings.Join(f.Controls, "; ")), diffMDCell(f.Message))
	}
	var frameworks []string
	for k := range pack.Frameworks {
		frameworks = append(frameworks, k)
	}
	sort.Strings(frameworks)
	if len(frameworks) > 0 {
		b.WriteString("\n**Control mappings referenced:** ")
		parts := make([]string, 0, len(frameworks))
		for _, k := range frameworks {
			parts = append(parts, fmt.Sprintf("%s (%d)", k, pack.Frameworks[k]))
		}
		b.WriteString(strings.Join(parts, ", ") + "\n")
	}
	return b.String()
}

// LoadPreflightReport reads a Preflight Security Config report JSON array or
// object and returns it as raw policy input for evidence merging.
func LoadPreflightReport(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read preflight report %s: %w", path, err)
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("preflight report %s is not valid JSON", path)
	}
	return raw, nil
}
