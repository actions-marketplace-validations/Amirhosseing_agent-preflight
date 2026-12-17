package agentpreflight

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// featureRules catalogs the rules emitted outside the check report so they can
// be documented, explained and written to SARIF.
var featureRules = []Rule{
	{ID: "graph/credential-exfiltration", Title: "Sensitive paths reachable with egress", DefaultSeverity: SeverityError, Description: "A server can read sensitive files such as SSH, cloud or key material and also reach the network, creating a credential exfiltration path.", Reference: "Capability graph"},
	{ID: "graph/broad-root-with-egress", Title: "Broad filesystem root with egress", DefaultSeverity: SeverityWarning, Description: "A server is granted a broad filesystem root and network access.", Reference: "Capability graph"},
	{ID: "graph/unpinned-with-credentials", Title: "Unpinned server receives credentials", DefaultSeverity: SeverityWarning, Description: "A server launched without an exact pin receives credential-like environment variables or headers.", Reference: "Capability graph"},
	{ID: "graph/auto-approved-egress", Title: "Auto-approved tools with egress", DefaultSeverity: SeverityError, Description: "A server auto-approves every tool and can reach the network, allowing unconfirmed outbound actions.", Reference: "Capability graph"},
	{ID: "graph/plaintext-egress", Title: "Plaintext remote egress", DefaultSeverity: SeverityWarning, Description: "A server sends traffic to a non-loopback host over plain http.", Reference: "Capability graph"},
	{ID: "graph/exec-with-secrets", Title: "Executable server with credentials and egress", DefaultSeverity: SeverityWarning, Description: "A server that executes local commands holds credentials and can reach the network.", Reference: "Capability graph"},
	{ID: "graph/hook-shell-command", Title: "Hook runs a shell command", DefaultSeverity: SeverityWarning, Description: "An agent hook executes a shell command that can change files, run tools or reach the network without confirmation.", Reference: "Capability graph"},
	{ID: "graph/hook-network", Title: "Hook reaches the network", DefaultSeverity: SeverityError, Description: "An agent hook command invokes a network client or references a remote URL.", Reference: "Capability graph"},
	{ID: "graph/hook-sensitive-path", Title: "Hook reads credential paths", DefaultSeverity: SeverityError, Description: "An agent hook command references SSH, cloud or other credential paths.", Reference: "Capability graph"},
	{ID: "trust/hidden-unicode", Title: "Hidden Unicode in config", DefaultSeverity: SeverityError, Description: "Config contains invisible, bidi or tag characters that can hide instructions.", Reference: "Trust review"},
	{ID: "trust/tool-poisoning", Title: "Instruction-like tool metadata", DefaultSeverity: SeverityError, Description: "Tool descriptions or instructions contain phrases associated with prompt injection or exfiltration.", Reference: "Trust review"},
	{ID: "trust/unpinned-source", Title: "Unpinned launch source", DefaultSeverity: SeverityWarning, Description: "A server launches a package or image without an exact pin.", Reference: "Trust review"},
	{ID: "trust/untrusted-source", Title: "Untrusted launch source", DefaultSeverity: SeverityWarning, Description: "A server installs from a git, tarball, file or alternative registry source.", Reference: "Trust review"},
	{ID: "trust/dynamic-execution", Title: "Dynamic or shell-wrapped execution", DefaultSeverity: SeverityError, Description: "A server launches dynamically interpreted code or wraps the command in a shell.", Reference: "Trust review"},
	{ID: "trust/remote-unauthenticated", Title: "Remote server without visible authentication", DefaultSeverity: SeverityWarning, Description: "A remote MCP server has no visible authentication header or OAuth reference.", Reference: "Trust review"},
	{ID: "trust/schema-new", Title: "New server since trust baseline", DefaultSeverity: SeverityWarning, Description: "A server is present that was not in the trust baseline.", Reference: "Trust review"},
	{ID: "trust/schema-drift", Title: "Server definition drifted", DefaultSeverity: SeverityWarning, Description: "A server definition hash differs from the trust baseline.", Reference: "Trust review"},
	{ID: "trust/schema-removed", Title: "Server removed since trust baseline", DefaultSeverity: SeverityNote, Description: "A server recorded in the trust baseline is no longer configured.", Reference: "Trust review"},
	{ID: "trust/online-no-provenance", Title: "No registry provenance", DefaultSeverity: SeverityWarning, Description: "The package registry reports no provenance attestation for this version.", Reference: "Trust review --online"},
	{ID: "trust/online-unverified", Title: "Registry lookup failed", DefaultSeverity: SeverityNote, Description: "The online provenance lookup did not complete for this package.", Reference: "Trust review --online"},
	{ID: "trust/online-version-missing", Title: "Version missing from registry", DefaultSeverity: SeverityError, Description: "The pinned version does not exist in the public registry.", Reference: "Trust review --online"},
	{ID: "trust/online-publisher-changed", Title: "Publisher changed since baseline", DefaultSeverity: SeverityWarning, Description: "The registry publisher differs from the one recorded in the trust baseline.", Reference: "Trust review --online"},
	{ID: "assert/no-agent-reads-ssh", Title: "Policy assertion: no credential paths", DefaultSeverity: SeverityError, Description: "Assertion failed: a server can read SSH, cloud or credential paths.", Reference: "Policy assertions"},
	{ID: "assert/only-approved-registries", Title: "Policy assertion: approved registries only", DefaultSeverity: SeverityError, Description: "Assertion failed: a server uses a package registry or host outside the approved list.", Reference: "Policy assertions"},
	{ID: "assert/no-broad-roots", Title: "Policy assertion: no broad roots", DefaultSeverity: SeverityError, Description: "Assertion failed: a server is granted a broad filesystem root.", Reference: "Policy assertions"},
	{ID: "assert/no-plain-http", Title: "Policy assertion: no plaintext egress", DefaultSeverity: SeverityError, Description: "Assertion failed: a server uses plain http for non-loopback traffic.", Reference: "Policy assertions"},
	{ID: "assert/no-unpinned", Title: "Policy assertion: pinned launches only", DefaultSeverity: SeverityError, Description: "Assertion failed: a server package or image is not pinned.", Reference: "Policy assertions"},
	{ID: "assert/no-auto-approve", Title: "Policy assertion: no auto-approval", DefaultSeverity: SeverityError, Description: "Assertion failed: a server auto-approves its tools.", Reference: "Policy assertions"},
	{ID: "egress/sensitive-egress", Title: "Sensitive data egress path", DefaultSeverity: SeverityWarning, Description: "A host is reachable from a server that has sensitive filesystem access.", Reference: "Egress analysis"},
	{ID: "policy/disallowed-registry", Title: "Disallowed registry", DefaultSeverity: SeverityError, Description: "Org policy disallows the package registry or image source used by this server.", Reference: "Org policy"},
	{ID: "policy/disallowed-host", Title: "Disallowed remote host", DefaultSeverity: SeverityError, Description: "Org policy disallows the remote host that this MCP server connects to.", Reference: "Org policy"},
	{ID: "policy/banned-capability", Title: "Banned capability", DefaultSeverity: SeverityError, Description: "Org policy bans a capability granted to this server.", Reference: "Org policy"},
}

// FeatureRules returns the rules for graph, trust, egress and policy output.
func FeatureRules() []Rule {
	out := make([]Rule, len(featureRules))
	copy(out, featureRules)
	return out
}

func featureRuleByID(id string) Rule {
	for _, r := range featureRules {
		if r.ID == id {
			return r
		}
	}
	family, _, _ := strings.Cut(id, "/")
	return Rule{ID: id, Title: id, DefaultSeverity: SeverityWarning, Description: "Derived preflight rule " + family}
}

func featureRuleSarif(r Rule) sarifRule {
	desc := sarifMessage{Text: r.Description}
	helpText := r.Description
	helpMarkdown := r.Description
	if r.Reference != "" {
		helpText += "\nReference: " + r.Reference
		helpMarkdown += "\n\nReference: " + r.Reference
	}
	tags := []string{"security", "configuration"}
	if family, _, ok := strings.Cut(r.ID, "/"); ok {
		tags = append(tags, family)
	}
	return sarifRule{
		ID: r.ID, Name: r.Title,
		ShortDescription:     sarifMessage{Text: r.Title},
		FullDescription:      &desc,
		Help:                 &sarifMessage{Text: helpText, Markdown: helpMarkdown},
		HelpURI:              RuleHelpURI(r.ID),
		DefaultConfiguration: &sarifConfiguration{Level: sarifLevel(r.DefaultSeverity)},
		Properties:           &sarifRuleProperties{Tags: tags, SecuritySeverity: sarifSecuritySeverity(r.DefaultSeverity)},
	}
}

type featureFinding struct {
	Rule       string
	Severity   Severity
	Message    string
	Suggestion string
	File       string
	Line       int
	Server     string
}

func featureSARIF(findings []featureFinding) sarifLog {
	seen := map[string]bool{}
	var used []Rule
	for _, f := range findings {
		if seen[f.Rule] {
			continue
		}
		seen[f.Rule] = true
		used = append(used, featureRuleByID(f.Rule))
	}
	driverRules := make([]sarifRule, 0, len(used))
	for _, r := range used {
		driverRules = append(driverRules, featureRuleSarif(r))
	}
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		text := f.Message
		if f.Suggestion != "" {
			text += "\nFix: " + f.Suggestion
		}
		sum := sha256.Sum256([]byte(f.Rule + "\x00" + f.File + "\x00" + f.Server + "\x00" + f.Message))
		res := sarifResult{
			RuleID: f.Rule, Level: sarifLevel(f.Severity), Message: sarifMessage{Text: text},
			PartialFingerprints: map[string]string{"agent-preflight/v1": hex.EncodeToString(sum[:8])},
		}
		if f.File != "" {
			loc := sarifLocation{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: sarifURI(f.File)}}}
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
			}
			res.Locations = []sarifLocation{loc}
		}
		results = append(results, res)
	}
	return sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{Tool: sarifTool{Driver: sarifDriver{
			Name: "agent-preflight", InformationURI: "https://github.com/Amirhosseing/agent-preflight", Rules: driverRules,
		}}, Results: results}},
	}
}

// SARIFGraph renders capability graph risks as SARIF 2.1.0.
func SARIFGraph(g CapabilityGraph) sarifLog {
	files := map[string]string{}
	for _, s := range g.Servers {
		files[s.Name] = s.File
	}
	var findings []featureFinding
	for _, r := range g.Risks {
		findings = append(findings, featureFinding{Rule: r.Rule, Severity: r.Severity, Message: r.Message, File: files[r.Server], Server: r.Server})
	}
	return featureSARIF(findings)
}

// SARIFTrust renders trust review findings as SARIF 2.1.0.
func SARIFTrust(r TrustReport) sarifLog {
	var findings []featureFinding
	for _, f := range r.Findings {
		findings = append(findings, featureFinding{Rule: f.Rule, Severity: f.Severity, Message: f.Message, Suggestion: f.Suggestion, File: f.File, Server: f.Server})
	}
	return featureSARIF(findings)
}

// SARIFEgress renders sensitive egress risks as SARIF 2.1.0.
func SARIFEgress(r EgressReport) sarifLog {
	var findings []featureFinding
	for _, risk := range r.Risks {
		findings = append(findings, featureFinding{Rule: "egress/sensitive-egress", Severity: SeverityWarning, Message: risk})
	}
	return featureSARIF(findings)
}

// SARIFPolicy renders org policy findings as SARIF 2.1.0.
func SARIFPolicy(findings []PolicyFinding) sarifLog {
	var out []featureFinding
	for _, f := range findings {
		out = append(out, featureFinding{Rule: f.Rule, Severity: f.Severity, Message: f.Message, Suggestion: f.Suggestion, File: f.File, Server: f.Server})
	}
	return featureSARIF(out)
}
