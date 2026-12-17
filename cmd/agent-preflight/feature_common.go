package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func featureOptions(home bool, exclude string, changedOnly bool, since string) agentpreflight.Options {
	return agentpreflight.Options{
		IncludeHome: home,
		Exclude:     splitList(exclude),
		ChangedOnly: changedOnly,
		Since:       since,
	}
}

func writeOutput(path string, stdout io.Writer, data []byte) int {
	if path == "" {
		_, err := stdout.Write(data)
		if err != nil {
			return 2
		}
		return 0
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return 2
	}
	return 0
}

func selectorMap(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range splitList(raw) {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key != "" && value != "" {
			out[key] = value
		}
	}
	return out
}

func renderGraphText(g agentpreflight.CapabilityGraph, assertions []agentpreflight.AssertionResult) string {
	var b strings.Builder
	hosts := 0
	for _, server := range g.Servers {
		hosts += len(server.Endpoints)
	}
	fmt.Fprintf(&b, "target: %s\nservers: %d  endpoints: %d  risks: %d\n", g.Target, len(g.Servers), hosts, len(g.Risks))
	for _, risk := range g.Risks {
		fmt.Fprintf(&b, "\n[%s] %s", strings.ToUpper(string(risk.Severity)), risk.Rule)
		if risk.Server != "" {
			fmt.Fprintf(&b, " (%s)", risk.Server)
		}
		fmt.Fprintf(&b, "\n  %s\n", risk.Message)
	}
	if len(assertions) > 0 {
		b.WriteString("\nassertions:\n")
		for _, r := range assertions {
			state := "pass"
			if !r.Passed {
				state = "FAIL"
			}
			fmt.Fprintf(&b, "  %s: %s\n", r.Assertion, state)
			for _, v := range r.Violations {
				fmt.Fprintf(&b, "    - %s\n", v.Message)
			}
		}
	}
	for _, server := range g.Servers {
		fmt.Fprintf(&b, "\n%s  [%s]\n", server.Name, server.Transport)
		fmt.Fprintf(&b, "  file: %s\n", server.File)
		if server.Spec != "" {
			fmt.Fprintf(&b, "  launch: %s (pinned=%t)\n", server.Spec, server.Pinned)
		}
		if server.AutoApprove != "" {
			fmt.Fprintf(&b, "  auto-approve: %s\n", server.AutoApprove)
		}
		for _, p := range server.Paths {
			writable := "read"
			if p.Writable {
				writable = "write"
			}
			fmt.Fprintf(&b, "  path (%s): %s\n", writable, p.Path)
		}
		for _, endpoint := range server.Endpoints {
			fmt.Fprintf(&b, "  egress: %s:%d (%s)\n", endpoint.Host, endpoint.Port, endpoint.Scheme)
		}
		if len(server.SecretKeys) > 0 {
			fmt.Fprintf(&b, "  credential keys: %s\n", strings.Join(server.SecretKeys, ", "))
		}
	}
	return b.String()
}

func renderGraphMarkdown(g agentpreflight.CapabilityGraph) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Agent capability graph: `%s`\n\n", g.Target)
	fmt.Fprintf(&b, "**%d servers · %d risks**\n\n", len(g.Servers), len(g.Risks))
	if len(g.Risks) > 0 {
		b.WriteString("| Severity | Risk | Server | Detail |\n| --- | --- | --- | --- |\n")
		for _, risk := range g.Risks {
			fmt.Fprintf(&b, "| %s | `%s` | %s | %s |\n", risk.Severity, risk.Rule, mdCell(risk.Server), mdCell(risk.Message))
		}
		b.WriteString("\n")
	}
	b.WriteString("| Server | Transport | Paths | Egress | Credentials |\n| --- | --- | --- | --- | --- |\n")
	for _, server := range g.Servers {
		var paths, egress []string
		for _, p := range server.Paths {
			suffix := ""
			if p.Writable {
				suffix = " (write)"
			}
			paths = append(paths, "`"+p.Path+"`"+suffix)
		}
		for _, ep := range server.Endpoints {
			egress = append(egress, fmt.Sprintf("`%s:%d`", ep.Host, ep.Port))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			mdCell(server.Name), server.Transport, mdCell(strings.Join(paths, ", ")),
			mdCell(strings.Join(egress, ", ")), mdCell(strings.Join(server.SecretKeys, ", ")))
	}
	return b.String()
}

func mdCell(value string) string {
	if value == "" {
		return "—"
	}
	return strings.ReplaceAll(value, "|", "\\|")
}
